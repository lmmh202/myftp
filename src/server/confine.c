// process confinement: what a session can still reach if it is taken over

// glibc declares O_PATH only with GNU extensions, which must be on before any header.
#define _GNU_SOURCE

#include "session.h"

#include <sys/resource.h>

#if defined(__linux__)

#include <linux/landlock.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

// Missing from older headers, such as the 6.1 ones in Debian 12.
#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif
#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)
#endif
#ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
#endif
#ifndef LANDLOCK_SCOPE_SIGNAL
#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)
#endif

// ABI 1 refuses every rename between directories, which clients need.
#define LANDLOCK_MIN_ABI 2

#define OOM_SCORE_FILE "/proc/self/oom_score_adj"
#define OOM_SCORE_RAISE 500
#define OOM_SCORE_MAX 1000

#define READ_ACCESS (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR)
#define WRITE_ACCESS (LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE | \
                      LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE | \
                      LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG | \
                      LANDLOCK_ACCESS_FS_REFER)
// Handled but never granted: running programs, links, sockets, FIFOs and devices.
#define NEVER_ACCESS (LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_MAKE_SYM | \
                      LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO | \
                      LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_BLOCK | \
                      LANDLOCK_ACCESS_FS_IOCTL_DEV)
// The rights that apply to a file; the kernel refuses a rule with others on one.
#define FILE_ACCESS (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | \
                     LANDLOCK_ACCESS_FS_TRUNCATE)

// The current struct landlock_ruleset_attr. Older kernels accept it while the
// fields they do not know are 0.
struct ruleset_attr {
    uint64_t handled_fs;
    uint64_t handled_net;
    uint64_t scoped;
};

static int s_landlock_abi;           // 0 when sessions run without Landlock
static int s_oom_fd = -1;            // the parent's own OOM_SCORE_FILE

/** Return the rights this kernel's Landlock can control. */
static uint64_t handled_access(void) {
    uint64_t access = READ_ACCESS | WRITE_ACCESS | NEVER_ACCESS;

    if (s_landlock_abi < 3) {
        access &= ~(uint64_t)LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if (s_landlock_abi < 5) {
        access &= ~(uint64_t)LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    return access;
}

/**
 * Allow access to a file, or to a directory and everything under it. A path
 * that this session could not open anyway gets no rule.
 */
static int allow_path(int ruleset, const char *path, uint64_t access) {
    struct landlock_path_beneath_attr rule;
    struct stat st;
    int rc;

    memset(&rule, 0, sizeof(rule));
    rule.parent_fd = open(path, O_PATH | O_CLOEXEC);
    if (rule.parent_fd < 0) {
        return (errno == ENOENT || errno == ENOTDIR || errno == EACCES) ? 0 : -1;
    }
    if (fstat(rule.parent_fd, &st) < 0) {
        close(rule.parent_fd);
        return -1;
    }
    rule.allowed_access = access & handled_access();
    if (!S_ISDIR(st.st_mode)) {
        rule.allowed_access &= FILE_ACCESS;
    }
    rc = (int)syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule, 0);
    close(rule.parent_fd);
    return rc;
}

/** Give this process access only to the files a session needs. */
static int enter_landlock(void) {
    // Read again during a session: the login and greeting files in the start
    // directory, and what the C library needs for owner names and local times.
    static const char *const readable[] = {
        "passwd", "access.txt", "motd",
        "/etc/passwd", "/etc/group", "/etc/nsswitch.conf",
        "/etc/localtime", "/usr/share/zoneinfo",
    };
    struct ruleset_attr attr = { .handled_fs = handled_access() };
    const char *root = getenv("MYFTP_ROOT");
    size_t i;
    int ruleset;
    int rc = 0;

    if (s_landlock_abi >= 6) {
        attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
    }
    ruleset = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (ruleset < 0) {
        return -1;
    }
    if (g_session.sandbox[0] == '\0') {
        rc = allow_path(ruleset, root != NULL ? root : ".", READ_ACCESS | WRITE_ACCESS);
    } else {
        rc = allow_path(ruleset, g_session.sandbox, READ_ACCESS | WRITE_ACCESS);
        if (rc == 0 && root != NULL) {
            rc = allow_path(ruleset, root, READ_ACCESS);
        }
    }
    for (i = 0; rc == 0 && i < sizeof(readable) / sizeof(readable[0]); i++) {
        rc = allow_path(ruleset, readable[i], READ_ACCESS);
    }
    if (rc == 0) {
        rc = (int)syscall(SYS_landlock_restrict_self, ruleset, 0);
    }
    close(ruleset);
    return rc;
}

/** Find out which Landlock version the kernel has. Returns NULL, or why there is none. */
static const char *find_landlock(void) {
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);

    if (abi < 0) {
        return strerror(errno);
    }
    if (abi < LANDLOCK_MIN_ABI) {
        return "the kernel is older than 5.19";
    }
    s_landlock_abi = (int)abi;
    return NULL;
}

/** Prepare the parent process, whose state every session inherits. */
static void prepare_parent(void) {
    // Load the time zone and the name service modules now, since a confined
    // session cannot load libraries. An unknown ID asks every module.
    tzset();
    getpwuid((uid_t)-2);
    getgrgid((gid_t)-2);

    // The parent's memory names every sandbox. Without Landlock, this is what
    // keeps a session from reading it. The file must be opened before, since
    // root owns the /proc files of such a process.
    s_oom_fd = open(OOM_SCORE_FILE, O_RDWR | O_CLOEXEC);
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
}

/** Set the parent's OOM score adjustment; best effort. */
static void set_oom_score(int score) {
    char buf[16];
    int len = snprintf(buf, sizeof(buf), "%d", score);

    if (pwrite(s_oom_fd, buf, (size_t)len, 0) < 0) {
        return;                      // the parent keeps its current score
    }
}

/**
 * Fork a session that the kernel kills before the parent when memory runs out.
 * The session inherits the higher score: once it is a process of its own, it
 * may not open its /proc file.
 */
pid_t fork_session(void) {
    char buf[16] = "";
    int score;
    pid_t pid;

    if (s_oom_fd < 0 || pread(s_oom_fd, buf, sizeof(buf) - 1, 0) <= 0) {
        return fork();
    }
    score = atoi(buf);
    set_oom_score(score + OOM_SCORE_RAISE < OOM_SCORE_MAX ? score + OOM_SCORE_RAISE : OOM_SCORE_MAX);
    pid = fork();
    if (pid == 0) {
        close(s_oom_fd);             // it still sets the parent's score
        s_oom_fd = -1;
    } else {
        set_oom_score(score);
    }
    return pid;
}

#else // no Landlock and no OOM score outside Linux

/** Report that this system has no Landlock. */
static const char *find_landlock(void) {
    return "it needs Linux";
}

/** Fork a session. */
pid_t fork_session(void) {
    return fork();
}

#endif

/**
 * At server start: read MYFTP_CONFINE and find out how far sessions can be
 * confined. Returns -1 after printing the reason if the server must not start.
 */
int init_confinement(void) {
    const char *mode = getenv("MYFTP_CONFINE");
    int required = mode != NULL && strcmp(mode, "require") == 0;
    const char *missing;
    char msg[256];

    if (mode != NULL && !required && strcmp(mode, "auto") != 0) {
        write_str_fd(STDERR_FILENO, "MYFTP_CONFINE error: it must be auto or require\n");
        return -1;
    }
    missing = find_landlock();
    if (missing != NULL && required) {
        snprintf(msg, sizeof(msg), "MYFTP_CONFINE error: Landlock is required but not available: %s\n",
                 missing);
        write_str_fd(STDERR_FILENO, msg);
        return -1;
    }
    if (geteuid() == 0) {
        log_event("Warning: the server runs as root, and so does every session");
    }
    if (missing != NULL) {
        snprintf(msg, sizeof(msg), "Landlock is not available (%s); "
                 "sessions run with path checks and process limits only", missing);
        log_event(msg);
    }
#if defined(__linux__)
    if (missing == NULL) {
        snprintf(msg, sizeof(msg), "Sessions are confined with Landlock ABI %d", s_landlock_abi);
        log_event(msg);
    }
    prepare_parent();
#endif
    return 0;
}

/**
 * In the session, before any client input and still in the start directory:
 * give up everything it does not need. It cannot start processes, its memory
 * is closed to the other sessions, and with Landlock it reaches only its own
 * files. Descriptors that are already open keep working.
 */
int confine_session(void) {
    static const struct rlimit none = { 0, 0 };
    char msg[128];
    int rc = setrlimit(RLIMIT_NPROC, &none);

#if defined(__linux__)
    if (rc == 0 && (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0 ||
                    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
                    (s_landlock_abi > 0 && enter_landlock() < 0))) {
        rc = -1;
    }
#endif
    if (rc < 0) {
        snprintf(msg, sizeof(msg), "Cannot confine a session: %s", strerror(errno));
        log_event(msg);
    }
    return rc;
}
