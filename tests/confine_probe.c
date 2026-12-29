// Confines itself like a session and tries what a session that was taken over
// would try. Run by ConfinementTests in a server's start directory:
//   confine_probe <own sandbox> <sandbox of a sibling session> <Landlock ABI to fake, or 0>

// process_vm_readv is declared only with GNU extensions, which must be on before any header.
#define _GNU_SOURCE

#include "session.h"

#include <stdarg.h>
#include <sys/ptrace.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <sys/uio.h>

struct session g_session;

static char s_secret[] = "sibling memory";
static int s_failed;
static int s_abi;                    // Landlock version in use; 0 without
static int s_fake_abi;

/** Stand in for syscall(), so the kernel can look like an older one. */
long __real_syscall(long nr, ...);
long __wrap_syscall(long nr, ...) {
    long a[4];
    va_list ap;
    int i;

    va_start(ap, nr);
    for (i = 0; i < 4; i++) {
        a[i] = va_arg(ap, long);
    }
    va_end(ap);
    // The version query is the only call without a ruleset.
    if (nr == SYS_landlock_create_ruleset && a[0] == 0 && s_fake_abi > 0) {
        long real = __real_syscall(nr, a[0], a[1], a[2], a[3]);
        return real < 0 || real > s_fake_abi ? (real < 0 ? real : s_fake_abi) : real;
    }
    return __real_syscall(nr, a[0], a[1], a[2], a[3]);
}

/** Learn the outcome of init_confinement from what it logs. */
void log_event(const char *comment) {
    puts(comment);
    sscanf(comment, "Sessions are confined with Landlock ABI %d", &s_abi);
}

void log_client(const char *user, const char *comment) {
    (void)user;
    (void)comment;
}

void mask_control(char *s) {
    (void)s;
}

/** Report an operation that should have worked. */
static void allowed(int ok, const char *what) {
    if (!ok) {
        printf("failed: %s: %s\n", what, strerror(errno));
        s_failed = 1;
    }
}

/** Report an operation that was not refused for lack of permission. */
static void denied(long rc, const char *what) {
    if (rc >= 0 || (errno != EACCES && errno != EPERM && errno != EXDEV)) {
        printf("not refused: %s: %s\n", what, rc >= 0 ? "it worked" : strerror(errno));
        s_failed = 1;
    }
}

/** Start another session, which stays until the write end of the pipe is closed. */
static pid_t start_sibling(const char *sandbox, int *hold) {
    int ready[2];
    int wait[2];
    char c;
    pid_t pid;

    if (pipe(ready) < 0 || pipe(wait) < 0 || (pid = fork_session()) < 0) {
        exit(2);
    }
    if (pid == 0) {
        close(wait[1]);
        snprintf(g_session.sandbox, sizeof(g_session.sandbox), "%s", sandbox);
        if (confine_session() < 0 || write(ready[1], "", 1) != 1) {
            _exit(2);
        }
        _exit(read(wait[0], &c, 1) == 0 ? 0 : 2);
    }
    close(ready[1]);
    allowed(read(ready[0], &c, 1) == 1, "start a sibling");
    *hold = wait[1];
    return pid;
}

/** What the process limits refuse, with or without Landlock. */
static void check_process(pid_t sibling, pid_t parent) {
    char buf[sizeof(s_secret)];
    struct iovec local = { buf, sizeof(buf) };
    struct iovec remote = { s_secret, sizeof(s_secret) };
    pid_t pid;

    denied(process_vm_readv(sibling, &local, 1, &remote, 1, 0), "read a sibling's memory");
    denied(ptrace(PTRACE_ATTACH, sibling, NULL, NULL), "trace a sibling");
    denied(process_vm_readv(parent, &local, 1, &remote, 1, 0), "read the parent's memory");
    denied(ptrace(PTRACE_ATTACH, parent, NULL, NULL), "trace the parent");
    if (geteuid() != 0) {            // the limit does not apply to root
        pid = fork();
        if (pid == 0) {
            _exit(0);
        }
        allowed(pid < 0 && errno == EAGAIN, "fork is refused");
    }
}

/** What Landlock refuses. */
static void check_landlock(const char *start, const char *sibling, pid_t sibling_pid, pid_t parent) {
    char *const argv[] = { "true", NULL };
    const char *root = getenv("MYFTP_ROOT");
    char path[PATH_LEN];
    char inside[PATH_LEN];

    snprintf(path, sizeof(path), "%s/secret", sibling);
    denied(open(path, O_RDONLY), "read a sibling's file");
    denied(open(path, O_WRONLY), "write a sibling's file");
    denied(unlink(path), "delete a sibling's file");
    denied(rename(path, "taken"), "move a sibling's file here");
    denied(open(sibling, O_RDONLY | O_DIRECTORY), "list a sibling's sandbox");
    snprintf(path, sizeof(path), "%s/new", sibling);
    denied(open(path, O_WRONLY | O_CREAT, 0600), "create a file for a sibling");
    denied(open("..", O_RDONLY | O_DIRECTORY), "list the parent of the sandboxes");
    denied(mkdir("../session-c", 0700), "create a sandbox");
    snprintf(path, sizeof(path), "%s.ended", sibling);
    denied(open(path, O_WRONLY | O_CREAT, 0600), "end a sibling");

    snprintf(path, sizeof(path), "%s/blob.bin", root);
    denied(open(path, O_WRONLY), "write to the template");
    denied(unlink(path), "delete from the template");
    denied(link(path, "linked"), "link a template file here");
    if (s_abi >= 3) {
        denied(truncate(path, 0), "truncate the template");
    }
    snprintf(inside, sizeof(inside), "%s/new", root);
    denied(open(inside, O_WRONLY | O_CREAT, 0600), "create a file in the template");

    snprintf(path, sizeof(path), "%s/accounts", start);
    denied(open(path, O_RDONLY), "read the accounts file");
    denied(open("/etc/hostname", O_RDONLY), "read another file in /etc");
    denied(open("/etc/passwd", O_WRONLY), "write to /etc/passwd");
    denied(open("/proc/self/status", O_RDONLY), "read /proc");
    denied(open("/tmp", O_RDONLY | O_DIRECTORY), "list /tmp");
    denied(symlink("/etc", "link"), "create a link");
    denied(mkfifo("fifo", 0600), "create a FIFO");
    denied(execve("/bin/true", argv, NULL), "run a program");
    if (s_abi >= 6) {
        denied(kill(sibling_pid, 0), "signal a sibling");
        denied(kill(parent, 0), "signal the parent");
    }
}

/** What a session needs. The working directory is its sandbox. */
static void check_allowed(const char *start) {
    static const char *const readable[] = {
        "/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/localtime",
        "/usr/share/zoneinfo/Asia/Seoul",
    };
    static const char *const start_files[] = { "passwd", "access.txt", "motd" };
    struct sockaddr_in addr = { .sin_family = AF_INET };
    socklen_t len = sizeof(addr);
    char path[PATH_LEN];
    char buf[16];
    size_t i;
    int lfd;
    int fd;

    fd = open("f", O_RDWR | O_CREAT, 0644);
    allowed(fd >= 0 && write(fd, "abc", 3) == 3 && ftruncate(fd, 1) == 0, "write a file");
    close(fd);
    allowed(mkdir("d", 0755) == 0 && rename("f", "d/f") == 0, "move between directories");
    allowed((fd = open("d", O_RDONLY | O_DIRECTORY)) >= 0, "list a directory");
    close(fd);
    allowed(unlink("d/f") == 0 && rmdir("d") == 0, "delete");

    allowed((fd = open(getenv("MYFTP_ROOT"), O_RDONLY | O_DIRECTORY)) >= 0, "list the template");
    close(fd);
    snprintf(path, sizeof(path), "%s/blob.bin", getenv("MYFTP_ROOT"));
    allowed((fd = open(path, O_RDONLY)) >= 0, "read the template");
    close(fd);
    for (i = 0; i < sizeof(start_files) / sizeof(start_files[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", start, start_files[i]);
        allowed((fd = open(path, O_RDONLY)) >= 0, path);
        close(fd);
    }
    for (i = 0; i < sizeof(readable) / sizeof(readable[0]); i++) {
        fd = open(readable[i], O_RDONLY);
        allowed(fd >= 0 || errno == ENOENT, readable[i]);
        close(fd);
    }
    allowed(getpwuid(0) != NULL && getgrgid(0) != NULL, "look up names");
    allowed(getentropy(buf, sizeof(buf)) == 0, "getentropy");

    lfd = socket(AF_INET, SOCK_STREAM, 0);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    allowed(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(lfd, 1) == 0 &&
            getsockname(lfd, (struct sockaddr *)&addr, &len) == 0, "listen");
    fd = socket(AF_INET, SOCK_STREAM, 0);
    allowed(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0, "connect");
    close(fd);
    close(lfd);
}

int main(int argc, char **argv) {
    char start[PATH_LEN];
    pid_t parent = getpid();
    pid_t sibling;
    pid_t session;
    int hold;
    int status;

    if (argc != 4 || getcwd(start, sizeof(start)) == NULL) {
        return 2;
    }
    setbuf(stdout, NULL);
    s_fake_abi = atoi(argv[3]);
    allowed(init_confinement() == 0, "init_confinement");
    printf(s_abi > 0 ? "with Landlock\n" : "without Landlock\n");
    sibling = start_sibling(argv[2], &hold);

    session = fork_session();
    if (session == 0) {
        snprintf(g_session.sandbox, sizeof(g_session.sandbox), "%s", argv[1]);
        allowed(confine_session() == 0, "confine_session");
        allowed(chdir(argv[1]) == 0, "enter the sandbox");
        check_allowed(start);
        check_process(sibling, parent);
        if (s_abi > 0) {
            check_landlock(start, argv[2], sibling, parent);
        }
        _exit(s_failed);
    }
    allowed(waitpid(session, &status, 0) == session && status == 0, "the session's checks");
    close(hold);
    allowed(waitpid(sibling, &status, 0) == sibling && status == 0, "the sibling ended by itself");
    return s_failed;
}
