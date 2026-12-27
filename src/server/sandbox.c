// per-session sandbox directories and their storage quota

// glibc declares nftw only with X/Open extensions, which must be on before any header.
#define _GNU_SOURCE

#include "session.h"

#include <ftw.h>
#include <limits.h>

#define SANDBOX_PREFIX "session-"
#define SANDBOX_NAME_LEN (sizeof("/" SANDBOX_PREFIX) - 1 + SANDBOX_TOKEN_BYTES * 2)
#define ENDED_SUFFIX ".ended"        // marker beside a sandbox whose session has ended

struct endedBox {                    // one ended sandbox found by sweepSandboxes
    time_t ended;
    char name[NAME_MAX + 1];
};

// Resolved MYFTP_SANDBOX, so it stays valid after a session changes directory;
// "" when sandboxes are disabled.
static char sParent[PATH_LEN];

static volatile char *sKeep;         // in a session: its byte in the parent's keep table

static off_t sUsage;                 // nftw accumulators for sandboxUsage
static int sEntries;

/** Remove one file system entry during a depth-first walk. */
static int removeEntry(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
    (void)st;
    (void)ftw;
    if (flag == FTW_DP) {
        rmdir(path);
    } else {
        unlink(path);
    }
    return 0;
}

/** Delete a directory tree or a single file without following symbolic links. */
static void removeTree(const char *path) {
    if (nftw(path, removeEntry, 16, FTW_DEPTH | FTW_PHYS) < 0) {
        unlink(path);                // macOS refuses to walk a plain file
    }
}

/** Copy a regular file, keeping its permission bits. */
static int copyFile(const char *src, const char *dst, mode_t mode) {
    char buf[BUF_SIZE];
    ssize_t n;
    int in;
    int out;
    int rc = 0;

    if ((in = open(src, O_RDONLY)) < 0) {
        return -1;
    }
    if ((out = open(dst, O_WRONLY | O_CREAT | O_EXCL, mode & 0777)) < 0) {
        close(in);
        return -1;
    }
    while ((n = read(in, buf, sizeof(buf))) > 0) {
        if (writeFull(out, buf, (size_t)n) < 0) {
            rc = -1;
            break;
        }
    }
    if (n < 0) {
        rc = -1;
    }
    close(in);
    close(out);
    return rc;
}

/** Copy the regular files and directories under src into dst; links are skipped. */
static int copyTree(const char *src, const char *dst) {
    DIR *dp;
    struct dirent *de;
    struct stat st;
    char from[PATH_MAX];
    char to[PATH_MAX];
    int rc = 0;

    if ((dp = opendir(src)) == NULL) {
        return -1;
    }
    while (rc == 0 && (de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        if (snprintf(from, sizeof(from), "%s/%s", src, de->d_name) >= (int)sizeof(from) ||
            snprintf(to, sizeof(to), "%s/%s", dst, de->d_name) >= (int)sizeof(to) ||
            lstat(from, &st) < 0) {
            rc = -1;
        } else if (S_ISDIR(st.st_mode)) {
            rc = (mkdir(to, 0755) == 0) ? copyTree(from, to) : -1;
        } else if (S_ISREG(st.st_mode)) {
            rc = copyFile(from, to, st.st_mode);
        }
    }
    closedir(dp);
    return rc;
}

/** Delete every sandbox, live or ended. Returns 0 when sandboxes are disabled. */
int clearSandboxes(void) {
    char path[PATH_MAX];
    DIR *dp;
    struct dirent *de;

    if (sParent[0] == '\0') {
        return 0;
    }
    if ((dp = opendir(sParent)) == NULL) {
        return -1;
    }
    while ((de = readdir(dp)) != NULL) {
        if (strncmp(de->d_name, SANDBOX_PREFIX, strlen(SANDBOX_PREFIX)) == 0 &&
            snprintf(path, sizeof(path), "%s/%s", sParent, de->d_name) < (int)sizeof(path)) {
            removeTree(path);
        }
    }
    closedir(dp);
    return 0;
}

/**
 * Prepare MYFTP_SANDBOX at server start: create it, refuse a location inside
 * MYFTP_ROOT (the copy would include itself), and delete sessions left behind
 * by a parent that was killed. Returns 0 when sandboxes are disabled.
 */
int initSandboxes(void) {
    const char *parent = getenv("MYFTP_SANDBOX");
    const char *root = getenv("MYFTP_ROOT");
    char realParent[PATH_MAX];
    char realRoot[PATH_MAX];
    size_t len;

    if (parent == NULL || parent[0] == '\0') {
        return 0;
    }
    if ((mkdir(parent, 0700) < 0 && errno != EEXIST) || realpath(parent, realParent) == NULL ||
        strlen(realParent) + SANDBOX_NAME_LEN >= sizeof(sParent)) {
        return -1;
    }
    if (root != NULL && realpath(root, realRoot) != NULL) {
        len = strlen(realRoot);
        if (strncmp(realParent, realRoot, len) == 0 &&
            (realParent[len] == '/' || realParent[len] == '\0' || len == 1)) {
            return -1;
        }
    }
    strcpy(sParent, realParent);
    return clearSandboxes();
}

/**
 * Write SANDBOX_TOKEN_BYTES random bytes as lowercase hex. The token names the
 * sandbox and is the only key to its web view, so it must not be guessable.
 */
static int makeToken(char *out, size_t outSz) {
    unsigned char raw[SANDBOX_TOKEN_BYTES];
    size_t got = 0;
    ssize_t n;
    size_t i;
    int fd;

    if (outSz < sizeof(raw) * 2 + 1 || (fd = open("/dev/urandom", O_RDONLY)) < 0) {
        return -1;
    }
    while (got < sizeof(raw) && (n = read(fd, raw + got, sizeof(raw) - got)) > 0) {
        got += (size_t)n;
    }
    close(fd);
    if (got != sizeof(raw)) {
        return -1;
    }
    for (i = 0; i < sizeof(raw); i++) {
        snprintf(out + i * 2, 3, "%02x", raw[i]);
    }
    return 0;
}

/** Return this session's sandbox token, or NULL when it has no sandbox. */
const char *sandboxToken(void) {
    const char *slash = strrchr(gSession.sandbox, '/');

    return (gSession.sandbox[0] == '\0' || slash == NULL) ? NULL
                                                         : slash + 1 + strlen(SANDBOX_PREFIX);
}

/**
 * In the parent, before fork: choose a new sandbox path. Writes "" when
 * sandboxes are disabled.
 */
int newSandboxPath(char *out, size_t outSz) {
    char token[SANDBOX_TOKEN_BYTES * 2 + 1];

    out[0] = '\0';
    if (sParent[0] == '\0') {
        return 0;
    }
    if (makeToken(token, sizeof(token)) < 0 ||
        snprintf(out, outSz, "%s/%s%s", sParent, SANDBOX_PREFIX, token) >= (int)outSz) {
        return -1;
    }
    return 0;
}

/**
 * In the session, before any client input: create the empty sandbox the parent
 * chose. keep is the byte to set once the parent should keep it for the web view.
 */
int createSandbox(const char *path, volatile char *keep) {
    snprintf(gSession.sandbox, sizeof(gSession.sandbox), "%s", path);
    sKeep = keep;
    return path[0] == '\0' ? 0 : mkdir(path, 0700);
}

/**
 * At login: fill this session's sandbox from the MYFTP_ROOT template and enter
 * it. The session must already be in MYFTP_ROOT, which may be a relative path.
 * Without MYFTP_ROOT the sandbox starts empty. Does nothing when disabled. The
 * parent deletes the sandbox if this fails or never finishes.
 */
int enterSandbox(void) {
    if (gSession.sandbox[0] == '\0') {
        return 0;
    }
    if ((getenv("MYFTP_ROOT") != NULL && copyTree(".", gSession.sandbox) < 0) ||
        chdir(gSession.sandbox) < 0) {
        return -1;
    }
    *sKeep = 1;
    return 0;
}

/** Return how many seconds a sandbox outlives its session, from MYFTP_SANDBOX_GRACE. */
static int sandboxGrace(void) {
    const char *v = getenv("MYFTP_SANDBOX_GRACE");

    // 0 is a valid setting (delete at logout), so envPositive does not fit here.
    return (v != NULL && v[0] >= '0' && v[0] <= '9') ? atoi(v) : SANDBOX_DEFAULT_GRACE_S;
}

/**
 * In the parent, after a session process is gone: settle its sandbox. With
 * keep, and a grace period configured, it stays for the web view: an ".ended"
 * marker holds its deletion time, and sweepSandboxes deletes both later.
 * Otherwise it is deleted now.
 */
void endSandbox(const char *path, int keep) {
    char marker[PATH_LEN + sizeof(ENDED_SUFFIX)];
    char expires[32];
    int fd;
    int rc;

    if (path[0] == '\0') {
        return;
    }
    if (keep && sandboxGrace() > 0) {
        snprintf(marker, sizeof(marker), "%s%s", path, ENDED_SUFFIX);
        fd = open(marker, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            // The web view shows this deletion time; the sweep itself uses the marker's mtime.
            snprintf(expires, sizeof(expires), "%lld\n", (long long)time(NULL) + sandboxGrace());
            rc = writeFull(fd, expires, strlen(expires));
            close(fd);
            if (rc == 0) {
                return;
            }
            unlink(marker);
        }
    }
    removeTree(path);
}

/** Order ended sandboxes newest first. */
static int cmpEndedDesc(const void *a, const void *b) {
    time_t x = ((const struct endedBox *)a)->ended;
    time_t y = ((const struct endedBox *)b)->ended;

    return (x < y) - (x > y);
}

/**
 * In the parent: delete ended sandboxes whose grace period is over, and the
 * oldest ones beyond MYFTP_SANDBOX_MAX_ENDED, so lingering sandboxes cannot
 * fill the disk however fast clients connect and leave.
 */
void sweepSandboxes(void) {
    int maxEnded = envPositive("MYFTP_SANDBOX_MAX_ENDED", SANDBOX_DEFAULT_MAX_ENDED);
    time_t now = time(NULL);
    struct endedBox *boxes = NULL;
    struct endedBox *grown;
    size_t count = 0;
    size_t cap = 0;
    size_t len;
    size_t i;
    struct dirent *de;
    struct stat st;
    char path[PATH_MAX];
    DIR *dp;

    if (sParent[0] == '\0' || (dp = opendir(sParent)) == NULL) {
        return;
    }
    while ((de = readdir(dp)) != NULL) {
        len = strlen(de->d_name);
        if (strncmp(de->d_name, SANDBOX_PREFIX, strlen(SANDBOX_PREFIX)) != 0 ||
            len <= strlen(ENDED_SUFFIX) || len >= sizeof(boxes->name) ||
            strcmp(de->d_name + len - strlen(ENDED_SUFFIX), ENDED_SUFFIX) != 0 ||
            snprintf(path, sizeof(path), "%s/%s", sParent, de->d_name) >= (int)sizeof(path) ||
            stat(path, &st) < 0) {
            continue;
        }
        if (count == cap) {
            cap = cap ? cap * 2 : 32;
            if ((grown = realloc(boxes, cap * sizeof(*boxes))) == NULL) {
                break;
            }
            boxes = grown;
        }
        boxes[count].ended = st.st_mtime;
        memcpy(boxes[count].name, de->d_name, len - strlen(ENDED_SUFFIX));
        boxes[count].name[len - strlen(ENDED_SUFFIX)] = '\0';
        count++;
    }
    closedir(dp);

    if (count > 1) {                 // boxes is NULL when nothing was found
        qsort(boxes, count, sizeof(*boxes), cmpEndedDesc);
    }
    for (i = 0; i < count; i++) {
        if (now - boxes[i].ended < sandboxGrace() && i < (size_t)maxEnded) {
            continue;
        }
        // The sandbox first, so the viewer never sees one without its marker.
        if (snprintf(path, sizeof(path), "%s/%s", sParent, boxes[i].name) < (int)sizeof(path)) {
            removeTree(path);
            strcat(path, ENDED_SUFFIX);
            unlink(path);
        }
    }
    free(boxes);
}

/** Add one entry under the sandbox to the usage totals. */
static int countEntry(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
    (void)path;
    (void)flag;
    if (ftw->level > 0) {
        sEntries++;
        if (S_ISREG(st->st_mode)) {
            sUsage += st->st_size;
        }
    }
    return 0;
}

/** Return the byte quota of a sandbox, from MYFTP_QUOTA or the default. */
static off_t sandboxQuota(void) {
    const char *v = getenv("MYFTP_QUOTA");
    long long q = (v != NULL) ? atoll(v) : 0;

    return q > 0 ? (off_t)q : (off_t)SANDBOX_DEFAULT_QUOTA;
}

/**
 * Return how many more bytes this session may store, or -1 when there is no
 * limit. *entries receives the number of files and directories in use.
 */
off_t sandboxBytesLeft(int *entries) {
    off_t quota;

    *entries = 0;
    if (gSession.sandbox[0] == '\0') {
        return -1;
    }
    sUsage = 0;
    sEntries = 0;
    nftw(gSession.sandbox, countEntry, 16, FTW_PHYS);
    *entries = sEntries;
    quota = sandboxQuota();
    return sUsage >= quota ? 0 : quota - sUsage;
}

/** Return whether this session may create one more file or directory. */
int sandboxCanCreate(void) {
    int entries;

    return sandboxBytesLeft(&entries) != 0 && entries < SANDBOX_MAX_ENTRIES;
}
