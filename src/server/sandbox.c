// per-session sandbox directories and their storage quota

// glibc declares nftw only with X/Open extensions, which must be on before any header.
#define _GNU_SOURCE

#include "session.h"

#include <ftw.h>
#include <limits.h>

#define SANDBOX_PREFIX "session-"
#define SANDBOX_NAME_LEN (sizeof("/" SANDBOX_PREFIX) - 1 + SANDBOX_TOKEN_BYTES * 2)
#define ENDED_SUFFIX ".ended"        // marker beside a sandbox whose session has ended
#define USER_SUFFIX ".user"          // beside a sandbox: who logged in to it, and when
#define NEW_SUFFIX ".new"            // a file that is still being written
#define ONLINE_FILE SANDBOX_PREFIX "online" // beside the sandboxes: the same for every live session

struct ended_box {                   // one ended sandbox found by sweep_sandboxes
    time_t ended;
    char name[NAME_MAX + 1];
};

// Resolved MYFTP_SANDBOX, so it stays valid after a session changes directory;
// "" when sandboxes are disabled.
static char s_parent[PATH_LEN];

static volatile char *s_keep;        // in a session: its byte in the parent's keep table

static off_t s_usage;                // nftw accumulators for sandbox_usage
static int s_entries;

/** Remove one file system entry during a depth-first walk. */
static int remove_entry(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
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
static void remove_tree(const char *path) {
    if (nftw(path, remove_entry, 16, FTW_DEPTH | FTW_PHYS) < 0) {
        unlink(path);                // macOS refuses to walk a plain file
    }
}

/**
 * Delete a sandbox and what lies beside it. The sandbox goes first, so that the
 * web view never sees an ended one without its marker.
 */
static void delete_sandbox(const char *path) {
    static const char *const suffixes[] = { ENDED_SUFFIX, USER_SUFFIX };
    char beside[PATH_MAX];
    size_t i;

    remove_tree(path);
    for (i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
        if (snprintf(beside, sizeof(beside), "%s%s", path, suffixes[i]) < (int)sizeof(beside)) {
            unlink(beside);
        }
    }
    wipe(beside, sizeof(beside));
}

/** Copy a regular file, keeping its permission bits. */
static int copy_file(const char *src, const char *dst, mode_t mode) {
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
        if (write_full(out, buf, (size_t)n) < 0) {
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
static int copy_tree(const char *src, const char *dst) {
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
            rc = (mkdir(to, 0755) == 0) ? copy_tree(from, to) : -1;
        } else if (S_ISREG(st.st_mode)) {
            rc = copy_file(from, to, st.st_mode);
        }
    }
    closedir(dp);
    return rc;
}

/** Delete every sandbox, live or ended, and the list of who is online. Returns 0 when sandboxes are disabled. */
int clear_sandboxes(void) {
    char path[PATH_MAX];
    DIR *dp;
    struct dirent *de;

    if (s_parent[0] == '\0') {
        return 0;
    }
    if ((dp = opendir(s_parent)) == NULL) {
        return -1;
    }
    while ((de = readdir(dp)) != NULL) {
        if (strncmp(de->d_name, SANDBOX_PREFIX, strlen(SANDBOX_PREFIX)) == 0 &&
            snprintf(path, sizeof(path), "%s/%s", s_parent, de->d_name) < (int)sizeof(path)) {
            remove_tree(path);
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
int init_sandboxes(void) {
    const char *parent = getenv("MYFTP_SANDBOX");
    const char *root = getenv("MYFTP_ROOT");
    char real_parent[PATH_MAX];
    char real_root[PATH_MAX];
    size_t len;

    if (parent == NULL || parent[0] == '\0') {
        return 0;
    }
    if ((mkdir(parent, 0700) < 0 && errno != EEXIST) || realpath(parent, real_parent) == NULL ||
        strlen(real_parent) + SANDBOX_NAME_LEN >= sizeof(s_parent)) {
        return -1;
    }
    if (root != NULL && realpath(root, real_root) != NULL) {
        len = strlen(real_root);
        if (strncmp(real_parent, real_root, len) == 0 &&
            (real_parent[len] == '/' || real_parent[len] == '\0' || len == 1)) {
            return -1;
        }
    }
    strcpy(s_parent, real_parent);
    return clear_sandboxes();
}

/**
 * Write SANDBOX_TOKEN_BYTES random bytes as lowercase hex. The token names the
 * sandbox and is the only key to its web view, so it must not be guessable.
 */
static int make_token(char *out, size_t out_sz) {
    unsigned char raw[SANDBOX_TOKEN_BYTES];

    if (out_sz < sizeof(raw) * 2 + 1 || random_bytes(raw, sizeof(raw)) < 0) {
        return -1;
    }
    to_hex(raw, sizeof(raw), out);
    return 0;
}

/** Return this session's sandbox token, or NULL when it has no sandbox. */
const char *sandbox_token(void) {
    const char *slash = strrchr(g_session.sandbox, '/');

    return (g_session.sandbox[0] == '\0' || slash == NULL) ? NULL
                                                         : slash + 1 + strlen(SANDBOX_PREFIX);
}

/**
 * In the parent, before fork: choose a new sandbox path. Writes "" when
 * sandboxes are disabled.
 */
int new_sandbox_path(char *out, size_t out_sz) {
    char token[SANDBOX_TOKEN_BYTES * 2 + 1];

    out[0] = '\0';
    if (s_parent[0] == '\0') {
        return 0;
    }
    if (make_token(token, sizeof(token)) < 0 ||
        snprintf(out, out_sz, "%s/%s%s", s_parent, SANDBOX_PREFIX, token) >= (int)out_sz) {
        return -1;
    }
    return 0;
}

/**
 * In the session, before any client input: create the empty sandbox the parent
 * chose. keep is the byte to set once the parent should keep it for the web view.
 */
int create_sandbox(const char *path, volatile char *keep) {
    snprintf(g_session.sandbox, sizeof(g_session.sandbox), "%s", path);
    s_keep = keep;
    return path[0] == '\0' ? 0 : mkdir(path, 0700);
}

/**
 * At login: fill this session's sandbox from the MYFTP_ROOT template and enter
 * it. The session must already be in MYFTP_ROOT, which may be a relative path.
 * Without MYFTP_ROOT the sandbox starts empty. Does nothing when disabled. The
 * parent deletes the sandbox if this fails or never finishes.
 */
int enter_sandbox(void) {
    if (g_session.sandbox[0] == '\0') {
        return 0;
    }
    if ((getenv("MYFTP_ROOT") != NULL && copy_tree(".", g_session.sandbox) < 0) ||
        chdir(g_session.sandbox) < 0) {
        return -1;
    }
    *s_keep = 1;
    return 0;
}

/**
 * In the parent: write a file for the web view, which sees all of it or
 * nothing. If that fails there is no file, rather than one that is out of date.
 */
static void share_file(const char *path, const char *text) {
    char tmp[PATH_LEN + 32];
    int fd;
    int rc = -1;

    snprintf(tmp, sizeof(tmp), "%s" NEW_SUFFIX, path);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        rc = write_full(fd, text, strlen(text));
        close(fd);
    }
    if (rc < 0 || rename(tmp, path) < 0) {
        unlink(tmp);
        unlink(path);
        log_event("Cannot tell the web view who is online");
    }
    wipe(tmp, sizeof(tmp));          // the token; sessions inherit the stack
}

/** In the parent: replace the list of who is online that the web view reads. */
void share_online(const char *text) {
    char path[PATH_LEN + sizeof("/" ONLINE_FILE)];

    if (s_parent[0] != '\0') {
        snprintf(path, sizeof(path), "%s/%s", s_parent, ONLINE_FILE);
        share_file(path, text);
    }
}

/** In the parent: tell the web view who logged in to a sandbox. */
void share_user(const char *sandbox, const char *line) {
    char path[PATH_LEN + sizeof(USER_SUFFIX)];

    if (sandbox[0] != '\0') {
        snprintf(path, sizeof(path), "%s%s", sandbox, USER_SUFFIX);
        share_file(path, line);
        wipe(path, sizeof(path));
    }
}

/** Return how many seconds a sandbox outlives its session, from MYFTP_SANDBOX_GRACE. */
static int sandbox_grace(void) {
    const char *v = getenv("MYFTP_SANDBOX_GRACE");

    // 0 is a valid setting (delete at logout), so env_positive does not fit here.
    return (v != NULL && v[0] >= '0' && v[0] <= '9') ? atoi(v) : SANDBOX_DEFAULT_GRACE_S;
}

/**
 * In the parent, after a session process is gone: settle its sandbox. With
 * keep, and a grace period configured, it stays for the web view: an ".ended"
 * marker holds its deletion time, and sweep_sandboxes deletes both later.
 * Otherwise it is deleted now.
 */
void end_sandbox(const char *path, int keep) {
    char marker[PATH_LEN + sizeof(ENDED_SUFFIX)];
    char expires[32];
    int fd;
    int rc;

    if (path[0] == '\0') {
        return;
    }
    if (keep && sandbox_grace() > 0) {
        snprintf(marker, sizeof(marker), "%s%s", path, ENDED_SUFFIX);
        fd = open(marker, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            // The web view shows this deletion time; the sweep itself uses the marker's mtime.
            snprintf(expires, sizeof(expires), "%lld\n", (long long)time(NULL) + sandbox_grace());
            rc = write_full(fd, expires, strlen(expires));
            close(fd);
            if (rc == 0) {
                return;
            }
            unlink(marker);
        }
    }
    delete_sandbox(path);
}

/** Order ended sandboxes newest first. */
static int cmp_ended_desc(const void *a, const void *b) {
    time_t x = ((const struct ended_box *)a)->ended;
    time_t y = ((const struct ended_box *)b)->ended;

    return (x < y) - (x > y);
}

/**
 * In the parent: delete ended sandboxes whose grace period is over, and the
 * oldest ones beyond MYFTP_SANDBOX_MAX_ENDED, so lingering sandboxes cannot
 * fill the disk however fast clients connect and leave.
 */
void sweep_sandboxes(void) {
    int max_ended = env_positive("MYFTP_SANDBOX_MAX_ENDED", SANDBOX_DEFAULT_MAX_ENDED);
    time_t now = time(NULL);
    struct ended_box *boxes = NULL;
    struct ended_box *grown;
    volatile char *wipe;
    size_t count = 0;
    size_t cap = 0;
    size_t len;
    size_t i;
    struct dirent *de;
    struct stat st;
    char path[PATH_MAX];
    DIR *dp;

    if (s_parent[0] == '\0' || (dp = opendir(s_parent)) == NULL) {
        return;
    }
    while ((de = readdir(dp)) != NULL) {
        len = strlen(de->d_name);
        if (strncmp(de->d_name, SANDBOX_PREFIX, strlen(SANDBOX_PREFIX)) != 0 ||
            len <= strlen(ENDED_SUFFIX) || len >= sizeof(boxes->name) ||
            strcmp(de->d_name + len - strlen(ENDED_SUFFIX), ENDED_SUFFIX) != 0 ||
            snprintf(path, sizeof(path), "%s/%s", s_parent, de->d_name) >= (int)sizeof(path) ||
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
        qsort(boxes, count, sizeof(*boxes), cmp_ended_desc);
    }
    for (i = 0; i < count; i++) {
        if (now - boxes[i].ended < sandbox_grace() && i < (size_t)max_ended) {
            continue;
        }
        if (snprintf(path, sizeof(path), "%s/%s", s_parent, boxes[i].name) < (int)sizeof(path)) {
            delete_sandbox(path);
        }
    }
    // Sessions inherit this heap, and the names are the keys to the web view.
    // volatile keeps the compiler from dropping a wipe that nothing reads back.
    for (wipe = (volatile char *)boxes, i = 0; i < count * sizeof(*boxes); i++) {
        wipe[i] = 0;
    }
    free(boxes);
}

/** Add one entry under the sandbox to the usage totals. */
static int count_entry(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
    (void)path;
    (void)flag;
    if (ftw->level > 0) {
        s_entries++;
        if (S_ISREG(st->st_mode)) {
            s_usage += st->st_size;
        }
    }
    return 0;
}

/** Return the byte quota of a sandbox, from MYFTP_QUOTA or the default. */
static off_t sandbox_quota(void) {
    const char *v = getenv("MYFTP_QUOTA");
    long long q = (v != NULL) ? atoll(v) : 0;

    return q > 0 ? (off_t)q : (off_t)SANDBOX_DEFAULT_QUOTA;
}

/**
 * Return how many more bytes this session may store, or -1 when there is no
 * limit. *entries receives the number of files and directories in use.
 */
off_t sandbox_bytes_left(int *entries) {
    off_t quota;

    *entries = 0;
    if (g_session.sandbox[0] == '\0') {
        return -1;
    }
    s_usage = 0;
    s_entries = 0;
    nftw(g_session.sandbox, count_entry, 16, FTW_PHYS);
    *entries = s_entries;
    quota = sandbox_quota();
    return s_usage >= quota ? 0 : quota - s_usage;
}

/** Return whether this session may create one more file or directory. */
int sandbox_can_create(void) {
    int entries;

    return sandbox_bytes_left(&entries) != 0 && entries < SANDBOX_MAX_ENTRIES;
}
