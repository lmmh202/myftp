// confining client paths to the session root

// glibc declares O_PATH only with GNU extensions, which must be on before any header.
#define _GNU_SOURCE

#include "session.h"

#include <limits.h>

// Opening a directory only to pass through it needs search permission, not read.
#if defined(O_PATH)
#define WALK_FLAGS (O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#elif defined(O_SEARCH)
#define WALK_FLAGS (O_SEARCH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#else
#define WALK_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#endif

/** Return whether a resolved path is the session root or lies under it. */
static int inside_root(const char *path) {
    size_t len = strlen(g_session.root);

    return strncmp(path, g_session.root, len) == 0 &&
           (path[len] == '\0' || path[len] == '/');
}

/** Record and open the current directory as the root this session cannot leave. */
int init_session_root(void) {
    char buf[PATH_MAX];

    if (realpath(".", buf) == NULL || strlen(buf) >= sizeof(g_session.root)) {
        return -1;
    }
    // A root of "/" is stored as "" so that root + virtual path never starts with "//".
    strcpy(g_session.root, strcmp(buf, "/") == 0 ? "" : buf);
    g_session.root_fd = open(".", WALK_FLAGS);
    return g_session.root_fd < 0 ? -1 : 0;
}

/** Write the working directory as the client sees it, with "/" for the root. */
int virtual_cwd(char *out, size_t out_sz) {
    char buf[PATH_MAX];
    const char *rel;

    if (getcwd(buf, sizeof(buf)) == NULL || !inside_root(buf)) {
        return -1;
    }
    rel = buf + strlen(g_session.root);
    if (snprintf(out, out_sz, "%s", rel[0] == '\0' ? "/" : rel) >= (int)out_sz) {
        return -1;
    }
    return 0;
}

/**
 * Map a client path to a server path under the root, resolving "." and ".."
 * by name so that ".." at the root stays at the root.
 */
static int map_to_root(const char *arg, char *out, size_t out_sz) {
    char virt[PATH_MAX];
    char work[PATH_MAX];
    char *save;
    char *comp;
    size_t len;

    if (arg[0] == '/') {
        virt[0] = '\0';
    } else if (virtual_cwd(virt, sizeof(virt)) < 0) {
        return -1;
    } else if (strcmp(virt, "/") == 0) {
        virt[0] = '\0';
    }

    if (snprintf(work, sizeof(work), "%s", arg) >= (int)sizeof(work)) {
        return -1;
    }
    for (comp = strtok_r(work, "/", &save); comp != NULL;
         comp = strtok_r(NULL, "/", &save)) {
        if (strcmp(comp, ".") == 0) {
            continue;
        }
        if (strcmp(comp, "..") == 0) {
            char *slash = strrchr(virt, '/');
            if (slash != NULL) {
                *slash = '\0';
            }
            continue;
        }
        len = strlen(virt);
        if (snprintf(virt + len, sizeof(virt) - len, "/%s", comp) >=
            (int)(sizeof(virt) - len)) {
            return -1;
        }
    }

    if (snprintf(out, out_sz, "%s%s", g_session.root,
                 (virt[0] == '\0' && g_session.root[0] == '\0') ? "/" : virt) >= (int)out_sz) {
        return -1;
    }
    return 0;
}

/**
 * Resolve a client path to a server path inside the root, or return -1.
 * PATH_FOLLOW resolves every symbolic link and requires the path to exist.
 * PATH_ENTRY resolves only the parent directory, so the last component may
 * be missing or be a link itself; the root itself is not a valid entry.
 * The result may be stale by the time it is used, so pass it only to the
 * functions below, never to a call that walks the path by itself.
 */
int resolve_path(const char *arg, int mode, char *out, size_t out_sz) {
    char mapped[PATH_MAX];
    char real[PATH_MAX];
    char base[PATH_MAX];
    char *slash;

    if (arg == NULL || arg[0] == '\0' || map_to_root(arg, mapped, sizeof(mapped)) < 0) {
        return -1;
    }

    if (mode == PATH_FOLLOW) {
        if (realpath(mapped, real) == NULL || !inside_root(real)) {
            return -1;
        }
        return snprintf(out, out_sz, "%s", real) >= (int)out_sz ? -1 : 0;
    }

    if (strcmp(mapped, g_session.root) == 0 || strcmp(mapped, "/") == 0) {
        return -1;
    }
    slash = strrchr(mapped, '/');
    strcpy(base, slash + 1);
    if (slash == mapped) {
        strcpy(mapped, "/");
    } else {
        *slash = '\0';
    }
    if (realpath(mapped, real) == NULL || !inside_root(real)) {
        return -1;
    }
    return snprintf(out, out_sz, "%s%s%s", real, strcmp(real, "/") == 0 ? "" : "/",
                    base) >= (int)out_sz ? -1 : 0;
}

/** Close a descriptor without changing errno. */
static void close_keep_errno(int fd) {
    int saved_errno = errno;

    close(fd);
    errno = saved_errno;
}

/**
 * Open the parent directory of a path from resolve_path and point *name at the
 * last component ("." for the root itself). Every step starts from the root
 * descriptor and refuses links: a resolved path has none, so meeting one means
 * the tree changed. Returns a descriptor for the *at calls, or -1.
 */
int open_parent(const char *path, const char **name) {
    char comp[PATH_MAX];
    const char *p;
    const char *slash;
    int dir;
    int next;

    if (!inside_root(path)) {
        errno = EACCES;
        return -1;
    }
    p = path + strlen(g_session.root);
    if (*p == '/') {
        p++;
    }
    dir = openat(g_session.root_fd, ".", WALK_FLAGS);
    while (dir >= 0 && (slash = strchr(p, '/')) != NULL) {
        if ((size_t)(slash - p) >= sizeof(comp)) {
            close(dir);
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(comp, p, (size_t)(slash - p));
        comp[slash - p] = '\0';
        next = openat(dir, comp, WALK_FLAGS);
        close_keep_errno(dir);
        dir = next;
        p = slash + 1;
    }
    *name = (*p != '\0') ? p : ".";
    return dir;
}

/** Open the last component of a resolved path, refusing a link. */
static int open_last(const char *path, int flags, mode_t mode) {
    const char *name;
    int dir;
    int fd;

    if ((dir = open_parent(path, &name)) < 0) {
        return -1;
    }
    fd = openat(dir, name, flags | O_NOFOLLOW | O_CLOEXEC, mode);
    close_keep_errno(dir);
    return fd;
}

/**
 * Open a regular file by its resolved path; mode applies with O_CREAT. Anything
 * else is refused, and a FIFO or device cannot block the open. Do not pass
 * O_TRUNC, which would act before the type check.
 */
int open_resolved(const char *path, int flags, mode_t mode) {
    struct stat st;
    int fd = open_last(path, flags | O_NONBLOCK | O_NOCTTY, mode);

    if (fd >= 0 && (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode))) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    return fd;
}

/** Open a directory by its resolved path for reading, as fdopendir needs. */
int open_dir_resolved(const char *path) {
    return open_last(path, O_RDONLY | O_DIRECTORY, 0);
}

/** Get the status of a resolved path; a link is reported as itself. */
int stat_resolved(const char *path, struct stat *st) {
    const char *name;
    int dir;
    int rc;

    if ((dir = open_parent(path, &name)) < 0) {
        return -1;
    }
    rc = fstatat(dir, name, st, AT_SYMLINK_NOFOLLOW);
    close_keep_errno(dir);
    return rc;
}

/**
 * Get the status of one entry read from the directory dir_fd, whose resolved
 * path is dir_path. A link gives its target's status if that lies inside the
 * root, and otherwise its own; ".." at the root is the root.
 */
int stat_entry(int dir_fd, const char *dir_path, const char *name, struct stat *st) {
    char link[PATH_MAX];
    char real[PATH_MAX];
    struct stat target;
    const char *last;
    int dir;
    int rc;

    if (strcmp(name, "..") == 0) {
        if ((dir = open_parent(dir_path, &last)) < 0) {
            return -1;
        }
        rc = fstat(dir, st);
        close_keep_errno(dir);
        return rc;
    }
    if (fstatat(dir_fd, name, st, AT_SYMLINK_NOFOLLOW) < 0) {
        return -1;
    }
    if (S_ISLNK(st->st_mode) &&
        snprintf(link, sizeof(link), "%s/%s", dir_path, name) < (int)sizeof(link) &&
        realpath(link, real) != NULL && stat_resolved(real, &target) == 0) {
        *st = target;
    }
    return 0;
}

/** Make a resolved path the working directory. */
int chdir_resolved(const char *path) {
    int fd = open_last(path, WALK_FLAGS, 0);
    int rc;

    if (fd < 0) {
        return -1;
    }
    rc = fchdir(fd);
    close_keep_errno(fd);
    return rc;
}

/** Create a directory at a resolved path. */
int mkdir_resolved(const char *path, mode_t mode) {
    const char *name;
    int dir;
    int rc;

    if ((dir = open_parent(path, &name)) < 0) {
        return -1;
    }
    rc = mkdirat(dir, name, mode);
    close_keep_errno(dir);
    return rc;
}

/** Remove a resolved path: a file or link, or a directory with AT_REMOVEDIR. */
int unlink_resolved(const char *path, int flags) {
    const char *name;
    int dir;
    int rc;

    if ((dir = open_parent(path, &name)) < 0) {
        return -1;
    }
    rc = unlinkat(dir, name, flags);
    close_keep_errno(dir);
    return rc;
}

/** Rename one resolved path to another. */
int rename_resolved(const char *from, const char *to) {
    const char *from_name;
    const char *to_name;
    int from_dir;
    int to_dir;
    int rc;

    if ((from_dir = open_parent(from, &from_name)) < 0) {
        return -1;
    }
    if ((to_dir = open_parent(to, &to_name)) < 0) {
        close_keep_errno(from_dir);
        return -1;
    }
    rc = renameat(from_dir, from_name, to_dir, to_name);
    close_keep_errno(from_dir);
    close_keep_errno(to_dir);
    return rc;
}
