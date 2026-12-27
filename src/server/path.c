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
static int insideRoot(const char *path) {
    size_t len = strlen(gSession.root);

    return strncmp(path, gSession.root, len) == 0 &&
           (path[len] == '\0' || path[len] == '/');
}

/** Record and open the current directory as the root this session cannot leave. */
int initSessionRoot(void) {
    char buf[PATH_MAX];

    if (realpath(".", buf) == NULL || strlen(buf) >= sizeof(gSession.root)) {
        return -1;
    }
    // A root of "/" is stored as "" so that root + virtual path never starts with "//".
    strcpy(gSession.root, strcmp(buf, "/") == 0 ? "" : buf);
    gSession.rootFd = open(".", WALK_FLAGS);
    return gSession.rootFd < 0 ? -1 : 0;
}

/** Write the working directory as the client sees it, with "/" for the root. */
int virtualCwd(char *out, size_t outSz) {
    char buf[PATH_MAX];
    const char *rel;

    if (getcwd(buf, sizeof(buf)) == NULL || !insideRoot(buf)) {
        return -1;
    }
    rel = buf + strlen(gSession.root);
    if (snprintf(out, outSz, "%s", rel[0] == '\0' ? "/" : rel) >= (int)outSz) {
        return -1;
    }
    return 0;
}

/**
 * Map a client path to a server path under the root, resolving "." and ".."
 * by name so that ".." at the root stays at the root.
 */
static int mapToRoot(const char *arg, char *out, size_t outSz) {
    char virt[PATH_MAX];
    char work[PATH_MAX];
    char *save;
    char *comp;
    size_t len;

    if (arg[0] == '/') {
        virt[0] = '\0';
    } else if (virtualCwd(virt, sizeof(virt)) < 0) {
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

    if (snprintf(out, outSz, "%s%s", gSession.root,
                 (virt[0] == '\0' && gSession.root[0] == '\0') ? "/" : virt) >= (int)outSz) {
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
int resolvePath(const char *arg, int mode, char *out, size_t outSz) {
    char mapped[PATH_MAX];
    char real[PATH_MAX];
    char base[PATH_MAX];
    char *slash;

    if (arg == NULL || arg[0] == '\0' || mapToRoot(arg, mapped, sizeof(mapped)) < 0) {
        return -1;
    }

    if (mode == PATH_FOLLOW) {
        if (realpath(mapped, real) == NULL || !insideRoot(real)) {
            return -1;
        }
        return snprintf(out, outSz, "%s", real) >= (int)outSz ? -1 : 0;
    }

    if (strcmp(mapped, gSession.root) == 0 || strcmp(mapped, "/") == 0) {
        return -1;
    }
    slash = strrchr(mapped, '/');
    strcpy(base, slash + 1);
    if (slash == mapped) {
        strcpy(mapped, "/");
    } else {
        *slash = '\0';
    }
    if (realpath(mapped, real) == NULL || !insideRoot(real)) {
        return -1;
    }
    return snprintf(out, outSz, "%s%s%s", real, strcmp(real, "/") == 0 ? "" : "/",
                    base) >= (int)outSz ? -1 : 0;
}

/** Close a descriptor without changing errno. */
static void closeKeepErrno(int fd) {
    int savedErrno = errno;

    close(fd);
    errno = savedErrno;
}

/**
 * Open the parent directory of a path from resolvePath and point *name at the
 * last component ("." for the root itself). Every step starts from the root
 * descriptor and refuses links: a resolved path has none, so meeting one means
 * the tree changed. Returns a descriptor for the *at calls, or -1.
 */
int openParent(const char *path, const char **name) {
    char comp[PATH_MAX];
    const char *p;
    const char *slash;
    int dir;
    int next;

    if (!insideRoot(path)) {
        errno = EACCES;
        return -1;
    }
    p = path + strlen(gSession.root);
    if (*p == '/') {
        p++;
    }
    dir = openat(gSession.rootFd, ".", WALK_FLAGS);
    while (dir >= 0 && (slash = strchr(p, '/')) != NULL) {
        if ((size_t)(slash - p) >= sizeof(comp)) {
            close(dir);
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(comp, p, (size_t)(slash - p));
        comp[slash - p] = '\0';
        next = openat(dir, comp, WALK_FLAGS);
        closeKeepErrno(dir);
        dir = next;
        p = slash + 1;
    }
    *name = (*p != '\0') ? p : ".";
    return dir;
}

/** Open the last component of a resolved path, refusing a link. */
static int openLast(const char *path, int flags, mode_t mode) {
    const char *name;
    int dir;
    int fd;

    if ((dir = openParent(path, &name)) < 0) {
        return -1;
    }
    fd = openat(dir, name, flags | O_NOFOLLOW | O_CLOEXEC, mode);
    closeKeepErrno(dir);
    return fd;
}

/**
 * Open a regular file by its resolved path; mode applies with O_CREAT. Anything
 * else is refused, and a FIFO or device cannot block the open. Do not pass
 * O_TRUNC, which would act before the type check.
 */
int openResolved(const char *path, int flags, mode_t mode) {
    struct stat st;
    int fd = openLast(path, flags | O_NONBLOCK | O_NOCTTY, mode);

    if (fd >= 0 && (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode))) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    return fd;
}

/** Open a directory by its resolved path for reading, as fdopendir needs. */
int openDirResolved(const char *path) {
    return openLast(path, O_RDONLY | O_DIRECTORY, 0);
}

/** Get the status of a resolved path; a link is reported as itself. */
int statResolved(const char *path, struct stat *st) {
    const char *name;
    int dir;
    int rc;

    if ((dir = openParent(path, &name)) < 0) {
        return -1;
    }
    rc = fstatat(dir, name, st, AT_SYMLINK_NOFOLLOW);
    closeKeepErrno(dir);
    return rc;
}

/**
 * Get the status of one entry read from the directory dirFd, whose resolved
 * path is dirPath. A link gives its target's status if that lies inside the
 * root, and otherwise its own; ".." at the root is the root.
 */
int statEntry(int dirFd, const char *dirPath, const char *name, struct stat *st) {
    char link[PATH_MAX];
    char real[PATH_MAX];
    struct stat target;
    const char *last;
    int dir;
    int rc;

    if (strcmp(name, "..") == 0) {
        if ((dir = openParent(dirPath, &last)) < 0) {
            return -1;
        }
        rc = fstat(dir, st);
        closeKeepErrno(dir);
        return rc;
    }
    if (fstatat(dirFd, name, st, AT_SYMLINK_NOFOLLOW) < 0) {
        return -1;
    }
    if (S_ISLNK(st->st_mode) &&
        snprintf(link, sizeof(link), "%s/%s", dirPath, name) < (int)sizeof(link) &&
        realpath(link, real) != NULL && statResolved(real, &target) == 0) {
        *st = target;
    }
    return 0;
}

/** Make a resolved path the working directory. */
int chdirResolved(const char *path) {
    int fd = openLast(path, WALK_FLAGS, 0);
    int rc;

    if (fd < 0) {
        return -1;
    }
    rc = fchdir(fd);
    closeKeepErrno(fd);
    return rc;
}

/** Create a directory at a resolved path. */
int mkdirResolved(const char *path, mode_t mode) {
    const char *name;
    int dir;
    int rc;

    if ((dir = openParent(path, &name)) < 0) {
        return -1;
    }
    rc = mkdirat(dir, name, mode);
    closeKeepErrno(dir);
    return rc;
}

/** Remove a resolved path: a file or link, or a directory with AT_REMOVEDIR. */
int unlinkResolved(const char *path, int flags) {
    const char *name;
    int dir;
    int rc;

    if ((dir = openParent(path, &name)) < 0) {
        return -1;
    }
    rc = unlinkat(dir, name, flags);
    closeKeepErrno(dir);
    return rc;
}

/** Rename one resolved path to another. */
int renameResolved(const char *from, const char *to) {
    const char *fromName;
    const char *toName;
    int fromDir;
    int toDir;
    int rc;

    if ((fromDir = openParent(from, &fromName)) < 0) {
        return -1;
    }
    if ((toDir = openParent(to, &toName)) < 0) {
        closeKeepErrno(fromDir);
        return -1;
    }
    rc = renameat(fromDir, fromName, toDir, toName);
    closeKeepErrno(fromDir);
    closeKeepErrno(toDir);
    return rc;
}
