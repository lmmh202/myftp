// confining client paths to the session root

#include "session.h"

#include <limits.h>

/** Return whether a resolved path is the session root or lies under it. */
static int insideRoot(const char *path) {
    size_t len = strlen(gSession.root);

    return strncmp(path, gSession.root, len) == 0 &&
           (path[len] == '\0' || path[len] == '/');
}

/** Record the current directory, resolved, as the root this session cannot leave. */
int initSessionRoot(void) {
    char buf[PATH_MAX];

    if (realpath(".", buf) == NULL || strlen(buf) >= sizeof(gSession.root)) {
        return -1;
    }
    // A root of "/" is stored as "" so that root + virtual path never starts with "//".
    strcpy(gSession.root, strcmp(buf, "/") == 0 ? "" : buf);
    return 0;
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
