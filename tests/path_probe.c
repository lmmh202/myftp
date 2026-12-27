// Resolves paths, swaps a directory for a link to the outside, and checks that
// every helper in path.c refuses them. Run by ChangingTreeTests in a root that
// holds sub/x, and outdir, a link to a directory outside with its own x.

#include "session.h"

struct session gSession;

static int sFailed;

/** Report a check that did not hold. */
static void check(int ok, const char *what) {
    if (!ok) {
        printf("failed: %s\n", what);
        sFailed = 1;
    }
}

/** Resolve a path that must be inside the root. */
static void resolve(const char *arg, int mode, char *out) {
    check(resolvePath(arg, mode, out, PATH_LEN) == 0, arg);
}

int main(void) {
    char sub[PATH_LEN];
    char file[PATH_LEN];
    char fresh[PATH_LEN];
    char other[PATH_LEN];
    char root[PATH_LEN];
    char cwd[PATH_LEN];
    struct stat st;
    struct stat want;
    DIR *dp;
    const char *name;
    int fd;

    check(initSessionRoot() == 0, "initSessionRoot");
    resolve("sub", PATH_FOLLOW, sub);
    resolve("sub/x", PATH_FOLLOW, file);
    resolve("sub/new", PATH_ENTRY, fresh);
    resolve("other", PATH_ENTRY, other);
    resolve("/", PATH_FOLLOW, root);

    // What a listing needs, on an unchanged tree.
    fd = openDirResolved(root);
    dp = (fd >= 0) ? fdopendir(fd) : NULL;
    check(dp != NULL && readdir(dp) != NULL, "fdopendir");
    check(stat(".", &want) == 0 && statResolved(root, &st) == 0 && st.st_ino == want.st_ino,
          "stat root");
    check(statEntry(dirfd(dp), root, "..", &st) == 0 && st.st_ino == want.st_ino,
          ".. of the root is the root");
    check(statEntry(dirfd(dp), root, "outdir", &st) == 0 && S_ISLNK(st.st_mode),
          "link to the outside is reported as a link");
    check(symlink("sub/x", "inlink") == 0 && symlink("nowhere", "broken") == 0, "symlink");
    check(statEntry(dirfd(dp), root, "inlink", &st) == 0 && S_ISREG(st.st_mode),
          "link to the inside is reported as its target");
    check(statEntry(dirfd(dp), root, "broken", &st) == 0 && S_ISLNK(st.st_mode), "broken link");
    check(statEntry(dirfd(dp), root, "nowhere", &st) < 0, "missing entry");
    fd = openDirResolved(sub);
    check(fd >= 0 && statEntry(fd, sub, "..", &st) == 0 && st.st_ino == want.st_ino,
          ".. of a subdirectory");
    close(fd);
    closedir(dp);
    check(openDirResolved(file) < 0, "a file is not a directory");
    check(openResolved(sub, O_RDONLY, 0) < 0, "a directory is not a file");
    check(openParent("/etc/passwd", &name) < 0, "a path outside the root");
    fd = openResolved(file, O_RDONLY, 0);
    check(fd >= 0, "open before the swap");
    close(fd);

    check(rename("sub", "moved") == 0 && rename("outdir", "sub") == 0, "swap");
    check(openParent(file, &name) < 0, "openParent");
    check(openResolved(file, O_RDONLY, 0) < 0, "openResolved");
    check(openResolved(file, O_RDWR | O_CREAT, 0644) < 0, "openResolved for writing");
    check(openResolved(fresh, O_RDWR | O_CREAT, 0644) < 0, "openResolved creating");
    check(openDirResolved(sub) < 0, "openDirResolved");
    check(statResolved(file, &st) < 0, "statResolved");
    check(chdirResolved(sub) < 0, "chdirResolved");
    check(getcwd(cwd, sizeof(cwd)) != NULL && strcmp(cwd, root) == 0, "working directory");
    check(mkdirResolved(fresh, 0755) < 0, "mkdirResolved");
    check(unlinkResolved(file, 0) < 0, "unlinkResolved");
    check(renameResolved(file, other) < 0, "renameResolved from");
    check(rename("moved/x", "x") == 0, "restore");
    resolve("x", PATH_ENTRY, other);
    check(renameResolved(other, fresh) < 0, "renameResolved to");
    return sFailed;
}
