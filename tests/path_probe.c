// Resolves paths, swaps a directory for a link to the outside, and checks that
// every helper in path.c refuses them. Run by ChangingTreeTests in a root that
// holds sub/x, and outdir, a link to a directory outside with its own x.

#include "session.h"

struct session g_session;

static int s_failed;

/** Report a check that did not hold. */
static void check(int ok, const char *what) {
    if (!ok) {
        printf("failed: %s\n", what);
        s_failed = 1;
    }
}

/** Resolve a path that must be inside the root. */
static void resolve(const char *arg, int mode, char *out) {
    check(resolve_path(arg, mode, out, PATH_LEN) == 0, arg);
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

    check(init_session_root() == 0, "init_session_root");
    resolve("sub", PATH_FOLLOW, sub);
    resolve("sub/x", PATH_FOLLOW, file);
    resolve("sub/new", PATH_ENTRY, fresh);
    resolve("other", PATH_ENTRY, other);
    resolve("/", PATH_FOLLOW, root);

    // What a listing needs, on an unchanged tree.
    fd = open_dir_resolved(root);
    dp = (fd >= 0) ? fdopendir(fd) : NULL;
    check(dp != NULL && readdir(dp) != NULL, "fdopendir");
    check(stat(".", &want) == 0 && stat_resolved(root, &st) == 0 && st.st_ino == want.st_ino,
          "stat root");
    check(stat_entry(dirfd(dp), root, "..", &st) == 0 && st.st_ino == want.st_ino,
          ".. of the root is the root");
    check(stat_entry(dirfd(dp), root, "outdir", &st) == 0 && S_ISLNK(st.st_mode),
          "link to the outside is reported as a link");
    check(symlink("sub/x", "inlink") == 0 && symlink("nowhere", "broken") == 0, "symlink");
    check(stat_entry(dirfd(dp), root, "inlink", &st) == 0 && S_ISREG(st.st_mode),
          "link to the inside is reported as its target");
    check(stat_entry(dirfd(dp), root, "broken", &st) == 0 && S_ISLNK(st.st_mode), "broken link");
    check(stat_entry(dirfd(dp), root, "nowhere", &st) < 0, "missing entry");
    fd = open_dir_resolved(sub);
    check(fd >= 0 && stat_entry(fd, sub, "..", &st) == 0 && st.st_ino == want.st_ino,
          ".. of a subdirectory");
    close(fd);
    closedir(dp);
    check(open_dir_resolved(file) < 0, "a file is not a directory");
    check(open_resolved(sub, O_RDONLY, 0) < 0, "a directory is not a file");
    check(open_parent("/etc/passwd", &name) < 0, "a path outside the root");
    fd = open_resolved(file, O_RDONLY, 0);
    check(fd >= 0, "open before the swap");
    close(fd);

    check(rename("sub", "moved") == 0 && rename("outdir", "sub") == 0, "swap");
    check(open_parent(file, &name) < 0, "open_parent");
    check(open_resolved(file, O_RDONLY, 0) < 0, "open_resolved");
    check(open_resolved(file, O_RDWR | O_CREAT, 0644) < 0, "open_resolved for writing");
    check(open_resolved(fresh, O_RDWR | O_CREAT, 0644) < 0, "open_resolved creating");
    check(open_dir_resolved(sub) < 0, "open_dir_resolved");
    check(stat_resolved(file, &st) < 0, "stat_resolved");
    check(chdir_resolved(sub) < 0, "chdir_resolved");
    check(getcwd(cwd, sizeof(cwd)) != NULL && strcmp(cwd, root) == 0, "working directory");
    check(mkdir_resolved(fresh, 0755) < 0, "mkdir_resolved");
    check(unlink_resolved(file, 0) < 0, "unlink_resolved");
    check(rename_resolved(file, other) < 0, "rename_resolved from");
    check(rename("moved/x", "x") == 0, "restore");
    resolve("x", PATH_ENTRY, other);
    check(rename_resolved(other, fresh) < 0, "rename_resolved to");
    return s_failed;
}
