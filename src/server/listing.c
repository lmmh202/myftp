// NLST and LIST

#include "session.h"

/** Compare two filenames for an ascending sort. */
int cmpStr(const void *a, const void *b) {
    return strcmp(*(const char **)a, *(const char **)b);
}

// Listing bytes waiting to be sent, so that each line is not its own packet.
static struct {
    char buf[LIST_OUT_SIZE];
    size_t len;
} sOut;

/** Send the buffered listing bytes on the data connection. */
static int listFlush(void) {
    size_t len = sOut.len;

    sOut.len = 0;
    return len == 0 ? 0 : writeFull(gSession.dataConnfd, sOut.buf, len);
}

/** Queue one listing line, ending it with CRLF and masking control bytes in it. */
static int listLine(const char *line) {
    size_t len = strlen(line);

    if (sOut.len + len + 3 > sizeof(sOut.buf) && listFlush() < 0) {
        return -1;
    }
    memcpy(sOut.buf + sOut.len, line, len + 1);
    maskControl(sOut.buf + sOut.len);
    memcpy(sOut.buf + sOut.len + len, "\r\n", 2);
    sOut.len += len + 2;
    return 0;
}

/** Return the ls-style letter for a file type. */
static char typeChar(mode_t mode) {
    if (S_ISDIR(mode)) {
        return 'd';
    }
    if (S_ISLNK(mode)) {
        return 'l';
    }
    if (S_ISFIFO(mode)) {
        return 'p';
    }
    if (S_ISSOCK(mode)) {
        return 's';
    }
    if (S_ISCHR(mode)) {
        return 'c';
    }
    return S_ISBLK(mode) ? 'b' : '-';
}

/** Convert a file mode to an ls-style permission string. */
void getPermStr(const struct stat *st, char *permBuf) {
    permBuf[0] = typeChar(st->st_mode);
    permBuf[1] = (st->st_mode & S_IRUSR) ? 'r' : '-';
    permBuf[2] = (st->st_mode & S_IWUSR) ? 'w' : '-';
    permBuf[3] = (st->st_mode & S_IXUSR) ? 'x' : '-';
    permBuf[4] = (st->st_mode & S_IRGRP) ? 'r' : '-';
    permBuf[5] = (st->st_mode & S_IWGRP) ? 'w' : '-';
    permBuf[6] = (st->st_mode & S_IXGRP) ? 'x' : '-';
    permBuf[7] = (st->st_mode & S_IROTH) ? 'r' : '-';
    permBuf[8] = (st->st_mode & S_IWOTH) ? 'w' : '-';
    permBuf[9] = (st->st_mode & S_IXOTH) ? 'x' : '-';
    permBuf[10] = '\0';
}

/** Resolve the owner and group names for a long listing. */
void fillOwnerGroupNames(const struct stat *st, char *userBuf, size_t userBufSz,
                         char *grpBuf, size_t grpBufSz) {
    struct passwd *pw;
    struct group *gr;

    pw = getpwuid(st->st_uid);
    if (pw != NULL) {
        strncpy(userBuf, pw->pw_name, userBufSz - 1);
        userBuf[userBufSz - 1] = '\0';
    } else {
        intToStr((long long)st->st_uid, userBuf);
    }

    gr = getgrgid(st->st_gid);
    if (gr != NULL) {
        strncpy(grpBuf, gr->gr_name, grpBufSz - 1);
        grpBuf[grpBufSz - 1] = '\0';
    } else {
        intToStr((long long)st->st_gid, grpBuf);
    }
}

/** Format a modification time as ls does: the year replaces the time in old or future dates. */
static void formatListTime(time_t mtime, char *buf, size_t bufSz) {
    time_t now = time(NULL);
    struct tm *tmInfo = localtime(&mtime);
    int recent = mtime <= now && now - mtime < LIST_RECENT_S;

    if (tmInfo == NULL || strftime(buf, bufSz, recent ? "%b %e %H:%M" : "%b %e  %Y", tmInfo) == 0) {
        snprintf(buf, bufSz, "Jan  1  1970");
    }
}

/** Format one entry as an ls -l line, without the line ending. */
void formatLongListLine(const struct stat *st, const char *name, char *buf, size_t bufSz) {
    static char userBuf[256];
    static char grpBuf[256];
    static uid_t uid;
    static gid_t gid;
    static int cached = 0;
    char permBuf[11];
    char timeBuf[32];

    // Name lookups are slow and most entries share one owner, so keep the last answer.
    if (!cached || st->st_uid != uid || st->st_gid != gid) {
        fillOwnerGroupNames(st, userBuf, sizeof(userBuf), grpBuf, sizeof(grpBuf));
        uid = st->st_uid;
        gid = st->st_gid;
        cached = 1;
    }
    getPermStr(st, permBuf);
    formatListTime(st->st_mtime, timeBuf, sizeof(timeBuf));
    snprintf(buf, bufSz, "%s %llu %s %s %lld %s %s", permBuf, (unsigned long long)st->st_nlink,
             userBuf, grpBuf, (long long)st->st_size, timeBuf, name);
}

/**
 * Read up to LIST_SORT_MAX more names. Returns the number read (0 at the end
 * of the directory) or -1, in which case no name is left allocated.
 */
static int readNames(DIR *dp, int showHidden, char **names) {
    struct dirent *de;
    int count = 0;

    while (count < LIST_SORT_MAX) {
        errno = 0;
        if ((de = readdir(dp)) == NULL) {
            if (errno == 0) {
                return count;
            }
            break;
        }
        if (!showHidden && de->d_name[0] == '.') {
            continue;
        }
        if ((names[count] = strdup(de->d_name)) == NULL) {
            break;
        }
        count++;
    }
    if (count == LIST_SORT_MAX) {
        return count;
    }
    while (count > 0) {
        free(names[--count]);
    }
    return -1;
}

/**
 * Get the attributes to list for one entry of the directory dp, whose path from
 * the session root is dir ("" for the root). A link shows its target only if that
 * is inside the root, and otherwise only itself.
 */
static int statEntry(DIR *dp, const char *dir, const char *name, struct stat *st) {
    char path[BUF_SIZE];
    char real[PATH_LEN];
    struct stat target;

    if (dir[0] == '\0' && strcmp(name, "..") == 0) {
        name = ".";                  // the root's own parent must not be shown
    }
    if (fstatat(dirfd(dp), name, st, AT_SYMLINK_NOFOLLOW) < 0) {
        return -1;
    }
    if (S_ISLNK(st->st_mode)) {
        snprintf(path, sizeof(path), "%s/%s", dir, name);
        if (resolvePath(path, PATH_FOLLOW, real, sizeof(real)) == 0 && lstat(real, &target) == 0) {
            *st = target;
        }
    }
    return 0;
}

/** Send one directory entry; an entry deleted since it was read is skipped. */
static int sendEntry(DIR *dp, const char *dir, const char *name, int longFmt) {
    char buf[LIST_LINE_SIZE];
    struct stat st;

    if (!longFmt) {
        return listLine(name);       // RFC 959 NLST: one bare name per line
    }
    if (statEntry(dp, dir, name, &st) < 0) {
        return errno == ENOENT ? 0 : -1;
    }
    formatLongListLine(&st, name, buf, sizeof(buf));
    return listLine(buf);
}

/**
 * Send a directory over the data connection. Up to LIST_SORT_MAX entries come
 * out sorted; a larger directory is sent complete, in sorted runs of that size,
 * so memory stays bounded.
 */
static int sendDirectory(DIR *dp, const char *dir, int showHidden, int longFmt) {
    char **names = malloc(LIST_SORT_MAX * sizeof(*names));
    int count;
    int i;
    int rc = 0;

    if (names == NULL) {
        return -1;
    }
    while (rc == 0 && (count = readNames(dp, showHidden, names)) != 0) {
        if (count < 0) {
            rc = -1;
            break;
        }
        qsort(names, (size_t)count, sizeof(char *), cmpStr);
        for (i = 0; i < count; i++) {
            if (rc == 0) {
                rc = sendEntry(dp, dir, names[i], longFmt);
            }
            free(names[i]);
        }
    }
    free(names);
    return rc == 0 ? listFlush() : -1;
}

/**
 * Split "-al path" into flags and path. Only a first word made of 'a' and 'l'
 * is a flag, whatever exists on disk; a file named "-al" is reached as "./-al".
 */
static char *parseListArg(char *arg, int *hidden, int *longFmt) {
    size_t n;
    char *p;

    if (arg == NULL || arg[0] != '-') {
        return arg;
    }
    n = 1 + strspn(arg + 1, "al");
    if (n == 1 || (arg[n] != ' ' && arg[n] != '\0')) {
        return arg;
    }
    for (p = arg + 1; p < arg + n; p++) {
        *hidden |= *p == 'a';
        *longFmt |= *p == 'l';
    }
    return arg[n] == ' ' ? arg + n + 1 : NULL;
}

/** Send an NLST or LIST listing over the data channel. */
int execDirListXfer(int connfd, char *arg, int isList) {
    int showHidden = isList;
    int longFmt = isList;
    const char *name;
    const char *dir;                 // listed directory as a path from the root
    char real[PATH_LEN];
    char buf[LIST_LINE_SIZE];
    struct stat st;
    DIR *dp = NULL;
    int rc;

    if (!dataChannelReady()) {
        return sendReply(connfd, 425, "Use PORT or PASV first.");
    }

    name = parseListArg(arg, &showHidden, &longFmt);
    if (name == NULL || name[0] == '\0') {
        name = ".";
    }
    // Opened before 150, so an unreadable directory fails without a data connection.
    if (resolvePath(name, PATH_FOLLOW, real, sizeof(real)) < 0 || stat(real, &st) < 0 ||
        (S_ISDIR(st.st_mode) && (dp = opendir(real)) == NULL)) {
        return send550NoSuchPath(connfd, name);
    }

    if (sendReply(connfd, 150, "Opening data connection for directory list.") < 0 ||
        attachDataConn() < 0) {
        if (dp != NULL) {
            closedir(dp);
        }
        return sendReply(connfd, 425, "Cannot open data connection.");
    }

    sOut.len = 0;
    if (dp != NULL) {
        dir = real + strlen(gSession.root);
        rc = sendDirectory(dp, strcmp(dir, "/") == 0 ? "" : dir, showHidden, longFmt);
        closedir(dp);
    } else {
        if (longFmt) {
            formatLongListLine(&st, name, buf, sizeof(buf));
        }
        rc = listLine(longFmt ? buf : name) < 0 ? -1 : listFlush();
    }

    closeDataConn();
    return sendReply(connfd, rc < 0 ? 550 : 226,
                     rc < 0 ? "Failed transmission." : "Complete transmission.");
}
