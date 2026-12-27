// NLST and LIST

#include "session.h"

/** Compare two filenames for an ascending sort. */
int cmpStr(const void *a, const void *b) {
    return strcmp(*(const char **)a, *(const char **)b);
}

/** Clear the directory listing buffer. */
void listReset(void) {
    gSession.listLen = 0;
    gSession.listBuf[0] = '\0';
}

/** Append text to the directory listing buffer. */
int listAppend(const char *chunk) {
    size_t curLen;
    size_t chunkLen;

    curLen = gSession.listLen;
    chunkLen = strlen(chunk);

    if (curLen + chunkLen >= LIST_CAP) {
        return -1;
    }
    memcpy(gSession.listBuf + curLen, chunk, chunkLen);
    gSession.listLen = curLen + chunkLen;
    gSession.listBuf[gSession.listLen] = '\0';
    return 0;
}

/** Convert a file mode to an ls-style permission string. */
void getPermStr(const struct stat *st, char *permBuf) {
    permBuf[0] = S_ISDIR(st->st_mode) ? 'd' : '-';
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

/** Format one entry as an ls -l line. */
void formatLongListLine(const struct stat *st, const char *name, char *buf) {
    char permBuf[11];
    char userBuf[256];
    char grpBuf[256];
    char sizeBuf[32];
    char timeBuf[32];
    char dispName[PATH_LEN];
    struct tm *tmInfo;

    getPermStr(st, permBuf);
    intToStr((long long)st->st_size, sizeBuf);
    tmInfo = localtime(&st->st_mtime);
    strftime(timeBuf, sizeof(timeBuf), "%b %d %H:%M", tmInfo);
    fillOwnerGroupNames(st, userBuf, sizeof(userBuf), grpBuf, sizeof(grpBuf));

    memset(dispName, 0, sizeof(dispName));
    strncpy(dispName, name, PATH_LEN - 1);
    if (S_ISDIR(st->st_mode)) {
        strncat(dispName, "/", PATH_LEN - strlen(dispName) - 1);
    }

    memset(buf, 0, BUF_SIZE);
    strcat(buf, permBuf);
    strcat(buf, " ");
    strcat(buf, userBuf);
    strcat(buf, " ");
    strcat(buf, grpBuf);
    strcat(buf, " ");
    strcat(buf, sizeBuf);
    strcat(buf, " ");
    strcat(buf, timeBuf);
    strcat(buf, " ");
    strcat(buf, dispName);
    strcat(buf, "\n");
}

/** Return whether an NLST option shows hidden files. */
static int nlstOptionHasHidden(const char *option) {
    if (option == NULL) {
        return 0;
    }
    if (strcmp(option, "-a") == 0 || strcmp(option, "-al") == 0) {
        return 1;
    }
    return 0;
}

/** Build an NLST or LIST listing in the session buffer. */
int execNlst(char *option, const char *targetPath, const char *displayName) {
    DIR *dp;
    struct dirent *dirp;
    struct stat st;
    char *names[MAX_ENTRIES];
    int nameCount;                   // entries collected before qsort
    int showHidden;                  // NLST -a: include dotfiles
    int longFmt;                     // NLST -l: long listing lines
    char fullPath[PATH_LEN];         // path to one entry for stat()
    char buf[BUF_SIZE];
    int i;

    listReset();

    showHidden = 0;
    longFmt = 0;

    if (option != NULL) {
        if (strcmp(option, "-a") == 0 || strcmp(option, "-al") == 0) {
            showHidden = 1;
        }
        if (strcmp(option, "-l") == 0 || strcmp(option, "-al") == 0) {
            longFmt = 1;
        }
    }

    if (stat(targetPath, &st) < 0) {
        return -1;
    }

    if (!S_ISDIR(st.st_mode)) {
        if (showHidden) {
            return -1;
        }
        if (longFmt) {
            formatLongListLine(&st, displayName, buf);
            if (listAppend(buf) < 0) {
                return -1;
            }
        } else {
            if (listAppend(displayName) < 0) {
                return -1;
            }
            if (listAppend("\n") < 0) {
                return -1;
            }
        }
        return 0;
    }

    if ((dp = opendir(targetPath)) == NULL) {
        return -1;
    }

    nameCount = 0;

    while ((dirp = readdir(dp)) != NULL) {
        if (!showHidden && dirp->d_name[0] == '.') {
            continue;
        }
        if (nameCount < MAX_ENTRIES) {
            names[nameCount] = (char *)malloc(strlen(dirp->d_name) + 1);
            if (names[nameCount] == NULL) {
                closedir(dp);
                return -1;
            }
            strcpy(names[nameCount], dirp->d_name);
            nameCount++;
        }
    }

    closedir(dp);

    qsort(names, (size_t)nameCount, sizeof(char *), cmpStr);

    for (i = 0; i < nameCount; i++) {
        snprintf(fullPath, sizeof(fullPath), "%s/%s", targetPath, names[i]);
        stat(fullPath, &st);

        if (longFmt) {
            formatLongListLine(&st, names[i], buf);
            if (listAppend(buf) < 0) {
                free(names[i]);
                return -1;
            }
        } else {
            // RFC 959 NLST: one bare name per line, safe for clients to parse.
            if (listAppend(names[i]) < 0 || listAppend("\n") < 0) {
                free(names[i]);
                return -1;
            }
        }

        free(names[i]);
    }

    return 0;
}

/** Build a LIST listing by running NLST with -al. */
int execList(const char *targetPath, const char *displayName) {
    return execNlst("-al", targetPath, displayName);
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
    int hidden = 0;
    int longFmt = 0;
    char *path = parseListArg(arg, &hidden, &longFmt);
    char *option = hidden ? (longFmt ? "-al" : "-a") : (longFmt ? "-l" : NULL);
    const char *errName;
    char targetPath[PATH_LEN];
    struct stat st;

    if (!dataChannelReady()) {
        return sendReply(connfd, 425, "Use PORT or PASV first.");
    }

    errName = (path == NULL || path[0] == '\0') ? "." : path;
    if (resolvePath(errName, PATH_FOLLOW, targetPath, sizeof(targetPath)) < 0 ||
        stat(targetPath, &st) < 0) {
        return send550NoSuchPath(connfd, errName);
    }

    if (!S_ISDIR(st.st_mode)) {
        if (isList || nlstOptionHasHidden(option)) {
            return sendReply(connfd, 550, "Invalid option.");
        }
    }

    if (sendReply(connfd, 150,
                  "Opening data connection for directory list.") < 0) {
        return -1;
    }

    if (attachDataConn() < 0) {
        return sendReply(connfd, 425, "Cannot open data connection.");
    }

    if (isList) {
        if (execList(targetPath, errName) < 0) {
            closeDataConn();
            return send550NoSuchPath(connfd, errName);
        }
    } else {
        if (execNlst(option, targetPath, errName) < 0) {
            closeDataConn();
            return send550NoSuchPath(connfd, errName);
        }
    }

    if (gSession.listLen > 0) {
        if (writeFull(gSession.dataConnfd, gSession.listBuf, gSession.listLen) < 0) {
            closeDataConn();
            return sendReply(connfd, 550, "Failed transmission.");
        }
    }

    closeDataConn();
    return sendReply(connfd, 226, "Complete transmission.");
}
