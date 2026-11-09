// NLST and LIST

#include "session.h"

///////////////////////////////////////////////////////////////////////////////
// cmpStr                                                                    //
// ========================================================================= //
// Input: const void *a, const void *b -> char* pointers for qsort          //
// Output: int - strcmp ordering                                             //
// Purpose: Compare two filename strings for ascending sort                  //
///////////////////////////////////////////////////////////////////////////////
int cmpStr(const void *a, const void *b) {
    return strcmp(*(const char **)a, *(const char **)b);
} // end of cmpStr

///////////////////////////////////////////////////////////////////////////////
// listReset                                                                 //
// ========================================================================= //
// Input: None                                                               //
// Output: None                                                              //
// Purpose: Clear directory listing output buffer                            //
///////////////////////////////////////////////////////////////////////////////
void listReset(void) {
    gSession.listLen = 0;
    gSession.listBuf[0] = '\0';
} // end of listReset

///////////////////////////////////////////////////////////////////////////////
// listAppend                                                                //
// ========================================================================= //
// Input: const char *chunk -> text to append                                //
// Output: int - 0 ok, -1 overflow                                           //
// Purpose: Append text to gSession.listBuf for NLST/LIST output                     //
///////////////////////////////////////////////////////////////////////////////
int listAppend(const char *chunk) {
    size_t curLen;
    size_t chunkLen;

    curLen = gSession.listLen;
    chunkLen = strlen(chunk);

    if (curLen + chunkLen >= LIST_CAP) {
        return -1;
    } // end of if
    memcpy(gSession.listBuf + curLen, chunk, chunkLen);
    gSession.listLen = curLen + chunkLen;
    gSession.listBuf[gSession.listLen] = '\0';
    return 0;
} // end of listAppend

///////////////////////////////////////////////////////////////////////////////
// getPermStr                                                                //
// ========================================================================= //
// Input: const struct stat *st -> file status, char *permBuf (11 bytes)   //
// Output: None                                                              //
// Purpose: Convert file mode to a human-readable permission string          //
///////////////////////////////////////////////////////////////////////////////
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
} // end of getPermStr

///////////////////////////////////////////////////////////////////////////////
// fillOwnerGroupNames                                                       //
// ========================================================================= //
// Input: const struct stat *st -> stat with st_uid / st_gid                 //
//        char *userBuf, size_t userBufSz -> owner name (or numeric uid)    //
//        char *grpBuf, size_t grpBufSz   -> group name (or numeric gid)    //
// Output: None                                                              //
// Purpose: Resolve passwd/group names for long listing output               //
///////////////////////////////////////////////////////////////////////////////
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
    } // end of if

    gr = getgrgid(st->st_gid);
    if (gr != NULL) {
        strncpy(grpBuf, gr->gr_name, grpBufSz - 1);
        grpBuf[grpBufSz - 1] = '\0';
    } else {
        intToStr((long long)st->st_gid, grpBuf);
    } // end of if
} // end of fillOwnerGroupNames

///////////////////////////////////////////////////////////////////////////////
// formatLongListLine                                                        //
// ========================================================================= //
// Input: const struct stat *st -> file status structure                     //
//        const char *name     -> file name                                 //
//        char *buf            -> destination buffer (BUF_SIZE)             //
// Output: None                                                              //
// Purpose: Construct a detailed (ls -l) string for a single entry           //
///////////////////////////////////////////////////////////////////////////////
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
    } // end of if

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
} // end of formatLongListLine

///////////////////////////////////////////////////////////////////////////////
// nlstOptionHasHidden                                                       //
// ========================================================================= //
// Input: const char *option -> "-a", "-l", "-al" or NULL                    //
// Output: int - 1 if option includes -a, else 0                             //
// Purpose: Detect NLST -a / -al for file-target validation                  //
///////////////////////////////////////////////////////////////////////////////
static int nlstOptionHasHidden(const char *option) {
    if (option == NULL) {
        return 0;
    } // end of if
    if (strcmp(option, "-a") == 0 || strcmp(option, "-al") == 0) {
        return 1;
    } // end of if
    return 0;
} // end of nlstOptionHasHidden

///////////////////////////////////////////////////////////////////////////////
// execNlst                                                                  //
// ========================================================================= //
// Input: char *option -> "-a", "-l", "-al" or NULL,                         //
//        char *pathArg -> path or NULL for "."                              //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: Build NLST/LIST listing into gSession.listBuf                            //
///////////////////////////////////////////////////////////////////////////////
int execNlst(char *option, char *pathArg) {
    DIR *dp;
    struct dirent *dirp;
    struct stat st;
    char *names[MAX_ENTRIES];
    int nameCount;                   // entries collected before qsort
    int showHidden;                  // NLST -a: include dotfiles
    int longFmt;                     // NLST -l: long listing lines
    char targetPath[PATH_LEN];       // directory or file path to list
    char fullPath[PATH_LEN];         // path to one entry for stat()
    char buf[BUF_SIZE];
    int i;

    listReset();

    ////////////////////////////// Option parsing //////////////////////////////
    showHidden = 0;
    longFmt = 0;

    if (option != NULL) {
        if (strcmp(option, "-a") == 0 || strcmp(option, "-al") == 0) {
            showHidden = 1;
        } // end of if
        if (strcmp(option, "-l") == 0 || strcmp(option, "-al") == 0) {
            longFmt = 1;
        } // end of if
    } // end of if
    ////////////////////////////// End of option parsing //////////////////////

    ////////////////////////////// Resolve path ////////////////////////////////
    if (pathArg == NULL || strlen(pathArg) == 0) {
        strcpy(targetPath, ".");
    } else {
        strncpy(targetPath, pathArg, PATH_LEN - 1);
        targetPath[PATH_LEN - 1] = '\0';
    } // end of if
    ////////////////////////////// End of resolve path ////////////////////////

    if (stat(targetPath, &st) < 0) {
        return -1;
    } // end of if

    if (!S_ISDIR(st.st_mode)) {
        if (showHidden) {
            return -1;
        } // end of if
        if (longFmt) {
            formatLongListLine(&st, targetPath, buf);
            if (listAppend(buf) < 0) {
                return -1;
            } // end of if
        } else {
            if (listAppend(targetPath) < 0) {
                return -1;
            } // end of if
            if (listAppend("\n") < 0) {
                return -1;
            } // end of if
        } // end of if
        return 0;
    } // end of if

    if ((dp = opendir(targetPath)) == NULL) {
        return -1;
    } // end of if

    nameCount = 0;

    while ((dirp = readdir(dp)) != NULL) {
        if (!showHidden && dirp->d_name[0] == '.') {
            continue;
        } // end of if
        if (nameCount < MAX_ENTRIES) {
            names[nameCount] = (char *)malloc(strlen(dirp->d_name) + 1);
            if (names[nameCount] == NULL) {
                closedir(dp);
                return -1;
            } // end of if
            strcpy(names[nameCount], dirp->d_name);
            nameCount++;
        } // end of if
    } // end of while

    closedir(dp);

    qsort(names, (size_t)nameCount, sizeof(char *), cmpStr);

    for (i = 0; i < nameCount; i++) {
        memset(fullPath, 0, sizeof(fullPath));
        if (strcmp(targetPath, ".") == 0) {
            strncpy(fullPath, names[i], PATH_LEN - 1);
        } else {
            strncpy(fullPath, targetPath, PATH_LEN - 1);
            strncat(fullPath, "/", PATH_LEN - strlen(fullPath) - 1);
            strncat(fullPath, names[i], PATH_LEN - strlen(fullPath) - 1);
        } // end of if

        stat(fullPath, &st);

        if (longFmt) {
            formatLongListLine(&st, names[i], buf);
            if (listAppend(buf) < 0) {
                free(names[i]);
                return -1;
            } // end of if
        } else {
            // RFC 959 NLST: one bare name per line, safe for clients to parse.
            if (listAppend(names[i]) < 0 || listAppend("\n") < 0) {
                free(names[i]);
                return -1;
            } // end of if
        } // end of if

        free(names[i]);
    } // end of for

    return 0;
} // end of execNlst

///////////////////////////////////////////////////////////////////////////////
// execList                                                                  //
// ========================================================================= //
// Input: char *pathArg -> directory path or NULL                          //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: Execute LIST as NLST -al                                         //
///////////////////////////////////////////////////////////////////////////////
int execList(char *pathArg) {
    return execNlst("-al", pathArg);
} // end of execList

///////////////////////////////////////////////////////////////////////////////
// execDirListXfer                                                           //
// ========================================================================= //
// Input: int connfd, char *option, char *path, int isList                   //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: NLST/LIST over data channel with 150/226/550                       //
///////////////////////////////////////////////////////////////////////////////
int execDirListXfer(int connfd, char *option, char *path, int isList) {
    const char *errName;
    char targetPath[PATH_LEN];
    struct stat st;

    if (!dataChannelReady()) {
        return sendReply(connfd, 425, "Use PORT or PASV first.");
    } // end of if

    if (path == NULL || path[0] == '\0') {
        errName = ".";
        strcpy(targetPath, ".");
    } else {
        errName = path;
        strncpy(targetPath, path, PATH_LEN - 1);
        targetPath[PATH_LEN - 1] = '\0';
    } // end of if

    if (stat(targetPath, &st) < 0) {
        return send550NoSuchPath(connfd, errName);
    } // end of if

    if (!S_ISDIR(st.st_mode)) {
        if (isList || nlstOptionHasHidden(option)) {
            return sendReply(connfd, 550, "Invalid option.");
        } // end of if
    } // end of if

    if (sendReply(connfd, 150,
                  "Opening data connection for directory list.") < 0) {
        return -1;
    } // end of if

    if (attachDataConn() < 0) {
        return sendReply(connfd, 425, "Cannot open data connection.");
    } // end of if

    if (isList) {
        if (execList(path) < 0) {
            closeDataConn();
            return send550NoSuchPath(connfd, errName);
        } // end of if
    } else {
        if (execNlst(option, path) < 0) {
            closeDataConn();
            return send550NoSuchPath(connfd, errName);
        } // end of if
    } // end of if

    if (gSession.listLen > 0) {
        if (writeFull(gSession.dataConnfd, gSession.listBuf, gSession.listLen) < 0) {
            closeDataConn();
            return sendReply(connfd, 550, "Failed transmission.");
        } // end of if
    } // end of if

    closeDataConn();
    return sendReply(connfd, 226, "Complete transmission.");
} // end of execDirListXfer
