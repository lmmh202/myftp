// myftp server: concurrent (fork per client) FTP server.
// Supports active/passive data channels, restart markers, SIZE and MDTM.

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <errno.h>
#include <pwd.h>
#include <grp.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <signal.h>
#include <sys/wait.h>
#include <poll.h>

#define BUF_SIZE 4096
#define MAX_ENTRIES 1024
#define PATH_LEN 512
#define LIST_CAP 65536
#define USER_NAME_LEN 64
#define LOG_NAME "logfile"
#define PASV_ACCEPT_TIMEOUT_MS 10000

int gConnfd = -1;                    // current client control socket; -1 if none
char gLogPath[PATH_LEN + 300];       // absolute path to logfile beside srv binary
int gDataConnfd = -1;                // active data socket after PORT
int gPasvListenfd = -1;               // passive listener awaiting the client
off_t gRestOffset = 0;               // pending REST offset for next transfer
int gListenfd = -1;                  // parent listen socket; -1 if closed
char gTransferType = 'I';            // 'I' binary, 'A' ascii
int gLoggedIn = 0;
int gAuthFailCount = 0;
char gClientUser[USER_NAME_LEN];
char gClientIp[32];                  // client IPv4 string for logging
unsigned short gClientPort;          // client TCP port for logging
time_t gSessionStart;                // session start time for LOG_OUT duration

char gListBuf[LIST_CAP];             // NLST/LIST listing assembled before data send
size_t gListLen;                     // used length of gListBuf
char gRnfrBuf[PATH_LEN];             // path saved between RNFR and RNTO
int gWaitingRnto;                    // 1 if RNFR received, RNTO expected next

int send550NotFound(int connfd, const char *arg);

///////////////////////////////////////////////////////////////////////////////
// writeFull                                                                 //
// ========================================================================= //
// Input: int fd -> socket or file descriptor,                               //
//        const void *buf -> data buffer,                                    //
//        size_t len -> byte count to write                                  //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: Write exactly len bytes to fd                                    //
///////////////////////////////////////////////////////////////////////////////
int writeFull(int fd, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    size_t left = len;

    while (left > 0) {
        ssize_t w = write(fd, p, left);
        if (w <= 0) {
            return -1;
        } // end of if
        p += (size_t)w;
        left -= (size_t)w;
    } // end of while
    return 0;
} // end of writeFull

///////////////////////////////////////////////////////////////////////////////
// writeStrFd                                                                //
// ========================================================================= //
// Input: int fd -> destination descriptor,                                  //
//        const char *s -> null-terminated string                            //
// Output: None                                                              //
// Purpose: Write full string to fd with write()                             //
///////////////////////////////////////////////////////////////////////////////
void writeStrFd(int fd, const char *s) {
    if (write(fd, s, strlen(s)) < 0) {
        return;                      // diagnostics are best-effort
    } // end of if
} // end of writeStrFd

///////////////////////////////////////////////////////////////////////////////
// initLogPath                                                               //
// ========================================================================= //
// Input: None                                                               //
// Output: None                                                              //
// Purpose: Set gLogPath to logfile beside srv executable (not CWD)          //
///////////////////////////////////////////////////////////////////////////////
void initLogPath(void) {
    char dirPath[PATH_LEN];
    ssize_t n;
    char *slash;

    // Sessions chdir(), so the log path must be absolute.
    n = readlink("/proc/self/exe", dirPath, sizeof(dirPath) - 1);
    if (n > 0) {
        dirPath[n] = '\0';
        slash = strrchr(dirPath, '/');
        if (slash != NULL) {
            *slash = '\0';
            snprintf(gLogPath, sizeof(gLogPath), "%s/%s", dirPath, LOG_NAME);
            return;
        } // end of if
    } // end of if

    // No /proc (macOS): fall back to the startup directory.
    if (getcwd(dirPath, sizeof(dirPath)) != NULL) {
        snprintf(gLogPath, sizeof(gLogPath), "%s/%s", dirPath, LOG_NAME);
    } else {
        snprintf(gLogPath, sizeof(gLogPath), "%s", LOG_NAME);
    } // end of if
} // end of initLogPath

///////////////////////////////////////////////////////////////////////////////
// logEvent                                                                  //
// ========================================================================= //
// Input: const char *comment -> log comment without IP prefix               //
// Output: None                                                              //
// Purpose: Append server start/terminate line to logfile                    //
///////////////////////////////////////////////////////////////////////////////
void logEvent(const char *comment) {
    FILE *fp;
    time_t now;
    char *ct;
    char line[512];

    fp = fopen(gLogPath, "a");      // append mode
    if (fp == NULL) {
        return;
    } // end of if

    now = time(NULL);
    ct = ctime(&now);
    if (ct == NULL) {
        fclose(fp);
        return;
    } // end of if
    if (ct[strlen(ct) - 1] == '\n') {
        ct[strlen(ct) - 1] = '\0';
    } // end of if

    snprintf(line, sizeof(line), "%s %s\n", ct, comment);
    fputs(line, fp);
    fclose(fp);
} // end of logEvent

///////////////////////////////////////////////////////////////////////////////
// logClient                                                                 //
// ========================================================================= //
// Input: const char *user -> username or empty,                             //
//        const char *comment -> command or reply text                       //
// Output: None                                                              //
// Purpose: Append client session line to logfile                            //
///////////////////////////////////////////////////////////////////////////////
void logClient(const char *user, const char *comment) {
    FILE *fp;
    time_t now;
    char *ct;
    char line[1024];

    fp = fopen(gLogPath, "a");
    if (fp == NULL) {
        return;
    } // end of if

    now = time(NULL);
    ct = ctime(&now);
    if (ct == NULL) {
        fclose(fp);
        return;
    } // end of if
    if (ct[strlen(ct) - 1] == '\n') {
        ct[strlen(ct) - 1] = '\0';
    } // end of if

    // if user is not NULL and not empty, log user and comment, otherwise log comment only
    if (user != NULL && user[0] != '\0') {
        snprintf(line, sizeof(line), "%s [%s:%u] %s %s\n", ct, gClientIp,
                 (unsigned)gClientPort, user, comment);
    } else {
        snprintf(line, sizeof(line), "%s [%s:%u]  %s\n", ct, gClientIp,
                 (unsigned)gClientPort, comment);
    } // end of if

    fputs(line, fp);
    fclose(fp);
} // end of logClient

///////////////////////////////////////////////////////////////////////////////
// sendReply                                                                 //
// ========================================================================= //
// Input: int connfd -> control connection,                                  //
//        int code -> FTP reply code,                                        //
//        const char *msg -> reply message text                              //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: Send code+message on control, stdout, and logfile                  //
///////////////////////////////////////////////////////////////////////////////
int sendReply(int connfd, int code, const char *msg) {
    char sockLine[BUF_SIZE];
    char outLine[BUF_SIZE];
    char logLine[BUF_SIZE];

    snprintf(sockLine, sizeof(sockLine), "%d %s\r\n", code, msg);
    snprintf(outLine, sizeof(outLine), "%d %s\n", code, msg);
    snprintf(logLine, sizeof(logLine), "%d %s", code, msg);

    if (writeFull(connfd, sockLine, strlen(sockLine)) < 0) {
        return -1;
    } // end of if
    writeStrFd(STDOUT_FILENO, outLine);

    if (gLoggedIn) {
        logClient(gClientUser, logLine);
    } else {
        logClient("", logLine);
    } // end of if
    return 0;
} // end of sendReply

///////////////////////////////////////////////////////////////////////////////
// sendReplyLogged                                                           //
// ========================================================================= //
// Input: int connfd, int code, const char *msg, size_t bytes (for 226 log)  //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: sendReply; append | N bytes to log for RETR/STOR 226             //
///////////////////////////////////////////////////////////////////////////////
int sendReplyLogged(int connfd, int code, const char *msg, size_t xferBytes) {
    char sockLine[BUF_SIZE];
    char outLine[BUF_SIZE];
    char logLine[BUF_SIZE];

    snprintf(sockLine, sizeof(sockLine), "%d %s\r\n", code, msg);
    snprintf(outLine, sizeof(outLine), "%d %s\n", code, msg);

    // if xferBytes is greater than 0 and code is 226, log code, msg, and xferBytes, otherwise log code and msg
    if (xferBytes > 0 && code == 226) {
        snprintf(logLine, sizeof(logLine), "%d %s | %zu bytes", code, msg,
                 xferBytes);
    } else {
        snprintf(logLine, sizeof(logLine), "%d %s", code, msg);
    } // end of if

    if (writeFull(connfd, sockLine, strlen(sockLine)) < 0) {
        return -1;
    } // end of if
    writeStrFd(STDOUT_FILENO, outLine);

    if (gLoggedIn) {
        logClient(gClientUser, logLine);
    } else {
        logClient("", logLine);
    } // end of if
    return 0;
} // end of sendReplyLogged

///////////////////////////////////////////////////////////////////////////////
// ipOctetMatch                                                              //
// ========================================================================= //
// Input: const char *patternOct -> pattern octet or "*",                    //
//        const char *clientOct -> client IP octet string                    //
// Output: int - 1 match, 0 no match                                         //
// Purpose: Compare one IP octet with optional wildcard                      //
///////////////////////////////////////////////////////////////////////////////
int ipOctetMatch(const char *patternOct, const char *clientOct) {
    if (patternOct[0] == '*' && patternOct[1] == '\0') {  // wildcard octet
        return 1;
    } // end of if
    return (strcmp(patternOct, clientOct) == 0);
} // end of ipOctetMatch

///////////////////////////////////////////////////////////////////////////////
// ipPatternMatch                                                            //
// ========================================================================= //
// Input: const char *pattern -> line from access.txt,                       //
//        const char *clientIp -> dotted client IP                           //
// Output: int - 1 match, 0 no match                                         //
// Purpose: Match client IP against pattern with * per octet                 //
///////////////////////////////////////////////////////////////////////////////
int ipPatternMatch(const char *pattern, const char *clientIp) {
    char patCopy[64];
    char cliCopy[64];
    char *patTok[4];
    char *cliTok[4];
    int i;

    strncpy(patCopy, pattern, sizeof(patCopy) - 1);
    patCopy[sizeof(patCopy) - 1] = '\0';
    strncpy(cliCopy, clientIp, sizeof(cliCopy) - 1);
    cliCopy[sizeof(cliCopy) - 1] = '\0';

    patTok[0] = strtok(patCopy, ".");
    patTok[1] = strtok(NULL, ".");
    patTok[2] = strtok(NULL, ".");
    patTok[3] = strtok(NULL, ".");

    cliTok[0] = strtok(cliCopy, ".");
    cliTok[1] = strtok(NULL, ".");
    cliTok[2] = strtok(NULL, ".");
    cliTok[3] = strtok(NULL, ".");

    if (patTok[0] == NULL || patTok[1] == NULL || patTok[2] == NULL ||
        patTok[3] == NULL || cliTok[0] == NULL || cliTok[1] == NULL ||
        cliTok[2] == NULL || cliTok[3] == NULL) {  // not dotted IPv4
        return 0;
    } // end of if

    for (i = 0; i < 4; i++) {
        if (!ipOctetMatch(patTok[i], cliTok[i])) {
            return 0;
        } // end of if
    } // end of for
    return 1;
} // end of ipPatternMatch

///////////////////////////////////////////////////////////////////////////////
// checkClientAccess                                                         //
// ========================================================================= //
// Input: const char *clientIp -> dotted client IP                         //
// Output: int - 1 allowed, 0 denied                                         //
// Purpose: Return whether client IP appears in access.txt                   //
///////////////////////////////////////////////////////////////////////////////
int checkClientAccess(const char *clientIp) {
    FILE *fp;
    char lineBuf[128];
    size_t lineLen;

    fp = fopen("access.txt", "r");
    if (fp == NULL) {
        return 0;
    } // end of if

    // read access.txt line by line
    while (fgets(lineBuf, (int)sizeof(lineBuf), fp) != NULL) {
        lineLen = strlen(lineBuf);
        while (lineLen > 0 &&
               (lineBuf[lineLen - 1] == '\n' || lineBuf[lineLen - 1] == '\r')) {
            lineBuf[lineLen - 1] = '\0';
            lineLen--;
        } // end of while

        if (lineBuf[0] == '\0') {
            continue;
        } // end of if

        if (ipPatternMatch(lineBuf, clientIp)) {
            fclose(fp);
            return 1;
        } // end of if
    } // end of while

    fclose(fp);
    return 0;
} // end of checkClientAccess

// Look up user in ./passwd (name:password:...); returns 1 and copies password.
static int lookupUser(const char *user, char *passOut, size_t passSz) {
    FILE *fp;
    char line[512];
    int found;

    fp = fopen("passwd", "r");
    if (fp == NULL) {
        return 0;
    } // end of if

    found = 0;
    while (!found && fgets(line, sizeof(line), fp) != NULL) {
        char *nameEnd = strchr(line, ':');
        char *pass;
        char *passEnd;

        if (nameEnd == NULL) {
            continue;
        } // end of if
        *nameEnd = '\0';
        if (strcmp(line, user) != 0) {
            continue;
        } // end of if
        pass = nameEnd + 1;
        passEnd = pass + strcspn(pass, ":\r\n");
        *passEnd = '\0';
        snprintf(passOut, passSz, "%s", pass);
        found = 1;
    } // end of while

    fclose(fp);
    return found;
} // end of lookupUser

///////////////////////////////////////////////////////////////////////////////
// userExists                                                                //
// ========================================================================= //
// Input: const char *user -> username to search                             //
// Output: int - 1 exists, 0 not found                                       //
// Purpose: Check whether username appears in passwd file                    //
///////////////////////////////////////////////////////////////////////////////
int userExists(const char *user) {
    char pass[256];

    return lookupUser(user, pass, sizeof(pass));
} // end of userExists

///////////////////////////////////////////////////////////////////////////////
// userMatch                                                                 //
// ========================================================================= //
// Input: const char *user -> username,                                      //
//        const char *passwd -> password                                     //
// Output: int - 1 match, 0 no match                                         //
// Purpose: Search passwd file for username and password                       //
///////////////////////////////////////////////////////////////////////////////
int userMatch(const char *user, const char *passwd) {
    char pass[256];

    return lookupUser(user, pass, sizeof(pass)) && strcmp(pass, passwd) == 0;
} // end of userMatch

///////////////////////////////////////////////////////////////////////////////
// readMotdWelcome                                                           //
// ========================================================================= //
// Input: char *out -> buffer for welcome text (no 220 prefix),              //
//        size_t outSz -> buffer size                                        //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: Build motd welcome string with current time at %s placeholder    //
///////////////////////////////////////////////////////////////////////////////
int readMotdWelcome(char *out, size_t outSz) {
    FILE *fp;
    char lineBuf[512];
    char timeBuf[64];
    struct tm *tmInfo;
    time_t now;
    char *pct;
    size_t prefixLen;

    fp = fopen("motd", "r");
    if (fp == NULL) {
        return -1;
    } // end of if

    if (fgets(lineBuf, (int)sizeof(lineBuf), fp) == NULL) {
        fclose(fp);
        return -1;
    } // end of if
    fclose(fp);

    {
        size_t ll = strlen(lineBuf);
        while (ll > 0 && (lineBuf[ll - 1] == '\n' || lineBuf[ll - 1] == '\r')) {
            lineBuf[ll - 1] = '\0';
            ll--;
        } // end of while
    }

    now = time(NULL);
    tmInfo = localtime(&now);
    if (tmInfo == NULL) {
        return -1;
    } // end of if
    strftime(timeBuf, sizeof(timeBuf), "%a %b %d %H:%M:%S %Y", tmInfo);
    strncat(timeBuf, " KST", sizeof(timeBuf) - strlen(timeBuf) - 1);

    pct = strstr(lineBuf, "%s");
    if (pct == NULL) {
        strncpy(out, lineBuf, outSz - 1);
        out[outSz - 1] = '\0';
        return 0;
    } // end of if

    prefixLen = (size_t)(pct - lineBuf);
    if (prefixLen + strlen(timeBuf) >= outSz) {
        return -1;
    } // end of if

    memcpy(out, lineBuf, prefixLen);
    out[prefixLen] = '\0';
    strncat(out, timeBuf, outSz - strlen(out) - 1);
    strncat(out, pct + 2, outSz - strlen(out) - 1);
    return 0;
} // end of readMotdWelcome

///////////////////////////////////////////////////////////////////////////////
// intToStr                                                                  //
// ========================================================================= //
// Input: long long val -> integer value, char *buf -> destination           //
// Output: None                                                              //
// Purpose: Convert a long long integer to decimal string                    //
///////////////////////////////////////////////////////////////////////////////
void intToStr(long long val, char *buf) {
    char tmp[32];
    int i;
    int len;
    int isNeg;

    i = 0;
    isNeg = 0;

    if (val < 0) {
        isNeg = 1;
        val = -val;
    } // end of if

    if (val == 0) {
        buf[0] = '0';
        buf[1] = '\0';
        return;
    } // end of if

    while (val > 0) {
        tmp[i++] = (char)('0' + val % 10);
        val /= 10;
    } // end of while

    len = 0;
    if (isNeg) {
        buf[len++] = '-';
    } // end of if

    while (i > 0) {
        buf[len++] = tmp[--i];
    } // end of while

    buf[len] = '\0';
} // end of intToStr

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
    gListLen = 0;
    gListBuf[0] = '\0';
} // end of listReset

///////////////////////////////////////////////////////////////////////////////
// listAppend                                                                //
// ========================================================================= //
// Input: const char *chunk -> text to append                                //
// Output: int - 0 ok, -1 overflow                                           //
// Purpose: Append text to gListBuf for NLST/LIST output                     //
///////////////////////////////////////////////////////////////////////////////
int listAppend(const char *chunk) {
    size_t curLen;
    size_t chunkLen;

    curLen = gListLen;
    chunkLen = strlen(chunk);

    if (curLen + chunkLen >= LIST_CAP) {
        return -1;
    } // end of if
    memcpy(gListBuf + curLen, chunk, chunkLen);
    gListLen = curLen + chunkLen;
    gListBuf[gListLen] = '\0';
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
// Purpose: Build NLST/LIST listing into gListBuf                            //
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
// closeDataConn                                                             //
// ========================================================================= //
// Input: None                                                               //
// Output: None                                                              //
// Purpose: Close active data connection if open                             //
///////////////////////////////////////////////////////////////////////////////
void closeDataConn(void) {
    if (gDataConnfd >= 0) {
        close(gDataConnfd);
        gDataConnfd = -1;
    } // end of if
    if (gPasvListenfd >= 0) {
        close(gPasvListenfd);
        gPasvListenfd = -1;
    } // end of if
} // end of closeDataConn

// A transfer may start once PORT connected or PASV/EPSV is listening.
static int dataChannelReady(void) {
    return gDataConnfd >= 0 || gPasvListenfd >= 0;
} // end of dataChannelReady

// Accept the passive connection, ignoring peers other than the control client.
static int attachDataConn(void) {
    struct pollfd pfd;
    struct sockaddr_in peer;
    socklen_t peerLen;
    char peerIp[INET_ADDRSTRLEN];
    int fd;
    int n;

    if (gDataConnfd >= 0) {
        return 0;
    } // end of if
    if (gPasvListenfd < 0) {
        return -1;
    } // end of if

    while (1) {
        pfd.fd = gPasvListenfd;
        pfd.events = POLLIN;
        n = poll(&pfd, 1, PASV_ACCEPT_TIMEOUT_MS);
        if (n < 0 && errno == EINTR) {
            continue;
        } // end of if
        if (n <= 0) {
            return -1;
        } // end of if

        peerLen = sizeof(peer);
        fd = accept(gPasvListenfd, (struct sockaddr *)&peer, &peerLen);
        if (fd < 0) {
            return -1;
        } // end of if
        if (inet_ntop(AF_INET, &peer.sin_addr, peerIp, sizeof(peerIp)) != NULL &&
            strcmp(peerIp, gClientIp) == 0) {
            break;
        } // end of if
        close(fd);
    } // end of while

    close(gPasvListenfd);
    gPasvListenfd = -1;
    gDataConnfd = fd;
    return 0;
} // end of attachDataConn

static int envPort(const char *name) {
    const char *v = getenv(name);
    int port = (v != NULL) ? atoi(v) : 0;

    return (port > 0 && port <= 65535) ? port : 0;
} // end of envPort

// Bind a passive listener on the control address; returns its port or -1.
static int openPasvListener(int connfd) {
    struct sockaddr_in addr;
    socklen_t len;
    int fd;
    int opt;
    int minPort;
    int maxPort;
    int span;
    int start;
    int i;
    int bound;

    closeDataConn();

    len = sizeof(addr);
    if (getsockname(connfd, (struct sockaddr *)&addr, &len) < 0) {
        return -1;
    } // end of if

    fd = socket(PF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    } // end of if
    opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    minPort = envPort("MYFTP_PASV_MIN");
    maxPort = envPort("MYFTP_PASV_MAX");
    if (minPort == 0 || maxPort < minPort) {
        minPort = 0;                 // no usable range: kernel picks the port
        maxPort = 0;
    } // end of if

    span = maxPort - minPort + 1;
    start = (int)((unsigned)getpid() + (unsigned)time(NULL)) % span;
    bound = 0;
    for (i = 0; i < span && !bound; i++) {
        addr.sin_port = htons((unsigned short)(minPort + (start + i) % span));
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            bound = 1;
        } // end of if
    } // end of for

    len = sizeof(addr);
    if (!bound || listen(fd, 1) < 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &len) < 0) {
        close(fd);
        return -1;
    } // end of if

    gPasvListenfd = fd;
    return (int)ntohs(addr.sin_port);
} // end of openPasvListener

// PASV (227) and EPSV (229): open a listener and tell the client its port.
int execPasv(int connfd, int extended, const char *arg) {
    char msg[BUF_SIZE];
    struct sockaddr_in addr;
    socklen_t len;
    const char *adv;
    unsigned char *ip;
    int port;

    if (extended && arg != NULL && strcmp(arg, "1") != 0) {
        return sendReply(connfd, 522, "Network protocol not supported, use (1).");
    } // end of if

    port = openPasvListener(connfd);
    if (port < 0) {
        return sendReply(connfd, 425, "Cannot open passive connection.");
    } // end of if

    if (extended) {
        snprintf(msg, sizeof(msg), "Entering Extended Passive Mode (|||%d|).", port);
        return sendReply(connfd, 229, msg);
    } // end of if

    // MYFTP_PASV_ADDR advertises a public address when behind NAT or Docker.
    len = sizeof(addr);
    adv = getenv("MYFTP_PASV_ADDR");
    if (adv == NULL || inet_pton(AF_INET, adv, &addr.sin_addr) != 1) {
        if (getsockname(connfd, (struct sockaddr *)&addr, &len) < 0) {
            closeDataConn();
            return sendReply(connfd, 425, "Cannot open passive connection.");
        } // end of if
    } // end of if
    ip = (unsigned char *)&addr.sin_addr;
    snprintf(msg, sizeof(msg), "Entering Passive Mode (%u,%u,%u,%u,%d,%d).",
             ip[0], ip[1], ip[2], ip[3], port / 256, port % 256);
    return sendReply(connfd, 227, msg);
} // end of execPasv

// REST <offset>: remember where the next RETR/STOR starts (binary only).
int execRest(int connfd, const char *arg) {
    char msg[BUF_SIZE];
    char *end;
    long long offset;

    if (gTransferType != 'I') {
        return sendReply(connfd, 504, "REST requires binary mode.");
    } // end of if
    errno = 0;
    offset = (arg != NULL && arg[0] >= '0' && arg[0] <= '9') ? strtoll(arg, &end, 10) : -1;
    if (offset < 0 || errno != 0 || *end != '\0') {
        return sendReply(connfd, 501, "Invalid restart offset.");
    } // end of if

    gRestOffset = (off_t)offset;
    snprintf(msg, sizeof(msg), "Restarting at %lld. Send RETR or STOR.", offset);
    return sendReply(connfd, 350, msg);
} // end of execRest

// SIZE: byte size of a regular file (RFC 3659).
int execSize(int connfd, const char *name) {
    struct stat st;
    char msg[64];

    if (name == NULL) {
        return sendReply(connfd, 501, "File name is required.");
    } // end of if
    if (gTransferType != 'I') {
        return sendReply(connfd, 550, "SIZE requires binary mode.");
    } // end of if
    if (stat(name, &st) < 0 || !S_ISREG(st.st_mode)) {
        return send550NotFound(connfd, name);
    } // end of if
    snprintf(msg, sizeof(msg), "%lld", (long long)st.st_size);
    return sendReply(connfd, 213, msg);
} // end of execSize

// MDTM: modification time as YYYYMMDDHHMMSS in UTC (RFC 3659).
int execMdtm(int connfd, const char *name) {
    struct stat st;
    char stamp[32];

    if (name == NULL) {
        return sendReply(connfd, 501, "File name is required.");
    } // end of if
    if (stat(name, &st) < 0 || !S_ISREG(st.st_mode)) {
        return send550NotFound(connfd, name);
    } // end of if
    strftime(stamp, sizeof(stamp), "%Y%m%d%H%M%S", gmtime(&st.st_mtime));
    return sendReply(connfd, 213, stamp);
} // end of execMdtm

// FEAT: advertise extensions with a multi-line 211 reply.
int execFeat(int connfd) {
    static const char feat[] =
        "211-Features:\r\n EPSV\r\n PASV\r\n MDTM\r\n REST STREAM\r\n"
        " SIZE\r\n211 End\r\n";

    return writeFull(connfd, feat, sizeof(feat) - 1);
} // end of execFeat

///////////////////////////////////////////////////////////////////////////////
// convertStrToAddr                                                          //
// ========================================================================= //
// Input: char *str -> PORT line or comma-separated host/port fields,        //
//        unsigned int *port -> receives decoded TCP port                    //
// Output: char * - dotted IPv4 string in static buffer                      //
// Purpose: Parse PORT argument into host IP and port number                 //
///////////////////////////////////////////////////////////////////////////////
char *convertStrToAddr(char *str, unsigned int *port) {
    static char hostIp[32];
    char workBuf[BUF_SIZE];
    char *commaTok[8];
    int tokCount;
    char *tok;
    unsigned int pHi;
    unsigned int pLo;
    char *start;

    strncpy(workBuf, str, sizeof(workBuf) - 1);
    workBuf[sizeof(workBuf) - 1] = '\0';

    start = workBuf;
    if (strncmp(start, "PORT", 4) == 0) {
        start += 4;
        while (*start == ' ' || *start == '\t') {
            start++;
        } // end of while
    } // end of if

    tokCount = 0;
    tok = strtok(start, ",");
    while (tok != NULL && tokCount < 8) {
        commaTok[tokCount++] = tok;
        tok = strtok(NULL, ",");
    } // end of while

    if (tokCount < 6) {
        hostIp[0] = '\0';
        *port = 0;
        return hostIp;
    } // end of if

    snprintf(hostIp, sizeof(hostIp), "%s.%s.%s.%s", commaTok[0], commaTok[1],
             commaTok[2], commaTok[3]);
    pHi = (unsigned int)atoi(commaTok[4]);
    pLo = (unsigned int)atoi(commaTok[5]);
    *port = pHi * 256U + pLo;
    return hostIp;
} // end of convertStrToAddr

///////////////////////////////////////////////////////////////////////////////
// execPort                                                                  //
// ========================================================================= //
// Input: const char *line -> full PORT command line                         //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: Active-mode connect to client data port                            //
///////////////////////////////////////////////////////////////////////////////
int execPort(const char *line) {
    unsigned int dataPort;           // client data port from PORT h1,...,p1,p2
    char *hostIp;                    // client IPv4 from PORT line
    struct sockaddr_in dataAddr;
    int datafd;                      // socket connected to client data port
    char work[BUF_SIZE];

    strncpy(work, line, sizeof(work) - 1);
    work[sizeof(work) - 1] = '\0';

    hostIp = convertStrToAddr(work, &dataPort);
    if (hostIp[0] == '\0' || dataPort == 0) {
        return -1;
    } // end of if

    closeDataConn();

    datafd = socket(PF_INET, SOCK_STREAM, 0);
    if (datafd < 0) {
        return -1;
    } // end of if

    memset(&dataAddr, 0, sizeof(dataAddr));
    dataAddr.sin_family = PF_INET;
    dataAddr.sin_port = htons((unsigned short)dataPort);
    if (inet_pton(AF_INET, hostIp, &dataAddr.sin_addr) <= 0) {
        close(datafd);
        return -1;
    } // end of if

    if (connect(datafd, (struct sockaddr *)&dataAddr, sizeof(dataAddr)) < 0) {
        close(datafd);
        return -1;
    } // end of if

    gDataConnfd = datafd;
    return 0;
} // end of execPort

///////////////////////////////////////////////////////////////////////////////
// send550NotFound                                                           //
// ========================================================================= //
// Input: int connfd, const char *arg -> path/name in 550 message            //
// Output: int - sendReply result                                            //
// Purpose: Send 550 Can't find such file or directory                         //
///////////////////////////////////////////////////////////////////////////////
int send550NotFound(int connfd, const char *arg) {
    char msg[BUF_SIZE];

    snprintf(msg, sizeof(msg), "%s: Can't find such file or directory.", arg);
    return sendReply(connfd, 550, msg);
} // end of send550NotFound

///////////////////////////////////////////////////////////////////////////////
// send550NoSuchPath                                                         //
// ========================================================================= //
// Input: int connfd, const char *arg -> path/name for 550 message             //
// Output: int - sendReply result                                            //
// Purpose: 550 for NLST/LIST when path does not exist                         //
///////////////////////////////////////////////////////////////////////////////
int send550NoSuchPath(int connfd, const char *arg) {
    char msg[BUF_SIZE];
    const char *name;

    name = arg;
    if (name == NULL || name[0] == '\0') {
        name = ".";
    } // end of if
    snprintf(msg, sizeof(msg), "%s: No such file or directory.", name);
    return sendReply(connfd, 550, msg);
} // end of send550NoSuchPath

///////////////////////////////////////////////////////////////////////////////
// execPwd                                                                //
// ========================================================================= //
// Input: int connfd -> control connection                                   //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: PWD command with 257 reply                                       //
///////////////////////////////////////////////////////////////////////////////
int execPwd(int connfd) {
    char cwdBuf[PATH_LEN];
    char msg[BUF_SIZE];

    if (getcwd(cwdBuf, sizeof(cwdBuf)) == NULL) {
        return send550NotFound(connfd, ".");
    } // end of if

    snprintf(msg, sizeof(msg), "\"%s\" is current directory", cwdBuf);
    return sendReply(connfd, 257, msg);
} // end of execPwd

///////////////////////////////////////////////////////////////////////////////
// execCwd                                                                //
// ========================================================================= //
// Input: int connfd, char *path -> target directory                         //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: CWD command with 250/550 replies                                   //
///////////////////////////////////////////////////////////////////////////////
int execCwd(int connfd, char *path) {
    if (path == NULL || strlen(path) == 0) {
        return send550NotFound(connfd, "");
    } // end of if

    if (chdir(path) < 0) {
        return send550NotFound(connfd, path);
    } // end of if

    return sendReply(connfd, 250, "CWD command succeeds.");
} // end of execCwd

///////////////////////////////////////////////////////////////////////////////
// execCdup                                                               //
// ========================================================================= //
// Input: int connfd -> control connection                                   //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: CDUP command with 250/550 replies                                //
///////////////////////////////////////////////////////////////////////////////
int execCdup(int connfd) {
    if (chdir("..") < 0) {
        return send550NotFound(connfd, "..");
    } // end of if

    return sendReply(connfd, 250, "CWD command performed successfully.");
} // end of execCdup

///////////////////////////////////////////////////////////////////////////////
// execMkd                                                                //
// ========================================================================= //
// Input: int connfd, char *dirName                                          //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: MKD command with 250/550 replies                                   //
///////////////////////////////////////////////////////////////////////////////
int execMkd(int connfd, char *dirName) {
    char msg[BUF_SIZE];

    if (dirName == NULL || strlen(dirName) == 0) {
        snprintf(msg, sizeof(msg), ": can't create directory.");
        return sendReply(connfd, 550, msg);
    } // end of if

    if (mkdir(dirName, 0755) < 0) {
        snprintf(msg, sizeof(msg), "%s: can't create directory.", dirName);
        return sendReply(connfd, 550, msg);
    } // end of if

    return sendReply(connfd, 250, "MKD command performed successfully.");
} // end of execMkd

///////////////////////////////////////////////////////////////////////////////
// execDele                                                               //
// ========================================================================= //
// Input: int connfd, char *fileName                                         //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: DELE command with 250/550 replies                                  //
///////////////////////////////////////////////////////////////////////////////
int execDele(int connfd, char *fileName) {
    if (fileName == NULL || strlen(fileName) == 0) {
        return send550NotFound(connfd, "");
    } // end of if

    if (unlink(fileName) < 0) {
        return send550NotFound(connfd, fileName);
    } // end of if

    return sendReply(connfd, 250, "DELE command performed successfully.");
} // end of execDele

///////////////////////////////////////////////////////////////////////////////
// execRmd                                                                //
// ========================================================================= //
// Input: int connfd, char *dirName                                          //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: RMD command with 250/550 replies                                   //
///////////////////////////////////////////////////////////////////////////////
int execRmd(int connfd, char *dirName) {
    char msg[BUF_SIZE];

    if (dirName == NULL || strlen(dirName) == 0) {
        snprintf(msg, sizeof(msg), ": can't remove directory");
        return sendReply(connfd, 550, msg);
    } // end of if

    if (rmdir(dirName) < 0) {
        snprintf(msg, sizeof(msg), "%s: can't remove directory", dirName);
        return sendReply(connfd, 550, msg);
    } // end of if

    return sendReply(connfd, 250, "RMD command performed successfully.");
} // end of execRmd

///////////////////////////////////////////////////////////////////////////////
// execRnfr                                                               //
// ========================================================================= //
// Input: int connfd, char *name -> source name for rename                   //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: RNFR command with 350/550 replies                                  //
///////////////////////////////////////////////////////////////////////////////
int execRnfr(int connfd, char *name) {
    struct stat st;

    if (name == NULL || strlen(name) == 0) {
        return send550NotFound(connfd, "");
    } // end of if

    if (stat(name, &st) < 0) {
        return send550NotFound(connfd, name);
    } // end of if

    strncpy(gRnfrBuf, name, PATH_LEN - 1);
    gRnfrBuf[PATH_LEN - 1] = '\0';
    gWaitingRnto = 1;

    return sendReply(connfd, 350, "File exists, ready to rename.");
} // end of execRnfr

///////////////////////////////////////////////////////////////////////////////
// execRnto                                                               //
// ========================================================================= //
// Input: int connfd, char *newName -> destination name                      //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: RNTO command with 250/550 replies                                  //
///////////////////////////////////////////////////////////////////////////////
int execRnto(int connfd, char *newName) {
    char msg[BUF_SIZE];

    if (!gWaitingRnto) {
        snprintf(msg, sizeof(msg), ": can't be renamed.");
        return sendReply(connfd, 550, msg);
    } // end of if

    if (newName == NULL || strlen(newName) == 0) {
        snprintf(msg, sizeof(msg), "%s: can't be renamed.", gRnfrBuf);
        gWaitingRnto = 0;
        return sendReply(connfd, 550, msg);
    } // end of if

    if (access(newName, F_OK) == 0) {
        snprintf(msg, sizeof(msg), "%s: can't be renamed.", gRnfrBuf);
        gWaitingRnto = 0;
        return sendReply(connfd, 550, msg);
    } // end of if

    if (rename(gRnfrBuf, newName) < 0) {
        snprintf(msg, sizeof(msg), "%s: can't be renamed.", gRnfrBuf);
        gWaitingRnto = 0;
        return sendReply(connfd, 550, msg);
    } // end of if

    gWaitingRnto = 0;
    memset(gRnfrBuf, 0, sizeof(gRnfrBuf));

    return sendReply(connfd, 250, "RNTO command succeeds.");
} // end of execRnto

///////////////////////////////////////////////////////////////////////////////
// execType                                                               //
// ========================================================================= //
// Input: int connfd, char *typeArg -> I or A                                 //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: TYPE command with 201/502 replies                                  //
///////////////////////////////////////////////////////////////////////////////
int execType(int connfd, char *typeArg) {
    if (typeArg == NULL) {
        return sendReply(connfd, 502, "Type doesn't set.");
    } // end of if

    if (typeArg[0] == 'I' || strcmp(typeArg, "BINARY") == 0 ||
        strcmp(typeArg, "binary") == 0) {
        gTransferType = 'I';
        return sendReply(connfd, 201, "Type set to I.");
    } // end of if

    if (typeArg[0] == 'A' || strcmp(typeArg, "ASCII") == 0 ||
        strcmp(typeArg, "ascii") == 0) {
        gTransferType = 'A';
        return sendReply(connfd, 201, "Type set to A.");
    } // end of if

    return sendReply(connfd, 502, "Type doesn't set.");
} // end of execType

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

    if (gListLen > 0) {
        if (writeFull(gDataConnfd, gListBuf, gListLen) < 0) {
            closeDataConn();
            return sendReply(connfd, 550, "Failed transmission.");
        } // end of if
    } // end of if

    closeDataConn();
    return sendReply(connfd, 226, "Complete transmission.");
} // end of execDirListXfer

///////////////////////////////////////////////////////////////////////////////
// xferWriteByte                                                             //
// ========================================================================= //
// Input: int datafd, unsigned char b, size_t *total                           //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: Write one byte on data connection and count                        //
///////////////////////////////////////////////////////////////////////////////
static int xferWriteByte(int datafd, unsigned char b, size_t *total) {
    if (writeFull(datafd, &b, 1) < 0) {
        return -1;
    } // end of if
    (*total)++;
    return 0;
} // end of xferWriteByte

///////////////////////////////////////////////////////////////////////////////
// execRetr                                                               //
// ========================================================================= //
// Input: int connfd, char *fileName                                         //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: RETR file over data channel with ascii/binary conversion           //
///////////////////////////////////////////////////////////////////////////////
int execRetr(int connfd, char *fileName) {
    int fd;
    char msg[BUF_SIZE];
    char readBuf[BUF_SIZE];
    ssize_t n;
    size_t total;
    unsigned char prevCr;
    int i;
    struct stat st;

    if (fileName == NULL || strlen(fileName) == 0) {
        return send550NotFound(connfd, "");
    } // end of if

    if (!dataChannelReady()) {
        return sendReply(connfd, 425, "Use PORT or PASV first.");
    } // end of if

    fd = open(fileName, O_RDONLY);
    if (fd < 0) {
        return send550NotFound(connfd, fileName);
    } // end of if

    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return send550NotFound(connfd, fileName);
    } // end of if
    if (gRestOffset > st.st_size) {
        close(fd);
        return sendReply(connfd, 550, "Restart offset is beyond end of file.");
    } // end of if
    lseek(fd, gRestOffset, SEEK_SET);

    if (gTransferType == 'A') {
        snprintf(msg, sizeof(msg),
                 "Opening ascii mode data connection for %s.", fileName);
    } else {
        snprintf(msg, sizeof(msg),
                 "Opening binary mode data connection for %s.", fileName);
    } // end of if

    if (sendReply(connfd, 150, msg) < 0) {
        close(fd);
        return -1;
    } // end of if

    if (attachDataConn() < 0) {
        close(fd);
        return sendReply(connfd, 425, "Cannot open data connection.");
    } // end of if

    total = 0;
    prevCr = 0;

    while ((n = read(fd, readBuf, sizeof(readBuf))) > 0) {
        if (gTransferType == 'I') {
            if (writeFull(gDataConnfd, readBuf, (size_t)n) < 0) {
                close(fd);
                closeDataConn();
                return sendReply(connfd, 550, "Failed transmission.");
            } // end of if
            total += (size_t)n;
        } else {
            for (i = 0; i < n; i++) {
                unsigned char c = (unsigned char)readBuf[i];

                if (c == '\n') {
                    if (prevCr) {
                        if (xferWriteByte(gDataConnfd, '\n', &total) < 0) {
                            close(fd);
                            closeDataConn();
                            return sendReply(connfd, 550,
                                             "Failed transmission.");
                        } // end of if
                        prevCr = 0;
                    } else {
                        if (xferWriteByte(gDataConnfd, '\r', &total) < 0 ||
                            xferWriteByte(gDataConnfd, '\n', &total) < 0) {
                            close(fd);
                            closeDataConn();
                            return sendReply(connfd, 550,
                                             "Failed transmission.");
                        } // end of if
                    } // end of if
                } else if (c == '\r') {
                    if (xferWriteByte(gDataConnfd, '\r', &total) < 0) {
                        close(fd);
                        closeDataConn();
                        return sendReply(connfd, 550, "Failed transmission.");
                    } // end of if
                    prevCr = 1;
                } else {
                    if (prevCr) {
                        if (xferWriteByte(gDataConnfd, '\r', &total) < 0) {
                            close(fd);
                            closeDataConn();
                            return sendReply(connfd, 550,
                                             "Failed transmission.");
                        } // end of if
                        prevCr = 0;
                    } // end of if
                    if (xferWriteByte(gDataConnfd, c, &total) < 0) {
                        close(fd);
                        closeDataConn();
                        return sendReply(connfd, 550, "Failed transmission.");
                    } // end of if
                } // end of if
            } // end of for
        } // end of if
    } // end of while

    if (gTransferType == 'A' && prevCr) {
        if (xferWriteByte(gDataConnfd, '\r', &total) < 0) {
            close(fd);
            closeDataConn();
            return sendReply(connfd, 550, "Failed transmission.");
        } // end of if
    } // end of if

    close(fd);
    closeDataConn();

    return sendReplyLogged(connfd, 226, "Complete transmission.", total);
} // end of execRetr

///////////////////////////////////////////////////////////////////////////////
// execStor                                                               //
// ========================================================================= //
// Input: int connfd, char *fileName                                         //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: STOR file from data channel with ascii/binary conversion           //
///////////////////////////////////////////////////////////////////////////////
int execStor(int connfd, char *fileName, int append) {
    int fd;
    char msg[BUF_SIZE];
    char readBuf[BUF_SIZE];
    ssize_t n;
    size_t total;
    mode_t fmode;
    int i;
    int pendingCr;
    int flags;
    struct stat st;

    if (fileName == NULL || strlen(fileName) == 0) {
        return send550NotFound(connfd, "");
    } // end of if

    if (!dataChannelReady()) {
        return sendReply(connfd, 425, "Use PORT or PASV first.");
    } // end of if

    if (gTransferType == 'A') {
        // if ascii mode, set file mode to 644
        fmode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    } else {
        // if binary mode, set file mode to 744
        fmode = S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IROTH;
    } // end of if

    flags = O_RDWR | O_CREAT;
    if (!append && gRestOffset == 0) {
        flags |= O_TRUNC;
    } // end of if
    fd = open(fileName, flags, fmode);
    if (fd < 0) {
        return send550NotFound(connfd, fileName);
    } // end of if

    if (append || gRestOffset > 0) {
        if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            return send550NotFound(connfd, fileName);
        } // end of if
        if (append) {
            lseek(fd, 0, SEEK_END);
        } else if (gRestOffset > st.st_size) {
            close(fd);
            return sendReply(connfd, 550, "Restart offset is beyond end of file.");
        } else {
            if (ftruncate(fd, gRestOffset) < 0) { // drop stale bytes after the marker
                close(fd);
                return sendReply(connfd, 550, "Failed transmission.");
            } // end of if
            lseek(fd, gRestOffset, SEEK_SET);
        } // end of if
    } // end of if

    if (gTransferType == 'A') {
        snprintf(msg, sizeof(msg),
                 "Opening ascii mode data connection for %s.", fileName);
    } else {
        snprintf(msg, sizeof(msg),
                 "Opening binary mode data connection for %s.", fileName);
    } // end of if

    if (sendReply(connfd, 150, msg) < 0) {
        close(fd);
        return -1;
    } // end of if

    if (attachDataConn() < 0) {
        close(fd);
        return sendReply(connfd, 425, "Cannot open data connection.");
    } // end of if

    total = 0;
    pendingCr = 0;

    // read data from data channel
    while ((n = read(gDataConnfd, readBuf, sizeof(readBuf))) > 0) {
        if (gTransferType == 'I') {
            // handle binary mode
            if (writeFull(fd, readBuf, (size_t)n) < 0) {
                close(fd);
                closeDataConn();
                return sendReply(connfd, 550, "Failed transmission.");
            } // end of if
            total += (size_t)n;
        } else {
            // handle ascii mode
            for (i = 0; i < n; i++) {
                unsigned char c = (unsigned char)readBuf[i];

                // CR/LF conversion
                if (pendingCr) {
                    if (c == '\n') {
                        char nl = '\n';
                        if (writeFull(fd, &nl, 1) < 0) {
                            close(fd);
                            closeDataConn();
                            return sendReply(connfd, 550,
                                             "Failed transmission.");
                        } // end of if
                        total++;
                    } else {
                        char cr = '\r';
                        if (writeFull(fd, &cr, 1) < 0) {
                            close(fd);
                            closeDataConn();
                            return sendReply(connfd, 550,
                                             "Failed transmission.");
                        } // end of if
                        total++;
                        if (c != '\r') {
                            if (writeFull(fd, &c, 1) < 0) {
                                close(fd);
                                closeDataConn();
                                return sendReply(connfd, 550,
                                                 "Failed transmission.");
                            } // end of if
                            total++;
                        } else {
                            pendingCr = 1;
                            continue;
                        } // end of if
                    } // end of if
                    pendingCr = 0;
                } else if (c == '\r') {
                    pendingCr = 1;
                } else {
                    if (writeFull(fd, &c, 1) < 0) {
                        close(fd);
                        closeDataConn();
                        return sendReply(connfd, 550, "Failed transmission.");
                    } // end of if
                    total++;
                } // end of if
            } // end of for
        } // end of if
    } // end of while

    if (gTransferType == 'A' && pendingCr) {
        char cr = '\r';
        if (writeFull(fd, &cr, 1) < 0) {
            close(fd);
            closeDataConn();
            return sendReply(connfd, 550, "Failed transmission.");
        } // end of if
        total++;
    } // end of if

    close(fd);
    closeDataConn();

    return sendReplyLogged(connfd, 226, "Complete transmission.", total);
} // end of execStor

///////////////////////////////////////////////////////////////////////////////
// logSessionOut                                                             //
// ========================================================================= //
// Input: None                                                               //
// Output: None                                                              //
// Purpose: Log LOG_OUT and total service time on disconnect                   //
///////////////////////////////////////////////////////////////////////////////
void logSessionOut(void) {
    char comment[128];
    long elapsed;

    if (!gLoggedIn) {
        return;
    } // end of if

    elapsed = (long)(time(NULL) - gSessionStart);
    snprintf(comment, sizeof(comment),
             "LOG_OUT [total service time : %ld sec]", elapsed);
    logClient(gClientUser, comment);
} // end of logSessionOut

///////////////////////////////////////////////////////////////////////////////
// parseLine                                                                 //
// ========================================================================= //
// Input: char *line, char **cmd, **arg1, **arg2                           //
// Output: None                                                              //
// Purpose: Tokenize command line into command and up to two arguments       //
///////////////////////////////////////////////////////////////////////////////
void parseLine(char *line, char **cmd, char **arg1, char **arg2) {
    char *p;

    *cmd = NULL;
    *arg1 = NULL;
    *arg2 = NULL;

    p = line;
    while (*p != '\0') {
        if (*p == '\n' || *p == '\r') {
            *p = '\0';
            break;
        } // end of if
        p++;
    } // end of while

    *cmd = strtok(line, " ");
    if (*cmd == NULL) {
        return;
    } // end of if

    *arg1 = strtok(NULL, " ");
    if (*arg1 == NULL) {
        return;
    } // end of if

    *arg2 = strtok(NULL, " ");
} // end of parseLine

///////////////////////////////////////////////////////////////////////////////
// logCmdLine                                                                //
// ========================================================================= //
// Input: const char *line -> full command line text                         //
// Output: None                                                              //
// Purpose: Log received FTP command before processing                         //
///////////////////////////////////////////////////////////////////////////////
void logCmdLine(const char *line) {
    if (strncmp(line, "PASS", 4) == 0) {
        logClient("", "PASS ****");  // never write credentials to the log
    } else if (gLoggedIn) {
        logClient(gClientUser, line);
    } else {
        logClient("", line);
    } // end of if
} // end of logCmdLine

///////////////////////////////////////////////////////////////////////////////
// handleAuthCmd                                                             //
// ========================================================================= //
// Input: int connfd, char *cmd, char *arg1                                  //
// Output: int - 1 authenticated, 0 continue auth, -1 abort session          //
// Purpose: Process USER/PASS during authentication phase                      //
///////////////////////////////////////////////////////////////////////////////
int handleAuthCmd(int connfd, char *cmd, char *arg1) {
    char msg[BUF_SIZE];
    static char pendingUser[USER_NAME_LEN]; // USER name until matching PASS

    if (strcmp(cmd, "USER") == 0) {
        if (arg1 == NULL || strlen(arg1) == 0) {
            gAuthFailCount++;
            if (gAuthFailCount >= 3) {
                sendReply(connfd, 530, "Failed to log-in");
                logClient(gClientUser, "LOG_FAIL");
                return -1;
            } // end of if
            sendReply(connfd, 430, "Invalid username or password");
        } else {
            strncpy(pendingUser, arg1, USER_NAME_LEN - 1);
            pendingUser[USER_NAME_LEN - 1] = '\0';
            strncpy(gClientUser, pendingUser, USER_NAME_LEN - 1);
            gClientUser[USER_NAME_LEN - 1] = '\0';

            if (userExists(pendingUser)) {
                gAuthFailCount = 0;         // if user exists, reset fail count
                snprintf(msg, sizeof(msg), "Password is required for %s.",
                         pendingUser);
                sendReply(connfd, 331, msg);
            } else {
                gAuthFailCount++;           // if user does not exist, increment fail count
                if (gAuthFailCount >= 3) {
                    sendReply(connfd, 530, "Failed to log-in");
                    logClient(gClientUser, "LOG_FAIL");
                    return -1;
                } // end of if
                sendReply(connfd, 430, "Invalid username or password");
            } // end of if
        } // end of if
        return 0;
    } // end of if

    if (strcmp(cmd, "PASS") == 0) {
        if (arg1 == NULL) {
            arg1 = "";
        } // end of if

        if (userMatch(gClientUser, arg1) == 1) {
            const char *root = getenv("MYFTP_ROOT");

            if (root != NULL && chdir(root) < 0) {
                sendReply(connfd, 530, "Failed to log-in");
                logClient(gClientUser, "LOG_FAIL");
                return -1;
            } // end of if
            snprintf(msg, sizeof(msg), "User %s logged in.", gClientUser);
            sendReply(connfd, 230, msg);
            logClient(gClientUser, "LOG_IN");
            gLoggedIn = 1;
            gSessionStart = time(NULL);
            return 1;
        } // end of if

        gAuthFailCount++;
        if (gAuthFailCount >= 3) {
            sendReply(connfd, 530, "Failed to log-in");
            logClient(gClientUser, "LOG_FAIL");
            return -1;
        } // end of if
        sendReply(connfd, 430, "Invalid username or password");
        return 0;
    } // end of if

    if (strcmp(cmd, "QUIT") == 0) {
        sendReply(connfd, 221, "Goodbye.");
        return -1;
    } // end of if

    sendReply(connfd, 530, "Failed to log-in");
    return -1;
} // end of handleAuthCmd

///////////////////////////////////////////////////////////////////////////////
// dispatchFtpCmd                                                            //
// ========================================================================= //
// Input: int connfd, char *cmd, *arg1, *arg2, const char *fullLine          //
// Output: int - 0 continue, 1 quit session                                  //
// Purpose: Dispatch authenticated FTP commands                              //
///////////////////////////////////////////////////////////////////////////////
static int dispatchCmd(int connfd, char *cmd, char *arg1, char *arg2,
                       const char *fullLine) {
    if (strcmp(cmd, "PASV") == 0) {
        execPasv(connfd, 0, NULL);
        return 0;
    } // end of if

    if (strcmp(cmd, "EPSV") == 0) {
        execPasv(connfd, 1, arg1);
        return 0;
    } // end of if

    if (strcmp(cmd, "REST") == 0) {
        execRest(connfd, arg1);
        return 0;
    } // end of if

    if (strcmp(cmd, "SIZE") == 0) {
        execSize(connfd, arg1);
        return 0;
    } // end of if

    if (strcmp(cmd, "MDTM") == 0) {
        execMdtm(connfd, arg1);
        return 0;
    } // end of if

    if (strcmp(cmd, "FEAT") == 0) {
        execFeat(connfd);
        return 0;
    } // end of if

    if (strcmp(cmd, "NOOP") == 0) {
        sendReply(connfd, 200, "NOOP ok.");
        return 0;
    } // end of if

    if (strcmp(cmd, "SYST") == 0) {
        sendReply(connfd, 215, "UNIX Type: L8");
        return 0;
    } // end of if

    if (strcmp(cmd, "APPE") == 0) {
        execStor(connfd, arg1, 1);
        return 0;
    } // end of if

    if (strcmp(cmd, "PORT") == 0) {
        if (execPort(fullLine) == 0) {
            sendReply(connfd, 200, "PORT command performed successfully.");
        } else {
            sendReply(connfd, 550, "Failed to access");
        } // end of if
        return 0;
    } // end of if

    if (strcmp(cmd, "NLST") == 0) {
        if (arg1 != NULL && arg1[0] == '-') {
            execDirListXfer(connfd, arg1, arg2, 0);
        } else {
            execDirListXfer(connfd, NULL, arg1, 0);
        } // end of if
        return 0;
    } // end of if

    if (strcmp(cmd, "LIST") == 0) {
        execDirListXfer(connfd, NULL, arg1, 1);
        return 0;
    } // end of if

    if (strcmp(cmd, "PWD") == 0) {
        execPwd(connfd);
        return 0;
    } // end of if

    if (strcmp(cmd, "CWD") == 0) {
        execCwd(connfd, arg1);
        return 0;
    } // end of if

    if (strcmp(cmd, "CDUP") == 0) {
        execCdup(connfd);
        return 0;
    } // end of if

    if (strcmp(cmd, "MKD") == 0) {
        execMkd(connfd, arg1);
        return 0;
    } // end of if

    if (strcmp(cmd, "DELE") == 0) {
        execDele(connfd, arg1);
        return 0;
    } // end of if

    if (strcmp(cmd, "RMD") == 0) {
        execRmd(connfd, arg1);
        return 0;
    } // end of if

    if (strcmp(cmd, "RNFR") == 0) {
        execRnfr(connfd, arg1);
        return 0;
    } // end of if

    if (strcmp(cmd, "RNTO") == 0) {
        execRnto(connfd, arg1);
        return 0;
    } // end of if

    if (strcmp(cmd, "TYPE") == 0) {
        execType(connfd, arg1);
        return 0;
    } // end of if

    if (strcmp(cmd, "RETR") == 0) {
        execRetr(connfd, arg1);
        return 0;
    } // end of if

    if (strcmp(cmd, "STOR") == 0) {
        execStor(connfd, arg1, 0);
        return 0;
    } // end of if

    if (strcmp(cmd, "QUIT") == 0) {
        sendReply(connfd, 221, "Goodbye.");
        logSessionOut();
        return 1;
    } // end of if

    sendReply(connfd, 502, "Command not implemented.");
    return 0;
} // end of dispatchCmd

int dispatchFtpCmd(int connfd, char *cmd, char *arg1, char *arg2,
                   const char *fullLine) {
    int isXfer = strcmp(cmd, "RETR") == 0 || strcmp(cmd, "STOR") == 0 ||
                 strcmp(cmd, "APPE") == 0 || strcmp(cmd, "NLST") == 0 ||
                 strcmp(cmd, "LIST") == 0;
    int keepsRest = strcmp(cmd, "REST") == 0 || strcmp(cmd, "PORT") == 0 ||
                    strcmp(cmd, "PASV") == 0 || strcmp(cmd, "EPSV") == 0;
    int rc = dispatchCmd(connfd, cmd, arg1, arg2, fullLine);

    if (isXfer) {
        closeDataConn();             // data channels are single-use, even on 550
    } // end of if
    if (!keepsRest) {
        gRestOffset = 0;
    } // end of if
    return rc;
} // end of dispatchFtpCmd

///////////////////////////////////////////////////////////////////////////////
// processClientSession                                                      //
// ========================================================================= //
// Input: int connfd -> connected client socket,                             //
//        const struct sockaddr_in *cliaddr -> peer address                  //
// Output: None                                                              //
// Purpose: One client session: access, auth, FTP command loop                 //
///////////////////////////////////////////////////////////////////////////////
void processClientSession(int connfd, const struct sockaddr_in *cliaddr) {
    char readBuf[BUF_SIZE * 4];      // sliding buffer; may hold partial FTP line
    char lineBuf[BUF_SIZE];          // one complete command line
    char *cmd;                       // FTP verb from parseLine
    char *arg1;                      // first argument token
    char *arg2;                      // second argument token
    int nRead;
    int bufLen;                      // valid bytes in readBuf
    int i;
    int lineStart;                   // readBuf index where current line starts
    char welcome[512];
    char msg[BUF_SIZE];
    int authDone;                    // 1 after 230 logged in
    int quitSession;                 // 1 to exit read loop after QUIT

    gConnfd = connfd;
    gDataConnfd = -1;
    gPasvListenfd = -1;
    gRestOffset = 0;
    gTransferType = 'I';
    gLoggedIn = 0;
    gAuthFailCount = 0;
    gWaitingRnto = 0;
    memset(gClientUser, 0, sizeof(gClientUser));
    memset(gRnfrBuf, 0, sizeof(gRnfrBuf));
    strncpy(gClientIp, inet_ntoa(cliaddr->sin_addr), sizeof(gClientIp) - 1);
    gClientIp[sizeof(gClientIp) - 1] = '\0';
    gClientPort = ntohs(cliaddr->sin_port);

    if (checkClientAccess(gClientIp) == 0) {
        // if client not in access.txt, send 431 and close session
        sendReply(connfd, 431, "This client can't access. Close the session.");
        logClient("", "LOG_FAIL");
        close(connfd);
        gConnfd = -1;
        return;
    } // end of if

    if (readMotdWelcome(welcome, sizeof(welcome)) < 0) {
        strncpy(welcome, "FTP server", sizeof(welcome) - 1);
        welcome[sizeof(welcome) - 1] = '\0';
    } // end of if

    snprintf(msg, sizeof(msg), "%s ready.", welcome);
    sendReply(connfd, 220, msg);

    authDone = 0;
    bufLen = 0;
    lineStart = 0;
    quitSession = 0;

    // read loop: read commands from client, parse and dispatch
    while (!quitSession &&
           (nRead = (int)read(connfd, readBuf + bufLen,
                              sizeof(readBuf) - bufLen - 1)) > 0) {
        bufLen += nRead;
        readBuf[bufLen] = '\0';

        i = lineStart;
        while (i < bufLen) {
            if (readBuf[i] == '\n') {
                int lineLen = i - lineStart;

                if (lineLen >= (int)(sizeof(lineBuf) - 1)) {
                    lineLen = (int)sizeof(lineBuf) - 2;
                } // end of if

                memset(lineBuf, 0, sizeof(lineBuf));
                memcpy(lineBuf, readBuf + lineStart, (size_t)lineLen);
                lineBuf[lineLen] = '\0';

                // remove trailing '\r'
                char *crp = lineBuf;
                while (*crp != '\0') {
                    if (*crp == '\r') {
                        *crp = '\0';
                        break;
                    } // end of if
                        crp++;
                } // end of while
                
                logCmdLine(lineBuf);

                char cmdLine[BUF_SIZE];
                strncpy(cmdLine, lineBuf, sizeof(cmdLine) - 1);
                cmdLine[sizeof(cmdLine) - 1] = '\0';
                parseLine(lineBuf, &cmd, &arg1, &arg2);

                if (cmd != NULL && strlen(cmd) > 0) {
                    if (!authDone) {    // if not logged in, handle authentication commands
                        int ar = handleAuthCmd(connfd, cmd, arg1);
                        if (ar < 0) {    // if authentication failed, quit session
                            quitSession = 1;
                        } else if (ar == 1) {    // if authentication successful, set authDone
                            authDone = 1;
                        } // end of if
                    } else {    // if logged in, dispatch FTP commands
                        if (dispatchFtpCmd(connfd, cmd, arg1, arg2, cmdLine) == 1) {
                            quitSession = 1;
                        } // end of if
                    } // end of if
                }
                lineStart = i + 1;
            } // end of if
            i++;
        } // end of while

        if (lineStart > 0) {
            bufLen -= lineStart;
            if (bufLen > 0) {
                memmove(readBuf, readBuf + lineStart, (size_t)bufLen);
            } // end of if
            readBuf[bufLen] = '\0';
            lineStart = 0;
        } // end of if
    } // end of while

    if (gLoggedIn && !quitSession) {
        // if logged in and not quitting, log session out
        logSessionOut();
    } // end of if

    closeDataConn();
    close(connfd);
    gConnfd = -1;
} // end of processClientSession

///////////////////////////////////////////////////////////////////////////////
// sigchldHandler                                                            //
// ========================================================================= //
// Input: int signo -> signal number                                         //
// Output: None                                                              //
// Purpose: Reap zombie child processes                                        //
///////////////////////////////////////////////////////////////////////////////
void sigchldHandler(int signo) {
    pid_t p;

    (void)signo;
    while ((p = waitpid(-1, NULL, WNOHANG)) > 0) {
        // child process reaped
    } // end of while
} // end of sigchldHandler

///////////////////////////////////////////////////////////////////////////////
// sigintHandler                                                             //
// ========================================================================= //
// Input: int signo -> signal number                                         //
// Output: None                                                              //
// Purpose: Log server termination and exit                                    //
///////////////////////////////////////////////////////////////////////////////
void sigintHandler(int signo) {
    (void)signo;
    logEvent("Server is terminated");
    if (gListenfd >= 0) {
        close(gListenfd);
        gListenfd = -1;
    } // end of if
    _exit(0);
} // end of sigintHandler

///////////////////////////////////////////////////////////////////////////////
// main                                                                      //
// ========================================================================= //
// Input: argv[1] = listen port                                               //
// Output: int - 0 success, 1 fail                                             //
// Purpose: Concurrent FTP server (fork per client)                          //
///////////////////////////////////////////////////////////////////////////////
int main(int argc, char **argv) {
    int connfd;
    struct sockaddr_in servaddr;
    struct sockaddr_in cliaddr;
    socklen_t clilen;
    pid_t pid;
    int opt;

    if (argc != 2) {
        writeStrFd(STDERR_FILENO, "Usage: ./srv <port>\n");
        return 1;
    } // end of if

    signal(SIGPIPE, SIG_IGN);        // aborted transfers must not kill the session

    if (signal(SIGCHLD, sigchldHandler) == SIG_ERR) {
        writeStrFd(STDERR_FILENO, "signal SIGCHLD error\n");
        return 1;
    } // end of if

    if (signal(SIGINT, sigintHandler) == SIG_ERR) {
        writeStrFd(STDERR_FILENO, "signal SIGINT error\n");
        return 1;
    } // end of if

    gListenfd = socket(PF_INET, SOCK_STREAM, 0);
    if (gListenfd < 0) {
        writeStrFd(STDERR_FILENO, "socket() error!!\n");
        return 1;
    } // end of if

    opt = 1;
    setsockopt(gListenfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&servaddr, 0, sizeof(servaddr));
    servaddr.sin_family = PF_INET;
    servaddr.sin_addr.s_addr = htonl(INADDR_ANY);
    servaddr.sin_port = htons((unsigned short)atoi(argv[1]));

    if (bind(gListenfd, (struct sockaddr *)&servaddr, sizeof(servaddr)) < 0) {
        writeStrFd(STDERR_FILENO, "bind() error!!\n");
        close(gListenfd);
        return 1;
    } // end of if

    if (listen(gListenfd, SOMAXCONN) < 0) {
        writeStrFd(STDERR_FILENO, "listen() error!!\n");
        close(gListenfd);
        return 1;
    } // end of if

    initLogPath();
    logEvent("Server is started");

    while (1) {
        clilen = sizeof(cliaddr);
        connfd = accept(gListenfd, (struct sockaddr *)&cliaddr, &clilen);
        if (connfd < 0) {
            if (errno == EINTR) {
                continue;
            } // end of if
            continue;
        } // end of if

        pid = fork();
        if (pid < 0) {
            close(connfd);
            continue;
        } // end of if

        if (pid == 0) {
            close(gListenfd);
            processClientSession(connfd, &cliaddr);
            _exit(0);
        } // end of if

        close(connfd);
    } // end of while

    close(gListenfd);
    return 0;
} // end of main
