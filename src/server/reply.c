// control-channel replies

#include "session.h"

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

    if (gSession.loggedIn) {
        logClient(gSession.clientUser, logLine);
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

    if (gSession.loggedIn) {
        logClient(gSession.clientUser, logLine);
    } else {
        logClient("", logLine);
    } // end of if
    return 0;
} // end of sendReplyLogged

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
