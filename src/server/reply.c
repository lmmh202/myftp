// control-channel replies

#include "session.h"

/** Write a string to fd. */
void writeStrFd(int fd, const char *s) {
    if (write(fd, s, strlen(s)) < 0) {
        return;                      // diagnostics are best-effort
    }
}

/** Send a reply on the control connection and record it on stdout and in the logfile. */
int sendReply(int connfd, int code, const char *msg) {
    char sockLine[BUF_SIZE];
    char outLine[BUF_SIZE];
    char logLine[BUF_SIZE];

    snprintf(sockLine, sizeof(sockLine), "%d %s\r\n", code, msg);
    snprintf(outLine, sizeof(outLine), "%d %s\n", code, msg);
    snprintf(logLine, sizeof(logLine), "%d %s", code, msg);

    if (writeFull(connfd, sockLine, strlen(sockLine)) < 0) {
        return -1;
    }
    writeStrFd(STDOUT_FILENO, outLine);

    if (gSession.loggedIn) {
        logClient(gSession.clientUser, logLine);
    } else {
        logClient("", logLine);
    }
    return 0;
}

/** Send a reply and add the byte count to the log entry of a completed transfer. */
int sendReplyLogged(int connfd, int code, const char *msg, size_t xferBytes) {
    char sockLine[BUF_SIZE];
    char outLine[BUF_SIZE];
    char logLine[BUF_SIZE];

    snprintf(sockLine, sizeof(sockLine), "%d %s\r\n", code, msg);
    snprintf(outLine, sizeof(outLine), "%d %s\n", code, msg);

    if (xferBytes > 0 && code == 226) {
        snprintf(logLine, sizeof(logLine), "%d %s | %zu bytes", code, msg,
                 xferBytes);
    } else {
        snprintf(logLine, sizeof(logLine), "%d %s", code, msg);
    }

    if (writeFull(connfd, sockLine, strlen(sockLine)) < 0) {
        return -1;
    }
    writeStrFd(STDOUT_FILENO, outLine);

    if (gSession.loggedIn) {
        logClient(gSession.clientUser, logLine);
    } else {
        logClient("", logLine);
    }
    return 0;
}

/** Convert a long long integer to a decimal string. */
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
    }

    if (val == 0) {
        buf[0] = '0';
        buf[1] = '\0';
        return;
    }

    while (val > 0) {
        tmp[i++] = (char)('0' + val % 10);
        val /= 10;
    }

    len = 0;
    if (isNeg) {
        buf[len++] = '-';
    }

    while (i > 0) {
        buf[len++] = tmp[--i];
    }

    buf[len] = '\0';
}

/** Reply 550 for a file or directory that cannot be found. */
int send550NotFound(int connfd, const char *arg) {
    char msg[BUF_SIZE];

    snprintf(msg, sizeof(msg), "%s: Can't find such file or directory.", arg);
    return sendReply(connfd, 550, msg);
}

/** Reply 550 for an NLST or LIST path that does not exist. */
int send550NoSuchPath(int connfd, const char *arg) {
    char msg[BUF_SIZE];
    const char *name;

    name = arg;
    if (name == NULL || name[0] == '\0') {
        name = ".";
    }
    snprintf(msg, sizeof(msg), "%s: No such file or directory.", name);
    return sendReply(connfd, 550, msg);
}
