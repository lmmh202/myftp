// control-channel replies

#include "session.h"

/** Write a string to fd. */
void writeStrFd(int fd, const char *s) {
    if (write(fd, s, strlen(s)) < 0) {
        return;                      // diagnostics are best-effort
    }
}

/**
 * Send one reply line, always ending in CRLF, and record it on stdout and in
 * the logfile with an optional note.
 */
static int writeReply(int connfd, int code, const char *msg, const char *note) {
    char line[MAX_REPLY_TEXT + 64];
    size_t len = strlen(msg);
    char *p;

    if (len > MAX_REPLY_TEXT) {
        len = MAX_REPLY_TEXT;
        while (len > 0 && (msg[len] & 0xC0) == 0x80) {
            len--;                   // do not cut a UTF-8 character in half
        }
    }

    len = (size_t)snprintf(line, sizeof(line), "%d %.*s", code, (int)len, msg);
    for (p = line; *p != '\0'; p++) {
        if (*p == '\r' || *p == '\n') {
            *p = '?';                // a name must not end the reply line early
        }
    }
    memcpy(line + len, "\r\n", 3);
    if (netWriteFull(connfd, line, len + 2) < 0) {
        return -1;
    }

    snprintf(line + len, sizeof(line) - len, "%s", note);
    maskControl(line);
    logClient(gSession.loggedIn ? gSession.clientUser : "", line);
    len = strlen(line);
    memcpy(line + len, "\n", 2);
    writeStrFd(STDOUT_FILENO, line);
    return 0;
}

/** Send a reply on the control connection and record it on stdout and in the logfile. */
int sendReply(int connfd, int code, const char *msg) {
    return writeReply(connfd, code, msg, "");
}

/** Send a reply and add the byte count to the log entry of a completed transfer. */
int sendReplyLogged(int connfd, int code, const char *msg, size_t xferBytes) {
    char note[32] = "";

    if (xferBytes > 0 && code == 226) {
        snprintf(note, sizeof(note), " | %zu bytes", xferBytes);
    }
    return writeReply(connfd, code, msg, note);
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
