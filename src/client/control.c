// control connection, replies and login

#include "control.h"

int gSockfd = -1;                    // control connection to server
char gTransferType = 'I';            // 'I' binary, 'A' ascii
int gPassive = 1;                    // 1 PASV, 0 PORT data channel
char gLastReply[BUF_SIZE];           // most recent control reply line
volatile sig_atomic_t gSigint = 0;   // set by SIGINT handler

/** Read one newline-terminated line from fd. */
int readLine(int fd, char *buf, size_t cap) {
    size_t i = 0;
    char ch;
    ssize_t n;

    while (i < cap - 1) {
        n = read(fd, &ch, 1);
        if (n < 0) {
            return -1;
        }
        if (n == 0) {
            if (i == 0) {
                return -1;
            }
            break;
        }
        if (ch == '\r') {
            continue;
        }
        if (ch == '\n') {
            buf[i] = '\0';
            return (int)i;
        }
        buf[i++] = ch;
    }
    buf[i] = '\0';
    return (int)i;
}

/**
 * Read one complete reply. A multi-line reply ("123-" ... "123 ") has its
 * earlier lines printed here; buf receives the final line, which holds the code.
 */
int readReply(int fd, char *buf, size_t cap) {
    char code[4];
    int n = readLine(fd, buf, cap);

    if (n < 4 || buf[3] != '-') {
        return n;
    }
    memcpy(code, buf, 3);
    code[3] = '\0';
    while (1) {
        printReplyLine(buf);
        if ((n = readLine(fd, buf, cap)) < 0) {
            return -1;
        }
        if (strncmp(buf, code, 3) == 0 && (buf[3] == ' ' || buf[3] == '\0')) {
            return n;
        }
    }
}

/** Parse the three-digit code at the start of a reply line. */
int getReplyCode(const char *line) {
    if (line == NULL || strlen(line) < 3) {
        return -1;
    }
    return atoi(line);
}

/** Print one server reply line to stdout. */
void printReplyLine(const char *line) {
    writeStr(line);
    writeStr("\n");
}

/** Echo an FTP command, send it on the control connection, and print one reply. */
int sendFtpLine(const char *line) {
    char echoBuf[BUF_SIZE + 300];   // avoid gcc warning
    char lineBuf[BUF_SIZE];
    char stripped[BUF_SIZE];
    size_t len;
    size_t i;

    len = strlen(line);
    strncpy(stripped, line, sizeof(stripped) - 1);
    stripped[sizeof(stripped) - 1] = '\0';
    i = strlen(stripped);
    while (i > 0 && (stripped[i - 1] == '\n' || stripped[i - 1] == '\r')) {
        stripped[i - 1] = '\0';
        i--;
    }

    snprintf(echoBuf, sizeof(echoBuf), "%s\n", stripped);
    writeStr(echoBuf);

    if (writeFull(gSockfd, line, len) < 0) {
        return -1;
    }

    if (readReply(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        return -1;
    }
    printReplyLine(lineBuf);
    snprintf(gLastReply, sizeof(gLastReply), "%s", lineBuf);
    return getReplyCode(lineBuf);
}

/**
 * Log in with USER and PASS. A user or password given on the command line is
 * used once instead of prompting; if that login fails, the client gives up.
 */
int ftpLogin(const char *user, const char *pass) {
    char nameBuf[BUF_SIZE];
    char passBuf[BUF_SIZE];
    char lineBuf[BUF_SIZE];
    char sendBuf[BUF_SIZE + 300];
    char echoBuf[BUF_SIZE + 300];
    int code;                        // 331 / 430 / 230 / 530

    while (1) {
        if (user != NULL) {
            snprintf(nameBuf, sizeof(nameBuf), "%s", user);
        } else {
            writeStr("Name : ");
            if (fgets(nameBuf, (int)sizeof(nameBuf), stdin) == NULL) {
                return -1;
            }
            stripNewline(nameBuf);
        }

        snprintf(echoBuf, sizeof(echoBuf), "USER %s\n", nameBuf);
        writeStr(echoBuf);
        snprintf(sendBuf, sizeof(sendBuf), "USER %s\n", nameBuf);
        if (writeFull(gSockfd, sendBuf, strlen(sendBuf)) < 0) {
            return -1;
        }

        if (readReply(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
            return -1;
        }
        printReplyLine(lineBuf);
        code = getReplyCode(lineBuf);

        if (code == 530 || (user != NULL && code != 331)) {
            return -1;
        }
        if (code != 331) {
            continue;
        }

        while (1) {
            if (pass != NULL) {
                snprintf(passBuf, sizeof(passBuf), "%s", pass);
            } else {
                writeStr("Password: ");
                if (fgets(passBuf, (int)sizeof(passBuf), stdin) == NULL) {
                    return -1;
                }
                stripNewline(passBuf);
            }

            writeStr("PASS ********\n");
            snprintf(sendBuf, sizeof(sendBuf), "PASS %s\n", passBuf);
            if (writeFull(gSockfd, sendBuf, strlen(sendBuf)) < 0) {
                return -1;
            }

            if (readReply(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
                return -1;
            }
            printReplyLine(lineBuf);
            code = getReplyCode(lineBuf);

            if (code == 230) {
                return 0;
            }
            if (code == 530 || pass != NULL || user != NULL) {
                return -1;
            }
            if (code == 430) {
                continue;
            }
            break;
        }
    }
}
