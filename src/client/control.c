// control connection, replies and login

#include "control.h"

int gSockfd = -1;                    // control connection to server
char gTransferType = 'I';            // 'I' binary, 'A' ascii
int gPassive = 1;                    // 1 passive, 0 active data channel
char gLastReply[BUF_SIZE];           // most recent control reply line
int gAbandonedXfer = 0;              // 1 while the replies of a given-up transfer may still come
volatile sig_atomic_t gSigint = 0;   // set by SIGINT handler

/**
 * Read one line from the control connection, keeping at most cap - 1 bytes and
 * dropping the rest of a longer line. Reads byte by byte, so nothing after the
 * 234 reply to AUTH TLS can be taken from the unprotected stream.
 */
int readLine(int fd, char *buf, size_t cap) {
    size_t i = 0;
    char ch;
    ssize_t n;

    while (1) {
        n = netRead(fd, &ch, 1);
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
        if (i < cap - 1) {
            buf[i++] = ch;
        }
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

/** Read one reply into gLastReply and print it. Returns its code, or -1. */
int readReplyCode(void) {
    if (readReply(gSockfd, gLastReply, sizeof(gLastReply)) < 0) {
        return -1;
    }
    printReplyLine(gLastReply);
    return getReplyCode(gLastReply);
}

/**
 * Build "verb arg\r\n", or "verb\r\n" when arg is NULL. The argument is sent
 * byte for byte, so one that is empty, holds a line break or does not fit in a
 * command line is reported and refused. Returns 0 or -1.
 */
int formatFtpLine(char *out, size_t cap, const char *verb, const char *arg) {
    int n;

    if (arg != NULL && arg[0] == '\0') {
        writeError("Error: argument is empty\n");
        return -1;
    }
    if (arg != NULL && strpbrk(arg, "\r\n") != NULL) {
        writeError("Error: argument contains a line break\n");
        return -1;
    }
    n = snprintf(out, cap, "%s%s%s\r\n", verb, (arg != NULL) ? " " : "", (arg != NULL) ? arg : "");
    if (n < 0 || (size_t)n >= cap) {
        writeError("Error: argument is too long\n");
        return -1;
    }
    return 0;
}

/** Echo an FTP command and send it, leaving its reply to the caller. */
int startFtpLine(const char *line) {
    if (writeFull(STDOUT_FILENO, line, strcspn(line, "\r\n")) == 0) {
        writeStr("\n");
    }
    return netWriteFull(gSockfd, line, strlen(line));
}

/** Echo an FTP command, send it on the control connection, and print one reply. */
int sendFtpLine(const char *line) {
    if (startFtpLine(line) < 0) {
        return -1;
    }
    return readReplyCode();
}

/**
 * Log in with USER and PASS. A user or password given on the command line is
 * used once instead of prompting; if that login fails, the client gives up.
 * At the prompt a refused login starts over from the name, because the server
 * may not say which of the two was wrong.
 */
int ftpLogin(const char *user, const char *pass) {
    char line[FTP_LINE_CAP];
    char *input = NULL;              // typed name or password, owned by getline
    size_t inputCap = 0;
    const char *arg;
    int result = -1;
    int rc;
    int code;                        // 331 / 430 / 230 / 530

    while (1) {
        arg = user;
        if (user == NULL) {
            writeStr("Name : ");
            if ((rc = readInput(&input, &inputCap)) < 0) {
                break;
            }
            if (rc == 0) {
                continue;
            }
            arg = input;
        }
        if (formatFtpLine(line, sizeof(line), "USER", arg) < 0) {
            if (user != NULL) {
                break;
            }
            continue;
        }
        code = sendFtpLine(line);
        if (code < 0 || code == 530 || (user != NULL && code != 331)) {
            break;
        }
        if (code != 331) {
            continue;
        }

        arg = pass;
        if (pass == NULL) {
            writeStr("Password: ");
            if ((rc = readInput(&input, &inputCap)) < 0) {
                break;
            }
            arg = (rc == 0) ? NULL : input;
        }
        // An empty password is sent as PASS without an argument.
        if (formatFtpLine(line, sizeof(line), "PASS",
                          (arg != NULL && arg[0] != '\0') ? arg : NULL) < 0) {
            if (user != NULL) {
                break;
            }
            continue;
        }
        writeStr("PASS ********\n");
        if (netWriteFull(gSockfd, line, strlen(line)) < 0) {
            break;
        }
        code = readReplyCode();
        if (code == 230) {
            result = 0;
            break;
        }
        if (code < 0 || code == 530 || user != NULL) {
            break;
        }
    }
    free(input);
    return result;
}
