// per-client command loop and command dispatch

#include "session.h"

#include <limits.h>

struct session gSession = {
    .connfd = -1,
    .dataConnfd = -1,
    .pasvListenfd = -1,
    .transferType = 'I',
};

/**
 * Split a command line into an uppercase verb and its argument. The argument
 * is everything after one space (RFC 959), so names keep their own spaces.
 */
void splitCmd(char *line, char **cmd, char **arg) {
    char *p;

    while (*line == ' ') {
        line++;
    }
    *cmd = line;
    for (p = line; *p != '\0' && *p != ' '; p++) {
        if (*p >= 'a' && *p <= 'z') {
            *p = (char)(*p - 'a' + 'A');
        }
    }
    *arg = NULL;
    if (*p == ' ') {
        *p++ = '\0';
        *arg = (*p != '\0') ? p : NULL;
    }
}

/** Drop the spaces around an argument that is not a name. Returns NULL if nothing is left. */
char *trimArg(char *arg) {
    size_t len;

    if (arg == NULL) {
        return NULL;
    }
    arg += strspn(arg, " ");
    len = strlen(arg);
    while (len > 0 && arg[len - 1] == ' ') {
        arg[--len] = '\0';
    }
    return len > 0 ? arg : NULL;
}

/** Run the handler for one logged-in FTP command. */
static int dispatchCmd(int connfd, char *cmd, char *arg) {
    if (strcmp(cmd, "PASV") == 0) {
        execPasv(connfd, 0, NULL);
        return 0;
    }

    if (strcmp(cmd, "EPSV") == 0) {
        execPasv(connfd, 1, trimArg(arg));
        return 0;
    }

    if (strcmp(cmd, "AUTH") == 0) {
        execAuth(connfd, trimArg(arg));
        return 0;
    }

    if (strcmp(cmd, "PBSZ") == 0) {
        execPbsz(connfd, trimArg(arg));
        return 0;
    }

    if (strcmp(cmd, "PROT") == 0) {
        execProt(connfd, trimArg(arg));
        return 0;
    }

    if (strcmp(cmd, "REST") == 0) {
        execRest(connfd, trimArg(arg));
        return 0;
    }

    if (strcmp(cmd, "SIZE") == 0) {
        execSize(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "MDTM") == 0) {
        execMdtm(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "FEAT") == 0) {
        execFeat(connfd);
        return 0;
    }

    if (strcmp(cmd, "NOOP") == 0) {
        sendReply(connfd, 200, "NOOP ok.");
        return 0;
    }

    if (strcmp(cmd, "SYST") == 0) {
        sendReply(connfd, 215, "UNIX Type: L8");
        return 0;
    }

    if (strcmp(cmd, "APPE") == 0) {
        execStor(connfd, arg, 1);
        return 0;
    }

    if (strcmp(cmd, "PORT") == 0) {
        execPort(connfd, 0, arg);
        return 0;
    }

    if (strcmp(cmd, "EPRT") == 0) {
        execPort(connfd, 1, trimArg(arg));
        return 0;
    }

    if (strcmp(cmd, "NLST") == 0) {
        execDirListXfer(connfd, arg, 0);
        return 0;
    }

    if (strcmp(cmd, "LIST") == 0) {
        execDirListXfer(connfd, arg, 1);
        return 0;
    }

    if (strcmp(cmd, "PWD") == 0) {
        execPwd(connfd);
        return 0;
    }

    if (strcmp(cmd, "CWD") == 0) {
        execCwd(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "CDUP") == 0) {
        execCdup(connfd);
        return 0;
    }

    if (strcmp(cmd, "MKD") == 0) {
        execMkd(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "DELE") == 0) {
        execDele(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "RMD") == 0) {
        execRmd(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "RNFR") == 0) {
        execRnfr(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "RNTO") == 0) {
        execRnto(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "TYPE") == 0) {
        execType(connfd, trimArg(arg));
        return 0;
    }

    if (strcmp(cmd, "RETR") == 0) {
        execRetr(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "STOR") == 0) {
        execStor(connfd, arg, 0);
        return 0;
    }

    if (strcmp(cmd, "QUIT") == 0) {
        sendReply(connfd, 221, "Goodbye.");
        logSessionOut();
        return 1;
    }

    sendReply(connfd, 502, "Command not implemented.");
    return 0;
}

/** Dispatch a command received after login and clear single-use transfer state. */
int dispatchFtpCmd(int connfd, char *cmd, char *arg) {
    int isXfer = strcmp(cmd, "RETR") == 0 || strcmp(cmd, "STOR") == 0 ||
                 strcmp(cmd, "APPE") == 0 || strcmp(cmd, "NLST") == 0 ||
                 strcmp(cmd, "LIST") == 0;
    int keepsRest = strcmp(cmd, "REST") == 0 || strcmp(cmd, "PORT") == 0 ||
                    strcmp(cmd, "EPRT") == 0 ||
                    strcmp(cmd, "PASV") == 0 || strcmp(cmd, "EPSV") == 0;
    int rc = 0;

    if (isXfer && dataTlsMissing()) {
        sendReply(connfd, 521, "TLS is required for data connections, send PROT P first.");
    } else {
        rc = dispatchCmd(connfd, cmd, arg);
    }
    if (isXfer) {
        closeDataConn();             // data channels are single-use, even on 550
    }
    if (!keepsRest) {
        gSession.restOffset = 0;
    }
    return rc;
}

/** Milliseconds left to log in; negative once it is too late, and never after login. */
long long loginTimeLeft(void) {
    return gSession.loggedIn ? LLONG_MAX : gSession.loginDeadline - monotonicMs();
}

/** Limit how long one write to the client may block; 0 means no limit. */
static void setSendTimeout(int fd, int seconds) {
    struct timeval tv = { .tv_sec = seconds };

    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

/**
 * Read the next command bytes, waiting at most MYFTP_IDLE_TIMEOUT seconds and,
 * before login, not beyond the login deadline, however often the client sends.
 * On timeout, reply 421 and return 0 as if the client had disconnected.
 */
static int readCommand(int connfd, char *buf, size_t len) {
    long long timeoutMs = envPositive("MYFTP_IDLE_TIMEOUT", DEFAULT_IDLE_TIMEOUT_S) * 1000LL;
    const char *why = "Idle timeout, closing control connection.";
    long long left = loginTimeLeft();
    ssize_t n;

    if (left < timeoutMs) {
        timeoutMs = left;
        why = "Login timeout, closing control connection.";
    }
    n = netReadWithin(connfd, buf, len, timeoutMs);
    if (n < 0 && errno == ETIMEDOUT) {
        sendReply(connfd, 421, why);
        return 0;
    }
    return (int)n;
}

/** Answer a line that is not run. Like any other command, it clears the REST offset. */
static void rejectLine(int connfd, int code, const char *msg) {
    gSession.restOffset = 0;
    sendReply(connfd, code, msg);
}

/** Check, log and run one command line, given without its LF. Returns 1 to end the session. */
static int runLine(int connfd, char *line, size_t len, int *authDone) {
    char *cmd;
    char *arg;
    long long start;
    int checksPassword;
    int rc;

    if (len > 0 && line[len - 1] == '\r') {
        len--;
    }
    if (memchr(line, '\0', len) != NULL || memchr(line, '\r', len) != NULL) {
        rejectLine(connfd, 501, "NUL and CR are not allowed in a command.");
        return 0;
    }
    line[len] = '\0';
    splitCmd(line, &cmd, &arg);
    if (cmd[0] == '\0') {
        return 0;
    }
    logCmdLine(cmd, arg);
    if (*authDone) {
        return dispatchFtpCmd(connfd, cmd, arg) == 1;
    }
    // Checking a password may take seconds that are not the client's fault. Only that
    // is added to the deadline, and AUTH_MAX_FAILS limits how often it can happen.
    checksPassword = strcmp(cmd, "PASS") == 0 && gSession.clientUser[0] != '\0';
    start = monotonicMs();
    rc = handleAuthCmd(connfd, cmd, arg);
    if (checksPassword) {
        gSession.loginDeadline += monotonicMs() - start;
    }
    *authDone = rc == 1;
    if (*authDone) {
        // TLS keeps a limit, or a client could stall the session in the middle of a record.
        setSendTimeout(connfd, netIsTls(connfd) ? envPositive("MYFTP_IDLE_TIMEOUT", DEFAULT_IDLE_TIMEOUT_S) : 0);
    }
    return rc < 0;
}

/** Run one client session from the access check through the command loop. */
void processClientSession(int connfd, const struct sockaddr_storage *peer) {
    char buf[MAX_CMD_LINE];          // received bytes; starts at a line boundary
    size_t bufLen = 0;
    size_t start;
    int discarding = 0;              // 1 while skipping the rest of an overlong line
    int nRead;
    char *lf;
    char welcome[512];
    char msg[BUF_SIZE];
    char ip[INET6_ADDRSTRLEN];
    int authDone;                    // 1 after 230 logged in
    int quitSession;                 // 1 to exit read loop after QUIT
    int loginTimeout;

    gSession.connfd = connfd;
    gSession.dataConnfd = -1;
    gSession.pasvListenfd = -1;
    gSession.epsvOnly = 0;
    gSession.restOffset = 0;
    gSession.transferType = 'I';
    gSession.pbszDone = 0;
    gSession.dataTls = 0;
    gSession.loggedIn = 0;
    loginTimeout = envPositive("MYFTP_LOGIN_TIMEOUT", DEFAULT_LOGIN_TIMEOUT_S);
    gSession.loginDeadline = monotonicMs() + loginTimeout * 1000LL;
    setSendTimeout(connfd, loginTimeout);  // a client that never reads must not outstay it
    gSession.authFailCount = 0;
    gSession.waitingRnto = 0;
    memset(gSession.clientUser, 0, sizeof(gSession.clientUser));
    memset(gSession.rnfrBuf, 0, sizeof(gSession.rnfrBuf));
    gSession.peer = *peer;
    addrToStr(peer, ip, sizeof(ip));
    snprintf(gSession.clientIp, sizeof(gSession.clientIp),
             peer->ss_family == AF_INET6 ? "[%s]" : "%s", ip);
    gSession.clientPort = addrPort(peer);

    if (checkClientAccess(peer) == 0) {
        sendReply(connfd, 431, "This client can't access. Close the session.");
        logClient("", "LOG_FAIL");
        netClose(connfd, 1);
        gSession.connfd = -1;
        return;
    }

    if (readMotdWelcome(welcome, sizeof(welcome)) < 0) {
        strncpy(welcome, "FTP server", sizeof(welcome) - 1);
        welcome[sizeof(welcome) - 1] = '\0';
    }

    snprintf(msg, sizeof(msg), "%s ready.", welcome);
    sendReply(connfd, 220, msg);

    authDone = 0;
    quitSession = 0;

    while (!quitSession &&
           (nRead = readCommand(connfd, buf + bufLen, sizeof(buf) - bufLen)) > 0) {
        bufLen += (size_t)nRead;
        start = 0;
        while (!quitSession && loginTimeLeft() > 0 &&
               (lf = memchr(buf + start, '\n', bufLen - start)) != NULL) {
            if (discarding) {
                rejectLine(connfd, 500, "Command line too long.");
                discarding = 0;
            } else {
                gSession.unreadBytes = bufLen - (size_t)(lf - buf) - 1;
                quitSession = runLine(connfd, buf + start, (size_t)(lf - buf) - start, &authDone);
            }
            start = (size_t)(lf - buf) + 1;
        }
        bufLen -= start;
        memmove(buf, buf + start, bufLen);
        // A full buffer without LF is an overlong line: never run a part of it.
        if (discarding || bufLen == sizeof(buf)) {
            discarding = 1;
            bufLen = 0;
        }
    }

    if (gSession.loggedIn && !quitSession) {
        logSessionOut();
    }

    closeDataConn();
    netClose(connfd, 1);
    gSession.connfd = -1;
}
