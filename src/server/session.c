// per-client command loop and command dispatch

#include "session.h"

char gLogPath[PATH_LEN + 300];       // absolute path to logfile beside srv binary
int gListenfd = -1;                  // parent listen socket; -1 if closed

struct session gSession = {
    .connfd = -1,
    .dataConnfd = -1,
    .pasvListenfd = -1,
    .transferType = 'I',
};

/** Split a command line into a command and up to two arguments. */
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
        }
        p++;
    }

    *cmd = strtok(line, " ");
    if (*cmd == NULL) {
        return;
    }

    *arg1 = strtok(NULL, " ");
    if (*arg1 == NULL) {
        return;
    }

    *arg2 = strtok(NULL, " ");
}

/** Run the handler for one logged-in FTP command. */
static int dispatchCmd(int connfd, char *cmd, char *arg1, char *arg2,
                       const char *fullLine) {
    if (strcmp(cmd, "PASV") == 0) {
        execPasv(connfd, 0, NULL);
        return 0;
    }

    if (strcmp(cmd, "EPSV") == 0) {
        execPasv(connfd, 1, arg1);
        return 0;
    }

    if (strcmp(cmd, "REST") == 0) {
        execRest(connfd, arg1);
        return 0;
    }

    if (strcmp(cmd, "SIZE") == 0) {
        execSize(connfd, arg1);
        return 0;
    }

    if (strcmp(cmd, "MDTM") == 0) {
        execMdtm(connfd, arg1);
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
        execStor(connfd, arg1, 1);
        return 0;
    }

    if (strcmp(cmd, "PORT") == 0) {
        int rc = execPort(fullLine);

        if (rc == 0) {
            sendReply(connfd, 200, "PORT command performed successfully.");
        } else if (rc == PORT_SYNTAX) {
            sendReply(connfd, 501, "Syntax error in PORT arguments.");
        } else if (rc == PORT_REFUSED) {
            sendReply(connfd, 500, "Illegal PORT command.");
        } else {
            sendReply(connfd, 550, "Failed to access");
        }
        return 0;
    }

    if (strcmp(cmd, "NLST") == 0) {
        if (arg1 != NULL && arg1[0] == '-') {
            execDirListXfer(connfd, arg1, arg2, 0);
        } else {
            execDirListXfer(connfd, NULL, arg1, 0);
        }
        return 0;
    }

    if (strcmp(cmd, "LIST") == 0) {
        execDirListXfer(connfd, NULL, arg1, 1);
        return 0;
    }

    if (strcmp(cmd, "PWD") == 0) {
        execPwd(connfd);
        return 0;
    }

    if (strcmp(cmd, "CWD") == 0) {
        execCwd(connfd, arg1);
        return 0;
    }

    if (strcmp(cmd, "CDUP") == 0) {
        execCdup(connfd);
        return 0;
    }

    if (strcmp(cmd, "MKD") == 0) {
        execMkd(connfd, arg1);
        return 0;
    }

    if (strcmp(cmd, "DELE") == 0) {
        execDele(connfd, arg1);
        return 0;
    }

    if (strcmp(cmd, "RMD") == 0) {
        execRmd(connfd, arg1);
        return 0;
    }

    if (strcmp(cmd, "RNFR") == 0) {
        execRnfr(connfd, arg1);
        return 0;
    }

    if (strcmp(cmd, "RNTO") == 0) {
        execRnto(connfd, arg1);
        return 0;
    }

    if (strcmp(cmd, "TYPE") == 0) {
        execType(connfd, arg1);
        return 0;
    }

    if (strcmp(cmd, "RETR") == 0) {
        execRetr(connfd, arg1);
        return 0;
    }

    if (strcmp(cmd, "STOR") == 0) {
        execStor(connfd, arg1, 0);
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
    }
    if (!keepsRest) {
        gSession.restOffset = 0;
    }
    return rc;
}

/**
 * Read the next command bytes, waiting at most MYFTP_IDLE_TIMEOUT seconds.
 * On timeout, reply 421 and return 0 as if the client had disconnected.
 */
static int readCommand(int connfd, char *buf, size_t len) {
    struct pollfd pfd;
    int timeoutMs = envPositive("MYFTP_IDLE_TIMEOUT", DEFAULT_IDLE_TIMEOUT_S) * 1000;
    int n;

    pfd.fd = connfd;
    pfd.events = POLLIN;
    while ((n = poll(&pfd, 1, timeoutMs)) < 0 && errno == EINTR) {
    }
    if (n == 0) {
        sendReply(connfd, 421, "Idle timeout, closing control connection.");
        return 0;
    }
    return (int)read(connfd, buf, len);
}

/** Run one client session from the access check through the command loop. */
void processClientSession(int connfd, const struct sockaddr_in *cliaddr) {
    char readBuf[BUF_SIZE * 4];      // sliding buffer; may hold partial FTP line
    char lineBuf[BUF_SIZE];
    char *cmd;
    char *arg1;
    char *arg2;
    int nRead;
    int bufLen;                      // valid bytes in readBuf
    int i;
    int lineStart;                   // readBuf index where current line starts
    char welcome[512];
    char msg[BUF_SIZE];
    int authDone;                    // 1 after 230 logged in
    int quitSession;                 // 1 to exit read loop after QUIT

    gSession.connfd = connfd;
    gSession.dataConnfd = -1;
    gSession.pasvListenfd = -1;
    gSession.restOffset = 0;
    gSession.transferType = 'I';
    gSession.loggedIn = 0;
    gSession.authFailCount = 0;
    gSession.waitingRnto = 0;
    memset(gSession.clientUser, 0, sizeof(gSession.clientUser));
    memset(gSession.rnfrBuf, 0, sizeof(gSession.rnfrBuf));
    strncpy(gSession.clientIp, inet_ntoa(cliaddr->sin_addr), sizeof(gSession.clientIp) - 1);
    gSession.clientIp[sizeof(gSession.clientIp) - 1] = '\0';
    gSession.clientPort = ntohs(cliaddr->sin_port);

    if (checkClientAccess(gSession.clientIp) == 0) {
        sendReply(connfd, 431, "This client can't access. Close the session.");
        logClient("", "LOG_FAIL");
        close(connfd);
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
    bufLen = 0;
    lineStart = 0;
    quitSession = 0;

    while (!quitSession &&
           (nRead = readCommand(connfd, readBuf + bufLen,
                                sizeof(readBuf) - bufLen - 1)) > 0) {
        bufLen += nRead;
        readBuf[bufLen] = '\0';

        i = lineStart;
        while (i < bufLen) {
            if (readBuf[i] == '\n') {
                int lineLen = i - lineStart;

                if (lineLen >= (int)(sizeof(lineBuf) - 1)) {
                    lineLen = (int)sizeof(lineBuf) - 2;
                }

                memset(lineBuf, 0, sizeof(lineBuf));
                memcpy(lineBuf, readBuf + lineStart, (size_t)lineLen);
                lineBuf[lineLen] = '\0';

                char *crp = lineBuf;
                while (*crp != '\0') {
                    if (*crp == '\r') {
                        *crp = '\0';
                        break;
                    }
                        crp++;
                }
                
                logCmdLine(lineBuf);

                char cmdLine[BUF_SIZE];
                strncpy(cmdLine, lineBuf, sizeof(cmdLine) - 1);
                cmdLine[sizeof(cmdLine) - 1] = '\0';
                parseLine(lineBuf, &cmd, &arg1, &arg2);

                if (cmd != NULL && strlen(cmd) > 0) {
                    if (!authDone) {
                        int ar = handleAuthCmd(connfd, cmd, arg1);
                        if (ar < 0) {
                            quitSession = 1;
                        } else if (ar == 1) {
                            authDone = 1;
                        }
                    } else {
                        if (dispatchFtpCmd(connfd, cmd, arg1, arg2, cmdLine) == 1) {
                            quitSession = 1;
                        }
                    }
                }
                lineStart = i + 1;
            }
            i++;
        }

        if (lineStart > 0) {
            bufLen -= lineStart;
            if (bufLen > 0) {
                memmove(readBuf, readBuf + lineStart, (size_t)bufLen);
            }
            readBuf[bufLen] = '\0';
            lineStart = 0;
        }
    }

    if (gSession.loggedIn && !quitSession) {
        logSessionOut();
    }

    closeDataConn();
    leaveSandbox(1);
    close(connfd);
    gSession.connfd = -1;
}
