// per-client command loop and command dispatch

#include "session.h"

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
