// working directory and file operations

#include "session.h"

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

    strncpy(gSession.rnfrBuf, name, PATH_LEN - 1);
    gSession.rnfrBuf[PATH_LEN - 1] = '\0';
    gSession.waitingRnto = 1;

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

    if (!gSession.waitingRnto) {
        snprintf(msg, sizeof(msg), ": can't be renamed.");
        return sendReply(connfd, 550, msg);
    } // end of if

    if (newName == NULL || strlen(newName) == 0) {
        snprintf(msg, sizeof(msg), "%s: can't be renamed.", gSession.rnfrBuf);
        gSession.waitingRnto = 0;
        return sendReply(connfd, 550, msg);
    } // end of if

    if (access(newName, F_OK) == 0) {
        snprintf(msg, sizeof(msg), "%s: can't be renamed.", gSession.rnfrBuf);
        gSession.waitingRnto = 0;
        return sendReply(connfd, 550, msg);
    } // end of if

    if (rename(gSession.rnfrBuf, newName) < 0) {
        snprintf(msg, sizeof(msg), "%s: can't be renamed.", gSession.rnfrBuf);
        gSession.waitingRnto = 0;
        return sendReply(connfd, 550, msg);
    } // end of if

    gSession.waitingRnto = 0;
    memset(gSession.rnfrBuf, 0, sizeof(gSession.rnfrBuf));

    return sendReply(connfd, 250, "RNTO command succeeds.");
} // end of execRnto
