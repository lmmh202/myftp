#ifndef MYFTP_CONTROL_H
#define MYFTP_CONTROL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <netdb.h>
#include <poll.h>
#include "addr.h"
#include "io.h"
#include "net.h"

#define BUF_SIZE 1024
#define FTP_LINE_CAP 4097            // longest command line the server takes, CRLF and NUL included
#define DATA_BUF_SIZE 65536
#define MAX_TOKENS 64
#define DATA_PORT_MIN 10001
#define DATA_PORT_MAX 60000
#define DATA_PORT_TRIES 200
#define CONNECT_TIMEOUT_MS 5000      // per server address, while there are more to try
#define LAST_CONNECT_TIMEOUT_MS 10000
#define DATA_CONNECT_TIMEOUT_MS 10000 // passive mode: connect to the server
#define ACCEPT_TIMEOUT_MS 10000      // active mode: wait for the server to connect
#define TLS_HANDSHAKE_TIMEOUT_MS 10000
#define UPLOAD_END_TIMEOUT_MS 10000  // TLS: wait for the server to take the end of an upload
#define KEEPALIVE_S 60               // NOOP interval while waiting for input
#define KEEPALIVE_MAX_S (30 * 60)    // stop keeping an unattended session alive

// tokenizeLine errors
#define TOKEN_UNCLOSED (-1)
#define TOKEN_TOO_MANY (-2)

// results of the data transfer functions
#define XFER_OK 0
#define XFER_FAILED 1                // failed for good, already reported
#define XFER_NO_DATA 2               // no working data connection, and no data moved
#define XFER_NET 3                   // the data connection broke
#define XFER_LOCAL 4                 // the local file or terminal failed

extern int gSockfd;
extern char gTransferType;
extern int gPassive;
extern char gLastReply[BUF_SIZE];
extern int gAbandonedXfer;
extern volatile sig_atomic_t gSigint;

// main.c
void onSigint(int signo);
void cleanupSendQuit(void);

// control.c
int readLine(int fd, char *buf, size_t cap);
int readReply(int fd, char *buf, size_t cap);
int getReplyCode(const char *line);
void printReplyLine(const char *line);
int readReplyCode(void);
int formatFtpLine(char *out, size_t cap, const char *verb, const char *arg);
int startFtpLine(const char *line);
int sendFtpLine(const char *line);
int ftpLogin(const char *user, const char *pass);

// datachan.c
unsigned short pickDataPort(int listenfd, struct sockaddr_storage *addr);
int listenDataPort(void);
int acceptDataConn(int listenfd, int *code);
int setupDataPassive(void);

// secure.c
int prepareTls(const char *caFile);
int secureControlConn(const char *host);
int secureDataConn(int fd);

// transfer.c
mode_t getCreateMode(void);
int runDataReceive(int dataConnfd, int outFd, size_t *totalBytes);
int runDataSend(int dataConnfd, int inFd, size_t *totalBytes);
int finishDataCmd(int status, size_t totalBytes, int isSend);
int runDataFtpCmd(const char *ftpLine, int outFd, int inFd, const char *saveName, off_t offset);

// commands.c
int handleLs(int argc, char **argv);
int handleDir(int argc, char **argv);
int handlePwd(int argc, char **argv);
int handleCd(int argc, char **argv);
int handleMultiArgCmd(int argc, char **argv, const char *cmd);
int handleMkdir(int argc, char **argv);
int handleDelete(int argc, char **argv);
int handleRmdir(int argc, char **argv);
int handleRename(int argc, char **argv);
int handleTypeCmd(const char *ftpLine, char typeCh);
int handleBin(int argc, char **argv);
int handleAscii(int argc, char **argv);
int handleType(int argc, char **argv);
int handlePassive(int argc, char **argv);
int handleQuit(int argc, char **argv);
int tokenizeLine(char *line, char *argvOut[], int maxargv);
int dispatchUserCmd(int uargc, char **uargv);

// commands_xfer.c
int handleGet(int argc, char **argv);
int handlePut(int argc, char **argv);
int handleReget(int argc, char **argv);
int handleReput(int argc, char **argv);

// util.c
void writeError(const char *msg);
void writeErrno(const char *msg);
void writeStr(const char *msg);
void stripNewline(char *s);
int readInput(char **line, size_t *cap);

#endif // MYFTP_CONTROL_H
