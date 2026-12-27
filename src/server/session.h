#ifndef MYFTP_SESSION_H
#define MYFTP_SESSION_H

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <errno.h>
#include <pwd.h>
#include <grp.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <signal.h>
#include <sys/wait.h>
#include <poll.h>
#include <sys/time.h>
#include "addr.h"
#include "io.h"
#include "net.h"
#include "sha256.h"
#include "tls.h"

#define BUF_SIZE 4096
#define LIST_SORT_MAX 16384          // names held in memory and sorted at once
#define LIST_OUT_SIZE 16384
#define LIST_LINE_SIZE (BUF_SIZE + 1024) // longest name argument plus the other fields
#define LIST_RECENT_S 15778476       // six months; older entries list the year
#define PATH_LEN 512
#define MAX_CMD_LINE 4096            // longest accepted command line, with CRLF
#define MAX_REPLY_TEXT 900           // clients read reply lines into small buffers
#define USER_NAME_LEN 64
#define LOG_NAME "logfile"
#define PASV_ACCEPT_TIMEOUT_MS 10000
#define PORT_CONNECT_TIMEOUT_MS 10000
#define TLS_HANDSHAKE_TIMEOUT_MS 10000
#define PATH_FOLLOW 0
#define PATH_ENTRY 1
#define SANDBOX_DEFAULT_QUOTA (10 * 1024 * 1024)
#define SANDBOX_MAX_ENTRIES 100
#define SANDBOX_TOKEN_BYTES 16
#define SANDBOX_DEFAULT_GRACE_S 600
#define SANDBOX_DEFAULT_MAX_ENDED 20
#define SWEEP_INTERVAL_MS 30000
#define STORE_QUOTA (-2)
#define DEFAULT_MAX_CLIENTS 20
#define DEFAULT_MAX_PER_IP 6
#define DEFAULT_BUSY_PER_IP 3
#define MAX_CLIENTS_CAP 256
#define DEFAULT_IDLE_TIMEOUT_S 300
#define DEFAULT_LOGIN_TIMEOUT_S 60
#define DEFAULT_DATA_TIMEOUT_S 60
#define AUTH_FAIL_DELAY_S 1
#define AUTH_MAX_FAILS 3
#define PW_SALT_LEN 16
#define PW_ITERATIONS 600000
#define PW_MAX_ITERATIONS 5000000
#define PW_MAX_LEN 1024

// State of the one client session handled by this forked process.
struct session {
    int connfd;                      // client control socket; -1 if none
    int dataConnfd;                  // active data socket after PORT
    int pasvListenfd;                // passive listener awaiting the client
    int epsvOnly;                    // 1 after EPSV ALL (RFC 2428)
    off_t restOffset;                // pending REST offset for next transfer
    char transferType;               // 'I' binary, 'A' ascii
    int pbszDone;                    // 1 after PBSZ, which PROT needs first
    int dataTls;                     // 1 after PROT P: data connections use TLS
    size_t unreadBytes;              // received after the command line being run
    int loggedIn;
    long long loginDeadline;         // monotonicMs() at which a login is too late
    int authFailCount;
    char clientUser[USER_NAME_LEN];
    struct sockaddr_storage peer;    // client address of the control connection
    char clientIp[INET6_ADDRSTRLEN + 2]; // its text for the log only, IPv6 in brackets
    unsigned short clientPort;       // client TCP port for logging
    time_t sessionStart;             // session start time for LOG_OUT duration
    char rnfrBuf[PATH_LEN];          // path saved between RNFR and RNTO
    int waitingRnto;                 // 1 if RNFR received, RNTO expected next
    char root[PATH_LEN];             // resolved root the client cannot leave; "" for "/"
    int rootFd;                      // descriptor of root; valid after login
    char sandbox[PATH_LEN];          // this session's sandbox directory; "" if none
};

extern struct session gSession;

// Password hash field of a passwd entry.
struct pwHash {
    uint32_t iterations;
    unsigned char salt[PW_SALT_LEN];
    unsigned char hash[SHA256_LEN];
};

// main.c
int envPositive(const char *name, int def);

// confine.c
int initConfinement(void);
pid_t forkSession(void);
int confineSession(void);

// session.c
long long loginTimeLeft(void);
void splitCmd(char *line, char **cmd, char **arg);
char *trimArg(char *arg);
int dispatchFtpCmd(int connfd, char *cmd, char *arg);
void processClientSession(int connfd, const struct sockaddr_storage *peer);

// auth.c
int ipOctetMatch(const char *patternOct, const char *clientOct);
int ipPatternMatch(const char *pattern, const char *clientIp);
int checkClientAccess(const struct sockaddr_storage *client);
int checkPasswdFile(void);
int userMatch(const char *user, const char *passwd);
int readMotdWelcome(char *out, size_t outSz);
int handleAuthCmd(int connfd, char *cmd, char *arg1);

// secure.c
int initTls(void);
void reloadTls(void);
int tlsReady(void);
int tlsMissing(int connfd);
int dataTlsMissing(void);
int execAuth(int connfd, const char *arg);
int execPbsz(int connfd, const char *arg);
int execProt(int connfd, const char *arg);
int secureDataConn(void);

// pwhash.c
int randomBytes(unsigned char *out, size_t len);
void toHex(const unsigned char *raw, size_t len, char *out);
int parsePwHash(const char *field, struct pwHash *out);
int pwHashMatch(const struct pwHash *pw, uint32_t cost, const char *password);
int hashPasswordMain(void);

// reply.c
void writeStrFd(int fd, const char *s);
int sendReply(int connfd, int code, const char *msg);
int sendReplyLogged(int connfd, int code, const char *msg, size_t xferBytes);
void intToStr(long long val, char *buf);
int send550NotFound(int connfd, const char *arg);
int send550NoSuchPath(int connfd, const char *arg);

// log.c
void openLog(void);
void logEvent(const char *comment);
void logClient(const char *user, const char *comment);
void logSessionOut(void);
void logCmdLine(const char *cmd, const char *arg);
void maskControl(char *s);

// datachan.c
void closeDataConn(void);
int finishDataConn(void);
int dataChannelReady(void);
int attachDataConn(void);
void setDataTimeout(int fd);
int execPasv(int connfd, int extended, const char *arg);
char *convertStrToAddr(char *str, unsigned int *port);
int execPort(int connfd, int extended, const char *arg);

// transfer.c
int execRest(int connfd, const char *arg);
int execRetr(int connfd, char *fileName);
int execStor(int connfd, char *fileName, int append);

// listing.c
int cmpStr(const void *a, const void *b);
void getPermStr(const struct stat *st, char *permBuf);
void fillOwnerGroupNames(const struct stat *st, char *userBuf, size_t userBufSz, char *grpBuf, size_t grpBufSz);
void formatLongListLine(const struct stat *st, const char *name, char *buf, size_t bufSz);
int execDirListXfer(int connfd, char *arg, int isList);

// fsops.c
int execPwd(int connfd);
int execCwd(int connfd, char *path);
int execCdup(int connfd);
int execMkd(int connfd, char *dirName);
int execDele(int connfd, char *fileName);
int execRmd(int connfd, char *dirName);
int execRnfr(int connfd, char *name);
int execRnto(int connfd, char *newName);

// path.c
int initSessionRoot(void);
int virtualCwd(char *out, size_t outSz);
int resolvePath(const char *arg, int mode, char *out, size_t outSz);
int openParent(const char *path, const char **name);
int openResolved(const char *path, int flags, mode_t mode);
int openDirResolved(const char *path);
int statResolved(const char *path, struct stat *st);
int statEntry(int dirFd, const char *dirPath, const char *name, struct stat *st);
int chdirResolved(const char *path);
int mkdirResolved(const char *path, mode_t mode);
int unlinkResolved(const char *path, int flags);
int renameResolved(const char *from, const char *to);

// sandbox.c
int initSandboxes(void);
int clearSandboxes(void);
int newSandboxPath(char *out, size_t outSz);
int createSandbox(const char *path, volatile char *keep);
int enterSandbox(void);
void endSandbox(const char *path, int keep);
void sweepSandboxes(void);
off_t sandboxBytesLeft(int *entries);
int sandboxCanCreate(void);
const char *sandboxToken(void);

// meta.c
int execSize(int connfd, const char *name);
int execMdtm(int connfd, const char *name);
int execFeat(int connfd);
int execType(int connfd, char *typeArg);

#endif // MYFTP_SESSION_H
