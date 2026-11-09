// myftp client: interactive FTP client.
// Passive by default; supports resumable reget/reput over REST and SIZE.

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

#define BUF_SIZE 1024
#define DATA_BUF_SIZE 65536
#define MAX_TOKENS 64
#define DATA_PORT_MIN 10001
#define DATA_PORT_MAX 60000
#define DATA_PORT_TRIES 200

int gSockfd = -1;                    // control connection to server
char gTransferType = 'I';            // 'I' binary, 'A' ascii
int gPassive = 1;                    // 1 PASV, 0 PORT data channel
char gLastReply[BUF_SIZE];           // most recent control reply line
volatile sig_atomic_t gSigint = 0;   // set by SIGINT handler

///////////////////////////////////////////////////////////////////////////////
// writeError                                                                //
// ========================================================================= //
// Input: const char *msg -> error message                                   //
// Output: None                                                              //
// Purpose: Write message to stderr with write()                             //
///////////////////////////////////////////////////////////////////////////////
void writeError(const char *msg) {
    if (write(STDERR_FILENO, msg, strlen(msg)) < 0) {
        return;                      // terminal output is best-effort
    } // end of if
} // end of writeError

///////////////////////////////////////////////////////////////////////////////
// writeStr                                                                  //
// ========================================================================= //
// Input: const char *msg -> null-terminated string                          //
// Output: None                                                              //
// Purpose: Write full string to stdout                                      //
///////////////////////////////////////////////////////////////////////////////
void writeStr(const char *msg) {
    if (write(STDOUT_FILENO, msg, strlen(msg)) < 0) {
        return;                      // terminal output is best-effort
    } // end of if
} // end of writeStr

///////////////////////////////////////////////////////////////////////////////
// writeFull                                                                 //
// ========================================================================= //
// Input: int fd -> socket fd,                                               //
//        const void *buf -> data buffer,                                    //
//        size_t len -> byte count                                           //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: Write exactly len bytes to fd                                    //
///////////////////////////////////////////////////////////////////////////////
int writeFull(int fd, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    size_t left = len;

    while (left > 0) {
        ssize_t w = write(fd, p, left);
        if (w <= 0) {
            return -1;
        } // end of if
        p += (size_t)w;
        left -= (size_t)w;
    } // end of while
    return 0;
} // end of writeFull

///////////////////////////////////////////////////////////////////////////////
// readLine                                                                  //
// ========================================================================= //
// Input: int fd -> socket to read from,                                     //
//        char *buf -> line buffer,                                          //
//        size_t cap -> buffer capacity including NUL                      //
// Output: int - line length excluding NUL, -1 on error                    //
// Purpose: Read one line ending with newline from fd                        //
///////////////////////////////////////////////////////////////////////////////
int readLine(int fd, char *buf, size_t cap) {
    size_t i = 0;
    char ch;
    ssize_t n;

    while (i < cap - 1) {
        n = read(fd, &ch, 1);
        if (n < 0) {
            return -1;
        } // end of if
        if (n == 0) {
            if (i == 0) {
                return -1;
            } // end of if
            break;
        } // end of if
        if (ch == '\r') {
            continue;
        } // end of if
        if (ch == '\n') {
            buf[i] = '\0';
            return (int)i;
        } // end of if
        buf[i++] = ch;
    } // end of while
    buf[i] = '\0';
    return (int)i;
} // end of readLine

///////////////////////////////////////////////////////////////////////////////
// getReplyCode                                                              //
// ========================================================================= //
// Input: const char *line -> FTP reply line                                 //
// Output: int - numeric reply code or -1                                    //
// Purpose: Parse three-digit code at start of reply line                    //
///////////////////////////////////////////////////////////////////////////////
int getReplyCode(const char *line) {
    if (line == NULL || strlen(line) < 3) {
        return -1;
    } // end of if
    return atoi(line);
} // end of getReplyCode

///////////////////////////////////////////////////////////////////////////////
// printReplyLine                                                            //
// ========================================================================= //
// Input: const char *line -> FTP reply without trailing newline             //
// Output: None                                                              //
// Purpose: Print one server reply line to stdout                            //
///////////////////////////////////////////////////////////////////////////////
void printReplyLine(const char *line) {
    writeStr(line);
    writeStr("\n");
} // end of printReplyLine

///////////////////////////////////////////////////////////////////////////////
// convertAddrToStr                                                          //
// ========================================================================= //
// Input: unsigned long ipAddr -> IPv4 s_addr network byte order,            //
//        unsigned int port -> host-order TCP port                           //
// Output: char * - comma form for PORT in static buffer                     //
// Purpose: Format IP and port as PORT command host/port fields              //
///////////////////////////////////////////////////////////////////////////////
char *convertAddrToStr(unsigned long ipAddr, unsigned int port) {
    static char addrBuf[64];
    unsigned char *octets = (unsigned char *)&ipAddr;
    unsigned int portHi;
    unsigned int portLo;

    portHi = port / 256U;
    portLo = port % 256U;
    snprintf(addrBuf, sizeof(addrBuf), "%u,%u,%u,%u,%u,%u", octets[0], octets[1],
             octets[2], octets[3], portHi, portLo);
    return addrBuf;
} // end of convertAddrToStr

///////////////////////////////////////////////////////////////////////////////
// pickDataPort                                                              //
// ========================================================================= //
// Input: int listenfd -> data listen socket                                 //
// Output: unsigned short - bound local port in [DATA_PORT_MIN, DATA_PORT_MAX] //
// Purpose: Choose random port and bind listen socket until success          //
///////////////////////////////////////////////////////////////////////////////
unsigned short pickDataPort(int listenfd) {
    struct sockaddr_in dataAddr;
    unsigned short port;
    int attempt;

    srand((unsigned int)time(NULL) ^ (unsigned int)getpid());

    for (attempt = 0; attempt < DATA_PORT_TRIES; attempt++) {
        port = (unsigned short)(DATA_PORT_MIN +
                                (rand() % (DATA_PORT_MAX - DATA_PORT_MIN + 1)));

        memset(&dataAddr, 0, sizeof(dataAddr));
        dataAddr.sin_family = PF_INET;
        dataAddr.sin_addr.s_addr = htonl(INADDR_ANY);
        dataAddr.sin_port = htons(port);

        if (bind(listenfd, (struct sockaddr *)&dataAddr, sizeof(dataAddr)) == 0) {
            return port;
        } // end of if
        if (errno != EADDRINUSE) {
            return 0;
        } // end of if
    } // end of for
    return 0;
} // end of pickDataPort

///////////////////////////////////////////////////////////////////////////////
// setupDataPort                                                             //
// ========================================================================= //
// Output: int - accepted data socket fd, -1 on failure                      //
// Purpose: PORT active mode: bind, listen, send PORT, read 200, accept      //
///////////////////////////////////////////////////////////////////////////////
int setupDataPort(void) {
    int dataListenfd;                // local listen socket (PORT active mode)
    int dataConnfd;                  // accepted connection from server
    struct sockaddr_in localAddr;
    socklen_t localLen;
    unsigned long ipAddr;            // local IP sent in PORT command
    unsigned short dataPort;         // local port in [DATA_PORT_MIN, DATA_PORT_MAX]
    char *hostPort;                  // "h1,h2,h3,h4,p1,p2" for PORT line
    char portLine[BUF_SIZE];
    char lineBuf[BUF_SIZE];
    int code;                        // FTP reply code from control socket

    dataListenfd = socket(PF_INET, SOCK_STREAM, 0);
    if (dataListenfd < 0) {
        return -1;
    } // end of if

    dataPort = pickDataPort(dataListenfd);
    if (dataPort == 0) {
        close(dataListenfd);
        return -1;
    } // end of if

    if (listen(dataListenfd, 1) < 0) {
        close(dataListenfd);
        return -1;
    } // end of if

    localLen = sizeof(localAddr);
    if (getsockname(gSockfd, (struct sockaddr *)&localAddr, &localLen) < 0) {
        close(dataListenfd);
        return -1;
    } // end of if
    ipAddr = (unsigned long)localAddr.sin_addr.s_addr;

    hostPort = convertAddrToStr(ipAddr, (unsigned int)dataPort);
    snprintf(portLine, sizeof(portLine), "PORT %s\n", hostPort);

    snprintf(lineBuf, sizeof(lineBuf), "PORT %s\n", hostPort);
    writeStr(lineBuf);
    if (writeFull(gSockfd, portLine, strlen(portLine)) < 0) {
        close(dataListenfd);
        return -1;
    } // end of if

    if (readLine(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        close(dataListenfd);
        return -1;
    } // end of if
    printReplyLine(lineBuf);
    code = getReplyCode(lineBuf);
    if (code != 200) {
        close(dataListenfd);
        return -1;
    } // end of if

    dataConnfd = accept(dataListenfd, NULL, NULL);
    close(dataListenfd);
    if (dataConnfd < 0) {
        return -1;
    } // end of if

    return dataConnfd;
} // end of setupDataPort

///////////////////////////////////////////////////////////////////////////////
// sendFtpLine                                                               //
// ========================================================================= //
// Input: const char *line -> FTP line including newline                     //
// Output: int - reply code, -1 on I/O error                                 //
// Purpose: Echo FTP line, send on control, read and print one reply        //
///////////////////////////////////////////////////////////////////////////////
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
    } // end of while

    snprintf(echoBuf, sizeof(echoBuf), "%s\n", stripped);
    writeStr(echoBuf);

    if (writeFull(gSockfd, line, len) < 0) {
        return -1;
    } // end of if

    if (readLine(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        return -1;
    } // end of if
    printReplyLine(lineBuf);
    snprintf(gLastReply, sizeof(gLastReply), "%s", lineBuf);
    return getReplyCode(lineBuf);
} // end of sendFtpLine

// PASV: connect to the advertised port at the control connection's peer,
// ignoring the advertised IP so that NAT and Docker setups keep working.
int setupDataPassive(void) {
    struct sockaddr_in addr;
    socklen_t len;
    unsigned int f[6];
    const char *paren;
    int fd;

    if (sendFtpLine("PASV\n") != 227) {
        return -1;
    } // end of if
    paren = strchr(gLastReply, '(');
    if (paren == NULL ||
        sscanf(paren, "(%u,%u,%u,%u,%u,%u)", &f[0], &f[1], &f[2], &f[3], &f[4],
               &f[5]) != 6 || f[4] > 255 || f[5] > 255) {
        return -1;
    } // end of if

    len = sizeof(addr);
    if (getpeername(gSockfd, (struct sockaddr *)&addr, &len) < 0) {
        return -1;
    } // end of if
    addr.sin_port = htons((unsigned short)(f[4] * 256 + f[5]));

    fd = socket(PF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    } // end of if
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    } // end of if
    return fd;
} // end of setupDataPassive

///////////////////////////////////////////////////////////////////////////////
// onSigint                                                                 //
// ========================================================================= //
// Input: int signo -> signal number                                         //
// Output: None                                                              //
// Purpose: Mark SIGINT for main loop cleanup                                //
///////////////////////////////////////////////////////////////////////////////
void onSigint(int signo) {
    (void)signo;
    gSigint = 1;
} // end of onSigint

///////////////////////////////////////////////////////////////////////////////
// cleanupSendQuit                                                         //
// ========================================================================= //
// Output: None                                                              //
// Purpose: Best-effort QUIT on control socket before exit                   //
///////////////////////////////////////////////////////////////////////////////
void cleanupSendQuit(void) {
    char lineBuf[BUF_SIZE];

    if (gSockfd >= 0) {
        writeStr("QUIT\n");
        writeFull(gSockfd, "QUIT\n", 5);
        if (readLine(gSockfd, lineBuf, sizeof(lineBuf)) >= 0) {
            printReplyLine(lineBuf);
        } // end of if
        shutdown(gSockfd, SHUT_RDWR);
        close(gSockfd);
        gSockfd = -1;
    } // end of if
} // end of cleanupSendQuit

///////////////////////////////////////////////////////////////////////////////
// stripNewline                                                              //
// ========================================================================= //
// Input: char *s -> mutable input line                                      //
// Output: None                                                              //
// Purpose: Remove trailing newline from fgets buffer                          //
///////////////////////////////////////////////////////////////////////////////
void stripNewline(char *s) {
    size_t len = strlen(s);

    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r')) {
        s[len - 1] = '\0';
        len--;
    } // end of while
} // end of stripNewline

///////////////////////////////////////////////////////////////////////////////
// getCreateMode                                                             //
// ========================================================================= //
// Output: mode_t - permission bits for open() on get                        //
// Purpose: Return create mode per ascii/binary transfer type                //
///////////////////////////////////////////////////////////////////////////////
mode_t getCreateMode(void) {
    if (gTransferType == 'A') {
        // if ascii mode, set file mode to 644
        return (mode_t)(S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    } // end of if
    // if binary mode, set file mode to 744, set execute permission for user
    return (mode_t)(S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IROTH);
} // end of getCreateMode

///////////////////////////////////////////////////////////////////////////////
// runDataReceive                                                            //
// ========================================================================= //
// Input: int dataConnfd -> data socket,                                     //
//        int outFd -> output fd (STDOUT or local file), -1 uses stdout only //
// Output: size_t - total bytes received                                     //
// Purpose: Read payload from data connection until EOF                      //
///////////////////////////////////////////////////////////////////////////////
size_t runDataReceive(int dataConnfd, int outFd) {
    char dataBuf[DATA_BUF_SIZE];
    ssize_t nRead;
    size_t totalBytes;

    totalBytes = 0;
    while ((nRead = read(dataConnfd, dataBuf, sizeof(dataBuf))) > 0) {
        int targetFd = (outFd >= 0) ? outFd : STDOUT_FILENO;
        if (writeFull(targetFd, dataBuf, (size_t)nRead) < 0) {
            break;
        } // end of if
        totalBytes += (size_t)nRead;
    } // end of while
    return totalBytes;
} // end of runDataReceive

///////////////////////////////////////////////////////////////////////////////
// runDataSend                                                               //
// ========================================================================= //
// Input: int dataConnfd -> data socket,                                     //
//        int inFd -> local file to read from                                //
// Output: size_t - total bytes sent                                         //
// Purpose: Send local file contents on data connection                    //
///////////////////////////////////////////////////////////////////////////////
size_t runDataSend(int dataConnfd, int inFd) {
    char dataBuf[DATA_BUF_SIZE];
    ssize_t nRead;
    size_t totalBytes;

    totalBytes = 0;
    while ((nRead = read(inFd, dataBuf, sizeof(dataBuf))) > 0) {
        if (writeFull(dataConnfd, dataBuf, (size_t)nRead) < 0) {
            break;
        } // end of if
        totalBytes += (size_t)nRead;
    } // end of while
    return totalBytes;
} // end of runDataSend

///////////////////////////////////////////////////////////////////////////////
// finishDataCmd                                                             //
// ========================================================================= //
// Input: size_t totalBytes -> transferred byte count,                       //
//        int isSend -> 1 for put (sent), 0 for receive                      //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: Read 226/550 on control and print OK summary on success          //
///////////////////////////////////////////////////////////////////////////////
int finishDataCmd(size_t totalBytes, int isSend) {
    char lineBuf[BUF_SIZE];
    char okLine[BUF_SIZE];
    int code;

    if (readLine(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        return -1;
    } // end of if
    printReplyLine(lineBuf);
    code = getReplyCode(lineBuf);
    if (code == 226) {
        if (isSend) {
            snprintf(okLine, sizeof(okLine), "OK. %zu bytes is sent.\n",
                     totalBytes);
        } else {
            snprintf(okLine, sizeof(okLine), "OK. %zu bytes is received.\n",
                     totalBytes);
        } // end of if
        writeStr(okLine);
        return 0;
    } // end of if
    return -1;
} // end of finishDataCmd

///////////////////////////////////////////////////////////////////////////////
// runDataFtpCmd                                                             //
// ========================================================================= //
// Input: const char *ftpLine -> NLST/LIST/RETR/STOR line with newline,      //
//        int outFd -> receive to file fd or -1 for stdout,                //
//        int inFd -> send from file fd or -1 if not sending                 //
// Output: int - 0 success, 1 fail                                           //
// Purpose: PORT setup, command, 150, data transfer, 226/550 handling        //
///////////////////////////////////////////////////////////////////////////////
int runDataFtpCmd(const char *ftpLine, int outFd, int inFd,
                  const char *saveName, off_t offset) {
    int dataConnfd;                  // data channel after PORT setup
    char lineBuf[BUF_SIZE];
    char echoBuf[BUF_SIZE + 300];
    char stripped[BUF_SIZE];
    size_t len;
    size_t i;
    size_t totalBytes;               // bytes read or sent on data socket
    int code;                        // 150 / 226 / 550 from control
    int savedFd = -1;                // local file opened for saveName
    // outFd >= 0: write received data to file; inFd >= 0: send file on data

    dataConnfd = gPassive ? setupDataPassive() : setupDataPort();
    if (dataConnfd < 0) {
        writeError("Error: data port setup failed\n");
        return 1;
    } // end of if

    if (offset > 0) {
        char restLine[64];

        snprintf(restLine, sizeof(restLine), "REST %lld\n", (long long)offset);
        if (sendFtpLine(restLine) != 350) {
            close(dataConnfd);
            return 1;
        } // end of if
        if (inFd >= 0) {
            lseek(inFd, offset, SEEK_SET);
        } // end of if
    } // end of if

    len = strlen(ftpLine);
    strncpy(stripped, ftpLine, sizeof(stripped) - 1);
    stripped[sizeof(stripped) - 1] = '\0';
    i = strlen(stripped);
    while (i > 0 && (stripped[i - 1] == '\n' || stripped[i - 1] == '\r')) {
        stripped[i - 1] = '\0';
        i--;
    } // end of while
    snprintf(echoBuf, sizeof(echoBuf), "%s\n", stripped);
    writeStr(echoBuf);

    if (writeFull(gSockfd, ftpLine, len) < 0) {
        close(dataConnfd);
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if

    if (readLine(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        close(dataConnfd);
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if
    printReplyLine(lineBuf);
    code = getReplyCode(lineBuf);
    if (code != 150) {
        close(dataConnfd);
        return 1;
    } // end of if

    // Create the local file only after 150, so a failed RETR leaves no file.
    if (saveName != NULL) {
        savedFd = open(saveName, O_WRONLY | O_CREAT | (offset > 0 ? 0 : O_TRUNC),
                       getCreateMode());
        if (savedFd < 0) {
            close(dataConnfd);
            writeError("Error: cannot create local file\n");
            return 1;
        } // end of if
        lseek(savedFd, offset, SEEK_SET);
        outFd = savedFd;
    } // end of if

    if (inFd >= 0) {
        totalBytes = runDataSend(dataConnfd, inFd);
    } else {
        totalBytes = runDataReceive(dataConnfd, outFd);
    } // end of if
    if (savedFd >= 0) {
        close(savedFd);
    } // end of if
    close(dataConnfd);

    if (finishDataCmd(totalBytes, (inFd >= 0) ? 1 : 0) < 0) {
        return 1;
    } // end of if
    return 0;
} // end of runDataFtpCmd

///////////////////////////////////////////////////////////////////////////////
// handleLs                                                                  //
// ========================================================================= //
// Input: int argc, char **argv (argv[0] is "ls")                            //
// Output: int - 0 success, 1 fail                                           //
// Purpose: ls -> PORT + NLST with optional flags and path                   //
///////////////////////////////////////////////////////////////////////////////
int handleLs(int argc, char **argv) {
    char buf[BUF_SIZE];              // built "NLST ...\n" line
    int argIdx;                      // walk argv[] after command
    char *optArg;                     // "-a" / "-l" / "-al" for NLST or NULL
    char *pathArg;                   // optional path or NULL
    int hasA;                        // user asked -a
    int hasL;                        // user asked -l

    optArg = NULL;
    pathArg = NULL;
    argIdx = 1;
    hasA = 0;
    hasL = 0;

    while (argIdx < argc && argv[argIdx][0] == '-') {
        if (strcmp(argv[argIdx], "-a") == 0) {
            hasA = 1;
        } else if (strcmp(argv[argIdx], "-l") == 0) {
            hasL = 1;
        } else if (strcmp(argv[argIdx], "-al") == 0 || strcmp(argv[argIdx], "-la") == 0) {
            hasA = 1;
            hasL = 1;
        } else {
            writeError("Error: invalid option\n");
            return 1;
        } // end of if
        argIdx++;
    } // end of while

    if (hasA && hasL) {
        optArg = "-al";
    } else if (hasA) {
        optArg = "-a";
    } else if (hasL) {
        optArg = "-l";
    } // end of if

    if (argIdx < argc) {
        pathArg = argv[argIdx];
        argIdx++;
    } // end of if

    if (argIdx < argc) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    memset(buf, 0, sizeof(buf));
    strcat(buf, "NLST");
    if (optArg != NULL) {
        strcat(buf, " ");
        strcat(buf, optArg);
    } // end of if
    if (pathArg != NULL) {
        strcat(buf, " ");
        strcat(buf, pathArg);
    } // end of if
    strcat(buf, "\n");

    return runDataFtpCmd(buf, -1, -1, NULL, 0);
} // end of handleLs

///////////////////////////////////////////////////////////////////////////////
// handleDir                                                                 //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: dir -> PORT + LIST                                               //
///////////////////////////////////////////////////////////////////////////////
int handleDir(int argc, char **argv) {
    char buf[BUF_SIZE];
    char *pathArg;

    pathArg = NULL;

    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    if (argc == 2) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
            return 1;
        } // end of if
        pathArg = argv[1];
    } // end of if

    memset(buf, 0, sizeof(buf));
    strcat(buf, "LIST");
    if (pathArg != NULL) {
        strcat(buf, " ");
        strcat(buf, pathArg);
    } // end of if
    strcat(buf, "\n");

    return runDataFtpCmd(buf, -1, -1, NULL, 0);
} // end of handleDir

///////////////////////////////////////////////////////////////////////////////
// handlePwd                                                                 //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: PWD on control connection                                        //
///////////////////////////////////////////////////////////////////////////////
int handlePwd(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
        } else {
            writeError("Error: argument is not required\n");
        } // end of if
        return 1;
    } // end of if

    if (sendFtpLine("PWD\n") < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if
    return 0;
} // end of handlePwd

///////////////////////////////////////////////////////////////////////////////
// handleCd                                                                  //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: CWD / CDUP conversion                                            //
///////////////////////////////////////////////////////////////////////////////
int handleCd(int argc, char **argv) {
    char buf[BUF_SIZE];

    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    } // end of if

    if (argv[1][0] == '-') {
        writeError("Error: invalid option\n");
        return 1;
    } // end of if

    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    memset(buf, 0, sizeof(buf));
    if (strcmp(argv[1], "..") == 0) {
        strcat(buf, "CDUP\n");
    } else {
        strcat(buf, "CWD ");
        strcat(buf, argv[1]);
        strcat(buf, "\n");
    } // end of if

    if (sendFtpLine(buf) < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if
    return 0;
} // end of handleCd

///////////////////////////////////////////////////////////////////////////////
// handleMultiArgCmd                                                         //
// ========================================================================= //
// Input: int argc, char **argv, const char *cmd -> "MKD "/"DELE "/"RMD "    //
// Output: int - 0 success, 1 fail                                           //
// Purpose: MKD / DELE / RMD on remote rely on server 250/550 replies        //
///////////////////////////////////////////////////////////////////////////////
int handleMultiArgCmd(int argc, char **argv, const char *cmd) {
    char buf[BUF_SIZE];
    int i;

    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    } // end of if

    if (argv[1][0] == '-') {
        writeError("Error: invalid option\n");
        return 1;
    } // end of if

    for (i = 1; i < argc; i++) {
        memset(buf, 0, sizeof(buf));
        strcat(buf, cmd);
        strcat(buf, argv[i]);
        strcat(buf, "\n");
        if (sendFtpLine(buf) < 0) {
            writeError("Error: socket I/O failed\n");
            return 1;
        } // end of if
    } // end of for

    return 0;
} // end of handleMultiArgCmd

///////////////////////////////////////////////////////////////////////////////
// handleMkdir                                                               //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: mkdir -> MKD                                                     //
///////////////////////////////////////////////////////////////////////////////
int handleMkdir(int argc, char **argv) {
    return handleMultiArgCmd(argc, argv, "MKD ");
} // end of handleMkdir

///////////////////////////////////////////////////////////////////////////////
// handleDelete                                                              //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: delete -> DELE                                                   //
///////////////////////////////////////////////////////////////////////////////
int handleDelete(int argc, char **argv) {
    return handleMultiArgCmd(argc, argv, "DELE ");
} // end of handleDelete

///////////////////////////////////////////////////////////////////////////////
// handleRmdir                                                               //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: rmdir -> RMD                                                     //
///////////////////////////////////////////////////////////////////////////////
int handleRmdir(int argc, char **argv) {
    return handleMultiArgCmd(argc, argv, "RMD ");
} // end of handleRmdir

///////////////////////////////////////////////////////////////////////////////
// handleRename                                                              //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: RNFR then RNTO on control connection                             //
///////////////////////////////////////////////////////////////////////////////
int handleRename(int argc, char **argv) {
    char buf[BUF_SIZE];
    int code;

    if (argc < 3) {
        writeError("Error: two arguments are required\n");
        return 1;
    } // end of if

    if (argc > 3) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    memset(buf, 0, sizeof(buf));
    strcat(buf, "RNFR ");
    strcat(buf, argv[1]);
    strcat(buf, "\n");
    code = sendFtpLine(buf);
    if (code < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if
    if (code != 350) {
        return 1;
    } // end of if

    memset(buf, 0, sizeof(buf));
    strcat(buf, "RNTO ");
    strcat(buf, argv[2]);
    strcat(buf, "\n");
    if (sendFtpLine(buf) < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if

    return 0;
} // end of handleRename

///////////////////////////////////////////////////////////////////////////////
// handleTypeCmd                                                             //
// ========================================================================= //
// Input: const char *ftpLine -> TYPE I or TYPE A line,                      //
//        char typeCh -> 'I' or 'A'                                          //
// Output: int - 0 success, 1 fail                                           //
// Purpose: Send TYPE command and update gTransferType on 201                //
///////////////////////////////////////////////////////////////////////////////
int handleTypeCmd(const char *ftpLine, char typeCh) {
    int code;

    code = sendFtpLine(ftpLine);
    if (code < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if
    if (code != 201) {
        return 1;
    } // end of if
    gTransferType = typeCh;
    return 0;
} // end of handleTypeCmd

///////////////////////////////////////////////////////////////////////////////
// handleBin                                                                 //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: bin -> TYPE I                                                    //
///////////////////////////////////////////////////////////////////////////////
int handleBin(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
        } else {
            writeError("Error: argument is not required\n");
        } // end of if
        return 1;
    } // end of if
    return handleTypeCmd("TYPE I\n", 'I');
} // end of handleBin

///////////////////////////////////////////////////////////////////////////////
// handleAscii                                                               //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: ascii -> TYPE A                                                  //
///////////////////////////////////////////////////////////////////////////////
int handleAscii(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
        } else {
            writeError("Error: argument is not required\n");
        } // end of if
        return 1;
    } // end of if
    return handleTypeCmd("TYPE A\n", 'A');
} // end of handleAscii

///////////////////////////////////////////////////////////////////////////////
// handleType                                                                //
// ========================================================================= //
// Input: int argc, char **argv (type binary|ascii)                          //
// Output: int - 0 success, 1 fail                                           //
// Purpose: type binary|ascii -> TYPE I|A                                    //
///////////////////////////////////////////////////////////////////////////////
int handleType(int argc, char **argv) {
    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    } // end of if
    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    if (strcmp(argv[1], "binary") == 0) {
        return handleTypeCmd("TYPE I\n", 'I');
    } else if (strcmp(argv[1], "ascii") == 0) {
        return handleTypeCmd("TYPE A\n", 'A');
    } // end of if

    writeError("Error: invalid argument\n");
    return 1;
} // end of handleType

///////////////////////////////////////////////////////////////////////////////
// handleGet                                                                 //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: get -> PORT + RETR remote path, save as basename in local CWD    //
///////////////////////////////////////////////////////////////////////////////
int handleGet(int argc, char **argv) {
    char buf[BUF_SIZE];
    const char *localName;
    const char *slash;
    int rc;

    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    } // end of if

    if (argv[1][0] == '-') {
        writeError("Error: invalid option\n");
        return 1;
    } // end of if

    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    memset(buf, 0, sizeof(buf));
    strcat(buf, "RETR ");
    strcat(buf, argv[1]);
    strcat(buf, "\n");

    // RETR uses full remote path, local save uses basename only in client CWD
    slash = strrchr(argv[1], '/');
    if (slash == NULL) {
        localName = argv[1];       // e.g. get exam1 -> save as ./exam1
    } else {
        localName = slash + 1;     // e.g. get dir/exam1 -> save as ./exam1
    } // end of if
    if (localName[0] == '\0') {
        writeError("Error: invalid remote path\n"); // reject get dir/ with no file name
        return 1;
    } // end of if

    rc = runDataFtpCmd(buf, -1, -1, localName, 0);
    return rc;
} // end of handleGet

///////////////////////////////////////////////////////////////////////////////
// handlePut                                                                 //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: put -> PORT + STOR, read local CWD file                          //
///////////////////////////////////////////////////////////////////////////////
int handlePut(int argc, char **argv) {
    char buf[BUF_SIZE];
    int inFd;
    int rc;

    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    } // end of if

    if (argv[1][0] == '-') {
        writeError("Error: invalid option\n");
        return 1;
    } // end of if

    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    if (access(argv[1], F_OK) < 0) {
        memset(buf, 0, sizeof(buf));
        strcat(buf, "Error: '");
        strcat(buf, argv[1]);
        strcat(buf, "' does not exist\n");
        writeError(buf);
        return 1;
    } // end of if

    inFd = open(argv[1], O_RDONLY);
    if (inFd < 0) {
        writeError("Error: cannot open local file\n");
        return 1;
    } // end of if

    memset(buf, 0, sizeof(buf));
    strcat(buf, "STOR ");
    strcat(buf, argv[1]);
    strcat(buf, "\n");

    rc = runDataFtpCmd(buf, -1, inFd, NULL, 0);
    close(inFd);
    return rc;
} // end of handlePut

// Ask the server for a file's size; returns -1 if unavailable.
static long long queryRemoteSize(const char *name) {
    char line[BUF_SIZE];

    snprintf(line, sizeof(line), "SIZE %s\n", name);
    if (sendFtpLine(line) != 213) {
        return -1;
    } // end of if
    return strtoll(gLastReply + 4, NULL, 10);
} // end of queryRemoteSize

static int requireOneArgBinary(int argc) {
    if (argc != 2) {
        writeError("Error: exactly one file name is required\n");
        return -1;
    } // end of if
    if (gTransferType != 'I') {
        writeError("Error: resume requires binary mode (use bin)\n");
        return -1;
    } // end of if
    return 0;
} // end of requireOneArgBinary

// reget: continue a partial download from the local file's size.
int handleReget(int argc, char **argv) {
    char buf[BUF_SIZE];
    const char *slash;
    const char *localName;
    struct stat st;
    long long localSize;
    long long remoteSize;

    if (requireOneArgBinary(argc) < 0) {
        return 1;
    } // end of if
    slash = strrchr(argv[1], '/');
    localName = (slash == NULL) ? argv[1] : slash + 1;
    if (localName[0] == '\0') {
        writeError("Error: invalid remote path\n");
        return 1;
    } // end of if

    localSize = (stat(localName, &st) == 0) ? (long long)st.st_size : 0;
    remoteSize = queryRemoteSize(argv[1]);
    if (remoteSize < 0) {
        return 1;
    } // end of if
    if (localSize > remoteSize) {
        writeError("Error: local file is larger than remote file\n");
        return 1;
    } // end of if
    if (localSize == remoteSize) {
        writeStr("Already complete.\n");
        return 0;
    } // end of if

    snprintf(buf, sizeof(buf), "RETR %s\n", argv[1]);
    return runDataFtpCmd(buf, -1, -1, localName, (off_t)localSize);
} // end of handleReget

// reput: continue a partial upload from the remote file's size.
int handleReput(int argc, char **argv) {
    char buf[BUF_SIZE];
    struct stat st;
    long long remoteSize;
    int inFd;
    int rc;

    if (requireOneArgBinary(argc) < 0) {
        return 1;
    } // end of if
    inFd = open(argv[1], O_RDONLY);
    if (inFd < 0 || fstat(inFd, &st) < 0) {
        writeError("Error: cannot open local file\n");
        if (inFd >= 0) {
            close(inFd);
        } // end of if
        return 1;
    } // end of if

    remoteSize = queryRemoteSize(argv[1]);
    if (remoteSize < 0) {
        remoteSize = 0;              // nothing uploaded yet: plain STOR
    } // end of if
    if (remoteSize > (long long)st.st_size) {
        writeError("Error: remote file is larger than local file\n");
        close(inFd);
        return 1;
    } // end of if
    if (remoteSize == (long long)st.st_size && remoteSize > 0) {
        writeStr("Already complete.\n");
        close(inFd);
        return 0;
    } // end of if

    snprintf(buf, sizeof(buf), "STOR %s\n", argv[1]);
    rc = runDataFtpCmd(buf, -1, inFd, NULL, (off_t)remoteSize);
    close(inFd);
    return rc;
} // end of handleReput

static int handleFileQuery(int argc, char **argv, const char *verb) {
    char buf[BUF_SIZE];

    if (argc != 2) {
        writeError("Error: exactly one file name is required\n");
        return 1;
    } // end of if
    snprintf(buf, sizeof(buf), "%s %s\n", verb, argv[1]);
    return (sendFtpLine(buf) == 213) ? 0 : 1;
} // end of handleFileQuery

// passive [on|off]: choose PASV or PORT; no argument toggles.
int handlePassive(int argc, char **argv) {
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "on") != 0 &&
                     strcmp(argv[1], "off") != 0)) {
        writeError("Error: usage: passive [on|off]\n");
        return 1;
    } // end of if
    gPassive = (argc == 2) ? (strcmp(argv[1], "on") == 0) : !gPassive;
    writeStr(gPassive ? "Passive mode: on\n" : "Passive mode: off\n");
    return 0;
} // end of handlePassive

///////////////////////////////////////////////////////////////////////////////
// handleQuit                                                                //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: Send QUIT; caller reads final reply via dispatch return 2        //
///////////////////////////////////////////////////////////////////////////////
int handleQuit(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
        } else {
            writeError("Error: argument is not required\n");
        } // end of if
        return 1;
    } // end of if

    if (sendFtpLine("QUIT\n") < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if
    return 0;
} // end of handleQuit

///////////////////////////////////////////////////////////////////////////////
// tokenizeLine                                                             //
// ========================================================================= //
// Input: char *line -> mutable line,                                        //
//        char *argvOut[] -> token pointers,                                //
//        int maxargv -> capacity                                            //
// Output: int argc                                                          //
// Purpose: Split line into argv-like tokens                                 //
///////////////////////////////////////////////////////////////////////////////
int tokenizeLine(char *line, char *argvOut[], int maxargv) {
    int argc;
    char *tok;

    argc = 0;
    tok = strtok(line, " \t\r\n");
    while (tok != NULL && argc < maxargv - 1) {
        argvOut[argc++] = tok;
        tok = strtok(NULL, " \t\r\n");
    } // end of while
    argvOut[argc] = NULL;
    return argc;
} // end of tokenizeLine

///////////////////////////////////////////////////////////////////////////////
// dispatchUserCmd                                                         //
// ========================================================================= //
// Input: int uargc, char **uargv                                            //
// Output: int - 2 quit, 1 fail, 0 ok                                        //
// Purpose: Map user command to handlers                                    //
///////////////////////////////////////////////////////////////////////////////
int dispatchUserCmd(int uargc, char **uargv) {
    char *cmd;

    if (uargc < 1) {
        return 0;
    } // end of if
    cmd = uargv[0];

    if (strcmp(cmd, "ls") == 0) {
        return handleLs(uargc, uargv);
    } else if (strcmp(cmd, "dir") == 0) {
        return handleDir(uargc, uargv);
    } else if (strcmp(cmd, "pwd") == 0) {
        return handlePwd(uargc, uargv);
    } else if (strcmp(cmd, "cd") == 0) {
        return handleCd(uargc, uargv);
    } else if (strcmp(cmd, "mkdir") == 0) {
        return handleMkdir(uargc, uargv);
    } else if (strcmp(cmd, "delete") == 0) {
        return handleDelete(uargc, uargv);
    } else if (strcmp(cmd, "rmdir") == 0) {
        return handleRmdir(uargc, uargv);
    } else if (strcmp(cmd, "rename") == 0) {
        return handleRename(uargc, uargv);
    } else if (strcmp(cmd, "bin") == 0) {
        return handleBin(uargc, uargv);
    } else if (strcmp(cmd, "ascii") == 0) {
        return handleAscii(uargc, uargv);
    } else if (strcmp(cmd, "type") == 0) {
        return handleType(uargc, uargv);
    } else if (strcmp(cmd, "get") == 0) {
        return handleGet(uargc, uargv);
    } else if (strcmp(cmd, "put") == 0) {
        return handlePut(uargc, uargv);
    } else if (strcmp(cmd, "reget") == 0) {
        return handleReget(uargc, uargv);
    } else if (strcmp(cmd, "reput") == 0) {
        return handleReput(uargc, uargv);
    } else if (strcmp(cmd, "size") == 0) {
        return handleFileQuery(uargc, uargv, "SIZE");
    } else if (strcmp(cmd, "modtime") == 0) {
        return handleFileQuery(uargc, uargv, "MDTM");
    } else if (strcmp(cmd, "passive") == 0) {
        return handlePassive(uargc, uargv);
    } else if (strcmp(cmd, "quit") == 0) {
        if (handleQuit(uargc, uargv) != 0) {
            return 1;
        } // end of if
        return 2;
    } else {
        writeError("Error: unknown command\n");
        return 1;
    } // end of if
} // end of dispatchUserCmd

///////////////////////////////////////////////////////////////////////////////
// ftpLogin                                                                  //
// ========================================================================= //
// Input: None (uses gSockfd)                                                //
// Output: int - 0 logged in, -1 failed                                      //
// Purpose: USER then PASS 430 on USER -> Name, 430 on PASS -> Password     //
///////////////////////////////////////////////////////////////////////////////
int ftpLogin(void) {
    char nameBuf[BUF_SIZE];          // username from stdin
    char passBuf[BUF_SIZE];          // password from stdin
    char lineBuf[BUF_SIZE];          // one FTP reply line
    char sendBuf[BUF_SIZE + 300];
    char echoBuf[BUF_SIZE + 300];
    int code;                        // 331 / 430 / 230 / 530

    while (1) {
        writeStr("Name : ");
        if (fgets(nameBuf, (int)sizeof(nameBuf), stdin) == NULL) {
            return -1;
        } // end of if
        stripNewline(nameBuf);

        snprintf(echoBuf, sizeof(echoBuf), "USER %s\n", nameBuf);
        writeStr(echoBuf);
        snprintf(sendBuf, sizeof(sendBuf), "USER %s\n", nameBuf);
        if (writeFull(gSockfd, sendBuf, strlen(sendBuf)) < 0) {
            return -1;
        } // end of if

        if (readLine(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
            return -1;
        } // end of if
        printReplyLine(lineBuf);
        code = getReplyCode(lineBuf);

        if (code == 530) {
            return -1;
        } // end of if
        if (code == 430) {
            continue;
        } // end of if
        if (code != 331) {
            continue;
        } // end of if

        while (1) {
            writeStr("Password: ");
            if (fgets(passBuf, (int)sizeof(passBuf), stdin) == NULL) {
                return -1;
            } // end of if
            stripNewline(passBuf);

            writeStr("PASS ********\n");
            snprintf(sendBuf, sizeof(sendBuf), "PASS %s\n", passBuf);
            if (writeFull(gSockfd, sendBuf, strlen(sendBuf)) < 0) {
                return -1;
            } // end of if

            if (readLine(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
                return -1;
            } // end of if
            printReplyLine(lineBuf);
            code = getReplyCode(lineBuf);

            if (code == 230) {
                return 0;
            } // end of if
            if (code == 530) {
                return -1;
            } // end of if
            if (code == 430) {
                continue;
            } // end of if
            break;
        } // end of while
    } // end of while
} // end of ftpLogin

///////////////////////////////////////////////////////////////////////////////
// main                                                                      //
// ========================================================================= //
// Input: argv[1]=server IP, argv[2]=port                                    //
// Output: int - 0 success, 1 fail                                           //
// Purpose: Connect, welcome, login, ftp> command loop                       //
///////////////////////////////////////////////////////////////////////////////
int main(int argc, char **argv) {
    int sockfd;                      // TCP socket before copied to gSockfd
    struct sockaddr_in servaddr;
    struct sigaction sa;
    char lineBuf[BUF_SIZE];
    char connMsg[BUF_SIZE];
    char inputBuf[BUF_SIZE - 64];    // room for verbs when building commands
    char workBuf[BUF_SIZE];
    char *tokv[MAX_TOKENS];          // tokenizeLine output pointers
    int uargc;                       // user command token count
    int rc;
    int code;                        // FTP reply code

    if (argc != 3) {
        writeError("Usage: ./cli <server_ip> <port>\n");
        return 1;
    } // end of if

    signal(SIGPIPE, SIG_IGN);

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = onSigint;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) < 0) {
        writeError("sigaction() error\n");
        return 1;
    } // end of if

    sockfd = socket(PF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        writeError("socket() error!!\n");
        return 1;
    } // end of if

    memset(&servaddr, 0, sizeof(servaddr));
    servaddr.sin_family = PF_INET;
    servaddr.sin_port = htons((unsigned short)atoi(argv[2]));
    if (inet_pton(PF_INET, argv[1], &servaddr.sin_addr) <= 0) {
        writeError("invalid server address\n");
        close(sockfd);
        return 1;
    } // end of if

    if (connect(sockfd, (struct sockaddr *)&servaddr, sizeof(servaddr)) < 0) {
        writeError("connect() error!!\n");
        close(sockfd);
        return 1;
    } // end of if

    gSockfd = sockfd;

    snprintf(connMsg, sizeof(connMsg), "Connected to %s.\n", argv[1]);
    writeStr(connMsg);

    if (readLine(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        close(sockfd);
        gSockfd = -1;
        return 1;
    } // end of if
    printReplyLine(lineBuf);
    code = getReplyCode(lineBuf);
    if (code == 431) {
        close(sockfd);
        gSockfd = -1;
        return 1;
    } // end of if
    if (code != 220) {
        close(sockfd);
        gSockfd = -1;
        return 1;
    } // end of if

    if (ftpLogin() < 0) {
        shutdown(sockfd, SHUT_RDWR);
        close(sockfd);
        gSockfd = -1;
        return 1;
    } // end of if

    while (1) {
        if (gSigint) {
            cleanupSendQuit();
            return 0;
        } // end of if

        if (write(STDOUT_FILENO, "ftp> ", 5) != 5) {
            break;
        } // end of if

        if (fgets(inputBuf, (int)sizeof(inputBuf), stdin) == NULL) {
            if (gSigint) {
                cleanupSendQuit();
                return 0;
            } // end of if
            break;
        } // end of if

        memset(workBuf, 0, sizeof(workBuf));
        strncpy(workBuf, inputBuf, sizeof(workBuf) - 1);
        uargc = tokenizeLine(workBuf, tokv, MAX_TOKENS);
        if (uargc == 0) {
            continue;
        } // end of if

        rc = dispatchUserCmd(uargc, tokv);
        if (rc == 2) {
            shutdown(gSockfd, SHUT_RDWR);
            close(gSockfd);
            gSockfd = -1;
            return 0;
        } else if (rc != 0) {
            continue;
        } // end of if
    } // end of while

    shutdown(sockfd, SHUT_RDWR);
    close(sockfd);
    gSockfd = -1;
    return 0;
} // end of main
