// active and passive data connection setup

#include "control.h"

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
