// active and passive data connections

#include "session.h"

///////////////////////////////////////////////////////////////////////////////
// closeDataConn                                                             //
// ========================================================================= //
// Input: None                                                               //
// Output: None                                                              //
// Purpose: Close active data connection if open                             //
///////////////////////////////////////////////////////////////////////////////
void closeDataConn(void) {
    if (gSession.dataConnfd >= 0) {
        close(gSession.dataConnfd);
        gSession.dataConnfd = -1;
    } // end of if
    if (gSession.pasvListenfd >= 0) {
        close(gSession.pasvListenfd);
        gSession.pasvListenfd = -1;
    } // end of if
} // end of closeDataConn

// A transfer may start once PORT connected or PASV/EPSV is listening.
int dataChannelReady(void) {
    return gSession.dataConnfd >= 0 || gSession.pasvListenfd >= 0;
} // end of dataChannelReady

// Accept the passive connection, ignoring peers other than the control client.
int attachDataConn(void) {
    struct pollfd pfd;
    struct sockaddr_in peer;
    socklen_t peerLen;
    char peerIp[INET_ADDRSTRLEN];
    int fd;
    int n;

    if (gSession.dataConnfd >= 0) {
        return 0;
    } // end of if
    if (gSession.pasvListenfd < 0) {
        return -1;
    } // end of if

    while (1) {
        pfd.fd = gSession.pasvListenfd;
        pfd.events = POLLIN;
        n = poll(&pfd, 1, PASV_ACCEPT_TIMEOUT_MS);
        if (n < 0 && errno == EINTR) {
            continue;
        } // end of if
        if (n <= 0) {
            return -1;
        } // end of if

        peerLen = sizeof(peer);
        fd = accept(gSession.pasvListenfd, (struct sockaddr *)&peer, &peerLen);
        if (fd < 0) {
            return -1;
        } // end of if
        if (inet_ntop(AF_INET, &peer.sin_addr, peerIp, sizeof(peerIp)) != NULL &&
            strcmp(peerIp, gSession.clientIp) == 0) {
            break;
        } // end of if
        close(fd);
    } // end of while

    close(gSession.pasvListenfd);
    gSession.pasvListenfd = -1;
    gSession.dataConnfd = fd;
    return 0;
} // end of attachDataConn

static int envPort(const char *name) {
    const char *v = getenv(name);
    int port = (v != NULL) ? atoi(v) : 0;

    return (port > 0 && port <= 65535) ? port : 0;
} // end of envPort

// Bind a passive listener on the control address; returns its port or -1.
static int openPasvListener(int connfd) {
    struct sockaddr_in addr;
    socklen_t len;
    int fd;
    int opt;
    int minPort;
    int maxPort;
    int span;
    int start;
    int i;
    int bound;

    closeDataConn();

    len = sizeof(addr);
    if (getsockname(connfd, (struct sockaddr *)&addr, &len) < 0) {
        return -1;
    } // end of if

    fd = socket(PF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    } // end of if
    opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    minPort = envPort("MYFTP_PASV_MIN");
    maxPort = envPort("MYFTP_PASV_MAX");
    if (minPort == 0 || maxPort < minPort) {
        minPort = 0;                 // no usable range: kernel picks the port
        maxPort = 0;
    } // end of if

    span = maxPort - minPort + 1;
    start = (int)((unsigned)getpid() + (unsigned)time(NULL)) % span;
    bound = 0;
    for (i = 0; i < span && !bound; i++) {
        addr.sin_port = htons((unsigned short)(minPort + (start + i) % span));
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            bound = 1;
        } // end of if
    } // end of for

    len = sizeof(addr);
    if (!bound || listen(fd, 1) < 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &len) < 0) {
        close(fd);
        return -1;
    } // end of if

    gSession.pasvListenfd = fd;
    return (int)ntohs(addr.sin_port);
} // end of openPasvListener

// PASV (227) and EPSV (229): open a listener and tell the client its port.
int execPasv(int connfd, int extended, const char *arg) {
    char msg[BUF_SIZE];
    struct sockaddr_in addr;
    socklen_t len;
    const char *adv;
    unsigned char *ip;
    int port;

    if (extended && arg != NULL && strcmp(arg, "1") != 0) {
        return sendReply(connfd, 522, "Network protocol not supported, use (1).");
    } // end of if

    port = openPasvListener(connfd);
    if (port < 0) {
        return sendReply(connfd, 425, "Cannot open passive connection.");
    } // end of if

    if (extended) {
        snprintf(msg, sizeof(msg), "Entering Extended Passive Mode (|||%d|).", port);
        return sendReply(connfd, 229, msg);
    } // end of if

    // MYFTP_PASV_ADDR advertises a public address when behind NAT or Docker.
    len = sizeof(addr);
    adv = getenv("MYFTP_PASV_ADDR");
    if (adv == NULL || inet_pton(AF_INET, adv, &addr.sin_addr) != 1) {
        if (getsockname(connfd, (struct sockaddr *)&addr, &len) < 0) {
            closeDataConn();
            return sendReply(connfd, 425, "Cannot open passive connection.");
        } // end of if
    } // end of if
    ip = (unsigned char *)&addr.sin_addr;
    snprintf(msg, sizeof(msg), "Entering Passive Mode (%u,%u,%u,%u,%d,%d).",
             ip[0], ip[1], ip[2], ip[3], port / 256, port % 256);
    return sendReply(connfd, 227, msg);
} // end of execPasv

///////////////////////////////////////////////////////////////////////////////
// convertStrToAddr                                                          //
// ========================================================================= //
// Input: char *str -> PORT line or comma-separated host/port fields,        //
//        unsigned int *port -> receives decoded TCP port                    //
// Output: char * - dotted IPv4 string in static buffer                      //
// Purpose: Parse PORT argument into host IP and port number                 //
///////////////////////////////////////////////////////////////////////////////
char *convertStrToAddr(char *str, unsigned int *port) {
    static char hostIp[32];
    char workBuf[BUF_SIZE];
    char *commaTok[8];
    int tokCount;
    char *tok;
    unsigned int pHi;
    unsigned int pLo;
    char *start;

    strncpy(workBuf, str, sizeof(workBuf) - 1);
    workBuf[sizeof(workBuf) - 1] = '\0';

    start = workBuf;
    if (strncmp(start, "PORT", 4) == 0) {
        start += 4;
        while (*start == ' ' || *start == '\t') {
            start++;
        } // end of while
    } // end of if

    tokCount = 0;
    tok = strtok(start, ",");
    while (tok != NULL && tokCount < 8) {
        commaTok[tokCount++] = tok;
        tok = strtok(NULL, ",");
    } // end of while

    if (tokCount < 6) {
        hostIp[0] = '\0';
        *port = 0;
        return hostIp;
    } // end of if

    snprintf(hostIp, sizeof(hostIp), "%s.%s.%s.%s", commaTok[0], commaTok[1],
             commaTok[2], commaTok[3]);
    pHi = (unsigned int)atoi(commaTok[4]);
    pLo = (unsigned int)atoi(commaTok[5]);
    *port = pHi * 256U + pLo;
    return hostIp;
} // end of convertStrToAddr

///////////////////////////////////////////////////////////////////////////////
// execPort                                                                  //
// ========================================================================= //
// Input: const char *line -> full PORT command line                         //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: Active-mode connect to client data port                            //
///////////////////////////////////////////////////////////////////////////////
int execPort(const char *line) {
    unsigned int dataPort;           // client data port from PORT h1,...,p1,p2
    char *hostIp;                    // client IPv4 from PORT line
    struct sockaddr_in dataAddr;
    int datafd;                      // socket connected to client data port
    char work[BUF_SIZE];

    strncpy(work, line, sizeof(work) - 1);
    work[sizeof(work) - 1] = '\0';

    hostIp = convertStrToAddr(work, &dataPort);
    if (hostIp[0] == '\0' || dataPort == 0) {
        return -1;
    } // end of if

    closeDataConn();

    datafd = socket(PF_INET, SOCK_STREAM, 0);
    if (datafd < 0) {
        return -1;
    } // end of if

    memset(&dataAddr, 0, sizeof(dataAddr));
    dataAddr.sin_family = PF_INET;
    dataAddr.sin_port = htons((unsigned short)dataPort);
    if (inet_pton(AF_INET, hostIp, &dataAddr.sin_addr) <= 0) {
        close(datafd);
        return -1;
    } // end of if

    if (connect(datafd, (struct sockaddr *)&dataAddr, sizeof(dataAddr)) < 0) {
        close(datafd);
        return -1;
    } // end of if

    gSession.dataConnfd = datafd;
    return 0;
} // end of execPort
