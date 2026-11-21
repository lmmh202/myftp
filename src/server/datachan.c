// active and passive data connections

#include "session.h"

/** Close the data connection and passive listener. */
void closeDataConn(void) {
    if (gSession.dataConnfd >= 0) {
        close(gSession.dataConnfd);
        gSession.dataConnfd = -1;
    }
    if (gSession.pasvListenfd >= 0) {
        close(gSession.pasvListenfd);
        gSession.pasvListenfd = -1;
    }
}

/** A transfer may start once PORT connected or PASV/EPSV is listening. */
int dataChannelReady(void) {
    return gSession.dataConnfd >= 0 || gSession.pasvListenfd >= 0;
}

/** Fail data reads and writes that stall for MYFTP_DATA_TIMEOUT seconds. */
void setDataTimeout(int fd) {
    struct timeval tv;

    tv.tv_sec = envPositive("MYFTP_DATA_TIMEOUT", DEFAULT_DATA_TIMEOUT_S);
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

/** Accept the passive connection, ignoring peers other than the control client. */
int attachDataConn(void) {
    struct pollfd pfd;
    struct sockaddr_in peer;
    socklen_t peerLen;
    char peerIp[INET_ADDRSTRLEN];
    int fd;
    int n;

    if (gSession.dataConnfd >= 0) {
        return 0;
    }
    if (gSession.pasvListenfd < 0) {
        return -1;
    }

    while (1) {
        pfd.fd = gSession.pasvListenfd;
        pfd.events = POLLIN;
        n = poll(&pfd, 1, PASV_ACCEPT_TIMEOUT_MS);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }

        peerLen = sizeof(peer);
        fd = accept(gSession.pasvListenfd, (struct sockaddr *)&peer, &peerLen);
        if (fd < 0) {
            return -1;
        }
        if (inet_ntop(AF_INET, &peer.sin_addr, peerIp, sizeof(peerIp)) != NULL &&
            strcmp(peerIp, gSession.clientIp) == 0) {
            break;
        }
        close(fd);
    }

    close(gSession.pasvListenfd);
    gSession.pasvListenfd = -1;
    setDataTimeout(fd);
    gSession.dataConnfd = fd;
    return 0;
}

/** Return a valid port number from an environment variable, or 0. */
static int envPort(const char *name) {
    const char *v = getenv(name);
    int port = (v != NULL) ? atoi(v) : 0;

    return (port > 0 && port <= 65535) ? port : 0;
}

/** Bind a passive listener on the control address; returns its port or -1. */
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
    }

    fd = socket(PF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    minPort = envPort("MYFTP_PASV_MIN");
    maxPort = envPort("MYFTP_PASV_MAX");
    if (minPort == 0 || maxPort < minPort) {
        minPort = 0;                 // no usable range: kernel picks the port
        maxPort = 0;
    }

    span = maxPort - minPort + 1;
    start = (int)((unsigned)getpid() + (unsigned)time(NULL)) % span;
    bound = 0;
    for (i = 0; i < span && !bound; i++) {
        addr.sin_port = htons((unsigned short)(minPort + (start + i) % span));
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            bound = 1;
        }
    }

    len = sizeof(addr);
    if (!bound || listen(fd, 1) < 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &len) < 0) {
        close(fd);
        return -1;
    }

    gSession.pasvListenfd = fd;
    return (int)ntohs(addr.sin_port);
}

/** PASV (227) and EPSV (229): open a listener and tell the client its port. */
int execPasv(int connfd, int extended, const char *arg) {
    char msg[BUF_SIZE];
    struct sockaddr_in addr;
    socklen_t len;
    const char *adv;
    unsigned char *ip;
    int port;

    if (extended && arg != NULL && strcmp(arg, "1") != 0) {
        return sendReply(connfd, 522, "Network protocol not supported, use (1).");
    }

    port = openPasvListener(connfd);
    if (port < 0) {
        return sendReply(connfd, 425, "Cannot open passive connection.");
    }

    if (extended) {
        snprintf(msg, sizeof(msg), "Entering Extended Passive Mode (|||%d|).", port);
        return sendReply(connfd, 229, msg);
    }

    // MYFTP_PASV_ADDR advertises a public address when behind NAT or Docker.
    len = sizeof(addr);
    adv = getenv("MYFTP_PASV_ADDR");
    if (adv == NULL || inet_pton(AF_INET, adv, &addr.sin_addr) != 1) {
        if (getsockname(connfd, (struct sockaddr *)&addr, &len) < 0) {
            closeDataConn();
            return sendReply(connfd, 425, "Cannot open passive connection.");
        }
    }
    ip = (unsigned char *)&addr.sin_addr;
    snprintf(msg, sizeof(msg), "Entering Passive Mode (%u,%u,%u,%u,%d,%d).",
             ip[0], ip[1], ip[2], ip[3], port / 256, port % 256);
    return sendReply(connfd, 227, msg);
}

/** Parse a PORT argument into a host IP and port. */
char *convertStrToAddr(char *str, unsigned int *port) {
    static char hostIp[32];
    char workBuf[BUF_SIZE];
    char *commaTok[8];
    int tokCount;
    char *tok;
    char *end;
    unsigned long field[6];
    char *start;
    int i;

    strncpy(workBuf, str, sizeof(workBuf) - 1);
    workBuf[sizeof(workBuf) - 1] = '\0';

    start = workBuf;
    if (strncmp(start, "PORT", 4) == 0) {
        start += 4;
        while (*start == ' ' || *start == '\t') {
            start++;
        }
    }

    tokCount = 0;
    tok = strtok(start, ",");
    while (tok != NULL && tokCount < 8) {
        commaTok[tokCount++] = tok;
        tok = strtok(NULL, ",");
    }

    hostIp[0] = '\0';
    *port = 0;
    if (tokCount != 6) {
        return hostIp;
    }
    // Each field must be a plain decimal number from 0 to 255.
    for (i = 0; i < 6; i++) {
        if (commaTok[i][0] < '0' || commaTok[i][0] > '9') {
            return hostIp;
        }
        field[i] = strtoul(commaTok[i], &end, 10);
        if (*end != '\0' || field[i] > 255) {
            return hostIp;
        }
    }

    snprintf(hostIp, sizeof(hostIp), "%lu.%lu.%lu.%lu", field[0], field[1],
             field[2], field[3]);
    *port = (unsigned int)(field[4] * 256 + field[5]);
    return hostIp;
}

/**
 * Connect to the client's data port for active mode. Returns 0, PORT_SYNTAX
 * for a malformed argument, PORT_REFUSED for a target other than the client
 * itself (FTP bounce, RFC 2577), or -1 if the connection fails.
 */
int execPort(const char *line) {
    unsigned int dataPort;           // client data port from PORT h1,...,p1,p2
    char *hostIp;                    // client IPv4 from PORT line
    struct sockaddr_in dataAddr;
    struct in_addr clientAddr;
    int datafd;                      // socket connected to client data port
    char work[BUF_SIZE];

    strncpy(work, line, sizeof(work) - 1);
    work[sizeof(work) - 1] = '\0';

    hostIp = convertStrToAddr(work, &dataPort);
    if (hostIp[0] == '\0') {
        return PORT_SYNTAX;
    }

    memset(&dataAddr, 0, sizeof(dataAddr));
    if (inet_pton(AF_INET, hostIp, &dataAddr.sin_addr) <= 0 ||
        inet_pton(AF_INET, gSession.clientIp, &clientAddr) <= 0 ||
        dataAddr.sin_addr.s_addr != clientAddr.s_addr || dataPort < 1024) {
        return PORT_REFUSED;
    }

    closeDataConn();

    datafd = socket(PF_INET, SOCK_STREAM, 0);
    if (datafd < 0) {
        return -1;
    }

    dataAddr.sin_family = PF_INET;
    dataAddr.sin_port = htons((unsigned short)dataPort);

    if (connect(datafd, (struct sockaddr *)&dataAddr, sizeof(dataAddr)) < 0) {
        close(datafd);
        return -1;
    }

    setDataTimeout(datafd);
    gSession.dataConnfd = datafd;
    return 0;
}
