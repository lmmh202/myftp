// active and passive data connection setup

#include "control.h"

/** Format an IP and port as the h1,h2,h3,h4,p1,p2 fields of a PORT command. */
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
}

/** Bind the listening socket to a randomly chosen data port. */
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
        }
        if (errno != EADDRINUSE) {
            return 0;
        }
    }
    return 0;
}

/** Set up an active-mode data channel with PORT. */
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
    int code;

    dataListenfd = socket(PF_INET, SOCK_STREAM, 0);
    if (dataListenfd < 0) {
        return -1;
    }

    dataPort = pickDataPort(dataListenfd);
    if (dataPort == 0) {
        close(dataListenfd);
        return -1;
    }

    if (listen(dataListenfd, 1) < 0) {
        close(dataListenfd);
        return -1;
    }

    localLen = sizeof(localAddr);
    if (getsockname(gSockfd, (struct sockaddr *)&localAddr, &localLen) < 0) {
        close(dataListenfd);
        return -1;
    }
    ipAddr = (unsigned long)localAddr.sin_addr.s_addr;

    hostPort = convertAddrToStr(ipAddr, (unsigned int)dataPort);
    snprintf(portLine, sizeof(portLine), "PORT %s\r\n", hostPort);

    snprintf(lineBuf, sizeof(lineBuf), "PORT %s\n", hostPort);
    writeStr(lineBuf);
    if (writeFull(gSockfd, portLine, strlen(portLine)) < 0) {
        close(dataListenfd);
        return -1;
    }

    if (readReply(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        close(dataListenfd);
        return -1;
    }
    printReplyLine(lineBuf);
    code = getReplyCode(lineBuf);
    if (code != 200) {
        close(dataListenfd);
        return -1;
    }

    dataConnfd = accept(dataListenfd, NULL, NULL);
    close(dataListenfd);
    if (dataConnfd < 0) {
        return -1;
    }

    return dataConnfd;
}

/**
 * PASV: connect to the advertised port at the control connection's peer,
 * ignoring the advertised IP so that NAT and Docker setups keep working.
 */
int setupDataPassive(void) {
    struct sockaddr_in addr;
    socklen_t len;
    unsigned int f[6];
    const char *paren;
    int fd;

    if (sendFtpLine("PASV\r\n") != 227) {
        return -1;
    }
    paren = strchr(gLastReply, '(');
    if (paren == NULL ||
        sscanf(paren, "(%u,%u,%u,%u,%u,%u)", &f[0], &f[1], &f[2], &f[3], &f[4],
               &f[5]) != 6 || f[4] > 255 || f[5] > 255) {
        return -1;
    }

    len = sizeof(addr);
    if (getpeername(gSockfd, (struct sockaddr *)&addr, &len) < 0) {
        return -1;
    }
    addr.sin_port = htons((unsigned short)(f[4] * 256 + f[5]));

    fd = socket(PF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}
