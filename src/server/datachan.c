// active and passive data connections

#include "session.h"

/** Close the data connection and passive listener. Without finishDataConn, a transfer counts as cut off. */
void closeDataConn(void) {
    if (gSession.dataConnfd >= 0) {
        netClose(gSession.dataConnfd, 0);
        gSession.dataConnfd = -1;
    }
    if (gSession.pasvListenfd >= 0) {
        close(gSession.pasvListenfd);
        gSession.pasvListenfd = -1;
    }
}

/** End a complete transfer. Returns -1 if the client could not be told that it is complete. */
int finishDataConn(void) {
    int rc = netClose(gSession.dataConnfd, 1);

    gSession.dataConnfd = -1;
    return rc;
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
static int acceptDataConn(void) {
    struct pollfd pfd;
    struct sockaddr_storage peer;
    socklen_t peerLen;
    int fd;
    int n;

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
        if (sameHost(&peer, &gSession.peer)) {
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

/**
 * After 150: get the data connection ready for the transfer. PORT has connected
 * it already, PASV and EPSV wait for the client here, and PROT P adds TLS.
 */
int attachDataConn(void) {
    if (gSession.dataConnfd < 0 && acceptDataConn() < 0) {
        return -1;
    }
    return secureDataConn();
}

/** Return a valid port number from an environment variable, or 0. */
static int envPort(const char *name) {
    const char *v = getenv(name);
    int port = (v != NULL) ? atoi(v) : 0;

    return (port > 0 && port <= 65535) ? port : 0;
}

/** Bind a passive listener on the control address; returns its port or -1. */
static int openPasvListener(int connfd) {
    struct sockaddr_storage addr;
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

    fd = socket(addr.ss_family, SOCK_STREAM, 0);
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
        setAddrPort(&addr, (unsigned short)(minPort + (start + i) % span));
        if (bind(fd, (struct sockaddr *)&addr, addrLen(&addr)) == 0) {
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
    return (int)addrPort(&addr);
}

/** Return the EPSV/EPRT protocol number of the control connection (RFC 2428). */
static const char *controlProtocol(void) {
    return gSession.peer.ss_family == AF_INET6 ? "2" : "1";
}

/** Refuse a protocol other than that of the control connection. */
static int sendWrongProtocol(int connfd) {
    char msg[64];

    snprintf(msg, sizeof(msg), "Network protocol not supported, use (%s).", controlProtocol());
    return sendReply(connfd, 522, msg);
}

/** PASV (227) and EPSV (229): open a listener and tell the client its port. */
int execPasv(int connfd, int extended, const char *arg) {
    char msg[BUF_SIZE];
    struct sockaddr_in addr;
    socklen_t len;
    const char *adv;
    unsigned char *ip;
    int port;

    if (extended && arg != NULL && strcasecmp(arg, "ALL") == 0) {
        gSession.epsvOnly = 1;
        return sendReply(connfd, 200, "Only EPSV is accepted from now on.");
    }
    if (extended && arg != NULL && strcmp(arg, controlProtocol()) != 0) {
        return sendWrongProtocol(connfd);
    }
    if (!extended && gSession.epsvOnly) {
        return sendReply(connfd, 503, "PASV is not allowed after EPSV ALL.");
    }
    if (!extended && gSession.peer.ss_family != AF_INET) {
        return sendReply(connfd, 522, "PASV supports only IPv4, use EPSV.");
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
    int i;

    strncpy(workBuf, str, sizeof(workBuf) - 1);
    workBuf[sizeof(workBuf) - 1] = '\0';

    tokCount = 0;
    tok = strtok(workBuf, ",");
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
 * Parse an EPRT argument, <d>protocol<d>address<d>port<d> with any delimiter
 * (RFC 2428). Returns 0, 501 if it is malformed or 522 if the protocol is not
 * that of the control connection.
 */
static int parseEprt(const char *arg, struct sockaddr_storage *out) {
    char work[BUF_SIZE];
    char *field[3];
    char *p = work;
    int port;
    int i;

    if (arg[0] <= ' ' || arg[0] > '~' || strlen(arg) >= sizeof(work)) {
        return 501;
    }
    strcpy(work, arg + 1);
    for (i = 0; i < 3; i++) {
        field[i] = p;
        p = strchr(p, arg[0]);
        if (p == NULL) {
            return 501;
        }
        *p++ = '\0';
    }
    if (*p != '\0' || field[0][0] == '\0' ||
        strspn(field[0], "0123456789") != strlen(field[0])) {
        return 501;
    }
    if (strcmp(field[0], controlProtocol()) != 0) {
        return 522;
    }

    if (parseAddr(field[1], out) < 0 || out->ss_family != gSession.peer.ss_family ||
        strlen(field[2]) > 5 || strspn(field[2], "0123456789") != strlen(field[2])) {
        return 501;
    }
    port = atoi(field[2]);
    if (port < 1 || port > 65535) {
        return 501;
    }
    setAddrPort(out, (unsigned short)port);
    return 0;
}

/** Parse a PORT argument, h1,h2,h3,h4,p1,p2. Returns 0, or 501 if it is malformed. */
static int parsePort(const char *arg, struct sockaddr_storage *out) {
    char work[BUF_SIZE];
    unsigned int port;

    snprintf(work, sizeof(work), "%s", arg);
    if (parseAddr(convertStrToAddr(work, &port), out) < 0) {
        return 501;
    }
    setAddrPort(out, (unsigned short)port);
    return 0;
}

/**
 * PORT and EPRT: connect to the client's data port for active mode. The address
 * in the argument is only compared with the control connection's peer, never
 * dialled, so the server cannot be sent elsewhere (FTP bounce, RFC 2577).
 */
int execPort(int connfd, int extended, const char *arg) {
    const char *cmd = extended ? "EPRT" : "PORT";
    int isIpv4 = gSession.peer.ss_family == AF_INET;
    struct sockaddr_storage target;  // what the client asked for
    struct sockaddr_storage addr;    // what is dialled
    struct sockaddr_storage local;
    socklen_t localLen = sizeof(local);
    char ip[INET6_ADDRSTRLEN];
    char msg[256];
    int rc;

    if (gSession.epsvOnly) {
        snprintf(msg, sizeof(msg), "%s is not allowed after EPSV ALL.", cmd);
        return sendReply(connfd, 503, msg);
    }
    if (!extended && !isIpv4) {
        return sendReply(connfd, 522, "PORT supports only IPv4, use EPRT.");
    }

    if (arg == NULL) {
        arg = "";
    }
    rc = extended ? parseEprt(arg, &target) : parsePort(arg, &target);
    if (rc == 522) {
        return sendWrongProtocol(connfd);
    }
    if (rc != 0) {
        snprintf(msg, sizeof(msg), "Syntax error in %s arguments.", cmd);
        return sendReply(connfd, rc, msg);
    }
    if (!sameHost(&target, &gSession.peer) || addrPort(&target) < 1024) {
        addrToStr(&gSession.peer, ip, sizeof(ip));
        snprintf(msg, sizeof(msg), "%s must use your own address %s and a port of 1024 or above; "
                 "behind NAT use %s.", cmd, ip, isIpv4 ? "PASV or EPSV" : "EPSV");
        return sendReply(connfd, 500, msg);
    }

    closeDataConn();

    addr = gSession.peer;
    setAddrPort(&addr, addrPort(&target));
    // Leave from the address the client knows, so it can tell who is connecting.
    if (getsockname(connfd, (struct sockaddr *)&local, &localLen) == 0) {
        gSession.dataConnfd = connectAddr(&addr, &local, PORT_CONNECT_TIMEOUT_MS);
    }
    if (gSession.dataConnfd < 0) {
        snprintf(msg, sizeof(msg), "Cannot connect to your data port; behind NAT or a firewall use %s.",
                 isIpv4 ? "PASV or EPSV" : "EPSV");
        return sendReply(connfd, 425, msg);
    }

    setDataTimeout(gSession.dataConnfd);
    snprintf(msg, sizeof(msg), "%s command performed successfully.", cmd);
    return sendReply(connfd, 200, msg);
}
