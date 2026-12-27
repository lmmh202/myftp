// active and passive data connection setup

#include "control.h"

/** Bind the listening socket to a randomly chosen data port on addr. */
unsigned short pickDataPort(int listenfd, struct sockaddr_storage *addr) {
    unsigned short port;
    int attempt;

    srand((unsigned int)time(NULL) ^ (unsigned int)getpid());

    for (attempt = 0; attempt < DATA_PORT_TRIES; attempt++) {
        port = (unsigned short)(DATA_PORT_MIN +
                                (rand() % (DATA_PORT_MAX - DATA_PORT_MIN + 1)));
        setAddrPort(addr, port);
        if (bind(listenfd, (struct sockaddr *)addr, addrLen(addr)) == 0) {
            return port;
        }
        if (errno != EADDRINUSE) {
            return 0;
        }
    }
    return 0;
}

/**
 * Announce the listening address with PORT h1,h2,h3,h4,p1,p2 on IPv4 or
 * EPRT |2|address|port| on IPv6. Returns the reply code or -1.
 */
static int announceDataPort(const struct sockaddr_storage *addr) {
    char ip[INET6_ADDRSTRLEN];
    char line[FTP_LINE_CAP];
    unsigned int port = addrPort(addr);
    char *dot;

    addrToStr(addr, ip, sizeof(ip));
    if (addr->ss_family == AF_INET6) {
        snprintf(line, sizeof(line), "EPRT |2|%s|%u|\r\n", ip, port);
    } else {
        while ((dot = strchr(ip, '.')) != NULL) {
            *dot = ',';
        }
        snprintf(line, sizeof(line), "PORT %s,%u,%u\r\n", ip, port / 256, port % 256);
    }
    return sendFtpLine(line);
}

/**
 * Active mode, before the transfer command: listen on the control connection's
 * local address and announce it. Returns the listening socket, or -1 after
 * reporting the reason.
 */
int listenDataPort(void) {
    struct sockaddr_storage addr;
    socklen_t len = sizeof(addr);
    int fd = -1;

    // Non-blocking, so a connection that is gone by the time of accept cannot hang the client.
    if (getsockname(gSockfd, (struct sockaddr *)&addr, &len) < 0 ||
        (fd = socket(addr.ss_family, SOCK_STREAM, 0)) < 0 || pickDataPort(fd, &addr) == 0 ||
        listen(fd, 1) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
        writeErrno("cannot open a data port");
        if (fd >= 0) {
            close(fd);
        }
        return -1;
    }
    if (announceDataPort(&addr) != 200) {
        writeError("Error: the server did not accept the data port\n");
        close(fd);
        return -1;
    }
    return fd;
}

/** Return whether an address belongs to the host at the other end of the control connection. */
static int isServerHost(const struct sockaddr_storage *peer) {
    struct sockaddr_storage server;
    socklen_t len = sizeof(server);

    return getpeername(gSockfd, (struct sockaddr *)&server, &len) == 0 && sameHost(peer, &server);
}

/** Milliseconds on a clock that never jumps. */
static long long nowMs(void) {
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/**
 * Active mode, after the transfer command: wait for the server to connect.
 * Some servers connect at PORT, some after the command, and some only answer
 * with an error, so the control connection is watched too. *code is set to the
 * last reply read, or left at 0 if there was none. Returns the data socket, or
 * -1 on a final reply, a lost control connection, SIGINT or ACCEPT_TIMEOUT_MS.
 */
int acceptDataConn(int listenfd, int *code) {
    struct pollfd pfds[2];
    struct sockaddr_storage peer;
    socklen_t len;
    long long deadline = nowMs() + ACCEPT_TIMEOUT_MS;
    long long left;
    int fd;
    int n;

    pfds[0].fd = listenfd;
    pfds[0].events = POLLIN;
    pfds[1].fd = gSockfd;
    pfds[1].events = POLLIN;
    while (!gSigint) {
        left = deadline - nowMs();
        n = poll(pfds, 2, left > 0 ? (int)left : 0);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            writeError("Error: the server opened no data connection\n");
            gAbandonedXfer = 1;
            return -1;
        }
        if (pfds[0].revents != 0) {
            memset(&peer, 0, sizeof(peer)); // BSD may leave it unset if the peer is already gone
            len = sizeof(peer);
            fd = accept(listenfd, (struct sockaddr *)&peer, &len);
            if (fd >= 0 && isServerHost(&peer) && fcntl(fd, F_SETFL, 0) == 0) {
                return fd;           // blocking again: BSD passes O_NONBLOCK on
            }
            if (fd >= 0) {
                writeError("Ignored a data connection that is not from the server.\n");
                close(fd);
            }
        } else if (pfds[1].revents != 0) {
            *code = readReplyCode();
            if (*code / 100 != 1) {
                return -1;
            }
        }
    }
    return -1;
}

/**
 * Send PASV or EPSV and return its reply code, which is success if it worked.
 * After a transfer that was given up, the server may answer that one first,
 * with at most one final reply; skip it. A 50x or 522 reply is about the
 * command itself, so it can only be meant for this one.
 */
static int requestPassive(const char *line, int success) {
    int code = sendFtpLine(line);

    while (gAbandonedXfer && code > 0 && code != success && code / 10 != 50 && code != 522) {
        if (code >= 200) {
            gAbandonedXfer = 0;
        }
        code = readReplyCode();
    }
    gAbandonedXfer = 0;
    return code;
}

/** Return the port of a 227 reply, (h1,h2,h3,h4,p1,p2), or 0 if it is malformed. */
static unsigned short parsePasvReply(const char *reply) {
    const char *paren = strchr(reply, '(');
    unsigned int f[6];

    if (paren == NULL ||
        sscanf(paren, "(%u,%u,%u,%u,%u,%u)", &f[0], &f[1], &f[2], &f[3], &f[4],
               &f[5]) != 6 || f[4] > 255 || f[5] > 255) {
        return 0;
    }
    return (unsigned short)(f[4] * 256 + f[5]);
}

/**
 * Return the port of a 229 reply, or 0 if it is malformed. RFC 2428 allows only
 * (<d><d><d><port><d>), where d is one printable character, usually '|'. A digit
 * is refused, because it could not be told from the port.
 */
static unsigned short parseEpsvReply(const char *reply) {
    const char *p = strchr(reply, '(');
    unsigned int port = 0;
    int digits;
    char d;

    if (p == NULL) {
        return 0;
    }
    d = p[1];
    if (d < 33 || d > 126 || (d >= '0' && d <= '9') || p[2] != d || p[3] != d) {
        return 0;
    }
    p += 4;
    for (digits = 0; digits < 5 && *p >= '0' && *p <= '9'; digits++) {
        port = port * 10 + (unsigned int)(*p++ - '0');
    }
    if (p[0] != d || p[1] != ')' || port > 65535) {
        return 0;
    }
    return (unsigned short)port;
}

/**
 * Passive mode: connect to the port announced for PASV (IPv4) or EPSV (IPv6),
 * always at the control connection's peer. The IP in a PASV reply is ignored so
 * that NAT and Docker setups keep working. Returns the data socket, or -1 after
 * reporting the reason.
 */
int setupDataPassive(void) {
    struct sockaddr_storage server;
    struct sockaddr_storage local;
    socklen_t serverLen = sizeof(server);
    socklen_t localLen = sizeof(local);
    unsigned short port;
    int isIpv6;
    int success;
    int code;
    int fd;

    if (getpeername(gSockfd, (struct sockaddr *)&server, &serverLen) < 0 ||
        getsockname(gSockfd, (struct sockaddr *)&local, &localLen) < 0) {
        writeErrno("cannot open the data connection");
        return -1;
    }
    isIpv6 = server.ss_family == AF_INET6;
    success = isIpv6 ? 229 : 227;
    code = requestPassive(isIpv6 ? "EPSV\r\n" : "PASV\r\n", success);
    if (code < 0) {
        writeError("Error: socket I/O failed\n");
        return -1;
    }
    if (code != success) {
        writeError(isIpv6 ? "Error: the server refused EPSV, which passive mode needs over IPv6. "
                            "Try \"passive off\" or the server's IPv4 address.\n"
                          : "Error: the server refused passive mode. Try \"passive off\".\n");
        return -1;
    }
    port = isIpv6 ? parseEpsvReply(gLastReply) : parsePasvReply(gLastReply);
    if (port == 0) {
        writeError("Error: the server announced no usable data port\n");
        return -1;
    }

    // Leave from the control connection's address: servers refuse data connections from
    // any other, and an IPv6 host may have several.
    setAddrPort(&server, port);
    fd = connectAddr(&server, &local, DATA_CONNECT_TIMEOUT_MS);
    if (fd < 0 && !gSigint) {
        writeErrno("cannot open the data connection");
    }
    return fd;
}
