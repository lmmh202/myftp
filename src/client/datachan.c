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

/** Bind the listening socket to a randomly chosen data port on addr. */
unsigned short pickDataPort(int listenfd, struct sockaddr_in *addr) {
    unsigned short port;
    int attempt;

    srand((unsigned int)time(NULL) ^ (unsigned int)getpid());

    for (attempt = 0; attempt < DATA_PORT_TRIES; attempt++) {
        port = (unsigned short)(DATA_PORT_MIN +
                                (rand() % (DATA_PORT_MAX - DATA_PORT_MIN + 1)));
        addr->sin_port = htons(port);
        if (bind(listenfd, (struct sockaddr *)addr, sizeof(*addr)) == 0) {
            return port;
        }
        if (errno != EADDRINUSE) {
            return 0;
        }
    }
    return 0;
}

/**
 * Active mode, before the transfer command: listen on the control connection's
 * local address and announce it with PORT. Returns the listening socket or -1.
 */
int listenDataPort(void) {
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    unsigned short port;             // in [DATA_PORT_MIN, DATA_PORT_MAX]
    char line[FTP_LINE_CAP];
    int fd;

    if (getsockname(gSockfd, (struct sockaddr *)&addr, &len) < 0) {
        return -1;
    }
    fd = socket(addr.sin_family, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    // Non-blocking, so a connection that is gone by the time of accept cannot hang the client.
    port = pickDataPort(fd, &addr);
    if (port == 0 || listen(fd, 1) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0 ||
        formatFtpLine(line, sizeof(line), "PORT",
                      convertAddrToStr((unsigned long)addr.sin_addr.s_addr, port)) < 0 ||
        sendFtpLine(line) != 200) {
        close(fd);
        return -1;
    }
    return fd;
}

/** Return whether an address belongs to the host at the other end of the control connection. */
static int isServerHost(const struct sockaddr_storage *peer) {
    struct sockaddr_storage server;
    socklen_t len = sizeof(server);

    return getpeername(gSockfd, (struct sockaddr *)&server, &len) == 0 &&
           peer->ss_family == AF_INET && server.ss_family == AF_INET &&
           ((const struct sockaddr_in *)peer)->sin_addr.s_addr ==
               ((const struct sockaddr_in *)&server)->sin_addr.s_addr;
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
 * Send PASV and return its reply code. After a transfer that was given up, the
 * server may answer that one first, with at most one final reply; skip it. A
 * 50x reply is about the command itself, so it can only be meant for PASV.
 */
static int requestPassive(void) {
    int code = sendFtpLine("PASV\r\n");

    while (gAbandonedXfer && code > 0 && code != 227 && code / 10 != 50) {
        if (code >= 200) {
            gAbandonedXfer = 0;
        }
        code = readReplyCode();
    }
    gAbandonedXfer = 0;
    return code;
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

    if (requestPassive() != 227) {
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
