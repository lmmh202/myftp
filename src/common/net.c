// reading, writing and closing control and data connections

#include "net.h"
#include "io.h"

#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

// The connections that use TLS: at most a control and a data connection. A slot is free if conn is NULL.
static struct {
    int fd;
    struct tlsConn *conn;
} sTls[2];

static const volatile sig_atomic_t *sInterrupt; // set by netSetInterrupt

/**
 * From now on let a signal handler end every wait on a TLS connection, which
 * then fails with EINTR, by setting flag. Without this call, as in the server,
 * signals do not end a wait.
 */
void netSetInterrupt(const volatile sig_atomic_t *flag) {
    sInterrupt = flag;
}

/** Return whether the flag of netSetInterrupt is set. */
int netInterrupted(void) {
    return sInterrupt != NULL && *sInterrupt;
}

/** Return the TLS connection on a descriptor, or NULL if it is plain. */
static struct tlsConn *findTls(int fd) {
    int i;

    for (i = 0; i < 2; i++) {
        if (sTls[i].conn != NULL && sTls[i].fd == fd) {
            return sTls[i].conn;
        }
    }
    return NULL;
}

/**
 * Use TLS for everything sent and received on fd from now on, until netClose.
 * Takes over conn. Returns -1, freeing it, if there are two such connections already.
 */
int netStartTls(int fd, struct tlsConn *conn) {
    int i;

    for (i = 0; i < 2; i++) {
        if (sTls[i].conn == NULL) {
            sTls[i].fd = fd;
            sTls[i].conn = conn;
            return 0;
        }
    }
    tlsFree(conn);
    return -1;
}

/** Return whether a connection uses TLS. */
int netIsTls(int fd) {
    return findTls(fd) != NULL;
}

/** Milliseconds on a clock that never jumps. */
long long monotonicMs(void) {
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/** Read up to len bytes. Returns 0 at the end of the stream and -1 if it failed or was cut off. */
ssize_t netRead(int fd, void *buf, size_t len) {
    struct tlsConn *conn = findTls(fd);

    return conn != NULL ? tlsRead(conn, buf, len, 1) : read(fd, buf, len);
}

/** Return whether bytes that were already received wait in memory, where poll() cannot see them. */
int netPending(int fd) {
    struct tlsConn *conn = findTls(fd);

    return conn != NULL && tlsPending(conn);
}

/**
 * Like netRead, but wait at most timeoutMs in total, however slowly the bytes
 * arrive, and then return -1 with errno ETIMEDOUT. With no time left nothing
 * is read, even if there is input.
 */
ssize_t netReadWithin(int fd, void *buf, size_t len, long long timeoutMs) {
    struct tlsConn *conn = findTls(fd);
    long long deadline = monotonicMs() + timeoutMs;
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    long long left;
    ssize_t got;
    int n;

    while ((left = deadline - monotonicMs()) > 0) {
        n = netPending(fd) ? 1 : poll(&pfd, 1, (int)left);
        if (n > 0) {
            got = conn != NULL ? tlsRead(conn, buf, len, 0) : read(fd, buf, len);
            if (conn == NULL || got >= 0 || errno != EAGAIN) {
                return got;
            }
            continue;                // only a part of a TLS record has arrived
        }
        if (n < 0 && (errno != EINTR || netInterrupted())) {
            return -1;
        }
    }
    errno = ETIMEDOUT;
    return -1;
}

/** Write exactly len bytes. */
int netWriteFull(int fd, const void *buf, size_t len) {
    struct tlsConn *conn = findTls(fd);

    return conn != NULL ? tlsWriteFull(conn, buf, len) : writeFull(fd, buf, len);
}

/**
 * After an upload: tell the peer that everything was sent, and read until it
 * ends its side too, for at most timeoutMs. Closing a socket that has unread
 * bytes, such as a session ticket or the peer's own end, resets the connection
 * and may destroy what the peer has not read yet. Does nothing on a plain
 * connection, which a close ends. Returns -1 if the end could not be sent.
 */
int netFinish(int fd, long long timeoutMs) {
    struct tlsConn *conn = findTls(fd);
    long long deadline = monotonicMs() + timeoutMs;
    char rest[1024];

    if (conn == NULL) {
        return 0;
    }
    if (tlsShutdown(conn) < 0) {
        return -1;
    }
    shutdown(fd, SHUT_WR);
    while (!netInterrupted() && netReadWithin(fd, rest, sizeof(rest), deadline - monotonicMs()) > 0) {
    }
    return 0;
}

/**
 * Close a connection. Pass clean only if everything was sent, so that the peer
 * can tell a complete stream from one that was cut off. Returns -1 if a clean
 * end could not be sent; the descriptor is closed in any case.
 */
int netClose(int fd, int clean) {
    int rc = 0;
    int i;

    for (i = 0; i < 2; i++) {
        if (sTls[i].conn != NULL && sTls[i].fd == fd) {
            rc = clean ? tlsShutdown(sTls[i].conn) : 0;
            tlsFree(sTls[i].conn);
            sTls[i].conn = NULL;
        }
    }
    close(fd);
    return rc;
}
