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
    struct tls_conn *conn;
} s_tls[2];

static const volatile sig_atomic_t *s_interrupt; // set by net_set_interrupt

/**
 * From now on let a signal handler end every wait on a TLS connection, which
 * then fails with EINTR, by setting flag. Without this call, as in the server,
 * signals do not end a wait.
 */
void net_set_interrupt(const volatile sig_atomic_t *flag) {
    s_interrupt = flag;
}

/** Return whether the flag of net_set_interrupt is set. */
int net_interrupted(void) {
    return s_interrupt != NULL && *s_interrupt;
}

/** Return the TLS connection on a descriptor, or NULL if it is plain. */
static struct tls_conn *find_tls(int fd) {
    int i;

    for (i = 0; i < 2; i++) {
        if (s_tls[i].conn != NULL && s_tls[i].fd == fd) {
            return s_tls[i].conn;
        }
    }
    return NULL;
}

/**
 * Use TLS for everything sent and received on fd from now on, until net_close.
 * Takes over conn. Returns -1, freeing it, if there are two such connections already.
 */
int net_start_tls(int fd, struct tls_conn *conn) {
    int i;

    for (i = 0; i < 2; i++) {
        if (s_tls[i].conn == NULL) {
            s_tls[i].fd = fd;
            s_tls[i].conn = conn;
            return 0;
        }
    }
    tls_conn_free(conn);
    return -1;
}

/** Return whether a connection uses TLS. */
int net_is_tls(int fd) {
    return find_tls(fd) != NULL;
}

/** Milliseconds on a clock that never jumps. */
long long monotonic_ms(void) {
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/** Read up to len bytes. Returns 0 at the end of the stream and -1 if it failed or was cut off. */
ssize_t net_read(int fd, void *buf, size_t len) {
    struct tls_conn *conn = find_tls(fd);

    return conn != NULL ? tls_read(conn, buf, len, 1) : read(fd, buf, len);
}

/** Return whether bytes that were already received wait in memory, where poll() cannot see them. */
int net_pending(int fd) {
    struct tls_conn *conn = find_tls(fd);

    return conn != NULL && tls_pending(conn);
}

/**
 * Like net_read, but wait at most timeout_ms in total, however slowly the bytes
 * arrive, and then return -1 with errno ETIMEDOUT. With no time left nothing
 * is read, even if there is input.
 */
ssize_t net_read_within(int fd, void *buf, size_t len, long long timeout_ms) {
    struct tls_conn *conn = find_tls(fd);
    long long deadline = monotonic_ms() + timeout_ms;
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    long long left;
    ssize_t got;
    int n;

    while ((left = deadline - monotonic_ms()) > 0) {
        n = net_pending(fd) ? 1 : poll(&pfd, 1, (int)left);
        if (n > 0) {
            got = conn != NULL ? tls_read(conn, buf, len, 0) : read(fd, buf, len);
            if (conn == NULL || got >= 0 || errno != EAGAIN) {
                return got;
            }
            continue;                // only a part of a TLS record has arrived
        }
        if (n < 0 && (errno != EINTR || net_interrupted())) {
            return -1;
        }
    }
    errno = ETIMEDOUT;
    return -1;
}

/** Write exactly len bytes. */
int net_write_full(int fd, const void *buf, size_t len) {
    struct tls_conn *conn = find_tls(fd);

    return conn != NULL ? tls_write_full(conn, buf, len) : write_full(fd, buf, len);
}

/**
 * After an upload: tell the peer that everything was sent, and read until it
 * ends its side too, for at most timeout_ms. Closing a socket that has unread
 * bytes, such as a session ticket or the peer's own end, resets the connection
 * and may destroy what the peer has not read yet. Does nothing on a plain
 * connection, which a close ends. Returns -1 if the end could not be sent.
 */
int net_finish(int fd, long long timeout_ms) {
    struct tls_conn *conn = find_tls(fd);
    long long deadline = monotonic_ms() + timeout_ms;
    char rest[1024];

    if (conn == NULL) {
        return 0;
    }
    if (tls_shutdown(conn) < 0) {
        return -1;
    }
    shutdown(fd, SHUT_WR);
    while (!net_interrupted() && net_read_within(fd, rest, sizeof(rest), deadline - monotonic_ms()) > 0) {
    }
    return 0;
}

/**
 * Close a connection. Pass clean only if everything was sent, so that the peer
 * can tell a complete stream from one that was cut off. Returns -1 if a clean
 * end could not be sent; the descriptor is closed in any case.
 */
int net_close(int fd, int clean) {
    int rc = 0;
    int i;

    for (i = 0; i < 2; i++) {
        if (s_tls[i].conn != NULL && s_tls[i].fd == fd) {
            rc = clean ? tls_shutdown(s_tls[i].conn) : 0;
            tls_conn_free(s_tls[i].conn);
            s_tls[i].conn = NULL;
        }
    }
    close(fd);
    return rc;
}
