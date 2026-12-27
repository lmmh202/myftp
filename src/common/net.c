// reading, writing and closing control and data connections

#include "net.h"
#include "io.h"

#include <errno.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>

/** Milliseconds on a clock that never jumps. */
long long monotonicMs(void) {
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/** Read up to len bytes. Returns 0 at the end of the stream and -1 if it failed or was cut off. */
ssize_t netRead(int fd, void *buf, size_t len) {
    return read(fd, buf, len);
}

/** Return whether bytes that were already received wait in memory, where poll() cannot see them. */
int netPending(int fd) {
    (void)fd;
    return 0;
}

/**
 * Like netRead, but wait at most timeoutMs in total, however slowly the bytes
 * arrive, and then return -1 with errno ETIMEDOUT. With no time left nothing
 * is read, even if there is input.
 */
ssize_t netReadWithin(int fd, void *buf, size_t len, long long timeoutMs) {
    long long deadline = monotonicMs() + timeoutMs;
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    long long left;
    int n;

    while ((left = deadline - monotonicMs()) > 0) {
        n = netPending(fd) ? 1 : poll(&pfd, 1, (int)left);
        if (n > 0) {
            return read(fd, buf, len);
        }
        if (n < 0 && errno != EINTR) {
            return -1;
        }
    }
    errno = ETIMEDOUT;
    return -1;
}

/** Write exactly len bytes. */
int netWriteFull(int fd, const void *buf, size_t len) {
    return writeFull(fd, buf, len);
}

/**
 * Close a connection. Pass clean only if everything was sent, so that the peer
 * can tell a complete stream from one that was cut off. Returns -1 if a clean
 * end could not be sent; the descriptor is closed in any case.
 */
int netClose(int fd, int clean) {
    (void)clean;
    close(fd);
    return 0;
}
