// I/O helpers shared by the server and the client

#include "io.h"

#include <unistd.h>

/** Write exactly len bytes to fd. */
int write_full(int fd, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    size_t left = len;

    while (left > 0) {
        ssize_t w = write(fd, p, left);
        if (w <= 0) {
            return -1;
        }
        p += (size_t)w;
        left -= (size_t)w;
    }
    return 0;
}
