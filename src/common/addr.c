// IPv4 and IPv6 address helpers shared by the server and the client

#include "addr.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <unistd.h>

/** Return the length to pass to bind() or connect(). */
socklen_t addr_len(const struct sockaddr_storage *a) {
    return a->ss_family == AF_INET6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
}

/** Return the port in host byte order. */
unsigned short addr_port(const struct sockaddr_storage *a) {
    return ntohs(a->ss_family == AF_INET6 ? ((const struct sockaddr_in6 *)a)->sin6_port
                                          : ((const struct sockaddr_in *)a)->sin_port);
}

/** Set the port, given in host byte order. */
void set_addr_port(struct sockaddr_storage *a, unsigned short port) {
    if (a->ss_family == AF_INET6) {
        ((struct sockaddr_in6 *)a)->sin6_port = htons(port);
    } else {
        ((struct sockaddr_in *)a)->sin_port = htons(port);
    }
}

/** Return the bytes of the address itself, without port and scope. */
static const unsigned char *addr_bytes(const struct sockaddr_storage *a) {
    return a->ss_family == AF_INET6
               ? (const unsigned char *)&((const struct sockaddr_in6 *)a)->sin6_addr
               : (const unsigned char *)&((const struct sockaddr_in *)a)->sin_addr;
}

/** Return the number of bits in an address of this family. */
static unsigned int addr_bits(const struct sockaddr_storage *a) {
    return a->ss_family == AF_INET6 ? 128 : 32;
}

/**
 * Return whether two addresses are of the same family and agree in their first
 * bits. A prefix longer than the address matches nothing.
 */
int same_prefix(const struct sockaddr_storage *a, const struct sockaddr_storage *b, unsigned int bits) {
    const unsigned char *x = addr_bytes(a);
    const unsigned char *y = addr_bytes(b);
    unsigned int whole = bits / 8;
    unsigned int rest = bits % 8;

    if (a->ss_family != b->ss_family || bits > addr_bits(a) || memcmp(x, y, whole) != 0) {
        return 0;
    }
    return rest == 0 || (x[whole] ^ y[whole]) >> (8 - rest) == 0;
}

/**
 * Return whether two addresses name the same host, whatever their ports. The
 * same link-local address on two links is two hosts, so scopes must agree too;
 * an address parsed from text has scope 0, which means unknown and matches any.
 */
int same_host(const struct sockaddr_storage *a, const struct sockaddr_storage *b) {
    const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)a;
    const struct sockaddr_in6 *b6 = (const struct sockaddr_in6 *)b;

    if (!same_prefix(a, b, addr_bits(a))) {
        return 0;
    }
    return a->ss_family != AF_INET6 || !IN6_IS_ADDR_LINKLOCAL(&a6->sin6_addr) ||
           a6->sin6_scope_id == 0 || b6->sin6_scope_id == 0 ||
           a6->sin6_scope_id == b6->sin6_scope_id;
}

/** Parse a numeric address of either family, with port 0. Returns -1 if it is neither. */
int parse_addr(const char *text, struct sockaddr_storage *out) {
    memset(out, 0, sizeof(*out));
    if (inet_pton(AF_INET, text, &((struct sockaddr_in *)out)->sin_addr) == 1) {
        out->ss_family = AF_INET;
        return 0;
    }
    if (inet_pton(AF_INET6, text, &((struct sockaddr_in6 *)out)->sin6_addr) == 1) {
        out->ss_family = AF_INET6;
        return 0;
    }
    return -1;
}

/** Write an address as text without port or scope; INET6_ADDRSTRLEN bytes are enough. */
void addr_to_str(const struct sockaddr_storage *a, char *out, size_t out_sz) {
    if (inet_ntop(a->ss_family, addr_bytes(a), out, (socklen_t)out_sz) == NULL && out_sz > 0) {
        out[0] = '\0';
    }
}

/**
 * Connect to an address, waiting at most timeout_ms. With from, the connection
 * leaves from that local address, on any port. Returns a blocking socket, or -1
 * with errno set. A handled signal ends the wait with EINTR.
 */
int connect_addr(const struct sockaddr_storage *to, const struct sockaddr_storage *from, int timeout_ms) {
    struct sockaddr_storage local;
    struct pollfd pfd;
    int flags;
    int err = 0;
    socklen_t err_len = sizeof(err);
    int n;
    int fd = socket(to->ss_family, SOCK_STREAM, 0);

    if (fd < 0) {
        return -1;
    }
    if (from != NULL) {
        local = *from;
        set_addr_port(&local, 0);
        if (bind(fd, (struct sockaddr *)&local, addr_len(&local)) < 0) {
            goto fail;
        }
    }
    flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        goto fail;
    }
    if (connect(fd, (const struct sockaddr *)to, addr_len(to)) < 0) {
        if (errno != EINPROGRESS) {
            goto fail;
        }
        pfd.fd = fd;
        pfd.events = POLLOUT;
        n = poll(&pfd, 1, timeout_ms);
        if (n == 0) {
            errno = ETIMEDOUT;
        }
        if (n <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &err_len) < 0) {
            goto fail;
        }
        if (err != 0) {
            errno = err;
            goto fail;
        }
    }
    if (fcntl(fd, F_SETFL, flags) < 0) {
        goto fail;
    }
    return fd;

fail:
    err = errno;
    close(fd);
    errno = err;
    return -1;
}
