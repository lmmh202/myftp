// TLS connections with OpenSSL, built only with make TLS=1

#include "tls.h"

#ifdef MYFTP_TLS

#include "net.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>

struct tlsConn {
    SSL *ssl;
    int fd;                          // non-blocking; this file does the waiting
    int failed;                      // 1 once nothing more can be sent or received
};

static SSL_CTX *sServerCtx;          // certificate, key and ticket keys; inherited by every session
static char sError[256] = "";        // why the last call failed

/** Return why the last load or handshake failed. It never contains key material. */
const char *tlsError(void) {
    return sError;
}

/** Remember the first error that OpenSSL queued, or fallback. */
static void setError(const char *what, const char *fallback) {
    unsigned long code = ERR_peek_error();
    const char *reason = NULL;

    if (code != 0) {
        reason = ERR_GET_LIB(code) == ERR_LIB_SYS ? strerror(ERR_GET_REASON(code))
                                                  : ERR_reason_error_string(code);
    }
    snprintf(sError, sizeof(sError), "%s: %s", what, reason != NULL ? reason : fallback);
    ERR_clear_error();
}

/** Return 1: this program was built with TLS. */
int tlsBuilt(void) {
    return 1;
}

/** Refuse a key with a passphrase, for which OpenSSL would ask on the terminal. */
static int noPassphrase(char *buf, int size, int forWriting, void *arg) {
    (void)buf;
    (void)size;
    (void)forWriting;
    (void)arg;
    return -1;
}

/**
 * Accept clients that send no ALPN list or have "ftp" in it. Others are meant
 * for another service with the same certificate name, such as a browser that an
 * attacker sent here (ALPACA).
 */
static int selectFtp(SSL *ssl, const unsigned char **out, unsigned char *outLen,
                     const unsigned char *in, unsigned int inLen, void *arg) {
    static const unsigned char ftp[] = "\x03" "ftp";
    unsigned char *chosen;

    (void)ssl;
    (void)arg;
    if (SSL_select_next_proto(&chosen, outLen, ftp, sizeof(ftp) - 1, in, inLen) != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    *out = chosen;
    return SSL_TLSEXT_ERR_OK;
}

/**
 * Load the certificate chain and private key for new sessions. On failure
 * return -1 and keep those loaded before.
 */
int tlsLoadServer(const char *certFile, const char *keyFile) {
    SSL_CTX *ctx;

    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL || SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        setError("OpenSSL", "cannot create a context");
        SSL_CTX_free(ctx);
        return -1;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_alpn_select_cb(ctx, selectFtp, NULL);
    SSL_CTX_set_default_passwd_cb(ctx, noPassphrase);

    if (SSL_CTX_use_certificate_chain_file(ctx, certFile) != 1) {
        setError("certificate", "cannot be read");
        SSL_CTX_free(ctx);
        return -1;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, keyFile, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        setError("private key", "cannot be read or does not match the certificate");
        SSL_CTX_free(ctx);
        return -1;
    }

    SSL_CTX_free(sServerCtx);
    sServerCtx = ctx;
    return 0;
}

/** Wait until the socket is ready for what err asks for. Returns 0 on timeout; -1 ms means no limit. */
static int waitReady(int fd, int err, long long timeoutMs) {
    struct pollfd pfd = { .fd = fd, .events = err == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN };
    long long deadline = monotonicMs() + timeoutMs;
    long long left = -1;

    while (timeoutMs < 0 || (left = deadline - monotonicMs()) > 0) {
        if (poll(&pfd, 1, (int)left) > 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * Wait as long as a blocking socket would, which is SO_RCVTIMEO or SO_SNDTIMEO.
 * Returns 0 on timeout or if err is not about waiting.
 */
static int waitLikeSocket(int fd, int err, int option) {
    struct timeval tv = { 0 };
    socklen_t len = sizeof(tv);
    long long ms;

    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
        return 0;
    }
    getsockopt(fd, SOL_SOCKET, option, &tv, &len);
    ms = (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
    return waitReady(fd, err, ms > 0 ? ms : -1);
}

/** Run the handshake within timeoutMs in total, however slowly the peer answers. */
static int handshake(SSL *ssl, int fd, long long timeoutMs) {
    long long deadline = monotonicMs() + timeoutMs;
    long long left;
    int rc;
    int err;

    while ((left = deadline - monotonicMs()) > 0) {
        ERR_clear_error();
        rc = SSL_do_handshake(ssl);
        if (rc == 1) {
            return 0;
        }
        err = SSL_get_error(ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            setError("handshake", "the connection was closed");
            return -1;
        }
        waitReady(fd, err, left);
    }
    snprintf(sError, sizeof(sError), "handshake: timed out");
    return -1;
}

/**
 * Do the server's side of a handshake on a connected socket, with the
 * certificate from tlsLoadServer. Returns NULL if it fails or takes longer than
 * timeoutMs; the caller then has to close the socket, on which nothing else can
 * be sent. Data connections can resume the TLS session of the control
 * connection, but not that of another process.
 */
struct tlsConn *tlsAccept(int fd, int isData, long long timeoutMs) {
    static unsigned char context[SSL_MAX_SID_CTX_LENGTH];
    static int hasContext = 0;
    struct tlsConn *conn = calloc(1, sizeof(*conn));
    int flags = fcntl(fd, F_GETFL);

    ERR_clear_error();
    if (!hasContext) {
        hasContext = RAND_bytes(context, sizeof(context)) == 1;
    }
    if (conn == NULL || sServerCtx == NULL || !hasContext || flags < 0 ||
        fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        (conn->ssl = SSL_new(sServerCtx)) == NULL || SSL_set_fd(conn->ssl, fd) != 1 ||
        SSL_set_session_id_context(conn->ssl, context, sizeof(context)) != 1) {
        setError("handshake", "cannot be started");
        tlsFree(conn);
        return NULL;
    }
    conn->fd = fd;
    // A client that only uploads never reads a ticket sent after the handshake, and
    // closing a socket with unread bytes resets it, which could cut off the upload.
    if (isData) {
        SSL_set_num_tickets(conn->ssl, 0);
    }
    SSL_set_accept_state(conn->ssl);
    if (handshake(conn->ssl, fd, timeoutMs) < 0) {
        tlsFree(conn);
        return NULL;
    }
    return conn;
}

/**
 * Read up to len bytes. Only a close_notify from the peer counts as the end of
 * the stream (0); a connection closed without one was cut off (-1). Without
 * wait, or once SO_RCVTIMEO has passed, return -1 with errno EAGAIN while there
 * is no complete record.
 */
ssize_t tlsRead(struct tlsConn *conn, void *buf, size_t len, int wait) {
    size_t n;
    int err;

    if (conn->failed) {
        errno = ECONNRESET;
        return -1;
    }
    do {
        ERR_clear_error();
        if (SSL_read_ex(conn->ssl, buf, len, &n) == 1) {
            return (ssize_t)n;
        }
        err = SSL_get_error(conn->ssl, 0);
        if (err == SSL_ERROR_ZERO_RETURN) {
            return 0;
        }
    } while (wait && waitLikeSocket(conn->fd, err, SO_RCVTIMEO));

    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        errno = EAGAIN;
        return -1;
    }
    conn->failed = 1;
    errno = ECONNRESET;
    return -1;
}

/** Write exactly len bytes, waiting at most SO_SNDTIMEO each time the socket is full. */
int tlsWriteFull(struct tlsConn *conn, const void *buf, size_t len) {
    size_t n;

    if (conn->failed) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }
    do {
        ERR_clear_error();
        if (SSL_write_ex(conn->ssl, buf, len, &n) == 1) {
            return 0;                // without partial writes, everything was sent
        }
    } while (waitLikeSocket(conn->fd, SSL_get_error(conn->ssl, 0), SO_SNDTIMEO));

    conn->failed = 1;                // a record may be half sent
    return -1;
}

/** Return whether decrypted bytes wait in memory, where poll() cannot see them. */
int tlsPending(const struct tlsConn *conn) {
    return SSL_pending(conn->ssl) > 0;
}

/** Tell the peer that everything was sent (close_notify), without waiting for its own. */
int tlsShutdown(struct tlsConn *conn) {
    int rc;

    if (conn->failed) {
        return -1;
    }
    do {
        ERR_clear_error();
        rc = SSL_shutdown(conn->ssl);
    } while (rc < 0 && waitLikeSocket(conn->fd, SSL_get_error(conn->ssl, rc), SO_SNDTIMEO));
    return rc < 0 ? -1 : 0;
}

/** Free a connection without sending anything. The socket stays open. */
void tlsFree(struct tlsConn *conn) {
    if (conn != NULL) {
        SSL_free(conn->ssl);
        free(conn);
    }
}

#else // the default build has no TLS and needs no library

int tlsBuilt(void) {
    return 0;
}

const char *tlsError(void) {
    return "this program was built without TLS";
}

int tlsLoadServer(const char *certFile, const char *keyFile) {
    (void)certFile;
    (void)keyFile;
    return -1;
}

struct tlsConn *tlsAccept(int fd, int isData, long long timeoutMs) {
    (void)fd;
    (void)isData;
    (void)timeoutMs;
    return NULL;
}

ssize_t tlsRead(struct tlsConn *conn, void *buf, size_t len, int wait) {
    (void)conn;
    (void)buf;
    (void)len;
    (void)wait;
    return -1;
}

int tlsWriteFull(struct tlsConn *conn, const void *buf, size_t len) {
    (void)conn;
    (void)buf;
    (void)len;
    return -1;
}

int tlsPending(const struct tlsConn *conn) {
    (void)conn;
    return 0;
}

int tlsShutdown(struct tlsConn *conn) {
    (void)conn;
    return -1;
}

void tlsFree(struct tlsConn *conn) {
    (void)conn;
}

#endif
