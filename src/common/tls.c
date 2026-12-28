// TLS connections with OpenSSL, built only with make TLS=1

#include "tls.h"

#ifdef MYFTP_TLS

#include "addr.h"
#include "net.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>

struct tls_conn {
    SSL *ssl;
    int fd;                          // non-blocking; this file does the waiting
    int failed;                      // 1 once nothing more can be sent or received
    int is_data;
};

static SSL_CTX *s_server_ctx;        // certificate, key and ticket keys; inherited by every session
static SSL_CTX *s_client_ctx;        // trusted certificates
static SSL_SESSION *s_session;       // client: the control connection's, resumed by data connections
static char s_error[256] = "";       // why the last call failed

/** Return why the last load or handshake failed. It never contains key material. */
const char *tls_error(void) {
    return s_error;
}

/** Remember the first error that OpenSSL queued, or fallback. */
static void set_error(const char *what, const char *fallback) {
    unsigned long code = ERR_peek_error();
    const char *reason = NULL;

    if (code != 0) {
        reason = ERR_GET_LIB(code) == ERR_LIB_SYS ? strerror(ERR_GET_REASON(code))
                                                  : ERR_reason_error_string(code);
    }
    snprintf(s_error, sizeof(s_error), "%s: %s", what, reason != NULL ? reason : fallback);
    ERR_clear_error();
}

/** Return 1: this program was built with TLS. */
int tls_built(void) {
    return 1;
}

/** Refuse a key with a passphrase, for which OpenSSL would ask on the terminal. */
static int no_passphrase(char *buf, int size, int for_writing, void *arg) {
    (void)buf;
    (void)size;
    (void)for_writing;
    (void)arg;
    return -1;
}

/**
 * Accept clients that send no ALPN list or have "ftp" in it. Others are meant
 * for another service with the same certificate name, such as a browser that an
 * attacker sent here (ALPACA).
 */
static int select_ftp(SSL *ssl, const unsigned char **out, unsigned char *out_len,
                      const unsigned char *in, unsigned int in_len, void *arg) {
    static const unsigned char ftp[] = "\x03" "ftp";
    unsigned char *chosen;

    (void)ssl;
    (void)arg;
    if (SSL_select_next_proto(&chosen, out_len, ftp, sizeof(ftp) - 1, in, in_len) != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    *out = chosen;
    return SSL_TLSEXT_ERR_OK;
}

/**
 * Load the certificate chain and private key for new sessions. On failure
 * return -1 and keep those loaded before.
 */
int tls_load_server(const char *cert_file, const char *key_file) {
    SSL_CTX *ctx;

    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL || SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        set_error("OpenSSL", "cannot create a context");
        SSL_CTX_free(ctx);
        return -1;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_alpn_select_cb(ctx, select_ftp, NULL);
    SSL_CTX_set_default_passwd_cb(ctx, no_passphrase);

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) != 1) {
        set_error("certificate", "cannot be read");
        SSL_CTX_free(ctx);
        return -1;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        set_error("private key", "cannot be read or does not match the certificate");
        SSL_CTX_free(ctx);
        return -1;
    }

    SSL_CTX_free(s_server_ctx);
    s_server_ctx = ctx;
    return 0;
}

/**
 * Keep the newest session of the control connection. With TLS 1.3 it arrives
 * after the handshake, while the first replies are read. Some servers accept a
 * data connection only if it resumes this session.
 */
static int keep_session(SSL *ssl, SSL_SESSION *session) {
    const struct tls_conn *conn = SSL_get_app_data(ssl);

    if (conn == NULL || conn->is_data) {
        return 0;
    }
    SSL_SESSION_free(s_session);
    s_session = session;
    return 1;                        // took over the reference
}

/** Return a non-empty environment variable, or NULL. */
static const char *env_path(const char *name) {
    const char *v = getenv(name);

    return (v != NULL && v[0] != '\0') ? v : NULL;
}

/** Return whether a directory has any visible entries. */
static int has_entries(const char *path) {
    DIR *dir = opendir(path);
    struct dirent *entry;
    int found = 0;

    if (dir == NULL) {
        return 0;
    }
    while (!found && (entry = readdir(dir)) != NULL) {
        found = entry->d_name[0] != '.';
    }
    closedir(dir);
    return found;
}

/**
 * Trust the certificates in SSL_CERT_FILE and SSL_CERT_DIR or, if neither is
 * set, the first list found: OpenSSL's own or that of a common system. A static
 * client was built elsewhere, so OpenSSL's own path may not exist here. Returns
 * -1 with the reason in s_error.
 */
static int load_system_cas(SSL_CTX *ctx) {
    static const char *const files[] = {
        "/etc/ssl/cert.pem",                  // macOS, Alpine, BSD
        "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Arch
        "/etc/pki/tls/certs/ca-bundle.crt",   // Fedora, RHEL
        "/etc/ssl/ca-bundle.pem",             // openSUSE
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    };
    const char *file = env_path(X509_get_default_cert_file_env());
    const char *dir = env_path(X509_get_default_cert_dir_env());
    size_t i;

    if (file != NULL || dir != NULL) {
        if ((file != NULL && SSL_CTX_load_verify_file(ctx, file) != 1) ||
            (dir != NULL && SSL_CTX_load_verify_dir(ctx, dir) != 1)) {
            set_error(file != NULL ? X509_get_default_cert_file_env() : X509_get_default_cert_dir_env(),
                      "cannot be read");
            return -1;
        }
        return 0;
    }

    // A directory is searched only when a certificate is needed, so look into it here.
    dir = X509_get_default_cert_dir();
    if (SSL_CTX_load_verify_file(ctx, X509_get_default_cert_file()) == 1) {
        return 0;
    }
    if (has_entries(dir) && SSL_CTX_load_verify_dir(ctx, dir) == 1) {
        return 0;
    }
    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        if (SSL_CTX_load_verify_file(ctx, files[i]) == 1) {
            return 0;
        }
    }
    ERR_clear_error();
    snprintf(s_error, sizeof(s_error), "no list of trusted certificates was found on this system; "
             "set SSL_CERT_FILE or use -C");
    return -1;
}

/**
 * Prepare for tls_connect: trust the certificates in ca_file, unless it is NULL,
 * and those of the system, which ca_file makes optional. Returns -1 on failure.
 */
int tls_load_client(const char *ca_file) {
    static const unsigned char ftp[] = "\x03" "ftp";
    SSL_CTX *ctx;

    // The OpenSSL configuration of this system may be meant for another version.
    OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);
    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL || SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_alpn_protos(ctx, ftp, sizeof(ftp) - 1) != 0) {
        set_error("OpenSSL", "cannot create a context");
        SSL_CTX_free(ctx);
        return -1;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
    SSL_CTX_sess_set_new_cb(ctx, keep_session);

    if (ca_file != NULL && SSL_CTX_load_verify_file(ctx, ca_file) != 1) {
        set_error(ca_file, "no certificate can be read");
        SSL_CTX_free(ctx);
        return -1;
    }
    if (load_system_cas(ctx) < 0 && ca_file == NULL) {
        SSL_CTX_free(ctx);
        return -1;
    }

    SSL_CTX_free(s_client_ctx);
    s_client_ctx = ctx;
    return 0;
}

/**
 * Wait until the socket is ready for what err asks for. Returns 0 on timeout or
 * if net_interrupted; -1 ms means no limit.
 */
static int wait_ready(int fd, int err, long long timeout_ms) {
    struct pollfd pfd = { .fd = fd, .events = err == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN };
    long long deadline = monotonic_ms() + timeout_ms;
    long long left = -1;

    while (!net_interrupted() && (timeout_ms < 0 || (left = deadline - monotonic_ms()) > 0)) {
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
static int wait_like_socket(int fd, int err, int option) {
    struct timeval tv = { 0 };
    socklen_t len = sizeof(tv);
    long long ms;

    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
        return 0;
    }
    getsockopt(fd, SOL_SOCKET, option, &tv, &len);
    ms = (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
    return wait_ready(fd, err, ms > 0 ? ms : -1);
}

/** Run the handshake within timeout_ms in total, however slowly the peer answers. */
static int handshake(SSL *ssl, int fd, long long timeout_ms) {
    long long deadline = monotonic_ms() + timeout_ms;
    long long left;
    int rc;
    int err;

    while (!net_interrupted() && (left = deadline - monotonic_ms()) > 0) {
        ERR_clear_error();
        rc = SSL_do_handshake(ssl);
        if (rc == 1) {
            return 0;
        }
        err = SSL_get_error(ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            if (SSL_get_verify_result(ssl) != X509_V_OK) {
                snprintf(s_error, sizeof(s_error), "the server's certificate is not trusted: %s",
                         X509_verify_cert_error_string(SSL_get_verify_result(ssl)));
                ERR_clear_error();
            } else {
                set_error("handshake", "the connection was closed");
            }
            return -1;
        }
        wait_ready(fd, err, left);
    }
    snprintf(s_error, sizeof(s_error), "handshake: %s", net_interrupted() ? "interrupted" : "timed out");
    return -1;
}

/**
 * Prepare a TLS connection on a connected socket, which becomes non-blocking.
 * Returns NULL if that fails.
 */
static struct tls_conn *new_conn(SSL_CTX *ctx, int fd, int is_data) {
    struct tls_conn *conn = calloc(1, sizeof(*conn));
    int flags = fcntl(fd, F_GETFL);

    ERR_clear_error();
    if (conn == NULL || ctx == NULL || flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        (conn->ssl = SSL_new(ctx)) == NULL || SSL_set_fd(conn->ssl, fd) != 1 ||
        SSL_set_app_data(conn->ssl, conn) != 1) {
        set_error("handshake", "cannot be started");
        tls_conn_free(conn);
        return NULL;
    }
    conn->fd = fd;
    conn->is_data = is_data;
    return conn;
}

/**
 * Do the server's side of a handshake on a connected socket, with the
 * certificate from tls_load_server. Returns NULL if it fails or takes longer than
 * timeout_ms; the caller then has to close the socket, on which nothing else can
 * be sent. Data connections can resume the TLS session of the control
 * connection, but not that of another process.
 */
struct tls_conn *tls_accept(int fd, int is_data, long long timeout_ms) {
    static unsigned char context[SSL_MAX_SID_CTX_LENGTH];
    static int has_context = 0;
    struct tls_conn *conn;

    if (!has_context) {
        has_context = RAND_bytes(context, sizeof(context)) == 1;
    }
    if ((conn = new_conn(s_server_ctx, fd, is_data)) == NULL) {
        return NULL;
    }
    if (!has_context || SSL_set_session_id_context(conn->ssl, context, sizeof(context)) != 1) {
        set_error("handshake", "cannot be started");
        tls_conn_free(conn);
        return NULL;
    }
    // A client that only uploads never reads a ticket sent after the handshake, and
    // closing a socket with unread bytes resets it, which could cut off the upload.
    if (is_data) {
        SSL_set_num_tickets(conn->ssl, 0);
    }
    SSL_set_accept_state(conn->ssl);
    if (handshake(conn->ssl, fd, timeout_ms) < 0) {
        tls_conn_free(conn);
        return NULL;
    }
    return conn;
}

/**
 * Do the client's side of a handshake on a connected socket, after
 * tls_load_client, and check that the server's certificate is trusted and issued
 * for host, a name or a numeric address. Returns NULL if anything fails or it
 * takes longer than timeout_ms; the caller then has to close the socket. A data
 * connection offers to resume the session of the control connection. A server
 * that accepts proves by that to be the one checked there, and any other has to
 * show its certificate again.
 */
struct tls_conn *tls_connect(int fd, const char *host, int is_data, long long timeout_ms) {
    struct tls_conn *conn;
    struct sockaddr_storage numeric;
    SSL_SESSION *session;
    char name[256];                  // host without a zone or the final dot, which certificates never have
    size_t len = strcspn(host, "%");
    int ok;

    if (len > 0 && host[len - 1] == '.') {
        len--;
    }
    // OpenSSL takes an empty name as "do not check".
    if (len == 0 || len >= sizeof(name)) {
        snprintf(s_error, sizeof(s_error), "handshake: the server name cannot be checked");
        return NULL;
    }
    memcpy(name, host, len);
    name[len] = '\0';

    if ((conn = new_conn(s_client_ctx, fd, is_data)) == NULL) {
        return NULL;
    }
    if (parse_addr(name, &numeric) == 0) {
        ok = X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(conn->ssl), name) == 1;
    } else {
        SSL_set_hostflags(conn->ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        ok = SSL_set1_host(conn->ssl, name) == 1 && SSL_set_tlsext_host_name(conn->ssl, name) == 1;
    }
    if (ok && is_data && s_session != NULL) {
        // A copy, because OpenSSL lets a TLS 1.3 session be used for only one connection.
        session = SSL_SESSION_dup(s_session);
        ok = session != NULL && SSL_set_session(conn->ssl, session) == 1;
        SSL_SESSION_free(session);
    }
    if (!ok) {
        set_error("handshake", "cannot be started");
        tls_conn_free(conn);
        return NULL;
    }
    SSL_set_connect_state(conn->ssl);
    if (handshake(conn->ssl, fd, timeout_ms) < 0) {
        tls_conn_free(conn);
        return NULL;
    }
    return conn;
}

/**
 * Read up to len bytes. Only a close_notify from the peer counts as the end of
 * the stream (0); a connection closed without one was cut off (-1). Without
 * wait, or once SO_RCVTIMEO has passed, return -1 with errno EAGAIN while there
 * is no complete record, or with EINTR if net_interrupted.
 */
ssize_t tls_read(struct tls_conn *conn, void *buf, size_t len, int wait) {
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
    } while (wait && wait_like_socket(conn->fd, err, SO_RCVTIMEO));

    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        errno = net_interrupted() ? EINTR : EAGAIN;
        return -1;
    }
    conn->failed = 1;
    errno = ECONNRESET;
    return -1;
}

/** Write exactly len bytes, waiting at most SO_SNDTIMEO each time the socket is full. */
int tls_write_full(struct tls_conn *conn, const void *buf, size_t len) {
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
    } while (wait_like_socket(conn->fd, SSL_get_error(conn->ssl, 0), SO_SNDTIMEO));

    conn->failed = 1;                // a record may be half sent
    return -1;
}

/** Return whether decrypted bytes wait in memory, where poll() cannot see them. */
int tls_pending(const struct tls_conn *conn) {
    return SSL_pending(conn->ssl) > 0;
}

/** Tell the peer that everything was sent (close_notify), without waiting for its own. */
int tls_shutdown(struct tls_conn *conn) {
    int rc;

    if (conn->failed) {
        return -1;
    }
    do {
        ERR_clear_error();
        rc = SSL_shutdown(conn->ssl);
    } while (rc < 0 && wait_like_socket(conn->fd, SSL_get_error(conn->ssl, rc), SO_SNDTIMEO));
    return rc < 0 ? -1 : 0;
}

/** Free a connection without sending anything. The socket stays open. */
void tls_conn_free(struct tls_conn *conn) {
    if (conn != NULL) {
        SSL_free(conn->ssl);
        free(conn);
    }
}

#else // the default build has no TLS and needs no library

int tls_built(void) {
    return 0;
}

const char *tls_error(void) {
    return "this program was built without TLS";
}

int tls_load_server(const char *cert_file, const char *key_file) {
    (void)cert_file;
    (void)key_file;
    return -1;
}

int tls_load_client(const char *ca_file) {
    (void)ca_file;
    return -1;
}

struct tls_conn *tls_connect(int fd, const char *host, int is_data, long long timeout_ms) {
    (void)fd;
    (void)host;
    (void)is_data;
    (void)timeout_ms;
    return NULL;
}

struct tls_conn *tls_accept(int fd, int is_data, long long timeout_ms) {
    (void)fd;
    (void)is_data;
    (void)timeout_ms;
    return NULL;
}

ssize_t tls_read(struct tls_conn *conn, void *buf, size_t len, int wait) {
    (void)conn;
    (void)buf;
    (void)len;
    (void)wait;
    return -1;
}

int tls_write_full(struct tls_conn *conn, const void *buf, size_t len) {
    (void)conn;
    (void)buf;
    (void)len;
    return -1;
}

int tls_pending(const struct tls_conn *conn) {
    (void)conn;
    return 0;
}

int tls_shutdown(struct tls_conn *conn) {
    (void)conn;
    return -1;
}

void tls_conn_free(struct tls_conn *conn) {
    (void)conn;
}

#endif
