// explicit FTPS (RFC 4217): the certificate, AUTH, PBSZ, PROT and data handshakes

#include "session.h"

#include <strings.h>

// What identifies one version of a certificate or key file.
struct file_stamp {
    dev_t dev;
    ino_t ino;
    off_t size;
    time_t mtime;
    time_t ctime;
};

static const char *s_cert_file;      // NULL without a certificate, so without TLS
static const char *s_key_file;
static struct file_stamp s_stamps[2]; // of both files when they were last loaded or tried
static int s_required;                // 1 to refuse logins and transfers in clear

/** Return a non-empty environment variable, or NULL. */
static const char *env_text(const char *name) {
    const char *v = getenv(name);

    return (v != NULL && v[0] != '\0') ? v : NULL;
}

/** Record the current version of both files; all zeros for one that is missing. */
static void stamp_files(struct file_stamp stamps[2]) {
    const char *files[2] = { s_cert_file, s_key_file };
    struct stat st;
    int i;

    memset(stamps, 0, 2 * sizeof(stamps[0]));
    for (i = 0; i < 2; i++) {
        if (stat(files[i], &st) == 0) {
            stamps[i].dev = st.st_dev;
            stamps[i].ino = st.st_ino;
            stamps[i].size = st.st_size;
            stamps[i].mtime = st.st_mtime;
            stamps[i].ctime = st.st_ctime;
        }
    }
}

/**
 * At server start: read the MYFTP_TLS_* settings and load the certificate and
 * key, which sessions inherit because they cannot open the files themselves.
 * Returns -1 after printing the reason if the server must not start.
 */
int init_tls(void) {
    const char *required = env_text("MYFTP_TLS_REQUIRED");
    const char *cert = env_text("MYFTP_TLS_CERT");
    const char *key = env_text("MYFTP_TLS_KEY");
    char msg[512];

    s_required = required != NULL && strcmp(required, "1") == 0;
    if (required != NULL && !s_required && strcmp(required, "0") != 0) {
        write_str_fd(STDERR_FILENO, "MYFTP_TLS_REQUIRED error: it must be 0 or 1\n");
        return -1;
    }
    if (!tls_built() && (cert != NULL || key != NULL || s_required)) {
        write_str_fd(STDERR_FILENO, "MYFTP_TLS error: this server was built without TLS, use make TLS=1\n");
        return -1;
    }
    if ((cert == NULL) != (key == NULL)) {
        write_str_fd(STDERR_FILENO, "MYFTP_TLS error: set both MYFTP_TLS_CERT and MYFTP_TLS_KEY\n");
        return -1;
    }
    if (cert == NULL) {
        if (s_required) {
            write_str_fd(STDERR_FILENO, "MYFTP_TLS_REQUIRED error: it needs MYFTP_TLS_CERT and MYFTP_TLS_KEY\n");
            return -1;
        }
        return 0;
    }

    s_cert_file = cert;
    s_key_file = key;
    stamp_files(s_stamps);
    if (tls_load_server(cert, key) < 0) {
        snprintf(msg, sizeof(msg), "MYFTP_TLS error: cannot load the certificate and key: %s\n", tls_error());
        write_str_fd(STDERR_FILENO, msg);
        return -1;
    }
    log_event("TLS certificate is loaded");
    return 0;
}

/**
 * In the parent: load the certificate and key again if either file has changed.
 * They are replaced one after the other, so they may not match for a moment;
 * the old ones stay in use until a later change makes the load succeed.
 */
void reload_tls(void) {
    struct file_stamp now[2];
    char msg[512];

    if (s_cert_file == NULL) {
        return;
    }
    // Stamped before loading, so a change during the load is noticed the next time.
    stamp_files(now);
    if (memcmp(now, s_stamps, sizeof(now)) == 0) {
        return;
    }
    memcpy(s_stamps, now, sizeof(now));
    if (tls_load_server(s_cert_file, s_key_file) < 0) {
        snprintf(msg, sizeof(msg), "Cannot load the changed TLS certificate, keeping the old one: %s", tls_error());
        log_event(msg);
        return;
    }
    log_event("TLS certificate is reloaded");
}

/** Return whether clients can use AUTH TLS. */
int tls_ready(void) {
    return s_cert_file != NULL;
}

/** Return whether the settings refuse logins over this connection as it is. */
int tls_missing(int connfd) {
    return s_required && !net_is_tls(connfd);
}

/** Return whether the settings refuse transfers with the current PROT level. */
int data_tls_missing(void) {
    return s_required && !g_session.data_tls;
}

/** Return the time for a handshake, which must not outlast the login deadline either. */
static long long handshake_timeout(void) {
    long long left = login_time_left();

    return left < TLS_HANDSHAKE_TIMEOUT_MS ? left : TLS_HANDSHAKE_TIMEOUT_MS;
}

/** Do the TLS handshake on a connection. Returns -1 after logging why it failed. */
static int start_tls(int fd, int is_data) {
    struct tls_conn *conn = tls_accept(fd, is_data, handshake_timeout());
    char msg[512];

    if (conn == NULL) {
        snprintf(msg, sizeof(msg), "TLS %s: %s", is_data ? "data connection" : "control connection", tls_error());
        log_client(g_session.logged_in ? g_session.client_user : "", msg);
        return -1;
    }
    return net_start_tls(fd, conn);
}

/**
 * AUTH TLS: switch the control connection to TLS before login. Returns -1 when
 * the session must end.
 */
int exec_auth(int connfd, const char *arg) {
    if (!tls_ready()) {
        send_reply(connfd, 502, "Command not implemented.");
        return 0;
    }
    if (arg == NULL) {
        send_reply(connfd, 501, "Security mechanism is required.");
        return 0;
    }
    if (strcasecmp(arg, "TLS") != 0) {
        send_reply(connfd, 504, "Only AUTH TLS is supported.");
        return 0;
    }
    if (g_session.logged_in || net_is_tls(connfd)) {
        send_reply(connfd, 503, "AUTH is allowed only once, before login.");
        return 0;
    }
    // Bytes sent along with AUTH were not protected. Running them after the
    // handshake would let an attacker on the network inject commands (CVE-2011-0411).
    if (g_session.unread_bytes > 0) {
        send_reply(connfd, 421, "Nothing may follow AUTH before the handshake, closing control connection.");
        return -1;
    }

    if (send_reply(connfd, 234, "Start the TLS handshake.") < 0 || start_tls(connfd, 0) < 0) {
        return -1;
    }
    g_session.client_user[0] = '\0'; // sent in clear; the count of failed logins stays
    return 0;
}

/** PBSZ: required before PROT, but TLS has no buffer size to agree on. */
int exec_pbsz(int connfd, const char *arg) {
    if (!tls_ready()) {
        return send_reply(connfd, 502, "Command not implemented.");
    }
    if (!net_is_tls(connfd)) {
        return send_reply(connfd, 503, "Send AUTH TLS first.");
    }
    if (arg == NULL || strspn(arg, "0123456789") != strlen(arg)) {
        return send_reply(connfd, 501, "Buffer size must be a number.");
    }
    g_session.pbsz_done = 1;
    return send_reply(connfd, 200, "PBSZ=0");
}

/** PROT: choose whether data connections use TLS (P) or not (C). */
int exec_prot(int connfd, const char *arg) {
    if (!tls_ready()) {
        return send_reply(connfd, 502, "Command not implemented.");
    }
    if (!g_session.pbsz_done) {
        return send_reply(connfd, 503, "Send AUTH TLS and PBSZ first.");
    }
    if (arg != NULL && strcasecmp(arg, "P") == 0) {
        g_session.data_tls = 1;
        return send_reply(connfd, 200, "Data connections use TLS.");
    }
    if (arg != NULL && strcasecmp(arg, "C") == 0) {
        g_session.data_tls = 0;
        return send_reply(connfd, 200, "Data connections are not encrypted.");
    }
    if (arg != NULL && (strcasecmp(arg, "S") == 0 || strcasecmp(arg, "E") == 0)) {
        return send_reply(connfd, 536, "Only PROT P and PROT C are supported.");
    }
    return send_reply(connfd, 504, "Unknown protection level, use P or C.");
}

/**
 * After 150: do the handshake on a data connection if PROT P asks for it. The
 * server takes the server's side in active mode too (RFC 4217).
 */
int secure_data_conn(void) {
    return g_session.data_tls ? start_tls(g_session.data_connfd, 1) : 0;
}
