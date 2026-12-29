// TLS on the control and data connections (cli -t)

#include "control.h"

static const char *s_tls_host;       // server name once -t has made TLS mandatory, otherwise NULL

/** Report why TLS could not be started. */
static void report_tls_error(const char *what) {
    char msg[BUF_SIZE];

    snprintf(msg, sizeof(msg), "Error: %s: %s\n", what, tls_error());
    write_error(msg);
}

/** Do the handshake on a connected socket. Returns 0, or -1 after reporting the reason. */
static int start_tls(int fd, const char *what) {
    struct tls_conn *conn = tls_connect(fd, s_tls_host, fd != g_sockfd, TLS_HANDSHAKE_TIMEOUT_MS);

    if (conn == NULL) {
        report_tls_error(what);
        return -1;
    }
    return net_start_tls(fd, conn);
}

/**
 * Before connecting: load the certificates to trust, ca_file (or NULL) and the
 * system's list. Returns -1 after reporting the reason if TLS cannot be used.
 */
int prepare_tls(const char *ca_file) {
    if (!tls_built()) {
        write_error("Error: this client was built without TLS, so -t, -m and -C cannot be used (make TLS=1)\n");
        return -1;
    }
    if (tls_load_client(ca_file) < 0) {
        report_tls_error("cannot check certificates");
        return -1;
    }
    return 0;
}

/**
 * After the greeting: switch the control connection to TLS and ask for TLS on
 * every data connection, checking that the server is host. Returns -1 after
 * reporting the reason; the caller must then give up before sending a name,
 * because there is no way back to plain text.
 */
int secure_control_conn(const char *host) {
    if (send_ftp_line("AUTH TLS\r\n") != 234) {
        write_error("Error: the server does not offer TLS, which -t requires\n");
        return -1;
    }
    s_tls_host = host;
    if (start_tls(g_sockfd, "no secure connection") < 0) {
        return -1;
    }
    if (send_ftp_line("PBSZ 0\r\n") / 100 != 2 || send_ftp_line("PROT P\r\n") / 100 != 2) {
        write_error("Error: the server does not encrypt data connections, which -t requires\n");
        return -1;
    }
    return 0;
}

/**
 * After the 1xx reply: do the handshake on a data connection if this session
 * uses TLS. The client takes the client's side in active mode too (RFC 4217).
 * Returns -1 after reporting the reason.
 */
int secure_data_conn(int fd) {
    return s_tls_host != NULL ? start_tls(fd, "no secure data connection") : 0;
}
