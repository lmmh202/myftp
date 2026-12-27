// TLS on the control and data connections (cli -t)

#include "control.h"

static const char *sTlsHost;         // server name once -t has made TLS mandatory, otherwise NULL

/** Report why TLS could not be started. */
static void reportTlsError(const char *what) {
    char msg[BUF_SIZE];

    snprintf(msg, sizeof(msg), "Error: %s: %s\n", what, tlsError());
    writeError(msg);
}

/** Do the handshake on a connected socket. Returns 0, or -1 after reporting the reason. */
static int startTls(int fd, const char *what) {
    struct tlsConn *conn = tlsConnect(fd, sTlsHost, fd != gSockfd, TLS_HANDSHAKE_TIMEOUT_MS);

    if (conn == NULL) {
        reportTlsError(what);
        return -1;
    }
    return netStartTls(fd, conn);
}

/**
 * Before connecting: load the certificates to trust, caFile (or NULL) and the
 * system's list. Returns -1 after reporting the reason if TLS cannot be used.
 */
int prepareTls(const char *caFile) {
    if (!tlsBuilt()) {
        writeError("Error: this client was built without TLS, so -t and -C cannot be used (make TLS=1)\n");
        return -1;
    }
    if (tlsLoadClient(caFile) < 0) {
        reportTlsError("cannot check certificates");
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
int secureControlConn(const char *host) {
    if (sendFtpLine("AUTH TLS\r\n") != 234) {
        writeError("Error: the server does not offer TLS, which -t requires\n");
        return -1;
    }
    sTlsHost = host;
    if (startTls(gSockfd, "no secure connection") < 0) {
        return -1;
    }
    if (sendFtpLine("PBSZ 0\r\n") / 100 != 2 || sendFtpLine("PROT P\r\n") / 100 != 2) {
        writeError("Error: the server does not encrypt data connections, which -t requires\n");
        return -1;
    }
    return 0;
}

/**
 * After the 1xx reply: do the handshake on a data connection if this session
 * uses TLS. The client takes the client's side in active mode too (RFC 4217).
 * Returns -1 after reporting the reason.
 */
int secureDataConn(int fd) {
    return sTlsHost != NULL ? startTls(fd, "no secure data connection") : 0;
}
