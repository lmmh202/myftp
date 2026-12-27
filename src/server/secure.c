// explicit FTPS (RFC 4217): the certificate, AUTH, PBSZ, PROT and data handshakes

#include "session.h"

#include <strings.h>

// What identifies one version of a certificate or key file.
struct fileStamp {
    dev_t dev;
    ino_t ino;
    off_t size;
    time_t mtime;
    time_t ctime;
};

static const char *sCertFile;        // NULL without a certificate, so without TLS
static const char *sKeyFile;
static struct fileStamp sStamps[2];  // of both files when they were last loaded or tried
static int sRequired;                // 1 to refuse logins and transfers in clear

/** Return a non-empty environment variable, or NULL. */
static const char *envText(const char *name) {
    const char *v = getenv(name);

    return (v != NULL && v[0] != '\0') ? v : NULL;
}

/** Record the current version of both files; all zeros for one that is missing. */
static void stampFiles(struct fileStamp stamps[2]) {
    const char *files[2] = { sCertFile, sKeyFile };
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
int initTls(void) {
    const char *required = envText("MYFTP_TLS_REQUIRED");
    const char *cert = envText("MYFTP_TLS_CERT");
    const char *key = envText("MYFTP_TLS_KEY");
    char msg[512];

    sRequired = required != NULL && strcmp(required, "1") == 0;
    if (required != NULL && !sRequired && strcmp(required, "0") != 0) {
        writeStrFd(STDERR_FILENO, "MYFTP_TLS_REQUIRED error: it must be 0 or 1\n");
        return -1;
    }
    if (!tlsBuilt() && (cert != NULL || key != NULL || sRequired)) {
        writeStrFd(STDERR_FILENO, "MYFTP_TLS error: this server was built without TLS, use make TLS=1\n");
        return -1;
    }
    if ((cert == NULL) != (key == NULL)) {
        writeStrFd(STDERR_FILENO, "MYFTP_TLS error: set both MYFTP_TLS_CERT and MYFTP_TLS_KEY\n");
        return -1;
    }
    if (cert == NULL) {
        if (sRequired) {
            writeStrFd(STDERR_FILENO, "MYFTP_TLS_REQUIRED error: it needs MYFTP_TLS_CERT and MYFTP_TLS_KEY\n");
            return -1;
        }
        return 0;
    }

    sCertFile = cert;
    sKeyFile = key;
    stampFiles(sStamps);
    if (tlsLoadServer(cert, key) < 0) {
        snprintf(msg, sizeof(msg), "MYFTP_TLS error: cannot load the certificate and key: %s\n", tlsError());
        writeStrFd(STDERR_FILENO, msg);
        return -1;
    }
    logEvent("TLS certificate is loaded");
    return 0;
}

/**
 * In the parent: load the certificate and key again if either file has changed.
 * They are replaced one after the other, so they may not match for a moment;
 * the old ones stay in use until a later change makes the load succeed.
 */
void reloadTls(void) {
    struct fileStamp now[2];
    char msg[512];

    if (sCertFile == NULL) {
        return;
    }
    // Stamped before loading, so a change during the load is noticed the next time.
    stampFiles(now);
    if (memcmp(now, sStamps, sizeof(now)) == 0) {
        return;
    }
    memcpy(sStamps, now, sizeof(now));
    if (tlsLoadServer(sCertFile, sKeyFile) < 0) {
        snprintf(msg, sizeof(msg), "Cannot load the changed TLS certificate, keeping the old one: %s", tlsError());
        logEvent(msg);
        return;
    }
    logEvent("TLS certificate is reloaded");
}

/** Return whether clients can use AUTH TLS. */
int tlsReady(void) {
    return sCertFile != NULL;
}

/** Return whether the settings refuse logins over this connection as it is. */
int tlsMissing(int connfd) {
    return sRequired && !netIsTls(connfd);
}

/** Return whether the settings refuse transfers with the current PROT level. */
int dataTlsMissing(void) {
    return sRequired && !gSession.dataTls;
}

/** Return the time for a handshake, which must not outlast the login deadline either. */
static long long handshakeTimeout(void) {
    long long left = loginTimeLeft();

    return left < TLS_HANDSHAKE_TIMEOUT_MS ? left : TLS_HANDSHAKE_TIMEOUT_MS;
}

/** Do the TLS handshake on a connection. Returns -1 after logging why it failed. */
static int startTls(int fd, int isData) {
    struct tlsConn *conn = tlsAccept(fd, isData, handshakeTimeout());
    char msg[512];

    if (conn == NULL) {
        snprintf(msg, sizeof(msg), "TLS %s: %s", isData ? "data connection" : "control connection", tlsError());
        logClient(gSession.loggedIn ? gSession.clientUser : "", msg);
        return -1;
    }
    return netStartTls(fd, conn);
}

/**
 * AUTH TLS: switch the control connection to TLS before login. Returns -1 when
 * the session must end.
 */
int execAuth(int connfd, const char *arg) {
    if (!tlsReady()) {
        sendReply(connfd, 502, "Command not implemented.");
        return 0;
    }
    if (arg == NULL) {
        sendReply(connfd, 501, "Security mechanism is required.");
        return 0;
    }
    if (strcasecmp(arg, "TLS") != 0) {
        sendReply(connfd, 504, "Only AUTH TLS is supported.");
        return 0;
    }
    if (gSession.loggedIn || netIsTls(connfd)) {
        sendReply(connfd, 503, "AUTH is allowed only once, before login.");
        return 0;
    }
    // Bytes sent along with AUTH were not protected. Running them after the
    // handshake would let an attacker on the network inject commands (CVE-2011-0411).
    if (gSession.unreadBytes > 0) {
        sendReply(connfd, 421, "Nothing may follow AUTH before the handshake, closing control connection.");
        return -1;
    }

    if (sendReply(connfd, 234, "Start the TLS handshake.") < 0 || startTls(connfd, 0) < 0) {
        return -1;
    }
    gSession.clientUser[0] = '\0';   // sent in clear; the count of failed logins stays
    return 0;
}

/** PBSZ: required before PROT, but TLS has no buffer size to agree on. */
int execPbsz(int connfd, const char *arg) {
    if (!tlsReady()) {
        return sendReply(connfd, 502, "Command not implemented.");
    }
    if (!netIsTls(connfd)) {
        return sendReply(connfd, 503, "Send AUTH TLS first.");
    }
    if (arg == NULL || strspn(arg, "0123456789") != strlen(arg)) {
        return sendReply(connfd, 501, "Buffer size must be a number.");
    }
    gSession.pbszDone = 1;
    return sendReply(connfd, 200, "PBSZ=0");
}

/** PROT: choose whether data connections use TLS (P) or not (C). */
int execProt(int connfd, const char *arg) {
    if (!tlsReady()) {
        return sendReply(connfd, 502, "Command not implemented.");
    }
    if (!gSession.pbszDone) {
        return sendReply(connfd, 503, "Send AUTH TLS and PBSZ first.");
    }
    if (arg != NULL && strcasecmp(arg, "P") == 0) {
        gSession.dataTls = 1;
        return sendReply(connfd, 200, "Data connections use TLS.");
    }
    if (arg != NULL && strcasecmp(arg, "C") == 0) {
        gSession.dataTls = 0;
        return sendReply(connfd, 200, "Data connections are not encrypted.");
    }
    if (arg != NULL && (strcasecmp(arg, "S") == 0 || strcasecmp(arg, "E") == 0)) {
        return sendReply(connfd, 536, "Only PROT P and PROT C are supported.");
    }
    return sendReply(connfd, 504, "Unknown protection level, use P or C.");
}

/**
 * After 150: do the handshake on a data connection if PROT P asks for it. The
 * server takes the server's side in active mode too (RFC 4217).
 */
int secureDataConn(void) {
    return gSession.dataTls ? startTls(gSession.dataConnfd, 1) : 0;
}
