// SIZE, MDTM, FEAT and TYPE

#include "session.h"

/** SIZE: byte size of a regular file (RFC 3659). */
int execSize(int connfd, const char *name) {
    struct stat st;
    char real[PATH_LEN];
    char msg[64];

    if (name == NULL) {
        return sendReply(connfd, 501, "File name is required.");
    }
    if (gSession.transferType != 'I') {
        return sendReply(connfd, 550, "SIZE requires binary mode.");
    }
    if (resolvePath(name, PATH_FOLLOW, real, sizeof(real)) < 0 ||
        statResolved(real, &st) < 0 || !S_ISREG(st.st_mode)) {
        return send550NotFound(connfd, name);
    }
    snprintf(msg, sizeof(msg), "%lld", (long long)st.st_size);
    return sendReply(connfd, 213, msg);
}

/** MDTM: modification time as YYYYMMDDHHMMSS in UTC (RFC 3659). */
int execMdtm(int connfd, const char *name) {
    struct stat st;
    char real[PATH_LEN];
    char stamp[32];

    if (name == NULL) {
        return sendReply(connfd, 501, "File name is required.");
    }
    if (resolvePath(name, PATH_FOLLOW, real, sizeof(real)) < 0 ||
        statResolved(real, &st) < 0 || !S_ISREG(st.st_mode)) {
        return send550NotFound(connfd, name);
    }
    strftime(stamp, sizeof(stamp), "%Y%m%d%H%M%S", gmtime(&st.st_mtime));
    return sendReply(connfd, 213, stamp);
}

/** FEAT: advertise extensions with a multi-line 211 reply. */
int execFeat(int connfd) {
    char feat[256];

    snprintf(feat, sizeof(feat),
             "211-Features:\r\n%s EPRT\r\n EPSV\r\n PASV\r\n MDTM\r\n REST STREAM\r\n"
             " SIZE\r\n211 End\r\n", tlsReady() ? " AUTH TLS\r\n PBSZ\r\n PROT\r\n" : "");
    return netWriteFull(connfd, feat, strlen(feat));
}

/** Set the transfer type from a TYPE command. */
int execType(int connfd, char *typeArg) {
    if (typeArg == NULL) {
        return sendReply(connfd, 502, "Type doesn't set.");
    }

    if (typeArg[0] == 'I' || strcmp(typeArg, "BINARY") == 0 ||
        strcmp(typeArg, "binary") == 0) {
        gSession.transferType = 'I';
        return sendReply(connfd, 201, "Type set to I.");
    }

    if (typeArg[0] == 'A' || strcmp(typeArg, "ASCII") == 0 ||
        strcmp(typeArg, "ascii") == 0) {
        gSession.transferType = 'A';
        return sendReply(connfd, 201, "Type set to A.");
    }

    return sendReply(connfd, 502, "Type doesn't set.");
}
