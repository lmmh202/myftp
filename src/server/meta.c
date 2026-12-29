// SIZE, MDTM, FEAT and TYPE

#include "session.h"

/** SIZE: byte size of a regular file (RFC 3659). */
int exec_size(int connfd, const char *name) {
    struct stat st;
    char real[PATH_LEN];
    char msg[64];

    if (name == NULL) {
        return send_reply(connfd, 501, "File name is required.");
    }
    if (g_session.transfer_type != 'I') {
        return send_reply(connfd, 550, "SIZE requires binary mode.");
    }
    if (resolve_path(name, PATH_FOLLOW, real, sizeof(real)) < 0 ||
        stat_resolved(real, &st) < 0 || !S_ISREG(st.st_mode)) {
        return send_550_not_found(connfd, name);
    }
    snprintf(msg, sizeof(msg), "%lld", (long long)st.st_size);
    return send_reply(connfd, 213, msg);
}

/** MDTM: modification time as YYYYMMDDHHMMSS in UTC (RFC 3659). */
int exec_mdtm(int connfd, const char *name) {
    struct stat st;
    char real[PATH_LEN];
    char stamp[32];

    if (name == NULL) {
        return send_reply(connfd, 501, "File name is required.");
    }
    if (resolve_path(name, PATH_FOLLOW, real, sizeof(real)) < 0 ||
        stat_resolved(real, &st) < 0 || !S_ISREG(st.st_mode)) {
        return send_550_not_found(connfd, name);
    }
    strftime(stamp, sizeof(stamp), "%Y%m%d%H%M%S", gmtime(&st.st_mtime));
    return send_reply(connfd, 213, stamp);
}

/** FEAT: advertise extensions with a multi-line 211 reply. */
int exec_feat(int connfd) {
    char feat[256];

    snprintf(feat, sizeof(feat),
             "211-Features:\r\n%s EPRT\r\n EPSV\r\n PASV\r\n MDTM\r\n REST STREAM\r\n"
             " SIZE\r\n%s211 End\r\n", tls_ready() ? " AUTH TLS\r\n PBSZ\r\n PROT\r\n" : "",
             accounts_ready() ? " SITE REGISTER\r\n SITE WHO\r\n" : "");
    return net_write_full(connfd, feat, strlen(feat));
}

/** Set the transfer type from a TYPE command. */
int exec_type(int connfd, char *type_arg) {
    if (type_arg == NULL) {
        return send_reply(connfd, 502, "Type doesn't set.");
    }

    if (type_arg[0] == 'I' || strcmp(type_arg, "BINARY") == 0 ||
        strcmp(type_arg, "binary") == 0) {
        g_session.transfer_type = 'I';
        return send_reply(connfd, 201, "Type set to I.");
    }

    if (type_arg[0] == 'A' || strcmp(type_arg, "ASCII") == 0 ||
        strcmp(type_arg, "ascii") == 0) {
        g_session.transfer_type = 'A';
        return send_reply(connfd, 201, "Type set to A.");
    }

    return send_reply(connfd, 502, "Type doesn't set.");
}
