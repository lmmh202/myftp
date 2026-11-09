// SIZE, MDTM, FEAT and TYPE

#include "session.h"

// SIZE: byte size of a regular file (RFC 3659).
int execSize(int connfd, const char *name) {
    struct stat st;
    char msg[64];

    if (name == NULL) {
        return sendReply(connfd, 501, "File name is required.");
    } // end of if
    if (gSession.transferType != 'I') {
        return sendReply(connfd, 550, "SIZE requires binary mode.");
    } // end of if
    if (stat(name, &st) < 0 || !S_ISREG(st.st_mode)) {
        return send550NotFound(connfd, name);
    } // end of if
    snprintf(msg, sizeof(msg), "%lld", (long long)st.st_size);
    return sendReply(connfd, 213, msg);
} // end of execSize

// MDTM: modification time as YYYYMMDDHHMMSS in UTC (RFC 3659).
int execMdtm(int connfd, const char *name) {
    struct stat st;
    char stamp[32];

    if (name == NULL) {
        return sendReply(connfd, 501, "File name is required.");
    } // end of if
    if (stat(name, &st) < 0 || !S_ISREG(st.st_mode)) {
        return send550NotFound(connfd, name);
    } // end of if
    strftime(stamp, sizeof(stamp), "%Y%m%d%H%M%S", gmtime(&st.st_mtime));
    return sendReply(connfd, 213, stamp);
} // end of execMdtm

// FEAT: advertise extensions with a multi-line 211 reply.
int execFeat(int connfd) {
    static const char feat[] =
        "211-Features:\r\n EPSV\r\n PASV\r\n MDTM\r\n REST STREAM\r\n"
        " SIZE\r\n211 End\r\n";

    return writeFull(connfd, feat, sizeof(feat) - 1);
} // end of execFeat

///////////////////////////////////////////////////////////////////////////////
// execType                                                               //
// ========================================================================= //
// Input: int connfd, char *typeArg -> I or A                                 //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: TYPE command with 201/502 replies                                  //
///////////////////////////////////////////////////////////////////////////////
int execType(int connfd, char *typeArg) {
    if (typeArg == NULL) {
        return sendReply(connfd, 502, "Type doesn't set.");
    } // end of if

    if (typeArg[0] == 'I' || strcmp(typeArg, "BINARY") == 0 ||
        strcmp(typeArg, "binary") == 0) {
        gSession.transferType = 'I';
        return sendReply(connfd, 201, "Type set to I.");
    } // end of if

    if (typeArg[0] == 'A' || strcmp(typeArg, "ASCII") == 0 ||
        strcmp(typeArg, "ascii") == 0) {
        gSession.transferType = 'A';
        return sendReply(connfd, 201, "Type set to A.");
    } // end of if

    return sendReply(connfd, 502, "Type doesn't set.");
} // end of execType
