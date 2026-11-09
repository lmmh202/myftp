// RETR, STOR, APPE and REST

#include "session.h"

// REST <offset>: remember where the next RETR/STOR starts (binary only).
int execRest(int connfd, const char *arg) {
    char msg[BUF_SIZE];
    char *end;
    long long offset;

    if (gSession.transferType != 'I') {
        return sendReply(connfd, 504, "REST requires binary mode.");
    } // end of if
    errno = 0;
    offset = (arg != NULL && arg[0] >= '0' && arg[0] <= '9') ? strtoll(arg, &end, 10) : -1;
    if (offset < 0 || errno != 0 || *end != '\0') {
        return sendReply(connfd, 501, "Invalid restart offset.");
    } // end of if

    gSession.restOffset = (off_t)offset;
    snprintf(msg, sizeof(msg), "Restarting at %lld. Send RETR or STOR.", offset);
    return sendReply(connfd, 350, msg);
} // end of execRest

///////////////////////////////////////////////////////////////////////////////
// xferWriteByte                                                             //
// ========================================================================= //
// Input: int datafd, unsigned char b, size_t *total                           //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: Write one byte on data connection and count                        //
///////////////////////////////////////////////////////////////////////////////
static int xferWriteByte(int datafd, unsigned char b, size_t *total) {
    if (writeFull(datafd, &b, 1) < 0) {
        return -1;
    } // end of if
    (*total)++;
    return 0;
} // end of xferWriteByte

///////////////////////////////////////////////////////////////////////////////
// execRetr                                                               //
// ========================================================================= //
// Input: int connfd, char *fileName                                         //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: RETR file over data channel with ascii/binary conversion           //
///////////////////////////////////////////////////////////////////////////////
int execRetr(int connfd, char *fileName) {
    int fd;
    char msg[BUF_SIZE];
    char readBuf[BUF_SIZE];
    ssize_t n;
    size_t total;
    unsigned char prevCr;
    int i;
    struct stat st;

    if (fileName == NULL || strlen(fileName) == 0) {
        return send550NotFound(connfd, "");
    } // end of if

    if (!dataChannelReady()) {
        return sendReply(connfd, 425, "Use PORT or PASV first.");
    } // end of if

    fd = open(fileName, O_RDONLY);
    if (fd < 0) {
        return send550NotFound(connfd, fileName);
    } // end of if

    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return send550NotFound(connfd, fileName);
    } // end of if
    if (gSession.restOffset > st.st_size) {
        close(fd);
        return sendReply(connfd, 550, "Restart offset is beyond end of file.");
    } // end of if
    lseek(fd, gSession.restOffset, SEEK_SET);

    if (gSession.transferType == 'A') {
        snprintf(msg, sizeof(msg),
                 "Opening ascii mode data connection for %s.", fileName);
    } else {
        snprintf(msg, sizeof(msg),
                 "Opening binary mode data connection for %s.", fileName);
    } // end of if

    if (sendReply(connfd, 150, msg) < 0) {
        close(fd);
        return -1;
    } // end of if

    if (attachDataConn() < 0) {
        close(fd);
        return sendReply(connfd, 425, "Cannot open data connection.");
    } // end of if

    total = 0;
    prevCr = 0;

    while ((n = read(fd, readBuf, sizeof(readBuf))) > 0) {
        if (gSession.transferType == 'I') {
            if (writeFull(gSession.dataConnfd, readBuf, (size_t)n) < 0) {
                close(fd);
                closeDataConn();
                return sendReply(connfd, 550, "Failed transmission.");
            } // end of if
            total += (size_t)n;
        } else {
            for (i = 0; i < n; i++) {
                unsigned char c = (unsigned char)readBuf[i];

                if (c == '\n') {
                    if (prevCr) {
                        if (xferWriteByte(gSession.dataConnfd, '\n', &total) < 0) {
                            close(fd);
                            closeDataConn();
                            return sendReply(connfd, 550,
                                             "Failed transmission.");
                        } // end of if
                        prevCr = 0;
                    } else {
                        if (xferWriteByte(gSession.dataConnfd, '\r', &total) < 0 ||
                            xferWriteByte(gSession.dataConnfd, '\n', &total) < 0) {
                            close(fd);
                            closeDataConn();
                            return sendReply(connfd, 550,
                                             "Failed transmission.");
                        } // end of if
                    } // end of if
                } else if (c == '\r') {
                    if (xferWriteByte(gSession.dataConnfd, '\r', &total) < 0) {
                        close(fd);
                        closeDataConn();
                        return sendReply(connfd, 550, "Failed transmission.");
                    } // end of if
                    prevCr = 1;
                } else {
                    if (prevCr) {
                        if (xferWriteByte(gSession.dataConnfd, '\r', &total) < 0) {
                            close(fd);
                            closeDataConn();
                            return sendReply(connfd, 550,
                                             "Failed transmission.");
                        } // end of if
                        prevCr = 0;
                    } // end of if
                    if (xferWriteByte(gSession.dataConnfd, c, &total) < 0) {
                        close(fd);
                        closeDataConn();
                        return sendReply(connfd, 550, "Failed transmission.");
                    } // end of if
                } // end of if
            } // end of for
        } // end of if
    } // end of while

    if (gSession.transferType == 'A' && prevCr) {
        if (xferWriteByte(gSession.dataConnfd, '\r', &total) < 0) {
            close(fd);
            closeDataConn();
            return sendReply(connfd, 550, "Failed transmission.");
        } // end of if
    } // end of if

    close(fd);
    closeDataConn();

    return sendReplyLogged(connfd, 226, "Complete transmission.", total);
} // end of execRetr

///////////////////////////////////////////////////////////////////////////////
// execStor                                                               //
// ========================================================================= //
// Input: int connfd, char *fileName                                         //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: STOR file from data channel with ascii/binary conversion           //
///////////////////////////////////////////////////////////////////////////////
int execStor(int connfd, char *fileName, int append) {
    int fd;
    char msg[BUF_SIZE];
    char readBuf[BUF_SIZE];
    ssize_t n;
    size_t total;
    mode_t fmode;
    int i;
    int pendingCr;
    int flags;
    struct stat st;

    if (fileName == NULL || strlen(fileName) == 0) {
        return send550NotFound(connfd, "");
    } // end of if

    if (!dataChannelReady()) {
        return sendReply(connfd, 425, "Use PORT or PASV first.");
    } // end of if

    if (gSession.transferType == 'A') {
        // if ascii mode, set file mode to 644
        fmode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    } else {
        // if binary mode, set file mode to 744
        fmode = S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IROTH;
    } // end of if

    flags = O_RDWR | O_CREAT;
    if (!append && gSession.restOffset == 0) {
        flags |= O_TRUNC;
    } // end of if
    fd = open(fileName, flags, fmode);
    if (fd < 0) {
        return send550NotFound(connfd, fileName);
    } // end of if

    if (append || gSession.restOffset > 0) {
        if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            return send550NotFound(connfd, fileName);
        } // end of if
        if (append) {
            lseek(fd, 0, SEEK_END);
        } else if (gSession.restOffset > st.st_size) {
            close(fd);
            return sendReply(connfd, 550, "Restart offset is beyond end of file.");
        } else {
            if (ftruncate(fd, gSession.restOffset) < 0) { // drop stale bytes after the marker
                close(fd);
                return sendReply(connfd, 550, "Failed transmission.");
            } // end of if
            lseek(fd, gSession.restOffset, SEEK_SET);
        } // end of if
    } // end of if

    if (gSession.transferType == 'A') {
        snprintf(msg, sizeof(msg),
                 "Opening ascii mode data connection for %s.", fileName);
    } else {
        snprintf(msg, sizeof(msg),
                 "Opening binary mode data connection for %s.", fileName);
    } // end of if

    if (sendReply(connfd, 150, msg) < 0) {
        close(fd);
        return -1;
    } // end of if

    if (attachDataConn() < 0) {
        close(fd);
        return sendReply(connfd, 425, "Cannot open data connection.");
    } // end of if

    total = 0;
    pendingCr = 0;

    // read data from data channel
    while ((n = read(gSession.dataConnfd, readBuf, sizeof(readBuf))) > 0) {
        if (gSession.transferType == 'I') {
            // handle binary mode
            if (writeFull(fd, readBuf, (size_t)n) < 0) {
                close(fd);
                closeDataConn();
                return sendReply(connfd, 550, "Failed transmission.");
            } // end of if
            total += (size_t)n;
        } else {
            // handle ascii mode
            for (i = 0; i < n; i++) {
                unsigned char c = (unsigned char)readBuf[i];

                // CR/LF conversion
                if (pendingCr) {
                    if (c == '\n') {
                        char nl = '\n';
                        if (writeFull(fd, &nl, 1) < 0) {
                            close(fd);
                            closeDataConn();
                            return sendReply(connfd, 550,
                                             "Failed transmission.");
                        } // end of if
                        total++;
                    } else {
                        char cr = '\r';
                        if (writeFull(fd, &cr, 1) < 0) {
                            close(fd);
                            closeDataConn();
                            return sendReply(connfd, 550,
                                             "Failed transmission.");
                        } // end of if
                        total++;
                        if (c != '\r') {
                            if (writeFull(fd, &c, 1) < 0) {
                                close(fd);
                                closeDataConn();
                                return sendReply(connfd, 550,
                                                 "Failed transmission.");
                            } // end of if
                            total++;
                        } else {
                            pendingCr = 1;
                            continue;
                        } // end of if
                    } // end of if
                    pendingCr = 0;
                } else if (c == '\r') {
                    pendingCr = 1;
                } else {
                    if (writeFull(fd, &c, 1) < 0) {
                        close(fd);
                        closeDataConn();
                        return sendReply(connfd, 550, "Failed transmission.");
                    } // end of if
                    total++;
                } // end of if
            } // end of for
        } // end of if
    } // end of while

    if (gSession.transferType == 'A' && pendingCr) {
        char cr = '\r';
        if (writeFull(fd, &cr, 1) < 0) {
            close(fd);
            closeDataConn();
            return sendReply(connfd, 550, "Failed transmission.");
        } // end of if
        total++;
    } // end of if

    close(fd);
    closeDataConn();

    return sendReplyLogged(connfd, 226, "Complete transmission.", total);
} // end of execStor
