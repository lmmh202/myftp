// RETR, STOR, APPE and REST

#include "session.h"

/** REST <offset>: remember where the next RETR/STOR starts (binary only). */
int execRest(int connfd, const char *arg) {
    char msg[BUF_SIZE];
    char *end;
    long long offset;

    if (gSession.transferType != 'I') {
        return sendReply(connfd, 504, "REST requires binary mode.");
    }
    errno = 0;
    offset = (arg != NULL && arg[0] >= '0' && arg[0] <= '9') ? strtoll(arg, &end, 10) : -1;
    if (offset < 0 || errno != 0 || *end != '\0') {
        return sendReply(connfd, 501, "Invalid restart offset.");
    }

    gSession.restOffset = (off_t)offset;
    snprintf(msg, sizeof(msg), "Restarting at %lld. Send RETR or STOR.", offset);
    return sendReply(connfd, 350, msg);
}

/** Write one byte to the data connection and count it. */
static int xferWriteByte(int datafd, unsigned char b, size_t *total) {
    if (writeFull(datafd, &b, 1) < 0) {
        return -1;
    }
    (*total)++;
    return 0;
}

/** Send a file over the data channel, converting line endings in ASCII mode. */
int execRetr(int connfd, char *fileName) {
    int fd;
    char msg[BUF_SIZE];
    char readBuf[BUF_SIZE];
    ssize_t n;
    size_t total;
    unsigned char prevCr;
    int i;
    struct stat st;
    char real[PATH_LEN];

    if (fileName == NULL || strlen(fileName) == 0) {
        return send550NotFound(connfd, "");
    }

    if (!dataChannelReady()) {
        return sendReply(connfd, 425, "Use PORT or PASV first.");
    }

    fd = -1;
    if (resolvePath(fileName, PATH_FOLLOW, real, sizeof(real)) == 0) {
        fd = open(real, O_RDONLY);
    }
    if (fd < 0) {
        return send550NotFound(connfd, fileName);
    }

    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return send550NotFound(connfd, fileName);
    }
    if (gSession.restOffset > st.st_size) {
        close(fd);
        return sendReply(connfd, 550, "Restart offset is beyond end of file.");
    }
    lseek(fd, gSession.restOffset, SEEK_SET);

    if (gSession.transferType == 'A') {
        snprintf(msg, sizeof(msg),
                 "Opening ascii mode data connection for %s.", fileName);
    } else {
        snprintf(msg, sizeof(msg),
                 "Opening binary mode data connection for %s.", fileName);
    }

    if (sendReply(connfd, 150, msg) < 0) {
        close(fd);
        return -1;
    }

    if (attachDataConn() < 0) {
        close(fd);
        return sendReply(connfd, 425, "Cannot open data connection.");
    }

    total = 0;
    prevCr = 0;

    while ((n = read(fd, readBuf, sizeof(readBuf))) > 0) {
        if (gSession.transferType == 'I') {
            if (writeFull(gSession.dataConnfd, readBuf, (size_t)n) < 0) {
                close(fd);
                closeDataConn();
                return sendReply(connfd, 550, "Failed transmission.");
            }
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
                        }
                        prevCr = 0;
                    } else {
                        if (xferWriteByte(gSession.dataConnfd, '\r', &total) < 0 ||
                            xferWriteByte(gSession.dataConnfd, '\n', &total) < 0) {
                            close(fd);
                            closeDataConn();
                            return sendReply(connfd, 550,
                                             "Failed transmission.");
                        }
                    }
                } else if (c == '\r') {
                    if (xferWriteByte(gSession.dataConnfd, '\r', &total) < 0) {
                        close(fd);
                        closeDataConn();
                        return sendReply(connfd, 550, "Failed transmission.");
                    }
                    prevCr = 1;
                } else {
                    if (prevCr) {
                        if (xferWriteByte(gSession.dataConnfd, '\r', &total) < 0) {
                            close(fd);
                            closeDataConn();
                            return sendReply(connfd, 550,
                                             "Failed transmission.");
                        }
                        prevCr = 0;
                    }
                    if (xferWriteByte(gSession.dataConnfd, c, &total) < 0) {
                        close(fd);
                        closeDataConn();
                        return sendReply(connfd, 550, "Failed transmission.");
                    }
                }
            }
        }
    }

    if (gSession.transferType == 'A' && prevCr) {
        if (xferWriteByte(gSession.dataConnfd, '\r', &total) < 0) {
            close(fd);
            closeDataConn();
            return sendReply(connfd, 550, "Failed transmission.");
        }
    }

    close(fd);
    closeDataConn();

    return sendReplyLogged(connfd, 226, "Complete transmission.", total);
}

/** Store or append a file received over the data channel. */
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
    char real[PATH_LEN];

    if (fileName == NULL || strlen(fileName) == 0) {
        return send550NotFound(connfd, "");
    }

    if (!dataChannelReady()) {
        return sendReply(connfd, 425, "Use PORT or PASV first.");
    }

    if (gSession.transferType == 'A') {
        fmode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    } else {
        fmode = S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IROTH;
    }

    // O_NOFOLLOW: writing through a link could reach a file outside the root.
    flags = O_RDWR | O_CREAT | O_NOFOLLOW;
    if (!append && gSession.restOffset == 0) {
        flags |= O_TRUNC;
    }
    fd = -1;
    if (resolvePath(fileName, PATH_ENTRY, real, sizeof(real)) == 0) {
        fd = open(real, flags, fmode);
    }
    if (fd < 0) {
        return send550NotFound(connfd, fileName);
    }

    if (append || gSession.restOffset > 0) {
        if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            return send550NotFound(connfd, fileName);
        }
        if (append) {
            lseek(fd, 0, SEEK_END);
        } else if (gSession.restOffset > st.st_size) {
            close(fd);
            return sendReply(connfd, 550, "Restart offset is beyond end of file.");
        } else {
            if (ftruncate(fd, gSession.restOffset) < 0) { // drop stale bytes after the marker
                close(fd);
                return sendReply(connfd, 550, "Failed transmission.");
            }
            lseek(fd, gSession.restOffset, SEEK_SET);
        }
    }

    if (gSession.transferType == 'A') {
        snprintf(msg, sizeof(msg),
                 "Opening ascii mode data connection for %s.", fileName);
    } else {
        snprintf(msg, sizeof(msg),
                 "Opening binary mode data connection for %s.", fileName);
    }

    if (sendReply(connfd, 150, msg) < 0) {
        close(fd);
        return -1;
    }

    if (attachDataConn() < 0) {
        close(fd);
        return sendReply(connfd, 425, "Cannot open data connection.");
    }

    total = 0;
    pendingCr = 0;

    while ((n = read(gSession.dataConnfd, readBuf, sizeof(readBuf))) > 0) {
        if (gSession.transferType == 'I') {
            if (writeFull(fd, readBuf, (size_t)n) < 0) {
                close(fd);
                closeDataConn();
                return sendReply(connfd, 550, "Failed transmission.");
            }
            total += (size_t)n;
        } else {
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
                        }
                        total++;
                    } else {
                        char cr = '\r';
                        if (writeFull(fd, &cr, 1) < 0) {
                            close(fd);
                            closeDataConn();
                            return sendReply(connfd, 550,
                                             "Failed transmission.");
                        }
                        total++;
                        if (c != '\r') {
                            if (writeFull(fd, &c, 1) < 0) {
                                close(fd);
                                closeDataConn();
                                return sendReply(connfd, 550,
                                                 "Failed transmission.");
                            }
                            total++;
                        } else {
                            pendingCr = 1;
                            continue;
                        }
                    }
                    pendingCr = 0;
                } else if (c == '\r') {
                    pendingCr = 1;
                } else {
                    if (writeFull(fd, &c, 1) < 0) {
                        close(fd);
                        closeDataConn();
                        return sendReply(connfd, 550, "Failed transmission.");
                    }
                    total++;
                }
            }
        }
    }

    if (gSession.transferType == 'A' && pendingCr) {
        char cr = '\r';
        if (writeFull(fd, &cr, 1) < 0) {
            close(fd);
            closeDataConn();
            return sendReply(connfd, 550, "Failed transmission.");
        }
        total++;
    }

    close(fd);
    closeDataConn();

    return sendReplyLogged(connfd, 226, "Complete transmission.", total);
}
