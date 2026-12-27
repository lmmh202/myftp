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

// ASCII bytes not sent yet: one write per byte would also mean one TLS record per byte.
static struct {
    unsigned char buf[BUF_SIZE];
    size_t len;
} sAscii;

/** Send the collected ASCII bytes. */
static int asciiFlush(int datafd) {
    size_t len = sAscii.len;

    sAscii.len = 0;
    return len == 0 ? 0 : netWriteFull(datafd, sAscii.buf, len);
}

/** Collect one byte for the data connection and count it. */
static int xferWriteByte(int datafd, unsigned char b, size_t *total) {
    if (sAscii.len == sizeof(sAscii.buf) && asciiFlush(datafd) < 0) {
        return -1;
    }
    sAscii.buf[sAscii.len++] = b;
    (*total)++;
    return 0;
}

/**
 * Write upload bytes, never past the sandbox quota. left is the number of
 * bytes still allowed, or -1 for no limit. Returns 0, -1 or STORE_QUOTA.
 */
static int storeWrite(int fd, const void *buf, size_t len, size_t *total, off_t *left) {
    if (*left >= 0) {
        if ((off_t)len > *left) {
            return STORE_QUOTA;
        }
        *left -= (off_t)len;
    }
    if (writeFull(fd, buf, len) < 0) {
        return -1;
    }
    *total += len;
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
        fd = openResolved(real, O_RDONLY, 0);
    }
    if (fd < 0) {
        return send550NotFound(connfd, fileName);
    }

    if (fstat(fd, &st) < 0) {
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
    sAscii.len = 0;

    while ((n = read(fd, readBuf, sizeof(readBuf))) > 0) {
        if (gSession.transferType == 'I') {
            if (netWriteFull(gSession.dataConnfd, readBuf, (size_t)n) < 0) {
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

    if (n < 0) {                     // the file could not be read to its end
        close(fd);
        closeDataConn();
        return sendReply(connfd, 550, "Failed transmission.");
    }

    if (gSession.transferType == 'A' && prevCr) {
        if (xferWriteByte(gSession.dataConnfd, '\r', &total) < 0) {
            close(fd);
            closeDataConn();
            return sendReply(connfd, 550, "Failed transmission.");
        }
    }

    close(fd);
    if (asciiFlush(gSession.dataConnfd) < 0) {
        closeDataConn();
        return sendReply(connfd, 550, "Failed transmission.");
    }
    if (finishDataConn() < 0) {
        return sendReply(connfd, 550, "Failed transmission.");
    }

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
    int rc;
    int entries;
    off_t left;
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

    fd = -1;
    if (resolvePath(fileName, PATH_ENTRY, real, sizeof(real)) == 0) {
        if (statResolved(real, &st) < 0 && !sandboxCanCreate()) {
            return sendReply(connfd, 552, "Exceeded storage allocation.");
        }
        fd = openResolved(real, O_RDWR | O_CREAT, fmode);
    }
    if (fd < 0) {
        return send550NotFound(connfd, fileName);
    }

    if (fstat(fd, &st) < 0) {
        close(fd);
        return send550NotFound(connfd, fileName);
    }
    if (append) {
        lseek(fd, 0, SEEK_END);
    } else if (gSession.restOffset > st.st_size) {
        close(fd);
        return sendReply(connfd, 550, "Restart offset is beyond end of file.");
    } else {
        // Drop the old content, or the stale bytes after the restart marker.
        if (ftruncate(fd, gSession.restOffset) < 0) {
            close(fd);
            return sendReply(connfd, 550, "Failed transmission.");
        }
        lseek(fd, gSession.restOffset, SEEK_SET);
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

    // Measured after truncation, so the bytes kept in the target already count.
    left = sandboxBytesLeft(&entries);

    total = 0;
    pendingCr = 0;
    rc = 0;

    while (rc == 0 && (n = netRead(gSession.dataConnfd, readBuf, sizeof(readBuf))) > 0) {
        if (gSession.transferType == 'I') {
            rc = storeWrite(fd, readBuf, (size_t)n, &total, &left);
            continue;
        }
        // ASCII: CRLF becomes LF; any other CR is kept.
        for (i = 0; rc == 0 && i < n; i++) {
            unsigned char c = (unsigned char)readBuf[i];

            if (pendingCr) {
                pendingCr = 0;
                if (c == '\n') {
                    rc = storeWrite(fd, "\n", 1, &total, &left);
                    continue;
                }
                rc = storeWrite(fd, "\r", 1, &total, &left);
            }
            if (rc == 0) {
                if (c == '\r') {
                    pendingCr = 1;
                } else {
                    rc = storeWrite(fd, &c, 1, &total, &left);
                }
            }
        }
    }
    if (rc == 0 && n < 0) {
        rc = -1;                     // the data connection failed or stalled
    }
    if (rc == 0 && gSession.transferType == 'A' && pendingCr) {
        rc = storeWrite(fd, "\r", 1, &total, &left);
    }
    close(fd);

    if (rc == STORE_QUOTA) {
        // Drain the rest so the client finishes sending and reads the reply.
        while ((n = netRead(gSession.dataConnfd, readBuf, sizeof(readBuf))) > 0) {
        }
    }
    // Everything the client sent has arrived, so answer its end of the stream even if the
    // file was refused, or it would see a TLS error instead of the reply. Whether that
    // answer gets through no longer matters for an upload.
    if (n == 0) {
        finishDataConn();
    } else {
        closeDataConn();
    }

    if (rc == STORE_QUOTA) {
        return sendReply(connfd, 552, "Exceeded storage allocation.");
    }
    if (rc < 0) {
        return sendReply(connfd, 550, "Failed transmission.");
    }

    return sendReplyLogged(connfd, 226, "Complete transmission.", total);
}
