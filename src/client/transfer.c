// data channel send and receive

#include "control.h"

/** Return the file creation mode for the current transfer type. */
mode_t getCreateMode(void) {
    if (gTransferType == 'A') {
        return (mode_t)(S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    }
    return (mode_t)(S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IROTH);
}

/** Report a failed read or write on the data connection. */
static int reportDataError(void) {
    if (gSigint) {
        writeError("Transfer interrupted.\n");
    } else {
        writeErrno("data connection failed");
    }
    return XFER_NET;
}

/**
 * Read the payload from the data connection until EOF, into outFd or, if it
 * is negative, to the terminal. Returns XFER_OK, XFER_NET or XFER_LOCAL.
 */
int runDataReceive(int dataConnfd, int outFd, size_t *totalBytes) {
    char dataBuf[DATA_BUF_SIZE];
    ssize_t nRead;
    int targetFd = (outFd >= 0) ? outFd : STDOUT_FILENO;

    while ((nRead = netRead(dataConnfd, dataBuf, sizeof(dataBuf))) != 0) {
        if (nRead < 0 || gSigint) {
            if (errno == EINTR && !gSigint) {
                continue;
            }
            return reportDataError();
        }
        if (writeFull(targetFd, dataBuf, (size_t)nRead) < 0) {
            writeErrno((outFd >= 0) ? "cannot write local file" : "cannot write output");
            return XFER_LOCAL;
        }
        *totalBytes += (size_t)nRead;
    }
    return XFER_OK;
}

/** Send a local file's contents on the data connection. Returns XFER_OK, XFER_NET or XFER_LOCAL. */
int runDataSend(int dataConnfd, int inFd, size_t *totalBytes) {
    char dataBuf[DATA_BUF_SIZE];
    ssize_t nRead;

    while ((nRead = read(inFd, dataBuf, sizeof(dataBuf))) > 0) {
        if (gSigint || netWriteFull(dataConnfd, dataBuf, (size_t)nRead) < 0) {
            return reportDataError();
        }
        *totalBytes += (size_t)nRead;
    }
    if (nRead < 0) {
        writeErrno("cannot read local file");
        return XFER_LOCAL;
    }
    if (netFinish(dataConnfd, UPLOAD_END_TIMEOUT_MS) < 0) {
        return reportDataError();
    }
    return XFER_OK;
}

/**
 * Read the final reply of a transfer that ended with status, and print a
 * summary if both sides succeeded. Returns XFER_OK, XFER_FAILED or XFER_NO_DATA.
 */
int finishDataCmd(int status, size_t totalBytes, int isSend) {
    char okLine[BUF_SIZE];
    int code;

    code = readReplyCode();
    if (code == 226 && status == XFER_OK) {
        snprintf(okLine, sizeof(okLine), "OK. %zu bytes is %s.\n", totalBytes,
                 isSend ? "sent" : "received");
        writeStr(okLine);
        return XFER_OK;
    }
    // 425: the server never had a data connection, whatever was written to ours.
    if (code == 425 || (code > 0 && totalBytes == 0 && (code == 426 || status == XFER_NET))) {
        return XFER_NO_DATA;
    }
    return XFER_FAILED;
}

/** Run a data transfer command once, in the current data channel mode. */
static int tryDataFtpCmd(const char *ftpLine, int outFd, int inFd,
                         const char *saveName, off_t offset) {
    int listenfd = -1;               // active mode, until the server connects
    int dataConnfd = -1;
    int savedFd = -1;                // local file opened for saveName
    size_t totalBytes = 0;           // bytes read or sent on data socket
    int code = 0;                    // last reply to ftpLine, 0 before the first
    int status;
    // outFd >= 0: write received data to file; inFd >= 0: send file on data

    if (gPassive) {
        dataConnfd = setupDataPassive();
    } else {
        listenfd = listenDataPort();
    }
    if (dataConnfd < 0 && listenfd < 0) {
        return XFER_NO_DATA;
    }

    if (offset > 0) {
        char offsetArg[32];
        char restLine[64];

        snprintf(offsetArg, sizeof(offsetArg), "%lld", (long long)offset);
        if (formatFtpLine(restLine, sizeof(restLine), "REST", offsetArg) < 0 ||
            sendFtpLine(restLine) != 350) {
            netClose(gPassive ? dataConnfd : listenfd, 0);
            return XFER_FAILED;
        }
    }

    if (startFtpLine(ftpLine) < 0) {
        netClose(gPassive ? dataConnfd : listenfd, 0);
        writeError("Error: socket I/O failed\n");
        return XFER_FAILED;
    }
    if (listenfd >= 0) {
        dataConnfd = acceptDataConn(listenfd, &code);
        close(listenfd);
        if (dataConnfd < 0 && code >= 0 && code < 300) {
            return XFER_NO_DATA;     // timeout, or success claimed without a connection
        }
    }
    if (dataConnfd >= 0 && code == 0) {
        code = readReplyCode();
    }
    if (code / 100 != 1) {
        if (dataConnfd >= 0) {
            netClose(dataConnfd, 0);
        }
        if (code < 0) {
            writeError("Error: socket I/O failed\n");
        }
        return (code == 425 || code == 426) ? XFER_NO_DATA : XFER_FAILED;
    }

    // From here on both modes are the same: a 1xx reply was read and dataConnfd is connected.
    if (secureDataConn(dataConnfd) < 0) {
        netClose(dataConnfd, 0);
        readReplyCode();             // the server's own report of the failure
        return XFER_FAILED;
    }

    // Create the local file only now, so a failed RETR leaves no file.
    if (saveName != NULL) {
        savedFd = open(saveName, O_WRONLY | O_CREAT | (offset > 0 ? 0 : O_TRUNC),
                       getCreateMode());
        if (savedFd < 0 || (offset > 0 && lseek(savedFd, offset, SEEK_SET) < 0)) {
            writeErrno("cannot create local file");
            if (savedFd >= 0) {
                close(savedFd);
            }
            netClose(dataConnfd, 0);
            finishDataCmd(XFER_LOCAL, 0, 0);
            return XFER_FAILED;
        }
        outFd = savedFd;
    }

    if (inFd >= 0) {
        status = runDataSend(dataConnfd, inFd, &totalBytes);
    } else {
        status = runDataReceive(dataConnfd, outFd, &totalBytes);
    }
    // Some file systems report a failed write only at close.
    if (savedFd >= 0 && close(savedFd) < 0 && status == XFER_OK) {
        writeErrno("cannot write local file");
        status = XFER_LOCAL;
    }
    netClose(dataConnfd, status == XFER_OK);

    return finishDataCmd(status, totalBytes, inFd >= 0);
}

/**
 * Run a data transfer command from channel setup through the final reply. If
 * active mode gets no data connection (NAT, firewall), switch the session to
 * passive mode and try once more.
 */
int runDataFtpCmd(const char *ftpLine, int outFd, int inFd,
                  const char *saveName, off_t offset) {
    int rc;

    if (inFd >= 0 && offset > 0 && lseek(inFd, offset, SEEK_SET) < 0) {
        writeErrno("cannot read local file");
        return 1;
    }
    rc = tryDataFtpCmd(ftpLine, outFd, inFd, saveName, offset);
    if (rc == XFER_NO_DATA && !gPassive && !gSigint) {
        writeStr("Active mode failed. Switching to passive mode (\"passive off\" to switch back).\n");
        gPassive = 1;
        if (inFd >= 0 && lseek(inFd, offset, SEEK_SET) < 0) {
            writeErrno("cannot read local file");
            return 1;
        }
        rc = tryDataFtpCmd(ftpLine, outFd, inFd, saveName, offset);
    }
    return (rc == XFER_OK) ? 0 : 1;
}
