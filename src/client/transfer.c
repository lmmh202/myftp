// data channel send and receive

#include "control.h"

/** Return the file creation mode for the current transfer type. */
mode_t getCreateMode(void) {
    if (gTransferType == 'A') {
        return (mode_t)(S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    }
    return (mode_t)(S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IROTH);
}

/** Read the payload from the data connection until EOF. */
size_t runDataReceive(int dataConnfd, int outFd) {
    char dataBuf[DATA_BUF_SIZE];
    ssize_t nRead;
    size_t totalBytes;

    totalBytes = 0;
    while ((nRead = read(dataConnfd, dataBuf, sizeof(dataBuf))) > 0) {
        int targetFd = (outFd >= 0) ? outFd : STDOUT_FILENO;
        if (writeFull(targetFd, dataBuf, (size_t)nRead) < 0) {
            break;
        }
        totalBytes += (size_t)nRead;
    }
    return totalBytes;
}

/** Send a local file's contents on the data connection. */
size_t runDataSend(int dataConnfd, int inFd) {
    char dataBuf[DATA_BUF_SIZE];
    ssize_t nRead;
    size_t totalBytes;

    totalBytes = 0;
    while ((nRead = read(inFd, dataBuf, sizeof(dataBuf))) > 0) {
        if (writeFull(dataConnfd, dataBuf, (size_t)nRead) < 0) {
            break;
        }
        totalBytes += (size_t)nRead;
    }
    return totalBytes;
}

/** Read the final 226 or 550 reply and print a summary on success. */
int finishDataCmd(size_t totalBytes, int isSend) {
    char lineBuf[BUF_SIZE];
    char okLine[BUF_SIZE];
    int code;

    if (readReply(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        return -1;
    }
    printReplyLine(lineBuf);
    code = getReplyCode(lineBuf);
    if (code == 226) {
        if (isSend) {
            snprintf(okLine, sizeof(okLine), "OK. %zu bytes is sent.\n",
                     totalBytes);
        } else {
            snprintf(okLine, sizeof(okLine), "OK. %zu bytes is received.\n",
                     totalBytes);
        }
        writeStr(okLine);
        return 0;
    }
    return -1;
}

/** Run a data transfer command from channel setup through the final reply. */
int runDataFtpCmd(const char *ftpLine, int outFd, int inFd,
                  const char *saveName, off_t offset) {
    int dataConnfd;                  // data channel after PORT setup
    char lineBuf[BUF_SIZE];
    char echoBuf[BUF_SIZE + 300];
    char stripped[BUF_SIZE];
    size_t len;
    size_t i;
    size_t totalBytes;               // bytes read or sent on data socket
    int code;                        // 150 / 226 / 550 from control
    int savedFd = -1;                // local file opened for saveName
    // outFd >= 0: write received data to file; inFd >= 0: send file on data

    dataConnfd = gPassive ? setupDataPassive() : setupDataPort();
    if (dataConnfd < 0) {
        writeError("Error: data port setup failed\n");
        return 1;
    }

    if (offset > 0) {
        char restLine[64];

        snprintf(restLine, sizeof(restLine), "REST %lld\r\n", (long long)offset);
        if (sendFtpLine(restLine) != 350) {
            close(dataConnfd);
            return 1;
        }
        if (inFd >= 0) {
            lseek(inFd, offset, SEEK_SET);
        }
    }

    len = strlen(ftpLine);
    strncpy(stripped, ftpLine, sizeof(stripped) - 1);
    stripped[sizeof(stripped) - 1] = '\0';
    i = strlen(stripped);
    while (i > 0 && (stripped[i - 1] == '\n' || stripped[i - 1] == '\r')) {
        stripped[i - 1] = '\0';
        i--;
    }
    snprintf(echoBuf, sizeof(echoBuf), "%s\n", stripped);
    writeStr(echoBuf);

    if (writeFull(gSockfd, ftpLine, len) < 0) {
        close(dataConnfd);
        writeError("Error: socket I/O failed\n");
        return 1;
    }

    if (readReply(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        close(dataConnfd);
        writeError("Error: socket I/O failed\n");
        return 1;
    }
    printReplyLine(lineBuf);
    code = getReplyCode(lineBuf);
    if (code != 150) {
        close(dataConnfd);
        return 1;
    }

    // Create the local file only after 150, so a failed RETR leaves no file.
    if (saveName != NULL) {
        savedFd = open(saveName, O_WRONLY | O_CREAT | (offset > 0 ? 0 : O_TRUNC),
                       getCreateMode());
        if (savedFd < 0) {
            close(dataConnfd);
            writeError("Error: cannot create local file\n");
            return 1;
        }
        lseek(savedFd, offset, SEEK_SET);
        outFd = savedFd;
    }

    if (inFd >= 0) {
        totalBytes = runDataSend(dataConnfd, inFd);
    } else {
        totalBytes = runDataReceive(dataConnfd, outFd);
    }
    if (savedFd >= 0) {
        close(savedFd);
    }
    close(dataConnfd);

    if (finishDataCmd(totalBytes, (inFd >= 0) ? 1 : 0) < 0) {
        return 1;
    }
    return 0;
}
