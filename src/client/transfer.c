// data channel send and receive

#include "control.h"

///////////////////////////////////////////////////////////////////////////////
// getCreateMode                                                             //
// ========================================================================= //
// Output: mode_t - permission bits for open() on get                        //
// Purpose: Return create mode per ascii/binary transfer type                //
///////////////////////////////////////////////////////////////////////////////
mode_t getCreateMode(void) {
    if (gTransferType == 'A') {
        // if ascii mode, set file mode to 644
        return (mode_t)(S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    } // end of if
    // if binary mode, set file mode to 744, set execute permission for user
    return (mode_t)(S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IROTH);
} // end of getCreateMode

///////////////////////////////////////////////////////////////////////////////
// runDataReceive                                                            //
// ========================================================================= //
// Input: int dataConnfd -> data socket,                                     //
//        int outFd -> output fd (STDOUT or local file), -1 uses stdout only //
// Output: size_t - total bytes received                                     //
// Purpose: Read payload from data connection until EOF                      //
///////////////////////////////////////////////////////////////////////////////
size_t runDataReceive(int dataConnfd, int outFd) {
    char dataBuf[DATA_BUF_SIZE];
    ssize_t nRead;
    size_t totalBytes;

    totalBytes = 0;
    while ((nRead = read(dataConnfd, dataBuf, sizeof(dataBuf))) > 0) {
        int targetFd = (outFd >= 0) ? outFd : STDOUT_FILENO;
        if (writeFull(targetFd, dataBuf, (size_t)nRead) < 0) {
            break;
        } // end of if
        totalBytes += (size_t)nRead;
    } // end of while
    return totalBytes;
} // end of runDataReceive

///////////////////////////////////////////////////////////////////////////////
// runDataSend                                                               //
// ========================================================================= //
// Input: int dataConnfd -> data socket,                                     //
//        int inFd -> local file to read from                                //
// Output: size_t - total bytes sent                                         //
// Purpose: Send local file contents on data connection                    //
///////////////////////////////////////////////////////////////////////////////
size_t runDataSend(int dataConnfd, int inFd) {
    char dataBuf[DATA_BUF_SIZE];
    ssize_t nRead;
    size_t totalBytes;

    totalBytes = 0;
    while ((nRead = read(inFd, dataBuf, sizeof(dataBuf))) > 0) {
        if (writeFull(dataConnfd, dataBuf, (size_t)nRead) < 0) {
            break;
        } // end of if
        totalBytes += (size_t)nRead;
    } // end of while
    return totalBytes;
} // end of runDataSend

///////////////////////////////////////////////////////////////////////////////
// finishDataCmd                                                             //
// ========================================================================= //
// Input: size_t totalBytes -> transferred byte count,                       //
//        int isSend -> 1 for put (sent), 0 for receive                      //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: Read 226/550 on control and print OK summary on success          //
///////////////////////////////////////////////////////////////////////////////
int finishDataCmd(size_t totalBytes, int isSend) {
    char lineBuf[BUF_SIZE];
    char okLine[BUF_SIZE];
    int code;

    if (readLine(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        return -1;
    } // end of if
    printReplyLine(lineBuf);
    code = getReplyCode(lineBuf);
    if (code == 226) {
        if (isSend) {
            snprintf(okLine, sizeof(okLine), "OK. %zu bytes is sent.\n",
                     totalBytes);
        } else {
            snprintf(okLine, sizeof(okLine), "OK. %zu bytes is received.\n",
                     totalBytes);
        } // end of if
        writeStr(okLine);
        return 0;
    } // end of if
    return -1;
} // end of finishDataCmd

///////////////////////////////////////////////////////////////////////////////
// runDataFtpCmd                                                             //
// ========================================================================= //
// Input: const char *ftpLine -> NLST/LIST/RETR/STOR line with newline,      //
//        int outFd -> receive to file fd or -1 for stdout,                //
//        int inFd -> send from file fd or -1 if not sending                 //
// Output: int - 0 success, 1 fail                                           //
// Purpose: PORT setup, command, 150, data transfer, 226/550 handling        //
///////////////////////////////////////////////////////////////////////////////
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
    } // end of if

    if (offset > 0) {
        char restLine[64];

        snprintf(restLine, sizeof(restLine), "REST %lld\n", (long long)offset);
        if (sendFtpLine(restLine) != 350) {
            close(dataConnfd);
            return 1;
        } // end of if
        if (inFd >= 0) {
            lseek(inFd, offset, SEEK_SET);
        } // end of if
    } // end of if

    len = strlen(ftpLine);
    strncpy(stripped, ftpLine, sizeof(stripped) - 1);
    stripped[sizeof(stripped) - 1] = '\0';
    i = strlen(stripped);
    while (i > 0 && (stripped[i - 1] == '\n' || stripped[i - 1] == '\r')) {
        stripped[i - 1] = '\0';
        i--;
    } // end of while
    snprintf(echoBuf, sizeof(echoBuf), "%s\n", stripped);
    writeStr(echoBuf);

    if (writeFull(gSockfd, ftpLine, len) < 0) {
        close(dataConnfd);
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if

    if (readLine(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        close(dataConnfd);
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if
    printReplyLine(lineBuf);
    code = getReplyCode(lineBuf);
    if (code != 150) {
        close(dataConnfd);
        return 1;
    } // end of if

    // Create the local file only after 150, so a failed RETR leaves no file.
    if (saveName != NULL) {
        savedFd = open(saveName, O_WRONLY | O_CREAT | (offset > 0 ? 0 : O_TRUNC),
                       getCreateMode());
        if (savedFd < 0) {
            close(dataConnfd);
            writeError("Error: cannot create local file\n");
            return 1;
        } // end of if
        lseek(savedFd, offset, SEEK_SET);
        outFd = savedFd;
    } // end of if

    if (inFd >= 0) {
        totalBytes = runDataSend(dataConnfd, inFd);
    } else {
        totalBytes = runDataReceive(dataConnfd, outFd);
    } // end of if
    if (savedFd >= 0) {
        close(savedFd);
    } // end of if
    close(dataConnfd);

    if (finishDataCmd(totalBytes, (inFd >= 0) ? 1 : 0) < 0) {
        return 1;
    } // end of if
    return 0;
} // end of runDataFtpCmd
