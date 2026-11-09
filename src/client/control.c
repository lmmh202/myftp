// control connection, replies and login

#include "control.h"

int gSockfd = -1;                    // control connection to server
char gTransferType = 'I';            // 'I' binary, 'A' ascii
int gPassive = 1;                    // 1 PASV, 0 PORT data channel
char gLastReply[BUF_SIZE];           // most recent control reply line
volatile sig_atomic_t gSigint = 0;   // set by SIGINT handler

///////////////////////////////////////////////////////////////////////////////
// readLine                                                                  //
// ========================================================================= //
// Input: int fd -> socket to read from,                                     //
//        char *buf -> line buffer,                                          //
//        size_t cap -> buffer capacity including NUL                      //
// Output: int - line length excluding NUL, -1 on error                    //
// Purpose: Read one line ending with newline from fd                        //
///////////////////////////////////////////////////////////////////////////////
int readLine(int fd, char *buf, size_t cap) {
    size_t i = 0;
    char ch;
    ssize_t n;

    while (i < cap - 1) {
        n = read(fd, &ch, 1);
        if (n < 0) {
            return -1;
        } // end of if
        if (n == 0) {
            if (i == 0) {
                return -1;
            } // end of if
            break;
        } // end of if
        if (ch == '\r') {
            continue;
        } // end of if
        if (ch == '\n') {
            buf[i] = '\0';
            return (int)i;
        } // end of if
        buf[i++] = ch;
    } // end of while
    buf[i] = '\0';
    return (int)i;
} // end of readLine

///////////////////////////////////////////////////////////////////////////////
// getReplyCode                                                              //
// ========================================================================= //
// Input: const char *line -> FTP reply line                                 //
// Output: int - numeric reply code or -1                                    //
// Purpose: Parse three-digit code at start of reply line                    //
///////////////////////////////////////////////////////////////////////////////
int getReplyCode(const char *line) {
    if (line == NULL || strlen(line) < 3) {
        return -1;
    } // end of if
    return atoi(line);
} // end of getReplyCode

///////////////////////////////////////////////////////////////////////////////
// printReplyLine                                                            //
// ========================================================================= //
// Input: const char *line -> FTP reply without trailing newline             //
// Output: None                                                              //
// Purpose: Print one server reply line to stdout                            //
///////////////////////////////////////////////////////////////////////////////
void printReplyLine(const char *line) {
    writeStr(line);
    writeStr("\n");
} // end of printReplyLine

///////////////////////////////////////////////////////////////////////////////
// sendFtpLine                                                               //
// ========================================================================= //
// Input: const char *line -> FTP line including newline                     //
// Output: int - reply code, -1 on I/O error                                 //
// Purpose: Echo FTP line, send on control, read and print one reply        //
///////////////////////////////////////////////////////////////////////////////
int sendFtpLine(const char *line) {
    char echoBuf[BUF_SIZE + 300];   // avoid gcc warning
    char lineBuf[BUF_SIZE];
    char stripped[BUF_SIZE];
    size_t len;
    size_t i;

    len = strlen(line);
    strncpy(stripped, line, sizeof(stripped) - 1);
    stripped[sizeof(stripped) - 1] = '\0';
    i = strlen(stripped);
    while (i > 0 && (stripped[i - 1] == '\n' || stripped[i - 1] == '\r')) {
        stripped[i - 1] = '\0';
        i--;
    } // end of while

    snprintf(echoBuf, sizeof(echoBuf), "%s\n", stripped);
    writeStr(echoBuf);

    if (writeFull(gSockfd, line, len) < 0) {
        return -1;
    } // end of if

    if (readLine(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        return -1;
    } // end of if
    printReplyLine(lineBuf);
    snprintf(gLastReply, sizeof(gLastReply), "%s", lineBuf);
    return getReplyCode(lineBuf);
} // end of sendFtpLine

///////////////////////////////////////////////////////////////////////////////
// ftpLogin                                                                  //
// ========================================================================= //
// Input: None (uses gSockfd)                                                //
// Output: int - 0 logged in, -1 failed                                      //
// Purpose: USER then PASS 430 on USER -> Name, 430 on PASS -> Password     //
///////////////////////////////////////////////////////////////////////////////
int ftpLogin(void) {
    char nameBuf[BUF_SIZE];          // username from stdin
    char passBuf[BUF_SIZE];          // password from stdin
    char lineBuf[BUF_SIZE];          // one FTP reply line
    char sendBuf[BUF_SIZE + 300];
    char echoBuf[BUF_SIZE + 300];
    int code;                        // 331 / 430 / 230 / 530

    while (1) {
        writeStr("Name : ");
        if (fgets(nameBuf, (int)sizeof(nameBuf), stdin) == NULL) {
            return -1;
        } // end of if
        stripNewline(nameBuf);

        snprintf(echoBuf, sizeof(echoBuf), "USER %s\n", nameBuf);
        writeStr(echoBuf);
        snprintf(sendBuf, sizeof(sendBuf), "USER %s\n", nameBuf);
        if (writeFull(gSockfd, sendBuf, strlen(sendBuf)) < 0) {
            return -1;
        } // end of if

        if (readLine(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
            return -1;
        } // end of if
        printReplyLine(lineBuf);
        code = getReplyCode(lineBuf);

        if (code == 530) {
            return -1;
        } // end of if
        if (code == 430) {
            continue;
        } // end of if
        if (code != 331) {
            continue;
        } // end of if

        while (1) {
            writeStr("Password: ");
            if (fgets(passBuf, (int)sizeof(passBuf), stdin) == NULL) {
                return -1;
            } // end of if
            stripNewline(passBuf);

            writeStr("PASS ********\n");
            snprintf(sendBuf, sizeof(sendBuf), "PASS %s\n", passBuf);
            if (writeFull(gSockfd, sendBuf, strlen(sendBuf)) < 0) {
                return -1;
            } // end of if

            if (readLine(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
                return -1;
            } // end of if
            printReplyLine(lineBuf);
            code = getReplyCode(lineBuf);

            if (code == 230) {
                return 0;
            } // end of if
            if (code == 530) {
                return -1;
            } // end of if
            if (code == 430) {
                continue;
            } // end of if
            break;
        } // end of while
    } // end of while
} // end of ftpLogin
