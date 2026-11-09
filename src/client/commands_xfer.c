// get, put, reget and reput commands

#include "control.h"

///////////////////////////////////////////////////////////////////////////////
// handleGet                                                                 //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: get -> PORT + RETR remote path, save as basename in local CWD    //
///////////////////////////////////////////////////////////////////////////////
int handleGet(int argc, char **argv) {
    char buf[BUF_SIZE];
    const char *localName;
    const char *slash;
    int rc;

    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    } // end of if

    if (argv[1][0] == '-') {
        writeError("Error: invalid option\n");
        return 1;
    } // end of if

    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    memset(buf, 0, sizeof(buf));
    strcat(buf, "RETR ");
    strcat(buf, argv[1]);
    strcat(buf, "\n");

    // RETR uses full remote path, local save uses basename only in client CWD
    slash = strrchr(argv[1], '/');
    if (slash == NULL) {
        localName = argv[1];       // e.g. get exam1 -> save as ./exam1
    } else {
        localName = slash + 1;     // e.g. get dir/exam1 -> save as ./exam1
    } // end of if
    if (localName[0] == '\0') {
        writeError("Error: invalid remote path\n"); // reject get dir/ with no file name
        return 1;
    } // end of if

    rc = runDataFtpCmd(buf, -1, -1, localName, 0);
    return rc;
} // end of handleGet

///////////////////////////////////////////////////////////////////////////////
// handlePut                                                                 //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: put -> PORT + STOR, read local CWD file                          //
///////////////////////////////////////////////////////////////////////////////
int handlePut(int argc, char **argv) {
    char buf[BUF_SIZE];
    int inFd;
    int rc;

    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    } // end of if

    if (argv[1][0] == '-') {
        writeError("Error: invalid option\n");
        return 1;
    } // end of if

    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    if (access(argv[1], F_OK) < 0) {
        memset(buf, 0, sizeof(buf));
        strcat(buf, "Error: '");
        strcat(buf, argv[1]);
        strcat(buf, "' does not exist\n");
        writeError(buf);
        return 1;
    } // end of if

    inFd = open(argv[1], O_RDONLY);
    if (inFd < 0) {
        writeError("Error: cannot open local file\n");
        return 1;
    } // end of if

    memset(buf, 0, sizeof(buf));
    strcat(buf, "STOR ");
    strcat(buf, argv[1]);
    strcat(buf, "\n");

    rc = runDataFtpCmd(buf, -1, inFd, NULL, 0);
    close(inFd);
    return rc;
} // end of handlePut

// Ask the server for a file's size; returns -1 if unavailable.
static long long queryRemoteSize(const char *name) {
    char line[BUF_SIZE];

    snprintf(line, sizeof(line), "SIZE %s\n", name);
    if (sendFtpLine(line) != 213) {
        return -1;
    } // end of if
    return strtoll(gLastReply + 4, NULL, 10);
} // end of queryRemoteSize

static int requireOneArgBinary(int argc) {
    if (argc != 2) {
        writeError("Error: exactly one file name is required\n");
        return -1;
    } // end of if
    if (gTransferType != 'I') {
        writeError("Error: resume requires binary mode (use bin)\n");
        return -1;
    } // end of if
    return 0;
} // end of requireOneArgBinary

// reget: continue a partial download from the local file's size.
int handleReget(int argc, char **argv) {
    char buf[BUF_SIZE];
    const char *slash;
    const char *localName;
    struct stat st;
    long long localSize;
    long long remoteSize;

    if (requireOneArgBinary(argc) < 0) {
        return 1;
    } // end of if
    slash = strrchr(argv[1], '/');
    localName = (slash == NULL) ? argv[1] : slash + 1;
    if (localName[0] == '\0') {
        writeError("Error: invalid remote path\n");
        return 1;
    } // end of if

    localSize = (stat(localName, &st) == 0) ? (long long)st.st_size : 0;
    remoteSize = queryRemoteSize(argv[1]);
    if (remoteSize < 0) {
        return 1;
    } // end of if
    if (localSize > remoteSize) {
        writeError("Error: local file is larger than remote file\n");
        return 1;
    } // end of if
    if (localSize == remoteSize) {
        writeStr("Already complete.\n");
        return 0;
    } // end of if

    snprintf(buf, sizeof(buf), "RETR %s\n", argv[1]);
    return runDataFtpCmd(buf, -1, -1, localName, (off_t)localSize);
} // end of handleReget

// reput: continue a partial upload from the remote file's size.
int handleReput(int argc, char **argv) {
    char buf[BUF_SIZE];
    struct stat st;
    long long remoteSize;
    int inFd;
    int rc;

    if (requireOneArgBinary(argc) < 0) {
        return 1;
    } // end of if
    inFd = open(argv[1], O_RDONLY);
    if (inFd < 0 || fstat(inFd, &st) < 0) {
        writeError("Error: cannot open local file\n");
        if (inFd >= 0) {
            close(inFd);
        } // end of if
        return 1;
    } // end of if

    remoteSize = queryRemoteSize(argv[1]);
    if (remoteSize < 0) {
        remoteSize = 0;              // nothing uploaded yet: plain STOR
    } // end of if
    if (remoteSize > (long long)st.st_size) {
        writeError("Error: remote file is larger than local file\n");
        close(inFd);
        return 1;
    } // end of if
    if (remoteSize == (long long)st.st_size && remoteSize > 0) {
        writeStr("Already complete.\n");
        close(inFd);
        return 0;
    } // end of if

    snprintf(buf, sizeof(buf), "STOR %s\n", argv[1]);
    rc = runDataFtpCmd(buf, -1, inFd, NULL, (off_t)remoteSize);
    close(inFd);
    return rc;
} // end of handleReput
