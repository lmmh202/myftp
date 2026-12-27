// get, put, reget and reput commands

#include "control.h"

/** Download a remote file into the local working directory under its base name. */
int handleGet(int argc, char **argv) {
    char line[FTP_LINE_CAP];
    const char *localName;
    const char *slash;

    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    }

    if (argv[1][0] == '-') {
        writeError("Error: invalid option\n");
        return 1;
    }

    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    }

    if (formatFtpLine(line, sizeof(line), "RETR", argv[1]) < 0) {
        return 1;
    }

    // RETR uses full remote path, local save uses basename only in client CWD
    slash = strrchr(argv[1], '/');
    if (slash == NULL) {
        localName = argv[1];       // e.g. get exam1 -> save as ./exam1
    } else {
        localName = slash + 1;     // e.g. get dir/exam1 -> save as ./exam1
    }
    if (localName[0] == '\0') {
        writeError("Error: invalid remote path\n"); // reject get dir/ with no file name
        return 1;
    }

    return runDataFtpCmd(line, -1, -1, localName, 0);
}

/** Upload a file from the local working directory. */
int handlePut(int argc, char **argv) {
    char line[FTP_LINE_CAP];
    int inFd;
    int rc;

    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    }

    if (argv[1][0] == '-') {
        writeError("Error: invalid option\n");
        return 1;
    }

    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    }

    if (formatFtpLine(line, sizeof(line), "STOR", argv[1]) < 0) {
        return 1;
    }

    if (access(argv[1], F_OK) < 0) {
        writeError("Error: '");
        writeError(argv[1]);
        writeError("' does not exist\n");
        return 1;
    }

    inFd = open(argv[1], O_RDONLY);
    if (inFd < 0) {
        writeError("Error: cannot open local file\n");
        return 1;
    }

    rc = runDataFtpCmd(line, -1, inFd, NULL, 0);
    close(inFd);
    return rc;
}

/** Ask the server for a file's size; returns -1 if unavailable. */
static long long queryRemoteSize(const char *name) {
    char line[FTP_LINE_CAP];

    if (formatFtpLine(line, sizeof(line), "SIZE", name) < 0 || sendFtpLine(line) != 213) {
        return -1;
    }
    return strtoll(gLastReply + 4, NULL, 10);
}

/** Check that a resume command has one file name and binary mode is set. */
static int requireOneArgBinary(int argc) {
    if (argc != 2) {
        writeError("Error: exactly one file name is required\n");
        return -1;
    }
    if (gTransferType != 'I') {
        writeError("Error: resume requires binary mode (use bin)\n");
        return -1;
    }
    return 0;
}

/** reget: continue a partial download from the local file's size. */
int handleReget(int argc, char **argv) {
    char line[FTP_LINE_CAP];
    const char *slash;
    const char *localName;
    struct stat st;
    long long localSize;
    long long remoteSize;

    if (requireOneArgBinary(argc) < 0 ||
        formatFtpLine(line, sizeof(line), "RETR", argv[1]) < 0) {
        return 1;
    }
    slash = strrchr(argv[1], '/');
    localName = (slash == NULL) ? argv[1] : slash + 1;
    if (localName[0] == '\0') {
        writeError("Error: invalid remote path\n");
        return 1;
    }

    localSize = (stat(localName, &st) == 0) ? (long long)st.st_size : 0;
    remoteSize = queryRemoteSize(argv[1]);
    if (remoteSize < 0) {
        return 1;
    }
    if (localSize > remoteSize) {
        writeError("Error: local file is larger than remote file\n");
        return 1;
    }
    if (localSize == remoteSize) {
        writeStr("Already complete.\n");
        return 0;
    }

    return runDataFtpCmd(line, -1, -1, localName, (off_t)localSize);
}

/** reput: continue a partial upload from the remote file's size. */
int handleReput(int argc, char **argv) {
    char line[FTP_LINE_CAP];
    struct stat st;
    long long remoteSize;
    int inFd;
    int rc;

    if (requireOneArgBinary(argc) < 0 ||
        formatFtpLine(line, sizeof(line), "STOR", argv[1]) < 0) {
        return 1;
    }
    inFd = open(argv[1], O_RDONLY);
    if (inFd < 0 || fstat(inFd, &st) < 0) {
        writeError("Error: cannot open local file\n");
        if (inFd >= 0) {
            close(inFd);
        }
        return 1;
    }

    remoteSize = queryRemoteSize(argv[1]);
    if (remoteSize < 0) {
        remoteSize = 0;              // nothing uploaded yet: plain STOR
    }
    if (remoteSize > (long long)st.st_size) {
        writeError("Error: remote file is larger than local file\n");
        close(inFd);
        return 1;
    }
    if (remoteSize == (long long)st.st_size && remoteSize > 0) {
        writeStr("Already complete.\n");
        close(inFd);
        return 0;
    }

    rc = runDataFtpCmd(line, -1, inFd, NULL, (off_t)remoteSize);
    close(inFd);
    return rc;
}
