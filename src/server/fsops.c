// working directory and file operations

#include "session.h"

/** Report the working directory, relative to the root, with a 257 reply. */
int execPwd(int connfd) {
    char cwdBuf[PATH_LEN];
    char msg[BUF_SIZE];

    if (virtualCwd(cwdBuf, sizeof(cwdBuf)) < 0) {
        return send550NotFound(connfd, ".");
    }

    snprintf(msg, sizeof(msg), "\"%s\" is current directory", cwdBuf);
    return sendReply(connfd, 257, msg);
}

/** Change the working directory. */
int execCwd(int connfd, char *path) {
    char real[PATH_LEN];

    if (path == NULL || strlen(path) == 0) {
        return send550NotFound(connfd, "");
    }

    if (resolvePath(path, PATH_FOLLOW, real, sizeof(real)) < 0 || chdirResolved(real) < 0) {
        return send550NotFound(connfd, path);
    }

    return sendReply(connfd, 250, "CWD command succeeds.");
}

/** Move to the parent directory, staying at the root when already there. */
int execCdup(int connfd) {
    char real[PATH_LEN];

    if (resolvePath("..", PATH_FOLLOW, real, sizeof(real)) < 0 || chdirResolved(real) < 0) {
        return send550NotFound(connfd, "..");
    }

    return sendReply(connfd, 250, "CWD command performed successfully.");
}

/** Create a directory. */
int execMkd(int connfd, char *dirName) {
    char msg[BUF_SIZE];
    char real[PATH_LEN];

    if (dirName == NULL || strlen(dirName) == 0) {
        snprintf(msg, sizeof(msg), ": can't create directory.");
        return sendReply(connfd, 550, msg);
    }

    if (!sandboxCanCreate()) {
        return sendReply(connfd, 552, "Exceeded storage allocation.");
    }

    if (resolvePath(dirName, PATH_ENTRY, real, sizeof(real)) < 0 || mkdirResolved(real, 0755) < 0) {
        snprintf(msg, sizeof(msg), "%s: can't create directory.", dirName);
        return sendReply(connfd, 550, msg);
    }

    return sendReply(connfd, 250, "MKD command performed successfully.");
}

/** Delete a file, or a symbolic link itself rather than its target. */
int execDele(int connfd, char *fileName) {
    char real[PATH_LEN];

    if (fileName == NULL || strlen(fileName) == 0) {
        return send550NotFound(connfd, "");
    }

    if (resolvePath(fileName, PATH_ENTRY, real, sizeof(real)) < 0 || unlinkResolved(real, 0) < 0) {
        return send550NotFound(connfd, fileName);
    }

    return sendReply(connfd, 250, "DELE command performed successfully.");
}

/** Remove a directory. */
int execRmd(int connfd, char *dirName) {
    char msg[BUF_SIZE];
    char real[PATH_LEN];

    if (dirName == NULL || strlen(dirName) == 0) {
        snprintf(msg, sizeof(msg), ": can't remove directory");
        return sendReply(connfd, 550, msg);
    }

    if (resolvePath(dirName, PATH_ENTRY, real, sizeof(real)) < 0 ||
        unlinkResolved(real, AT_REMOVEDIR) < 0) {
        snprintf(msg, sizeof(msg), "%s: can't remove directory", dirName);
        return sendReply(connfd, 550, msg);
    }

    return sendReply(connfd, 250, "RMD command performed successfully.");
}

/** Store the source path of a rename. */
int execRnfr(int connfd, char *name) {
    struct stat st;

    gSession.waitingRnto = 0;
    if (name == NULL || strlen(name) == 0) {
        return send550NotFound(connfd, "");
    }

    if (resolvePath(name, PATH_ENTRY, gSession.rnfrBuf, sizeof(gSession.rnfrBuf)) < 0 ||
        statResolved(gSession.rnfrBuf, &st) < 0) {
        return send550NotFound(connfd, name);
    }

    gSession.waitingRnto = 1;

    return sendReply(connfd, 350, "File exists, ready to rename.");
}

/** Rename the path stored by RNFR to a new name. */
int execRnto(int connfd, char *newName) {
    char msg[BUF_SIZE];
    char real[PATH_LEN];
    struct stat st;
    int waiting = gSession.waitingRnto;

    gSession.waitingRnto = 0;
    if (!waiting || newName == NULL || strlen(newName) == 0) {
        snprintf(msg, sizeof(msg), "%s: can't be renamed.", newName != NULL ? newName : "");
        return sendReply(connfd, 550, msg);
    }

    if (resolvePath(newName, PATH_ENTRY, real, sizeof(real)) < 0 ||
        statResolved(real, &st) == 0 || renameResolved(gSession.rnfrBuf, real) < 0) {
        snprintf(msg, sizeof(msg), "%s: can't be renamed.", newName);
        return sendReply(connfd, 550, msg);
    }

    memset(gSession.rnfrBuf, 0, sizeof(gSession.rnfrBuf));

    return sendReply(connfd, 250, "RNTO command succeeds.");
}
