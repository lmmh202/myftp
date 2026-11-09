// working directory and file operations

#include "session.h"

/** Report the working directory with a 257 reply. */
int execPwd(int connfd) {
    char cwdBuf[PATH_LEN];
    char msg[BUF_SIZE];

    if (getcwd(cwdBuf, sizeof(cwdBuf)) == NULL) {
        return send550NotFound(connfd, ".");
    }

    snprintf(msg, sizeof(msg), "\"%s\" is current directory", cwdBuf);
    return sendReply(connfd, 257, msg);
}

/** Change the working directory. */
int execCwd(int connfd, char *path) {
    if (path == NULL || strlen(path) == 0) {
        return send550NotFound(connfd, "");
    }

    if (chdir(path) < 0) {
        return send550NotFound(connfd, path);
    }

    return sendReply(connfd, 250, "CWD command succeeds.");
}

/** Move to the parent directory. */
int execCdup(int connfd) {
    if (chdir("..") < 0) {
        return send550NotFound(connfd, "..");
    }

    return sendReply(connfd, 250, "CWD command performed successfully.");
}

/** Create a directory. */
int execMkd(int connfd, char *dirName) {
    char msg[BUF_SIZE];

    if (dirName == NULL || strlen(dirName) == 0) {
        snprintf(msg, sizeof(msg), ": can't create directory.");
        return sendReply(connfd, 550, msg);
    }

    if (mkdir(dirName, 0755) < 0) {
        snprintf(msg, sizeof(msg), "%s: can't create directory.", dirName);
        return sendReply(connfd, 550, msg);
    }

    return sendReply(connfd, 250, "MKD command performed successfully.");
}

/** Delete a file. */
int execDele(int connfd, char *fileName) {
    if (fileName == NULL || strlen(fileName) == 0) {
        return send550NotFound(connfd, "");
    }

    if (unlink(fileName) < 0) {
        return send550NotFound(connfd, fileName);
    }

    return sendReply(connfd, 250, "DELE command performed successfully.");
}

/** Remove a directory. */
int execRmd(int connfd, char *dirName) {
    char msg[BUF_SIZE];

    if (dirName == NULL || strlen(dirName) == 0) {
        snprintf(msg, sizeof(msg), ": can't remove directory");
        return sendReply(connfd, 550, msg);
    }

    if (rmdir(dirName) < 0) {
        snprintf(msg, sizeof(msg), "%s: can't remove directory", dirName);
        return sendReply(connfd, 550, msg);
    }

    return sendReply(connfd, 250, "RMD command performed successfully.");
}

/** Store the source path of a rename. */
int execRnfr(int connfd, char *name) {
    struct stat st;

    if (name == NULL || strlen(name) == 0) {
        return send550NotFound(connfd, "");
    }

    if (stat(name, &st) < 0) {
        return send550NotFound(connfd, name);
    }

    strncpy(gSession.rnfrBuf, name, PATH_LEN - 1);
    gSession.rnfrBuf[PATH_LEN - 1] = '\0';
    gSession.waitingRnto = 1;

    return sendReply(connfd, 350, "File exists, ready to rename.");
}

/** Rename the path stored by RNFR to a new name. */
int execRnto(int connfd, char *newName) {
    char msg[BUF_SIZE];

    if (!gSession.waitingRnto) {
        snprintf(msg, sizeof(msg), ": can't be renamed.");
        return sendReply(connfd, 550, msg);
    }

    if (newName == NULL || strlen(newName) == 0) {
        snprintf(msg, sizeof(msg), "%s: can't be renamed.", gSession.rnfrBuf);
        gSession.waitingRnto = 0;
        return sendReply(connfd, 550, msg);
    }

    if (access(newName, F_OK) == 0) {
        snprintf(msg, sizeof(msg), "%s: can't be renamed.", gSession.rnfrBuf);
        gSession.waitingRnto = 0;
        return sendReply(connfd, 550, msg);
    }

    if (rename(gSession.rnfrBuf, newName) < 0) {
        snprintf(msg, sizeof(msg), "%s: can't be renamed.", gSession.rnfrBuf);
        gSession.waitingRnto = 0;
        return sendReply(connfd, 550, msg);
    }

    gSession.waitingRnto = 0;
    memset(gSession.rnfrBuf, 0, sizeof(gSession.rnfrBuf));

    return sendReply(connfd, 250, "RNTO command succeeds.");
}
