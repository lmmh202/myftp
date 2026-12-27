// server log file

#include "session.h"

static int sLogFd = -1;              // opened by the parent; -1 if there is no log

/** Write the log path: MYFTP_LOG, or else the logfile beside the srv executable. */
static void findLogPath(char *out, size_t outSz) {
    char dirPath[PATH_LEN];
    ssize_t n;
    char *slash;
    const char *env = getenv("MYFTP_LOG");

    if (env != NULL && env[0] != '\0') {
        snprintf(out, outSz, "%s", env);
        return;
    }

    n = readlink("/proc/self/exe", dirPath, sizeof(dirPath) - 1);
    if (n > 0) {
        dirPath[n] = '\0';
        slash = strrchr(dirPath, '/');
        if (slash != NULL) {
            *slash = '\0';
            snprintf(out, outSz, "%s/%s", dirPath, LOG_NAME);
            return;
        }
    }

    // No /proc (macOS): fall back to the startup directory.
    snprintf(out, outSz, "%s", LOG_NAME);
}

/**
 * Open the logfile once, for the parent and every session after it: a confined
 * session cannot open it. Without a log the server still runs.
 */
void openLog(void) {
    char path[PATH_LEN + 300];

    findLogPath(path, sizeof(path));
    sLogFd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    if (sLogFd < 0) {
        writeStrFd(STDERR_FILENO, "Warning: cannot open the log file, nothing will be logged\n");
    }
}

/** Replace control bytes with '?', so a name cannot forge or garble output lines. */
void maskControl(char *s) {
    for (; *s != '\0'; s++) {
        if ((unsigned char)*s < 0x20 || *s == 0x7f) {
            *s = '?';
        }
    }
}

/**
 * Append one line with the current time. Every process writes to the same
 * descriptor, so the line goes out in a single write to stay in one piece.
 */
static void writeLogLine(const char *text) {
    char line[1024];                 // a longer text is cut, never its newline
    time_t now = time(NULL);
    char *ct = ctime(&now);
    size_t len;

    if (sLogFd < 0 || ct == NULL) {
        return;
    }
    ct[strcspn(ct, "\n")] = '\0';
    snprintf(line, sizeof(line) - 1, "%s %s", ct, text);
    maskControl(line);
    len = strlen(line);
    line[len] = '\n';
    if (write(sLogFd, line, len + 1) < 0) {
        return;                      // a full disk must not end the session
    }
}

/** Append a server event line to the logfile. */
void logEvent(const char *comment) {
    writeLogLine(comment);
}

/** Append a client session line to the logfile. */
void logClient(const char *user, const char *comment) {
    char text[1024];

    snprintf(text, sizeof(text), "[%s:%u] %s %s", gSession.clientIp,
             (unsigned)gSession.clientPort, user != NULL ? user : "", comment);
    writeLogLine(text);
}

/** Log LOG_OUT with the total service time. */
void logSessionOut(void) {
    char comment[128];
    long elapsed;

    if (!gSession.loggedIn) {
        return;
    }

    elapsed = (long)(time(NULL) - gSession.sessionStart);
    snprintf(comment, sizeof(comment),
             "LOG_OUT [total service time : %ld sec]", elapsed);
    logClient(gSession.clientUser, comment);
}

/**
 * Log a received FTP command before it is processed. The password is masked by
 * the parsed verb, also when a stray byte is stuck to it ("PASS\tsecret").
 */
void logCmdLine(const char *cmd, const char *arg) {
    char line[MAX_CMD_LINE + 1];

    if (strstr(cmd, "PASS") != NULL) {
        snprintf(line, sizeof(line), "PASS ****");
    } else {
        snprintf(line, sizeof(line), "%s%s%s", cmd, arg != NULL ? " " : "", arg != NULL ? arg : "");
    }
    logClient(gSession.loggedIn ? gSession.clientUser : "", line);
}
