// server log file

#include "session.h"

/** Set gLogPath to MYFTP_LOG, or else to the logfile beside the srv executable. */
void initLogPath(void) {
    char dirPath[PATH_LEN];
    ssize_t n;
    char *slash;
    const char *env = getenv("MYFTP_LOG");

    if (env != NULL && env[0] != '\0') {
        if (env[0] == '/' || getcwd(dirPath, sizeof(dirPath)) == NULL) {
            snprintf(gLogPath, sizeof(gLogPath), "%s", env);
        } else {
            snprintf(gLogPath, sizeof(gLogPath), "%s/%s", dirPath, env);
        }
        return;
    }

    // Sessions chdir(), so the log path must be absolute.
    n = readlink("/proc/self/exe", dirPath, sizeof(dirPath) - 1);
    if (n > 0) {
        dirPath[n] = '\0';
        slash = strrchr(dirPath, '/');
        if (slash != NULL) {
            *slash = '\0';
            snprintf(gLogPath, sizeof(gLogPath), "%s/%s", dirPath, LOG_NAME);
            return;
        }
    }

    // No /proc (macOS): fall back to the startup directory.
    if (getcwd(dirPath, sizeof(dirPath)) != NULL) {
        snprintf(gLogPath, sizeof(gLogPath), "%s/%s", dirPath, LOG_NAME);
    } else {
        snprintf(gLogPath, sizeof(gLogPath), "%s", LOG_NAME);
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

/** Append a server event line to the logfile. */
void logEvent(const char *comment) {
    FILE *fp;
    time_t now;
    char *ct;
    char line[512];

    fp = fopen(gLogPath, "a");
    if (fp == NULL) {
        return;
    }

    now = time(NULL);
    ct = ctime(&now);
    if (ct == NULL) {
        fclose(fp);
        return;
    }
    if (ct[strlen(ct) - 1] == '\n') {
        ct[strlen(ct) - 1] = '\0';
    }

    snprintf(line, sizeof(line), "%s %s\n", ct, comment);
    fputs(line, fp);
    fclose(fp);
}

/** Append a client session line to the logfile. */
void logClient(const char *user, const char *comment) {
    FILE *fp;
    time_t now;
    char *ct;
    char line[1024];                 // a longer comment is cut, never its newline

    fp = fopen(gLogPath, "a");
    if (fp == NULL) {
        return;
    }

    now = time(NULL);
    ct = ctime(&now);
    if (ct == NULL) {
        fclose(fp);
        return;
    }
    if (ct[strlen(ct) - 1] == '\n') {
        ct[strlen(ct) - 1] = '\0';
    }

    if (user != NULL && user[0] != '\0') {
        snprintf(line, sizeof(line), "%s [%s:%u] %s %s", ct, gSession.clientIp,
                 (unsigned)gSession.clientPort, user, comment);
    } else {
        snprintf(line, sizeof(line), "%s [%s:%u]  %s", ct, gSession.clientIp,
                 (unsigned)gSession.clientPort, comment);
    }

    maskControl(line);
    fprintf(fp, "%s\n", line);
    fclose(fp);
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
