// server log file

#include "session.h"

#include <strings.h>

static int s_log_fd = -1;            // opened by the parent; -1 if there is no log

/** Write the log path: MYFTP_LOG, or else the logfile beside the srv executable. */
static void find_log_path(char *out, size_t out_sz) {
    char dir_path[PATH_LEN];
    ssize_t n;
    char *slash;
    const char *env = getenv("MYFTP_LOG");

    if (env != NULL && env[0] != '\0') {
        snprintf(out, out_sz, "%s", env);
        return;
    }

    n = readlink("/proc/self/exe", dir_path, sizeof(dir_path) - 1);
    if (n > 0) {
        dir_path[n] = '\0';
        slash = strrchr(dir_path, '/');
        if (slash != NULL) {
            *slash = '\0';
            snprintf(out, out_sz, "%s/%s", dir_path, LOG_NAME);
            return;
        }
    }

    // No /proc (macOS): fall back to the startup directory.
    snprintf(out, out_sz, "%s", LOG_NAME);
}

/**
 * Open the logfile once, for the parent and every session after it: a confined
 * session cannot open it. Without a log the server still runs.
 */
void open_log(void) {
    char path[PATH_LEN + 300];

    find_log_path(path, sizeof(path));
    s_log_fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    if (s_log_fd < 0) {
        write_str_fd(STDERR_FILENO, "Warning: cannot open the log file, nothing will be logged\n");
    }
}

/** Replace control bytes with '?', so a name cannot forge or garble output lines. */
void mask_control(char *s) {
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
static void write_log_line(const char *text) {
    char line[1024];                 // a longer text is cut, never its newline
    time_t now = time(NULL);
    char *ct = ctime(&now);
    size_t len;

    if (s_log_fd < 0 || ct == NULL) {
        return;
    }
    ct[strcspn(ct, "\n")] = '\0';
    snprintf(line, sizeof(line) - 1, "%s %s", ct, text);
    mask_control(line);
    len = strlen(line);
    line[len] = '\n';
    if (write(s_log_fd, line, len + 1) < 0) {
        return;                      // a full disk must not end the session
    }
}

/** Append a server event line to the logfile. */
void log_event(const char *comment) {
    write_log_line(comment);
}

/** Append a client session line to the logfile. */
void log_client(const char *user, const char *comment) {
    char text[1024];

    snprintf(text, sizeof(text), "[%s:%u] %s %s", g_session.client_ip,
             (unsigned)g_session.client_port, user != NULL ? user : "", comment);
    write_log_line(text);
}

/** Log LOG_OUT with the total service time. */
void log_session_out(void) {
    char comment[128];
    long elapsed;

    if (!g_session.logged_in) {
        return;
    }

    elapsed = (long)(time(NULL) - g_session.session_start);
    snprintf(comment, sizeof(comment),
             "LOG_OUT [total service time : %ld sec]", elapsed);
    log_client(g_session.client_user, comment);
}

/**
 * Log a received FTP command before it is processed. The password is masked by
 * the parsed verb, also when a stray byte is stuck to it ("PASS\tsecret").
 */
void log_cmd_line(const char *cmd, const char *arg) {
    char line[MAX_CMD_LINE + 1];

    if (strstr(cmd, "PASS") != NULL) {
        snprintf(line, sizeof(line), "PASS ****");
    } else if (strstr(cmd, "SITE") != NULL && (arg == NULL || strcasecmp(arg, "WHO") != 0)) {
        snprintf(line, sizeof(line), "SITE ****"); // SITE REGISTER holds a password, however it is spelled
    } else {
        snprintf(line, sizeof(line), "%s%s%s", cmd, arg != NULL ? " " : "", arg != NULL ? arg : "");
    }
    log_client(g_session.logged_in ? g_session.client_user : "", line);
}
