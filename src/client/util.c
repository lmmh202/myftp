// output and string helpers

#include "control.h"

#include <termios.h>

static struct termios s_saved_tty;   // terminal modes to restore after a password prompt

/** Write a message to stderr. */
void write_error(const char *msg) {
    if (write(STDERR_FILENO, msg, strlen(msg)) < 0) {
        return;                      // terminal output is best-effort
    }
}

/** Write "Error: <msg>: <errno text>" to stderr. */
void write_errno(const char *msg) {
    const char *reason = strerror(errno);

    write_error("Error: ");
    write_error(msg);
    write_error(": ");
    write_error(reason);
    write_error("\n");
}

/** Write a string to stdout. */
void write_str(const char *msg) {
    if (write(STDOUT_FILENO, msg, strlen(msg)) < 0) {
        return;                      // terminal output is best-effort
    }
}

/** Remove the trailing newline from an input line. */
void strip_newline(char *s) {
    size_t len = strlen(s);

    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r')) {
        s[len - 1] = '\0';
        len--;
    }
}

/**
 * Read one line of user input of any length, without its newline, into a
 * buffer grown by getline. Returns 1, 0 for a line with a NUL byte (reported,
 * not to be used), or -1 at end of input or on SIGINT.
 */
int read_input(char **line, size_t *cap) {
    ssize_t len = getline(line, cap, stdin);

    if (len < 0) {
        return -1;
    }
    if (memchr(*line, '\0', (size_t)len) != NULL) {
        write_error("Error: input contains a NUL byte\n");
        return 0;
    }
    strip_newline(*line);
    return 1;
}

/** Turn echo back on, then let the signal end the client as usual. */
static void password_signal_handler(int signo) {
    tcsetattr(STDIN_FILENO, TCSANOW, &s_saved_tty);
    signal(signo, SIG_DFL);
    raise(signo);                    // delivered when this handler returns
}

/** Like read_input after a prompt, but a terminal does not show what is typed. */
int read_password(const char *prompt, char **line, size_t *cap) {
    static const int signals[] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT };
    const int count = (int)(sizeof(signals) / sizeof(signals[0]));
    struct sigaction sa;
    struct sigaction old[sizeof(signals) / sizeof(signals[0])];
    struct termios quiet;
    int is_tty = tcgetattr(STDIN_FILENO, &s_saved_tty) == 0;
    int i;
    int rc;

    if (is_tty) {
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = password_signal_handler;
        sigemptyset(&sa.sa_mask);
        for (i = 0; i < count; i++) {
            sigaction(signals[i], NULL, &old[i]);
            if (old[i].sa_handler == SIG_DFL) { // not on_sigint, which only ends the read
                sigaction(signals[i], &sa, NULL);
            }
        }
        quiet = s_saved_tty;
        quiet.c_lflag &= ~(tcflag_t)ECHO;
        quiet.c_lflag |= ECHONL;
        quiet.c_cc[VSUSP] = _POSIX_VDISABLE; // after Ctrl-Z and fg, the shell may have turned echo on
#ifdef VDSUSP
        quiet.c_cc[VDSUSP] = _POSIX_VDISABLE; // Ctrl-Y on macOS stops the client too
#endif
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
    }
    write_str(prompt);
    rc = read_input(line, cap);
    if (is_tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &s_saved_tty);
        for (i = 0; i < count; i++) {
            sigaction(signals[i], &old[i], NULL);
        }
    }
    return rc;
}
