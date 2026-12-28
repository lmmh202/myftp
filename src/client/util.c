// output and string helpers

#include "control.h"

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
