// control connection, replies and login

#include "control.h"

int g_sockfd = -1;                   // control connection to server
char g_transfer_type = 'I';          // 'I' binary, 'A' ascii
int g_passive = 1;                   // 1 passive, 0 active data channel
char g_last_reply[BUF_SIZE];         // most recent control reply line
int g_abandoned_xfer = 0;            // 1 while the replies of a given-up transfer may still come
int g_conn_lost = 0;                 // 1 once the server has ended the control connection
volatile sig_atomic_t g_sigint = 0;  // set by SIGINT handler

/** Note that the control connection failed, unless it was Ctrl-C that ended the wait. Returns -1. */
static int conn_failed(void) {
    if (!g_sigint) {
        g_conn_lost = 1;
    }
    return -1;
}

/**
 * Read one line from the control connection, keeping at most cap - 1 bytes and
 * dropping the rest of a longer line. Reads byte by byte, so nothing after the
 * 234 reply to AUTH TLS can be taken from the unprotected stream.
 */
int read_line(int fd, char *buf, size_t cap) {
    size_t i = 0;
    char ch;
    ssize_t n;

    while (1) {
        n = net_read(fd, &ch, 1);
        if (n < 0) {
            return conn_failed();
        }
        if (n == 0) {
            if (i == 0) {
                return conn_failed();
            }
            break;
        }
        if (ch == '\r') {
            continue;
        }
        if (ch == '\n') {
            buf[i] = '\0';
            return (int)i;
        }
        if (i < cap - 1) {
            buf[i++] = ch;
        }
    }
    buf[i] = '\0';
    return (int)i;
}

/**
 * Read what is left of a reply whose first line is in buf. A multi-line reply
 * ("123-" ... "123 ") has its earlier lines printed here; buf receives the
 * final line, which holds the code. Returns its length or -1. After a 421 the
 * server closes the connection, whatever the command was.
 */
int read_reply_rest(int fd, char *buf, size_t cap) {
    char code[4];
    int n = (int)strlen(buf);

    if (strncmp(buf, "421", 3) == 0) {
        g_conn_lost = 1;
    }
    if (n < 4 || buf[3] != '-') {
        return n;
    }
    memcpy(code, buf, 3);
    code[3] = '\0';
    while (1) {
        print_reply_line(buf);
        if ((n = read_line(fd, buf, cap)) < 0) {
            return -1;
        }
        if (strncmp(buf, code, 3) == 0 && (buf[3] == ' ' || buf[3] == '\0')) {
            return n;
        }
    }
}

/** Read one complete reply; buf receives its final line. Returns the length of that line or -1. */
int read_reply(int fd, char *buf, size_t cap) {
    return read_line(fd, buf, cap) < 0 ? -1 : read_reply_rest(fd, buf, cap);
}

/** Parse the three-digit code at the start of a reply line. */
int get_reply_code(const char *line) {
    if (line == NULL || strlen(line) < 3) {
        return -1;
    }
    return atoi(line);
}

/** Print one server reply line to stdout. */
void print_reply_line(const char *line) {
    write_str(line);
    write_str("\n");
}

/** Read one reply into g_last_reply and print it. Returns its code, or -1 if the connection is lost (also after a 421). */
int read_reply_code(void) {
    if (read_reply(g_sockfd, g_last_reply, sizeof(g_last_reply)) < 0) {
        return -1;
    }
    print_reply_line(g_last_reply);
    return g_conn_lost ? -1 : get_reply_code(g_last_reply);
}

/**
 * At the prompt, when the control connection has input that no command asked
 * for: read and print the reply on a new line. Returns its code, 0 if there was
 * none (TLS also sends records of its own), or -1 if the connection is lost.
 */
int read_unasked_reply(void) {
    ssize_t n = net_read_within(g_sockfd, g_last_reply, 1, UNASKED_REPLY_MS);

    if (n < 0 && (errno == ETIMEDOUT || g_sigint)) {
        return 0;
    }
    write_str("\n");
    if (n <= 0) {
        return conn_failed();
    }
    if (read_line(g_sockfd, g_last_reply + 1, sizeof(g_last_reply) - 1) < 0 ||
        read_reply_rest(g_sockfd, g_last_reply, sizeof(g_last_reply)) < 0) {
        return -1;
    }
    print_reply_line(g_last_reply);
    return g_conn_lost ? -1 : get_reply_code(g_last_reply);
}

/**
 * Build "verb arg\r\n", or "verb\r\n" when arg is NULL. The argument is sent
 * byte for byte, so one that is empty, holds a line break or does not fit in a
 * command line is reported and refused. Returns 0 or -1.
 */
int format_ftp_line(char *out, size_t cap, const char *verb, const char *arg) {
    int n;

    if (arg != NULL && arg[0] == '\0') {
        write_error("Error: argument is empty\n");
        return -1;
    }
    if (arg != NULL && strpbrk(arg, "\r\n") != NULL) {
        write_error("Error: argument contains a line break\n");
        return -1;
    }
    n = snprintf(out, cap, "%s%s%s\r\n", verb, (arg != NULL) ? " " : "", (arg != NULL) ? arg : "");
    if (n < 0 || (size_t)n >= cap) {
        write_error("Error: argument is too long\n");
        return -1;
    }
    return 0;
}

/** Echo an FTP command and send it, leaving its reply to the caller. */
int start_ftp_line(const char *line) {
    if (write_full(STDOUT_FILENO, line, strcspn(line, "\r\n")) == 0) {
        write_str("\n");
    }
    return net_write_full(g_sockfd, line, strlen(line)) < 0 ? conn_failed() : 0;
}

/** Echo an FTP command, send it on the control connection, and print one reply. */
int send_ftp_line(const char *line) {
    if (start_ftp_line(line) < 0) {
        return -1;
    }
    return read_reply_code();
}

/**
 * Log in with USER and PASS. A user or password given on the command line is
 * used once instead of prompting; if that login fails, the client gives up.
 * At the prompt a refused login starts over from the name, because the server
 * may not say which of the two was wrong.
 */
int ftp_login(const char *user, const char *pass) {
    char line[FTP_LINE_CAP];
    char *input = NULL;              // typed name or password, owned by getline
    size_t input_cap = 0;
    const char *arg;
    int result = -1;
    int rc;
    int code;                        // 331 / 430 / 230 / 530

    while (1) {
        arg = user;
        if (user == NULL) {
            write_str("Name : ");
            if ((rc = read_input(&input, &input_cap)) < 0) {
                break;
            }
            if (rc == 0) {
                continue;
            }
            arg = input;
        }
        if (format_ftp_line(line, sizeof(line), "USER", arg) < 0) {
            if (user != NULL) {
                break;
            }
            continue;
        }
        code = send_ftp_line(line);
        if (code < 0 || code == 530 || (user != NULL && code != 331)) {
            break;
        }
        if (code != 331) {
            continue;
        }

        arg = pass;
        if (pass == NULL) {
            if ((rc = read_password("Password: ", &input, &input_cap)) < 0) {
                break;
            }
            arg = (rc == 0) ? NULL : input;
        }
        // An empty password is sent as PASS without an argument.
        if (format_ftp_line(line, sizeof(line), "PASS",
                            (arg != NULL && arg[0] != '\0') ? arg : NULL) < 0) {
            if (user != NULL) {
                break;
            }
            continue;
        }
        write_str("PASS ********\n");
        if (net_write_full(g_sockfd, line, strlen(line)) < 0) {
            break;
        }
        code = read_reply_code();
        if (code == 230) {
            result = 0;
            break;
        }
        if (code < 0 || code == 530 || user != NULL) {
            break;
        }
    }
    free(input);
    return result;
}
