// per-client command loop and command dispatch

#include "session.h"

#include <limits.h>

struct session g_session = {
    .connfd = -1,
    .data_connfd = -1,
    .pasv_listenfd = -1,
    .transfer_type = 'I',
};

/**
 * Split a command line into an uppercase verb and its argument. The argument
 * is everything after one space (RFC 959), so names keep their own spaces.
 */
void split_cmd(char *line, char **cmd, char **arg) {
    char *p;

    while (*line == ' ') {
        line++;
    }
    *cmd = line;
    for (p = line; *p != '\0' && *p != ' '; p++) {
        if (*p >= 'a' && *p <= 'z') {
            *p = (char)(*p - 'a' + 'A');
        }
    }
    *arg = NULL;
    if (*p == ' ') {
        *p++ = '\0';
        *arg = (*p != '\0') ? p : NULL;
    }
}

/** Drop the spaces around an argument that is not a name. Returns NULL if nothing is left. */
char *trim_arg(char *arg) {
    size_t len;

    if (arg == NULL) {
        return NULL;
    }
    arg += strspn(arg, " ");
    len = strlen(arg);
    while (len > 0 && arg[len - 1] == ' ') {
        arg[--len] = '\0';
    }
    return len > 0 ? arg : NULL;
}

/** Run the handler for one logged-in FTP command. */
static int dispatch_cmd(int connfd, char *cmd, char *arg) {
    if (strcmp(cmd, "PASV") == 0) {
        exec_pasv(connfd, 0, NULL);
        return 0;
    }

    if (strcmp(cmd, "EPSV") == 0) {
        exec_pasv(connfd, 1, trim_arg(arg));
        return 0;
    }

    if (strcmp(cmd, "AUTH") == 0) {
        exec_auth(connfd, trim_arg(arg));
        return 0;
    }

    if (strcmp(cmd, "PBSZ") == 0) {
        exec_pbsz(connfd, trim_arg(arg));
        return 0;
    }

    if (strcmp(cmd, "PROT") == 0) {
        exec_prot(connfd, trim_arg(arg));
        return 0;
    }

    if (strcmp(cmd, "REST") == 0) {
        exec_rest(connfd, trim_arg(arg));
        return 0;
    }

    if (strcmp(cmd, "SIZE") == 0) {
        exec_size(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "MDTM") == 0) {
        exec_mdtm(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "FEAT") == 0) {
        exec_feat(connfd);
        return 0;
    }

    if (strcmp(cmd, "SITE") == 0) {
        exec_site(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "NOOP") == 0) {
        send_reply(connfd, 200, "NOOP ok.");
        return 0;
    }

    if (strcmp(cmd, "SYST") == 0) {
        send_reply(connfd, 215, "UNIX Type: L8");
        return 0;
    }

    if (strcmp(cmd, "APPE") == 0) {
        exec_stor(connfd, arg, 1);
        return 0;
    }

    if (strcmp(cmd, "PORT") == 0) {
        exec_port(connfd, 0, arg);
        return 0;
    }

    if (strcmp(cmd, "EPRT") == 0) {
        exec_port(connfd, 1, trim_arg(arg));
        return 0;
    }

    if (strcmp(cmd, "NLST") == 0) {
        exec_dir_list_xfer(connfd, arg, 0);
        return 0;
    }

    if (strcmp(cmd, "LIST") == 0) {
        exec_dir_list_xfer(connfd, arg, 1);
        return 0;
    }

    if (strcmp(cmd, "PWD") == 0) {
        exec_pwd(connfd);
        return 0;
    }

    if (strcmp(cmd, "CWD") == 0) {
        exec_cwd(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "CDUP") == 0) {
        exec_cdup(connfd);
        return 0;
    }

    if (strcmp(cmd, "MKD") == 0) {
        exec_mkd(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "DELE") == 0) {
        exec_dele(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "RMD") == 0) {
        exec_rmd(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "RNFR") == 0) {
        exec_rnfr(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "RNTO") == 0) {
        exec_rnto(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "TYPE") == 0) {
        exec_type(connfd, trim_arg(arg));
        return 0;
    }

    if (strcmp(cmd, "RETR") == 0) {
        exec_retr(connfd, arg);
        return 0;
    }

    if (strcmp(cmd, "STOR") == 0) {
        exec_stor(connfd, arg, 0);
        return 0;
    }

    if (strcmp(cmd, "QUIT") == 0) {
        send_reply(connfd, 221, "Goodbye.");
        log_session_out();
        return 1;
    }

    send_reply(connfd, 502, "Command not implemented.");
    return 0;
}

/** Dispatch a command received after login and clear single-use transfer state. */
int dispatch_ftp_cmd(int connfd, char *cmd, char *arg) {
    int is_xfer = strcmp(cmd, "RETR") == 0 || strcmp(cmd, "STOR") == 0 ||
                 strcmp(cmd, "APPE") == 0 || strcmp(cmd, "NLST") == 0 ||
                 strcmp(cmd, "LIST") == 0;
    int keeps_rest = strcmp(cmd, "REST") == 0 || strcmp(cmd, "PORT") == 0 ||
                    strcmp(cmd, "EPRT") == 0 ||
                    strcmp(cmd, "PASV") == 0 || strcmp(cmd, "EPSV") == 0;
    int rc = 0;

    if (is_xfer && data_tls_missing()) {
        send_reply(connfd, 521, "TLS is required for data connections, send PROT P first.");
    } else {
        rc = dispatch_cmd(connfd, cmd, arg);
    }
    if (is_xfer) {
        close_data_conn();           // data channels are single-use, even on 550
    }
    if (!keeps_rest) {
        g_session.rest_offset = 0;
    }
    return rc;
}

/** Milliseconds left to log in; negative once it is too late, and never after login. */
long long login_time_left(void) {
    return g_session.logged_in ? LLONG_MAX : g_session.login_deadline - monotonic_ms();
}

/** Limit how long one write to the client may block; 0 means no limit. */
static void set_send_timeout(int fd, int seconds) {
    struct timeval tv = { .tv_sec = seconds };

    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

/**
 * Read the next command bytes, waiting at most MYFTP_IDLE_TIMEOUT seconds and,
 * before login, not beyond the login deadline, however often the client sends.
 * On timeout, reply 421 and return 0 as if the client had disconnected.
 */
static int read_command(int connfd, char *buf, size_t len) {
    long long timeout_ms = env_positive("MYFTP_IDLE_TIMEOUT", DEFAULT_IDLE_TIMEOUT_S) * 1000LL;
    const char *why = "Idle timeout, closing control connection.";
    long long left = login_time_left();
    ssize_t n;

    if (left < timeout_ms) {
        timeout_ms = left;
        why = "Login timeout, closing control connection.";
    }
    n = net_read_within(connfd, buf, len, timeout_ms);
    if (n < 0 && errno == ETIMEDOUT) {
        send_reply(connfd, 421, why);
        return 0;
    }
    return (int)n;
}

/** Answer a line that is not run. Like any other command, it clears the REST offset. */
static void reject_line(int connfd, int code, const char *msg) {
    g_session.rest_offset = 0;
    send_reply(connfd, code, msg);
}

/** Check, log and run one command line, given without its LF. Returns 1 to end the session. */
static int run_line(int connfd, char *line, size_t len, int *auth_done) {
    char *cmd;
    char *arg;
    long long start;
    int checks_password;
    int rc;

    if (len > 0 && line[len - 1] == '\r') {
        len--;
    }
    if (memchr(line, '\0', len) != NULL || memchr(line, '\r', len) != NULL) {
        reject_line(connfd, 501, "NUL and CR are not allowed in a command.");
        return 0;
    }
    line[len] = '\0';
    split_cmd(line, &cmd, &arg);
    if (cmd[0] == '\0') {
        return 0;
    }
    log_cmd_line(cmd, arg);
    if (*auth_done) {
        return dispatch_ftp_cmd(connfd, cmd, arg) == 1;
    }
    // Checking a password may take seconds that are not the client's fault. Only that
    // is added to the deadline, and AUTH_MAX_FAILS limits how often it can happen.
    checks_password = (strcmp(cmd, "PASS") == 0 || strcmp(cmd, "SITE") == 0) && g_session.client_user[0] != '\0';
    start = monotonic_ms();
    rc = handle_auth_cmd(connfd, cmd, arg);
    if (checks_password) {
        g_session.login_deadline += monotonic_ms() - start;
    }
    *auth_done = rc == 1;
    if (*auth_done) {
        // TLS keeps a limit, or a client could stall the session in the middle of a record.
        set_send_timeout(connfd, net_is_tls(connfd) ? env_positive("MYFTP_IDLE_TIMEOUT", DEFAULT_IDLE_TIMEOUT_S) : 0);
    }
    return rc < 0;
}

/** Run one client session from the access check through the command loop. */
void process_client_session(int connfd, const struct sockaddr_storage *peer) {
    char buf[MAX_CMD_LINE];          // received bytes; starts at a line boundary
    size_t buf_len = 0;
    size_t start;
    int discarding = 0;              // 1 while skipping the rest of an overlong line
    int n_read;
    char *lf;
    char welcome[512];
    char msg[BUF_SIZE];
    char ip[INET6_ADDRSTRLEN];
    int auth_done;                   // 1 after 230 logged in
    int quit_session;                // 1 to exit read loop after QUIT
    int login_timeout;

    g_session.connfd = connfd;
    g_session.data_connfd = -1;
    g_session.pasv_listenfd = -1;
    g_session.epsv_only = 0;
    g_session.rest_offset = 0;
    g_session.transfer_type = 'I';
    g_session.pbsz_done = 0;
    g_session.data_tls = 0;
    g_session.logged_in = 0;
    login_timeout = env_positive("MYFTP_LOGIN_TIMEOUT", DEFAULT_LOGIN_TIMEOUT_S);
    g_session.login_deadline = monotonic_ms() + login_timeout * 1000LL;
    set_send_timeout(connfd, login_timeout);  // a client that never reads must not outstay it
    g_session.auth_fail_count = 0;
    g_session.waiting_rnto = 0;
    memset(g_session.client_user, 0, sizeof(g_session.client_user));
    memset(g_session.rnfr_buf, 0, sizeof(g_session.rnfr_buf));
    g_session.peer = *peer;
    addr_to_str(peer, ip, sizeof(ip));
    snprintf(g_session.client_ip, sizeof(g_session.client_ip),
             peer->ss_family == AF_INET6 ? "[%s]" : "%s", ip);
    g_session.client_port = addr_port(peer);

    if (check_client_access(peer) == 0) {
        send_reply(connfd, 431, "This client can't access. Close the session.");
        log_client("", "LOG_FAIL");
        net_close(connfd, 1);
        g_session.connfd = -1;
        return;
    }

    if (read_motd_welcome(welcome, sizeof(welcome)) < 0) {
        strncpy(welcome, "FTP server", sizeof(welcome) - 1);
        welcome[sizeof(welcome) - 1] = '\0';
    }

    snprintf(msg, sizeof(msg), "%s ready.", welcome);
    send_reply(connfd, 220, msg);

    auth_done = 0;
    quit_session = 0;

    while (!quit_session &&
           (n_read = read_command(connfd, buf + buf_len, sizeof(buf) - buf_len)) > 0) {
        buf_len += (size_t)n_read;
        start = 0;
        while (!quit_session && login_time_left() > 0 &&
               (lf = memchr(buf + start, '\n', buf_len - start)) != NULL) {
            if (discarding) {
                reject_line(connfd, 500, "Command line too long.");
                discarding = 0;
            } else {
                g_session.unread_bytes = buf_len - (size_t)(lf - buf) - 1;
                quit_session = run_line(connfd, buf + start, (size_t)(lf - buf) - start, &auth_done);
            }
            start = (size_t)(lf - buf) + 1;
        }
        buf_len -= start;
        memmove(buf, buf + start, buf_len);
        // A full buffer without LF is an overlong line: never run a part of it.
        if (discarding || buf_len == sizeof(buf)) {
            discarding = 1;
            buf_len = 0;
        }
    }

    if (g_session.logged_in && !quit_session) {
        log_session_out();
    }

    close_data_conn();
    net_close(connfd, 1);
    g_session.connfd = -1;
}
