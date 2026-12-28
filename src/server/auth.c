// login, IP access control and welcome message

#include "session.h"

/** Compare one IP octet with a pattern octet that may be a wildcard. */
int ip_octet_match(const char *pattern_oct, const char *client_oct) {
    if (pattern_oct[0] == '*' && pattern_oct[1] == '\0') {  // wildcard octet
        return 1;
    }
    return (strcmp(pattern_oct, client_oct) == 0);
}

/** Match a client IPv4 address against a dotted pattern with per-octet wildcards. */
int ip_pattern_match(const char *pattern, const char *client_ip) {
    char pat_copy[64];
    char cli_copy[64];
    char *pat_tok[4];
    char *cli_tok[4];
    int i;

    strncpy(pat_copy, pattern, sizeof(pat_copy) - 1);
    pat_copy[sizeof(pat_copy) - 1] = '\0';
    strncpy(cli_copy, client_ip, sizeof(cli_copy) - 1);
    cli_copy[sizeof(cli_copy) - 1] = '\0';

    pat_tok[0] = strtok(pat_copy, ".");
    pat_tok[1] = strtok(NULL, ".");
    pat_tok[2] = strtok(NULL, ".");
    pat_tok[3] = strtok(NULL, ".");

    cli_tok[0] = strtok(cli_copy, ".");
    cli_tok[1] = strtok(NULL, ".");
    cli_tok[2] = strtok(NULL, ".");
    cli_tok[3] = strtok(NULL, ".");

    if (pat_tok[0] == NULL || pat_tok[1] == NULL || pat_tok[2] == NULL ||
        pat_tok[3] == NULL || cli_tok[0] == NULL || cli_tok[1] == NULL ||
        cli_tok[2] == NULL || cli_tok[3] == NULL) {  // not dotted IPv4
        return 0;
    }

    for (i = 0; i < 4; i++) {
        if (!ip_octet_match(pat_tok[i], cli_tok[i])) {
            return 0;
        }
    }
    return 1;
}

/**
 * Match a client against one access.txt line: an address or CIDR block of
 * either family, or a dotted IPv4 pattern. A malformed line matches nobody.
 */
static int access_line_match(char *line, const struct sockaddr_storage *client) {
    struct sockaddr_storage addr;
    char client_ip[INET6_ADDRSTRLEN];
    char *bits = strchr(line, '/');

    if (bits != NULL) {
        *bits++ = '\0';
        return parse_addr(line, &addr) == 0 && bits[0] != '\0' && strlen(bits) <= 3 &&
               strspn(bits, "0123456789") == strlen(bits) &&
               same_prefix(&addr, client, (unsigned int)atoi(bits));
    }
    if (strchr(line, ':') != NULL) {
        return parse_addr(line, &addr) == 0 && same_host(&addr, client);
    }
    addr_to_str(client, client_ip, sizeof(client_ip));
    return client->ss_family == AF_INET && ip_pattern_match(line, client_ip);
}

/** Return whether a client address is allowed by access.txt. */
int check_client_access(const struct sockaddr_storage *client) {
    FILE *fp;
    char line_buf[128];
    size_t line_len;

    fp = fopen("access.txt", "r");
    if (fp == NULL) {
        return 0;
    }

    while (fgets(line_buf, (int)sizeof(line_buf), fp) != NULL) {
        line_len = strlen(line_buf);
        while (line_len > 0 &&
               (line_buf[line_len - 1] == '\n' || line_buf[line_len - 1] == '\r')) {
            line_buf[line_len - 1] = '\0';
            line_len--;
        }

        if (line_buf[0] == '\0') {
            continue;
        }

        if (access_line_match(line_buf, client)) {
            fclose(fp);
            return 1;
        }
    }

    fclose(fp);
    return 0;
}

/**
 * Split a passwd line (name:hash:...) in place and parse its hash field.
 * Returns -1 for anything but a usable entry, such as a plaintext password.
 */
static int parse_passwd_line(char *line, struct pw_hash *pw) {
    char *name_end = strchr(line, ':');

    if (name_end == NULL || name_end == line || name_end - line >= USER_NAME_LEN) {
        return -1;
    }
    *name_end = '\0';
    return parse_pw_hash(name_end + 1, pw);
}

/** Return whether a passwd line is blank. */
static int is_blank_line(const char *line) {
    return line[strspn(line, " \t\r\n")] == '\0';
}

/**
 * Check every entry of ./passwd at startup. Problems are reported by line
 * number only, because the line may hold a plaintext password.
 */
int check_passwd_file(void) {
    FILE *fp = fopen("passwd", "r");
    char *line = NULL;
    size_t cap = 0;
    struct pw_hash pw;
    int line_no = 0;
    int bad = 0;

    if (fp == NULL) {
        fprintf(stderr, "cannot read passwd in the current directory\n");
        return -1;
    }
    while (getline(&line, &cap, fp) > 0) {
        line_no++;
        if (!is_blank_line(line) && parse_passwd_line(line, &pw) < 0) {
            fprintf(stderr, "passwd line %d: not a valid name:hash entry. "
                    "Run \"srv hashpw\" to make the hash; plaintext passwords are not accepted.\n",
                    line_no);
            bad = 1;
        }
    }
    free(line);
    fclose(fp);
    return bad ? -1 : 0;
}

/**
 * Return whether a username and password match the passwd file. The whole file
 * is read and the same number of iterations is spent whoever the user is, so
 * that the time taken does not tell which users exist.
 */
int user_match(const char *user, const char *passwd) {
    FILE *fp = fopen("passwd", "r");
    char *line = NULL;
    size_t cap = 0;
    struct pw_hash pw;
    struct pw_hash found = { 0 };    // stays a dummy for an unknown user
    uint32_t cost = 0;               // highest iteration count in the file
    int known = 0;
    int match;

    while (fp != NULL && getline(&line, &cap, fp) > 0) {
        if (parse_passwd_line(line, &pw) < 0) {
            continue;
        }
        if (pw.iterations > cost) {
            cost = pw.iterations;
        }
        if (!known && strcmp(line, user) == 0) {
            found = pw;
            known = 1;
        }
    }
    free(line);
    if (fp != NULL) {
        fclose(fp);
    }

    match = pw_hash_match(&found, cost > 0 ? cost : PW_ITERATIONS, passwd);
    return known && match;
}

/** Build the welcome message from motd, substituting the current time for %s. */
int read_motd_welcome(char *out, size_t out_sz) {
    FILE *fp;
    char line_buf[512];
    char time_buf[64];
    struct tm *tm_info;
    time_t now;
    char *pct;
    size_t prefix_len;

    fp = fopen("motd", "r");
    if (fp == NULL) {
        return -1;
    }

    if (fgets(line_buf, (int)sizeof(line_buf), fp) == NULL) {
        fclose(fp);
        return -1;
    }
    fclose(fp);

    {
        size_t ll = strlen(line_buf);
        while (ll > 0 && (line_buf[ll - 1] == '\n' || line_buf[ll - 1] == '\r')) {
            line_buf[ll - 1] = '\0';
            ll--;
        }
    }

    now = time(NULL);
    tm_info = localtime(&now);
    if (tm_info == NULL) {
        return -1;
    }
    strftime(time_buf, sizeof(time_buf), "%a %b %d %H:%M:%S %Y", tm_info);
    strncat(time_buf, " KST", sizeof(time_buf) - strlen(time_buf) - 1);

    pct = strstr(line_buf, "%s");
    if (pct == NULL) {
        strncpy(out, line_buf, out_sz - 1);
        out[out_sz - 1] = '\0';
        return 0;
    }

    prefix_len = (size_t)(pct - line_buf);
    if (prefix_len + strlen(time_buf) >= out_sz) {
        return -1;
    }

    memcpy(out, line_buf, prefix_len);
    out[prefix_len] = '\0';
    strncat(out, time_buf, out_sz - strlen(out) - 1);
    strncat(out, pct + 2, out_sz - strlen(out) - 1);
    return 0;
}

/** Count and answer a failed login. Returns -1 when the session must end. */
static int fail_login(int connfd) {
    g_session.auth_fail_count++;
    sleep(AUTH_FAIL_DELAY_S);        // slow down password guessing
    if (g_session.auth_fail_count >= AUTH_MAX_FAILS) {
        send_reply(connfd, 530, "Failed to log-in");
        log_client(g_session.client_user, "LOG_FAIL");
        return -1;
    }
    send_reply(connfd, 430, "Invalid username or password");
    return 0;
}

/** Process a command received before login. */
int handle_auth_cmd(int connfd, char *cmd, char *arg1) {
    char msg[BUF_SIZE];

    if (strcmp(cmd, "USER") == 0) {
        if (tls_missing(connfd)) {
            send_reply(connfd, 530, "TLS is required, send AUTH TLS first.");
            return 0;
        }
        // Never reveal here whether the user exists, and never reset
        // auth_fail_count: it limits the guesses of the whole connection.
        snprintf(g_session.client_user, sizeof(g_session.client_user), "%s", arg1 != NULL ? arg1 : "");
        if (g_session.client_user[0] == '\0') {
            return fail_login(connfd);
        }
        snprintf(msg, sizeof(msg), "Password is required for %s.", g_session.client_user);
        send_reply(connfd, 331, msg);
        return 0;
    }

    if (strcmp(cmd, "PASS") == 0) {
        if (g_session.client_user[0] == '\0') {
            send_reply(connfd, 503, "Send USER first.");
            return 0;
        }
        if (arg1 == NULL) {
            arg1 = "";
        }

        if (user_match(g_session.client_user, arg1) == 1) {
            const char *root = getenv("MYFTP_ROOT");

            if ((root != NULL && chdir(root) < 0) || enter_sandbox() < 0 ||
                init_session_root() < 0) {
                send_reply(connfd, 530, "Failed to log-in");
                log_client(g_session.client_user, "LOG_FAIL");
                return -1;
            }
            // The session link goes straight to the socket: logging it would leak the token.
            const char *web = getenv("MYFTP_WEB_URL");
            const char *token = sandbox_token();
            if (web != NULL && web[0] != '\0' && token != NULL) {
                snprintf(msg, sizeof(msg), "230-Watch your files live: %s/s/%s\r\n", web, token);
                net_write_full(connfd, msg, strlen(msg));
            }
            snprintf(msg, sizeof(msg), "User %s logged in.", g_session.client_user);
            send_reply(connfd, 230, msg);
            log_client(g_session.client_user, "LOG_IN");
            g_session.logged_in = 1;
            g_session.session_start = time(NULL);
            return 1;
        }

        return fail_login(connfd);
    }

    if (strcmp(cmd, "FEAT") == 0) {
        exec_feat(connfd);
        return 0;
    }

    if (strcmp(cmd, "AUTH") == 0) {
        return exec_auth(connfd, trim_arg(arg1));
    }

    if (strcmp(cmd, "PBSZ") == 0) {
        exec_pbsz(connfd, trim_arg(arg1));
        return 0;
    }

    if (strcmp(cmd, "PROT") == 0) {
        exec_prot(connfd, trim_arg(arg1));
        return 0;
    }

    if (strcmp(cmd, "QUIT") == 0) {
        send_reply(connfd, 221, "Goodbye.");
        return -1;
    }

    // Not 502: a browser sent here by another site must not get through its headers.
    send_reply(connfd, 530, "Failed to log-in");
    return -1;
}
