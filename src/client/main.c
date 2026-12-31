// program startup and shutdown

#include "control.h"

#include <termios.h>

/** Record SIGINT for cleanup in the main loop. */
void on_sigint(int signo) {
    (void)signo;
    g_sigint = 1;
}

/** Close the control connection. */
static void close_control_conn(void) {
    net_close(g_sockfd, 1);
    g_sockfd = -1;
}

/** Send QUIT on the control socket, best effort, before exit. */
void cleanup_send_quit(void) {
    char line_buf[BUF_SIZE];

    if (g_sockfd >= 0) {
        g_sigint = 0;                // wait for the reply, but let another Ctrl-C end that too
        write_str("QUIT\n");
        net_write_full(g_sockfd, "QUIT\r\n", 6);
        if (read_reply(g_sockfd, line_buf, sizeof(line_buf)) >= 0) {
            print_reply_line(line_buf);
        }
        close_control_conn();
    }
}

/**
 * Resolve host (a name or an address of either family) and connect to the first
 * of its addresses that answers. Returns the socket, or -1 after reporting why
 * each address failed.
 */
static int connect_to(const char *host, const char *port) {
    char msg[BUF_SIZE];
    char ip[INET6_ADDRSTRLEN];
    struct sockaddr_storage addr;
    struct addrinfo hints;
    struct addrinfo *res;
    struct addrinfo *ai;
    size_t used;
    int fd = -1;
    int rc;

    snprintf(msg, sizeof(msg), "Cannot connect to %.255s port %.31s:\n", host, port);
    used = strlen(msg);

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if ((rc = getaddrinfo(host, port, &hints, &res)) != 0) {
        snprintf(msg + used, sizeof(msg) - used, "  %s\n", gai_strerror(rc));
        write_error(msg);
        return -1;
    }
    for (ai = res; ai != NULL && fd < 0; ai = ai->ai_next) {
        memset(&addr, 0, sizeof(addr));
        memcpy(&addr, ai->ai_addr, ai->ai_addrlen);
        fd = connect_addr(&addr, NULL, ai->ai_next != NULL ? CONNECT_TIMEOUT_MS
                                                          : LAST_CONNECT_TIMEOUT_MS);
        if (fd < 0 && used < sizeof(msg)) {
            rc = errno;
            addr_to_str(&addr, ip, sizeof(ip));
            used += (size_t)snprintf(msg + used, sizeof(msg) - used, "  %s: %s\n", ip, strerror(rc));
        }
    }
    freeaddrinfo(res);
    if (fd < 0) {
        write_error(msg);
    }
    return fd;
}

/** Return a number of seconds from the environment, or fallback if it is not set to a positive one. */
static int env_seconds(const char *name, int fallback) {
    const char *value = getenv(name);

    return (value != NULL && atoi(value) > 0) ? atoi(value) : fallback;
}

/**
 * Report that the server ended the control connection, for lack of input if
 * idle_limit is not 0. Returns the exit status of the client.
 */
static int end_lost_session(int idle_limit) {
    char msg[BUF_SIZE];

    if (idle_limit > 0) {
        snprintf(msg, sizeof(msg), "Disconnected: no input for over %d minutes. "
                 "Run the command again to reconnect.\n", idle_limit / 60);
        write_error(msg);
    } else {
        write_error("Disconnected: the server closed the connection.\n");
    }
    close_control_conn();
    tcflush(STDIN_FILENO, TCIFLUSH); // or the shell would run what was typed for the client
    return 1;
}

/**
 * Wait for user input, sending NOOP every KEEPALIVE_S seconds (MYFTP_KEEPALIVE
 * overrides it) so the server's idle timeout does not end the session, for up
 * to KEEPALIVE_MAX_S (MYFTP_KEEPALIVE_MAX) of silence. The control connection
 * is watched too, so the user learns at once when the server ends it.
 * Returns 1 when input is ready, 0 on SIGINT, -1 if the connection is lost.
 * *idle_limit is then that maximum if it was the reason, or else 0.
 */
static int wait_for_input(int *idle_limit) {
    struct pollfd pfds[2];
    int interval = env_seconds("MYFTP_KEEPALIVE", KEEPALIVE_S);
    int limit = env_seconds("MYFTP_KEEPALIVE_MAX", KEEPALIVE_MAX_S);
    int idle = 0;
    int pending;
    int code;
    int n;

    *idle_limit = 0;
    pfds[0].fd = STDIN_FILENO;
    pfds[0].events = POLLIN;
    pfds[1].fd = g_sockfd;
    pfds[1].events = POLLIN;
    while (1) {
        // A reply that TLS has already decrypted is invisible to poll.
        pending = net_pending(g_sockfd);
        n = poll(pfds, 2, pending ? 0 : idle < limit ? interval * 1000 : -1);
        if (n < 0) {
            if (errno == EINTR && !g_sigint) {
                continue;
            }
            return g_sigint ? 0 : 1;
        }
        if (pending || pfds[1].revents != 0) {
            code = read_unasked_reply();
            if (g_sigint) {
                return 0;
            }
            if (g_conn_lost) {
                // 421 is the server's own timeout, which it reaches once the NOOPs have stopped.
                if (idle >= limit && strncmp(g_last_reply, "421", 3) == 0) {
                    *idle_limit = limit;
                }
                return -1;
            }
            if (code >= 200) {
                g_abandoned_xfer = 0; // this was the late reply of that transfer
            }
            if (code > 0) {
                write_str("ftp> ");
            }
            continue;
        }
        if (n > 0) {
            return 1;
        }
        idle += interval;
        if (net_write_full(g_sockfd, "NOOP\r\n", 6) < 0 ||
            read_reply(g_sockfd, g_last_reply, sizeof(g_last_reply)) < 0 || g_conn_lost) {
            if (g_sigint) {
                return 0;
            }
            write_str("\n");
            if (strncmp(g_last_reply, "421", 3) == 0) {
                print_reply_line(g_last_reply);
            }
            return -1;
        }
    }
}

/**
 * Connect to the server, read its greeting and start TLS if it is wanted.
 * Returns -1 after reporting the reason.
 */
static int open_session(const char *host, const char *port, int use_tls) {
    struct sigaction sa;
    char msg[BUF_SIZE];

    if ((g_sockfd = connect_to(host, port)) < 0) {
        return -1;
    }

    // Only now: before there is a session to end, Ctrl-C can simply kill the client,
    // which also works while getaddrinfo waits for a name server.
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigint;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) < 0) {
        write_error("sigaction() error\n");
        close_control_conn();
        return -1;
    }
    net_set_interrupt(&g_sigint);
    g_conn_lost = 0;

    snprintf(msg, sizeof(msg), "Connected to %s.\n", host);
    write_str(msg);
    if (read_reply_code() != 220) {
        close_control_conn();
        return -1;
    }

    if (!use_tls) {
        write_error("Not encrypted: passwords and files are sent in clear. Use -t for TLS.\n");
    } else if (secure_control_conn(host) < 0) {
        close_control_conn();
        return -1;
    } else {
        write_str("Encrypted with TLS, and the server's certificate is valid.\n");
    }
    return 0;
}

/**
 * With -m: ask how to log in and do so, on a new connection each time, until it
 * works. user and pass are the demo account from -u, or NULL. Returns 0, or -1
 * after reporting the reason.
 */
static int login_with_menu(const char *host, const char *port, const char *user, const char *pass) {
    struct login l = { 0 };
    int result = -1;

    while (result < 0 && ask_login(&l, user != NULL) == 0 && open_session(host, port, 1) == 0) {
        if (l.choice == CHOICE_SIGN_UP) {
            result = ftp_register(l.name, l.pass);
        } else {
            result = l.choice == CHOICE_DEMO ? ftp_login(user, pass) : ftp_login(l.name, l.pass);
        }
        if (result < 0) {
            close_control_conn();
            if (g_sigint) {
                break;
            }
            signal(SIGINT, SIG_DFL); // there is no session again
        }
    }
    free(l.name);
    free(l.pass);
    return result;
}

/** Connect to the server, log in, and run the interactive command loop. */
int main(int argc, char **argv) {
    static char *input;              // command line, grown by getline and kept until exit
    static size_t input_cap;
    char *tokv[MAX_TOKENS];          // tokenize_line output, pointing into input
    char *user = NULL;               // from -u user[:password]
    char *pass = NULL;
    const char *ca_file = NULL;      // from -C
    int use_tls = 0;
    int use_menu = 0;
    const char *port;
    int idle_limit;
    int uargc;
    int rc;
    int opt;

    while ((opt = getopt(argc, argv, "tmC:u:")) != -1) {
        if (opt == 't' || opt == 'm' || opt == 'C') {
            use_tls = 1;             // -m too: a new password must never be sent in clear
            use_menu |= opt == 'm';
            if (opt == 'C') {
                ca_file = optarg;
            }
            continue;
        }
        if (opt != 'u') {
            argc = 0;                // force the usage message
            break;
        }
        user = optarg;
        if ((pass = strchr(user, ':')) != NULL) {
            *pass++ = '\0';
        }
    }
    if (argc - optind < 1 || argc - optind > 2) {
        write_error("Usage: cli [-t] [-m] [-C cafile] [-u user[:password]] <host> [port]\n");
        return 1;
    }
    port = (argc - optind == 2) ? argv[optind + 1] : "21";

    // Unbuffered, so polling the descriptor never misses lines already read into stdio.
    setvbuf(stdin, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);

    if (use_tls && prepare_tls(ca_file) < 0) {
        return 1;
    }
    if (use_menu) {
        if (login_with_menu(argv[optind], port, user, pass) < 0) {
            return 1;
        }
        show_online();
    } else if (open_session(argv[optind], port, use_tls) < 0) {
        return 1;
    } else if (ftp_login(user, pass) < 0) {
        close_control_conn();
        return 1;
    }
    write_str("Type \"help\" for commands.\n");

    while (1) {
        if (g_sigint) {
            cleanup_send_quit();
            return 0;
        }
        if (g_conn_lost) {
            return end_lost_session(0);
        }

        if (write(STDOUT_FILENO, "ftp> ", 5) != 5) {
            break;
        }

        rc = wait_for_input(&idle_limit);
        if (rc == 0) {
            cleanup_send_quit();
            return 0;
        }
        if (rc < 0) {
            return end_lost_session(idle_limit);
        }
        rc = read_input(&input, &input_cap);
        if (rc < 0) {
            if (g_sigint) {
                cleanup_send_quit();
                return 0;
            }
            break;
        }
        if (rc == 0) {
            continue;
        }

        uargc = tokenize_line(input, tokv, MAX_TOKENS);
        if (uargc == TOKEN_UNCLOSED) {
            write_error("Error: unclosed quote\n");
        } else if (uargc == TOKEN_TOO_MANY) {
            write_error("Error: too many words\n");
        }
        if (uargc <= 0) {
            continue;
        }

        rc = dispatch_user_cmd(uargc, tokv);
        if (rc == 2) {
            close_control_conn();
            return 0;
        }
    }

    if (g_sockfd >= 0) {
        close_control_conn();
    }
    return 0;
}
