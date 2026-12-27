// program startup and shutdown

#include "control.h"

/** Record SIGINT for cleanup in the main loop. */
void onSigint(int signo) {
    (void)signo;
    gSigint = 1;
}

/** Close the control connection. */
static void closeControlConn(void) {
    netClose(gSockfd, 1);
    gSockfd = -1;
}

/** Send QUIT on the control socket, best effort, before exit. */
void cleanupSendQuit(void) {
    char lineBuf[BUF_SIZE];

    if (gSockfd >= 0) {
        gSigint = 0;                 // wait for the reply, but let another Ctrl-C end that too
        writeStr("QUIT\n");
        netWriteFull(gSockfd, "QUIT\r\n", 6);
        if (readReply(gSockfd, lineBuf, sizeof(lineBuf)) >= 0) {
            printReplyLine(lineBuf);
        }
        closeControlConn();
    }
}

/**
 * Resolve host (a name or an address of either family) and connect to the first
 * of its addresses that answers. Returns the socket, or -1 after reporting why
 * each address failed.
 */
static int connectTo(const char *host, const char *port) {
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
        writeError(msg);
        return -1;
    }
    for (ai = res; ai != NULL && fd < 0; ai = ai->ai_next) {
        memset(&addr, 0, sizeof(addr));
        memcpy(&addr, ai->ai_addr, ai->ai_addrlen);
        fd = connectAddr(&addr, NULL, ai->ai_next != NULL ? CONNECT_TIMEOUT_MS
                                                          : LAST_CONNECT_TIMEOUT_MS);
        if (fd < 0 && used < sizeof(msg)) {
            rc = errno;
            addrToStr(&addr, ip, sizeof(ip));
            used += (size_t)snprintf(msg + used, sizeof(msg) - used, "  %s: %s\n", ip, strerror(rc));
        }
    }
    freeaddrinfo(res);
    if (fd < 0) {
        writeError(msg);
    }
    return fd;
}

/**
 * Wait for user input, sending NOOP every KEEPALIVE_S seconds (MYFTP_KEEPALIVE
 * overrides it) so the server's idle timeout does not end the session, for up
 * to KEEPALIVE_MAX_S of silence.
 * Returns 1 when input is ready, 0 on SIGINT, -1 if the server is gone.
 */
static int waitForInput(void) {
    struct pollfd pfd;
    char lineBuf[BUF_SIZE];
    const char *env = getenv("MYFTP_KEEPALIVE");
    int interval = (env != NULL && atoi(env) > 0) ? atoi(env) : KEEPALIVE_S;
    int idle = 0;
    int n;

    pfd.fd = STDIN_FILENO;
    pfd.events = POLLIN;
    while (1) {
        n = poll(&pfd, 1, idle < KEEPALIVE_MAX_S ? interval * 1000 : -1);
        if (n > 0) {
            return 1;
        }
        if (n < 0) {
            if (errno == EINTR && !gSigint) {
                continue;
            }
            return gSigint ? 0 : 1;
        }
        idle += interval;
        if (netWriteFull(gSockfd, "NOOP\r\n", 6) < 0 ||
            readReply(gSockfd, lineBuf, sizeof(lineBuf)) < 0 || getReplyCode(lineBuf) != 200) {
            writeError("\nConnection closed by the server.\n");
            return -1;
        }
    }
}

/** Connect to the server, log in, and run the interactive command loop. */
int main(int argc, char **argv) {
    struct sigaction sa;
    char lineBuf[BUF_SIZE];
    char connMsg[BUF_SIZE];
    static char *input;              // command line, grown by getline and kept until exit
    static size_t inputCap;
    char *tokv[MAX_TOKENS];          // tokenizeLine output, pointing into input
    char *user = NULL;               // from -u user[:password]
    char *pass = NULL;
    const char *caFile = NULL;       // from -C
    int useTls = 0;
    const char *port;
    int uargc;
    int rc;
    int code;
    int opt;

    while ((opt = getopt(argc, argv, "tC:u:")) != -1) {
        if (opt == 't' || opt == 'C') {
            useTls = 1;
            if (opt == 'C') {
                caFile = optarg;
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
        writeError("Usage: cli [-t] [-C cafile] [-u user[:password]] <host> [port]\n");
        return 1;
    }
    port = (argc - optind == 2) ? argv[optind + 1] : "21";

    // Unbuffered, so polling the descriptor never misses lines already read into stdio.
    setvbuf(stdin, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);

    if (useTls && prepareTls(caFile) < 0) {
        return 1;
    }
    if ((gSockfd = connectTo(argv[optind], port)) < 0) {
        return 1;
    }

    // Only now: before there is a session to end, Ctrl-C can simply kill the client,
    // which also works while getaddrinfo waits for a name server.
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = onSigint;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) < 0) {
        writeError("sigaction() error\n");
        return 1;
    }
    netSetInterrupt(&gSigint);

    snprintf(connMsg, sizeof(connMsg), "Connected to %s.\n", argv[optind]);
    writeStr(connMsg);

    if (readReply(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        closeControlConn();
        return 1;
    }
    printReplyLine(lineBuf);
    code = getReplyCode(lineBuf);
    if (code != 220) {
        closeControlConn();
        return 1;
    }

    if (!useTls) {
        writeError("Not encrypted: passwords and files are sent in clear. Use -t for TLS.\n");
    } else if (secureControlConn(argv[optind]) < 0) {
        closeControlConn();
        return 1;
    } else {
        writeStr("Encrypted with TLS, and the server's certificate is valid.\n");
    }
    if (ftpLogin(user, pass) < 0) {
        closeControlConn();
        return 1;
    }
    writeStr("Type \"help\" for commands.\n");

    while (1) {
        if (gSigint) {
            cleanupSendQuit();
            return 0;
        }

        if (write(STDOUT_FILENO, "ftp> ", 5) != 5) {
            break;
        }

        rc = waitForInput();
        if (rc == 0) {
            cleanupSendQuit();
            return 0;
        }
        if (rc < 0) {
            break;
        }
        rc = readInput(&input, &inputCap);
        if (rc < 0) {
            if (gSigint) {
                cleanupSendQuit();
                return 0;
            }
            break;
        }
        if (rc == 0) {
            continue;
        }

        uargc = tokenizeLine(input, tokv, MAX_TOKENS);
        if (uargc == TOKEN_UNCLOSED) {
            writeError("Error: unclosed quote\n");
        } else if (uargc == TOKEN_TOO_MANY) {
            writeError("Error: too many words\n");
        }
        if (uargc <= 0) {
            continue;
        }

        rc = dispatchUserCmd(uargc, tokv);
        if (rc == 2) {
            closeControlConn();
            return 0;
        }
    }

    if (gSockfd >= 0) {
        closeControlConn();
    }
    return 0;
}
