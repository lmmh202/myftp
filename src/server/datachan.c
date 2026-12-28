// active and passive data connections

#include "session.h"

/** Close the data connection and passive listener. Without finish_data_conn, a transfer counts as cut off. */
void close_data_conn(void) {
    if (g_session.data_connfd >= 0) {
        net_close(g_session.data_connfd, 0);
        g_session.data_connfd = -1;
    }
    if (g_session.pasv_listenfd >= 0) {
        close(g_session.pasv_listenfd);
        g_session.pasv_listenfd = -1;
    }
}

/** End a complete transfer. Returns -1 if the client could not be told that it is complete. */
int finish_data_conn(void) {
    int rc = net_close(g_session.data_connfd, 1);

    g_session.data_connfd = -1;
    return rc;
}

/** A transfer may start once PORT connected or PASV/EPSV is listening. */
int data_channel_ready(void) {
    return g_session.data_connfd >= 0 || g_session.pasv_listenfd >= 0;
}

/** Fail data reads and writes that stall for MYFTP_DATA_TIMEOUT seconds. */
void set_data_timeout(int fd) {
    struct timeval tv;

    tv.tv_sec = env_positive("MYFTP_DATA_TIMEOUT", DEFAULT_DATA_TIMEOUT_S);
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

/** Accept the passive connection, ignoring peers other than the control client. */
static int accept_data_conn(void) {
    struct pollfd pfd;
    struct sockaddr_storage peer;
    socklen_t peer_len;
    int fd;
    int n;

    if (g_session.pasv_listenfd < 0) {
        return -1;
    }

    while (1) {
        pfd.fd = g_session.pasv_listenfd;
        pfd.events = POLLIN;
        n = poll(&pfd, 1, PASV_ACCEPT_TIMEOUT_MS);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }

        peer_len = sizeof(peer);
        fd = accept(g_session.pasv_listenfd, (struct sockaddr *)&peer, &peer_len);
        if (fd < 0) {
            return -1;
        }
        if (same_host(&peer, &g_session.peer)) {
            break;
        }
        close(fd);
    }

    close(g_session.pasv_listenfd);
    g_session.pasv_listenfd = -1;
    set_data_timeout(fd);
    g_session.data_connfd = fd;
    return 0;
}

/**
 * After 150: get the data connection ready for the transfer. PORT has connected
 * it already, PASV and EPSV wait for the client here, and PROT P adds TLS.
 */
int attach_data_conn(void) {
    if (g_session.data_connfd < 0 && accept_data_conn() < 0) {
        return -1;
    }
    return secure_data_conn();
}

/** Return a valid port number from an environment variable, or 0. */
static int env_port(const char *name) {
    const char *v = getenv(name);
    int port = (v != NULL) ? atoi(v) : 0;

    return (port > 0 && port <= 65535) ? port : 0;
}

/** Bind a passive listener on the control address; returns its port or -1. */
static int open_pasv_listener(int connfd) {
    struct sockaddr_storage addr;
    socklen_t len;
    int fd;
    int opt;
    int min_port;
    int max_port;
    int span;
    int start;
    int i;
    int bound;

    close_data_conn();

    len = sizeof(addr);
    if (getsockname(connfd, (struct sockaddr *)&addr, &len) < 0) {
        return -1;
    }

    fd = socket(addr.ss_family, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    min_port = env_port("MYFTP_PASV_MIN");
    max_port = env_port("MYFTP_PASV_MAX");
    if (min_port == 0 || max_port < min_port) {
        min_port = 0;                // no usable range: kernel picks the port
        max_port = 0;
    }

    span = max_port - min_port + 1;
    start = (int)((unsigned)getpid() + (unsigned)time(NULL)) % span;
    bound = 0;
    for (i = 0; i < span && !bound; i++) {
        set_addr_port(&addr, (unsigned short)(min_port + (start + i) % span));
        if (bind(fd, (struct sockaddr *)&addr, addr_len(&addr)) == 0) {
            bound = 1;
        }
    }

    len = sizeof(addr);
    if (!bound || listen(fd, 1) < 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &len) < 0) {
        close(fd);
        return -1;
    }

    g_session.pasv_listenfd = fd;
    return (int)addr_port(&addr);
}

/** Return the EPSV/EPRT protocol number of the control connection (RFC 2428). */
static const char *control_protocol(void) {
    return g_session.peer.ss_family == AF_INET6 ? "2" : "1";
}

/** Refuse a protocol other than that of the control connection. */
static int send_wrong_protocol(int connfd) {
    char msg[64];

    snprintf(msg, sizeof(msg), "Network protocol not supported, use (%s).", control_protocol());
    return send_reply(connfd, 522, msg);
}

/** PASV (227) and EPSV (229): open a listener and tell the client its port. */
int exec_pasv(int connfd, int extended, const char *arg) {
    char msg[BUF_SIZE];
    struct sockaddr_in addr;
    socklen_t len;
    const char *adv;
    unsigned char *ip;
    int port;

    if (extended && arg != NULL && strcasecmp(arg, "ALL") == 0) {
        g_session.epsv_only = 1;
        return send_reply(connfd, 200, "Only EPSV is accepted from now on.");
    }
    if (extended && arg != NULL && strcmp(arg, control_protocol()) != 0) {
        return send_wrong_protocol(connfd);
    }
    if (!extended && g_session.epsv_only) {
        return send_reply(connfd, 503, "PASV is not allowed after EPSV ALL.");
    }
    if (!extended && g_session.peer.ss_family != AF_INET) {
        return send_reply(connfd, 522, "PASV supports only IPv4, use EPSV.");
    }

    port = open_pasv_listener(connfd);
    if (port < 0) {
        return send_reply(connfd, 425, "Cannot open passive connection.");
    }

    if (extended) {
        snprintf(msg, sizeof(msg), "Entering Extended Passive Mode (|||%d|).", port);
        return send_reply(connfd, 229, msg);
    }

    // MYFTP_PASV_ADDR advertises a public address when behind NAT or Docker.
    len = sizeof(addr);
    adv = getenv("MYFTP_PASV_ADDR");
    if (adv == NULL || inet_pton(AF_INET, adv, &addr.sin_addr) != 1) {
        if (getsockname(connfd, (struct sockaddr *)&addr, &len) < 0) {
            close_data_conn();
            return send_reply(connfd, 425, "Cannot open passive connection.");
        }
    }
    ip = (unsigned char *)&addr.sin_addr;
    snprintf(msg, sizeof(msg), "Entering Passive Mode (%u,%u,%u,%u,%d,%d).",
             ip[0], ip[1], ip[2], ip[3], port / 256, port % 256);
    return send_reply(connfd, 227, msg);
}

/** Parse a PORT argument into a host IP and port. */
char *convert_str_to_addr(char *str, unsigned int *port) {
    static char host_ip[32];
    char work_buf[BUF_SIZE];
    char *comma_tok[8];
    int tok_count;
    char *tok;
    char *end;
    unsigned long field[6];
    int i;

    strncpy(work_buf, str, sizeof(work_buf) - 1);
    work_buf[sizeof(work_buf) - 1] = '\0';

    tok_count = 0;
    tok = strtok(work_buf, ",");
    while (tok != NULL && tok_count < 8) {
        comma_tok[tok_count++] = tok;
        tok = strtok(NULL, ",");
    }

    host_ip[0] = '\0';
    *port = 0;
    if (tok_count != 6) {
        return host_ip;
    }
    // Each field must be a plain decimal number from 0 to 255.
    for (i = 0; i < 6; i++) {
        if (comma_tok[i][0] < '0' || comma_tok[i][0] > '9') {
            return host_ip;
        }
        field[i] = strtoul(comma_tok[i], &end, 10);
        if (*end != '\0' || field[i] > 255) {
            return host_ip;
        }
    }

    snprintf(host_ip, sizeof(host_ip), "%lu.%lu.%lu.%lu", field[0], field[1],
             field[2], field[3]);
    *port = (unsigned int)(field[4] * 256 + field[5]);
    return host_ip;
}

/**
 * Parse an EPRT argument, <d>protocol<d>address<d>port<d> with any delimiter
 * (RFC 2428). Returns 0, 501 if it is malformed or 522 if the protocol is not
 * that of the control connection.
 */
static int parse_eprt(const char *arg, struct sockaddr_storage *out) {
    char work[BUF_SIZE];
    char *field[3];
    char *p = work;
    int port;
    int i;

    if (arg[0] <= ' ' || arg[0] > '~' || strlen(arg) >= sizeof(work)) {
        return 501;
    }
    strcpy(work, arg + 1);
    for (i = 0; i < 3; i++) {
        field[i] = p;
        p = strchr(p, arg[0]);
        if (p == NULL) {
            return 501;
        }
        *p++ = '\0';
    }
    if (*p != '\0' || field[0][0] == '\0' ||
        strspn(field[0], "0123456789") != strlen(field[0])) {
        return 501;
    }
    if (strcmp(field[0], control_protocol()) != 0) {
        return 522;
    }

    if (parse_addr(field[1], out) < 0 || out->ss_family != g_session.peer.ss_family ||
        strlen(field[2]) > 5 || strspn(field[2], "0123456789") != strlen(field[2])) {
        return 501;
    }
    port = atoi(field[2]);
    if (port < 1 || port > 65535) {
        return 501;
    }
    set_addr_port(out, (unsigned short)port);
    return 0;
}

/** Parse a PORT argument, h1,h2,h3,h4,p1,p2. Returns 0, or 501 if it is malformed. */
static int parse_port(const char *arg, struct sockaddr_storage *out) {
    char work[BUF_SIZE];
    unsigned int port;

    snprintf(work, sizeof(work), "%s", arg);
    if (parse_addr(convert_str_to_addr(work, &port), out) < 0) {
        return 501;
    }
    set_addr_port(out, (unsigned short)port);
    return 0;
}

/**
 * PORT and EPRT: connect to the client's data port for active mode. The address
 * in the argument is only compared with the control connection's peer, never
 * dialled, so the server cannot be sent elsewhere (FTP bounce, RFC 2577).
 */
int exec_port(int connfd, int extended, const char *arg) {
    const char *cmd = extended ? "EPRT" : "PORT";
    int is_ipv4 = g_session.peer.ss_family == AF_INET;
    struct sockaddr_storage target;  // what the client asked for
    struct sockaddr_storage addr;    // what is dialled
    struct sockaddr_storage local;
    socklen_t local_len = sizeof(local);
    char ip[INET6_ADDRSTRLEN];
    char msg[256];
    int rc;

    if (g_session.epsv_only) {
        snprintf(msg, sizeof(msg), "%s is not allowed after EPSV ALL.", cmd);
        return send_reply(connfd, 503, msg);
    }
    if (!extended && !is_ipv4) {
        return send_reply(connfd, 522, "PORT supports only IPv4, use EPRT.");
    }

    if (arg == NULL) {
        arg = "";
    }
    rc = extended ? parse_eprt(arg, &target) : parse_port(arg, &target);
    if (rc == 522) {
        return send_wrong_protocol(connfd);
    }
    if (rc != 0) {
        snprintf(msg, sizeof(msg), "Syntax error in %s arguments.", cmd);
        return send_reply(connfd, rc, msg);
    }
    if (!same_host(&target, &g_session.peer) || addr_port(&target) < 1024) {
        addr_to_str(&g_session.peer, ip, sizeof(ip));
        snprintf(msg, sizeof(msg), "%s must use your own address %s and a port of 1024 or above; "
                 "behind NAT use %s.", cmd, ip, is_ipv4 ? "PASV or EPSV" : "EPSV");
        return send_reply(connfd, 500, msg);
    }

    close_data_conn();

    addr = g_session.peer;
    set_addr_port(&addr, addr_port(&target));
    // Leave from the address the client knows, so it can tell who is connecting.
    if (getsockname(connfd, (struct sockaddr *)&local, &local_len) == 0) {
        g_session.data_connfd = connect_addr(&addr, &local, PORT_CONNECT_TIMEOUT_MS);
    }
    if (g_session.data_connfd < 0) {
        snprintf(msg, sizeof(msg), "Cannot connect to your data port; behind NAT or a firewall use %s.",
                 is_ipv4 ? "PASV or EPSV" : "EPSV");
        return send_reply(connfd, 425, msg);
    }

    set_data_timeout(g_session.data_connfd);
    snprintf(msg, sizeof(msg), "%s command performed successfully.", cmd);
    return send_reply(connfd, 200, msg);
}
