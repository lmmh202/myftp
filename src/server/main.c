// process startup, the accept loop and the end of every session

#include "session.h"

#include <sys/mman.h>
#include <sys/resource.h>

// Live sessions, so the parent can enforce connection limits and clean up after
// them. A slot with pid 0 is free. Only the main loop uses this table; the
// signal handler never touches it.
static struct {
    pid_t pid;
    struct sockaddr_storage peer;
    char sandbox[PATH_LEN];          // chosen before fork; "" without sandboxes
} s_children[MAX_CLIENTS_CAP];

// One byte per slot, shared with its session, which sets it once its sandbox is
// complete to tell the parent to keep it for the web view. Each is a mapping of
// its own: a session unmaps the others, and cannot grow its own to reach them.
static volatile char *s_keep[MAX_CLIENTS_CAP];

// What the main loop waits for; poll ignores an entry whose fd is -1.
// Each family has its own listener, so IPv4 clients never show up as ::ffff:a.b.c.d.
// With accounts, the parent's ends of the sessions' socket pairs follow, by slot.
enum { POLL_WAKE, POLL_LISTEN, POLL_LISTEN6, POLL_COUNT };
static struct pollfd s_poll[POLL_COUNT + MAX_CLIENTS_CAP] = {
    [POLL_WAKE] = { .fd = -1 },
    [POLL_LISTEN] = { .fd = -1 },
    [POLL_LISTEN6] = { .fd = -1 },
    [POLL_COUNT ... POLL_COUNT + MAX_CLIENTS_CAP - 1] = { .fd = -1, .events = POLLIN },
};

static int s_wake_fd = -1;           // write end of the pipe behind POLL_WAKE
static volatile sig_atomic_t s_stop; // set by SIGTERM or SIGINT

/** Return a positive integer from an environment variable, or def. */
int env_positive(const char *name, int def) {
    const char *v = getenv(name);
    int n = (v != NULL) ? atoi(v) : 0;

    return n > 0 ? n : def;
}

/** Wake the main loop, which does the work a signal asks for. */
static void on_signal(int signo) {
    int saved_errno = errno;
    ssize_t n;

    if (signo != SIGCHLD) {
        s_stop = 1;
    }
    n = write(s_wake_fd, "", 1);     // fails only when the pipe is full, which wakes the loop too
    (void)n;
    errno = saved_errno;
}

/** Turn O_NONBLOCK on or off. */
static int set_nonblock(int fd, int on) {
    int flags = fcntl(fd, F_GETFL);

    return flags < 0 ? -1 : fcntl(fd, F_SETFL, on ? flags | O_NONBLOCK : flags & ~O_NONBLOCK);
}

/** Create the wake pipe and install the signal handlers. */
static int init_signals(void) {
    static const int signals[] = { SIGCHLD, SIGTERM, SIGINT };
    struct sigaction sa;
    int fds[2];
    size_t i;

    if (pipe(fds) < 0 || set_nonblock(fds[0], 1) < 0 || set_nonblock(fds[1], 1) < 0) {
        return -1;
    }
    s_poll[POLL_WAKE].fd = fds[0];
    s_poll[POLL_WAKE].events = POLLIN;
    s_wake_fd = fds[1];

    signal(SIGPIPE, SIG_IGN);        // aborted transfers must not kill the session
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sa.sa_flags = SA_RESTART;
    sigemptyset(&sa.sa_mask);
    for (i = 0; i < sizeof(signals) / sizeof(signals[0]); i++) {
        if (sigaction(signals[i], &sa, NULL) < 0) {
            return -1;
        }
    }
    return 0;
}

/** Map the byte each slot shares with its session. */
static int init_keep(void) {
    void *p;
    int i;

    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        p = mmap(NULL, 1, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            return -1;
        }
        s_keep[i] = p;
    }
    return 0;
}

/** Close the parent's end of a session's socket pair. */
static void close_channel(int slot) {
    if (s_poll[POLL_COUNT + slot].fd >= 0) {
        close(s_poll[POLL_COUNT + slot].fd);
        s_poll[POLL_COUNT + slot].fd = -1;
    }
}

/** Create the socket pair of a session; *session_end stays -1 when there are no accounts. */
static int open_channel(int slot, int *session_end) {
    int fds[2];

    if (!accounts_ready()) {
        return 0;
    }
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) < 0) {
        return -1;
    }
    s_poll[POLL_COUNT + slot].fd = fds[0];
    *session_end = fds[1];
    return set_nonblock(fds[0], 1);
}

/** Free the slot of a finished session and settle its sandbox. */
static void end_session(int slot) {
    close_channel(slot);
    forget_online(slot);
    end_sandbox(s_children[slot].sandbox, *s_keep[slot]);
    memset(&s_children[slot], 0, sizeof(s_children[slot]));
}

/** Clean up after every session process that has finished, however it ended. */
static void reap_sessions(void) {
    char msg[128];
    pid_t pid;
    int status;
    int i;

    while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
        for (i = 0; i < MAX_CLIENTS_CAP && s_children[i].pid != pid; i++) {
        }
        if (i == MAX_CLIENTS_CAP) {
            continue;                // not a session: PID 1 also inherits orphans
        }
        if (WIFSIGNALED(status)) {
            snprintf(msg, sizeof(msg), "Session process %ld was killed by signal %d",
                     (long)pid, WTERMSIG(status));
            log_event(msg);
        } else if (WEXITSTATUS(status) != 0) {
            snprintf(msg, sizeof(msg), "Session process %ld failed with status %d",
                     (long)pid, WEXITSTATUS(status));
            log_event(msg);
        }
        end_session(i);
    }
}

/**
 * Find a free session slot for a client, or return -1 and set why to the reply.
 * An IPv4 address or an IPv6 /64 counts as one network. A network may hold
 * MYFTP_MAX_PER_IP sessions, but gets no more than MYFTP_BUSY_PER_IP once half
 * of all slots are taken. A /48 is easy to get and holds 65536 /64s, so one
 * may hold at most half of the slots.
 */
static int reserve_slot(const struct sockaddr_storage *peer, const char **why) {
    int max_clients = env_positive("MYFTP_MAX_CLIENTS", DEFAULT_MAX_CLIENTS);
    int max_per_net = env_positive("MYFTP_MAX_PER_IP", DEFAULT_MAX_PER_IP);
    int busy_per_net = env_positive("MYFTP_BUSY_PER_IP", DEFAULT_BUSY_PER_IP);
    int is_v6 = peer->ss_family == AF_INET6;
    int total = 0;
    int same_net = 0;
    int same_site = 0;
    int free_slot = -1;
    int i;

    if (max_clients > MAX_CLIENTS_CAP) {
        max_clients = MAX_CLIENTS_CAP;
    }
    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        if (s_children[i].pid == 0) {
            if (free_slot < 0) {
                free_slot = i;
            }
            continue;
        }
        total++;
        same_net += same_prefix(&s_children[i].peer, peer, is_v6 ? 64 : 32);
        same_site += is_v6 && same_prefix(&s_children[i].peer, peer, 48);
    }

    if (total >= max_clients) {
        *why = "421 The server is full, try again later.\r\n";
        return -1;
    }
    if (total * 2 >= max_clients && busy_per_net < max_per_net) {
        max_per_net = busy_per_net;
    }
    if (same_net >= max_per_net || (same_site > 0 && same_site >= max_clients / 2)) {
        *why = "421 Too many connections from your network, try again later.\r\n";
        return -1;
    }
    return free_slot;
}

/**
 * Open the listening socket of one family. Returns -1 with errno set after
 * printing the reason, or silently if this host does not have the family.
 */
static int open_listener(int family, unsigned short port) {
    struct sockaddr_storage addr;
    const char *error = "socket() error!!\n";
    int opt = 1;
    int saved_errno;
    int fd = socket(family, SOCK_STREAM, 0);

    if (fd < 0) {
        goto fail;
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    if (family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt)) < 0) {
        goto fail;
    }

    error = "bind() error!!\n";
    memset(&addr, 0, sizeof(addr));  // all zeros is the any-address of both families
    addr.ss_family = (sa_family_t)family;
    set_addr_port(&addr, port);
    if (bind(fd, (struct sockaddr *)&addr, addr_len(&addr)) < 0) {
        goto fail;
    }
    // Nonblocking, so a client that is gone before accept() cannot stall the loop.
    error = "listen() error!!\n";
    if (listen(fd, SOMAXCONN) < 0 || set_nonblock(fd, 1) < 0) {
        goto fail;
    }
    return fd;

fail:
    saved_errno = errno;
    if (saved_errno != EAFNOSUPPORT && saved_errno != EADDRNOTAVAIL) {
        write_str_fd(STDERR_FILENO, error);
    }
    if (fd >= 0) {
        close(fd);
    }
    errno = saved_errno;
    return -1;
}

/**
 * Listen on IPv4 and IPv6. A host without one of them is served on the other;
 * any other failure, such as a port in use, returns -1.
 */
static int open_listeners(unsigned short port) {
    static const int families[] = { AF_INET, AF_INET6 };
    int missing = 0;
    int i;

    for (i = 0; i < 2; i++) {
        s_poll[POLL_LISTEN + i].fd = open_listener(families[i], port);
        s_poll[POLL_LISTEN + i].events = POLLIN;
        if (s_poll[POLL_LISTEN + i].fd >= 0) {
            continue;
        }
        if (errno != EAFNOSUPPORT && errno != EADDRNOTAVAIL) {
            return -1;
        }
        missing++;
        log_event(families[i] == AF_INET ? "IPv4 is not available" : "IPv6 is not available");
    }
    if (missing == 2) {
        write_str_fd(STDERR_FILENO, "neither IPv4 nor IPv6 is available\n");
        return -1;
    }
    return 0;
}

/** Close the listening sockets. */
static void close_listeners(void) {
    int i;

    for (i = POLL_LISTEN; i < POLL_COUNT; i++) {
        if (s_poll[i].fd >= 0) {
            close(s_poll[i].fd);
            s_poll[i].fd = -1;
        }
    }
}

/** In the child: drop what belongs to the parent, serve one client and exit. */
static void run_session(int slot, int connfd, int channel, const struct sockaddr_storage *peer,
                        const sigset_t *mask) {
    static const struct rlimit no_core = { 0, 0 };
    char sandbox[PATH_LEN];
    volatile char *p = (volatile char *)s_children;
    size_t i;

    signal(SIGCHLD, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    sigprocmask(SIG_SETMASK, mask, NULL);
    close_listeners();
    close(s_poll[POLL_WAKE].fd);
    close(s_wake_fd);
    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        close_channel((int)i);       // with these, it could answer in the parent's place
    }
    enter_channel(channel);

    // The table names every live sandbox, and the name is the key to its web view.
    // volatile keeps the compiler from dropping a wipe that nothing reads back.
    strcpy(sandbox, s_children[slot].sandbox);
    for (i = 0; i < sizeof(s_children); i++) {
        p[i] = 0;
    }
    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        if (i != (size_t)slot) {
            munmap((void *)s_keep[i], 1);
        }
    }

    // A core file would land in the sandbox, with the password in it.
    if (setrlimit(RLIMIT_CORE, &no_core) < 0 || create_sandbox(sandbox, s_keep[slot]) < 0 ||
        confine_session() < 0) {
        write_str_fd(connfd, "421 Cannot start a session, try again later.\r\n");
        _exit(1);                    // the parent logs the status
    }
    process_client_session(connfd, peer);
    _exit(0);
}

/** Accept one client and start a process for its session. */
static void accept_client(int listenfd) {
    struct sockaddr_storage peer = { 0 };
    socklen_t peer_len = sizeof(peer);
    sigset_t all;
    sigset_t prev;
    pid_t pid = -1;
    const char *why;
    int slot;
    int channel = -1;
    int connfd = accept(listenfd, (struct sockaddr *)&peer, &peer_len);

    if (connfd < 0) {
        return;
    }
    set_nonblock(connfd, 0);         // BSD and macOS pass on the listener's O_NONBLOCK

    slot = reserve_slot(&peer, &why);
    if (slot < 0) {
        write_str_fd(connfd, why);
        close(connfd);
        return;
    }

    // Settled before fork, so the parent can clean up even if the child dies at once.
    *s_keep[slot] = 0;
    if (new_sandbox_path(s_children[slot].sandbox, sizeof(s_children[slot].sandbox)) == 0 &&
        open_channel(slot, &channel) == 0) {
        // A signal sent to the child waits until it has dropped the parent's handlers.
        sigfillset(&all);
        sigprocmask(SIG_BLOCK, &all, &prev);
        pid = fork_session();
        if (pid == 0) {
            run_session(slot, connfd, channel, &peer, &prev);
        }
        sigprocmask(SIG_SETMASK, &prev, NULL);
    }
    if (channel >= 0) {
        close(channel);
    }
    if (pid < 0) {
        close_channel(slot);
        write_str_fd(connfd, "421 Cannot start a session, try again later.\r\n");
        memset(&s_children[slot], 0, sizeof(s_children[slot]));
    } else {
        s_children[slot].pid = pid;
        s_children[slot].peer = peer;
    }
    close(connfd);
}

/**
 * Stop the server: end the live sessions and delete every sandbox, since no
 * parent will be left to delete them when their time is up.
 */
static void shutdown_server(void) {
    int i;

    close_listeners();
    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        if (s_children[i].pid != 0) {
            kill(s_children[i].pid, SIGKILL);  // sessions have no cleanup of their own
        }
    }
    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        if (s_children[i].pid != 0) {
            while (waitpid(s_children[i].pid, NULL, 0) < 0 && errno == EINTR) {
            }
        }
    }
    clear_sandboxes();
    log_event("Server is terminated");
}

/** Accept clients and fork a process for each session. */
int main(int argc, char **argv) {
    char drain[64];
    int i;

    if (argc != 2) {
        write_str_fd(STDERR_FILENO, "Usage: ./srv <port>\n       ./srv hashpw\n");
        return 1;
    }
    if (strcmp(argv[1], "hashpw") == 0) {
        return hash_password_main();
    }
    if (check_passwd_file() < 0) {
        return 1;
    }

    if (init_keep() < 0 || init_signals() < 0) {
        write_str_fd(STDERR_FILENO, "Startup error: cannot set up session tracking\n");
        return 1;
    }

    open_log();
    if (init_tls() < 0 || init_accounts() < 0) {
        return 1;
    }
    if (open_listeners((unsigned short)atoi(argv[1])) < 0) {
        close_listeners();
        return 1;
    }
    if (init_sandboxes() < 0) {
        write_str_fd(STDERR_FILENO, "MYFTP_SANDBOX error: cannot create it, its path is too long, or it is inside MYFTP_ROOT\n");
        close_listeners();
        return 1;
    }
    if (init_confinement() < 0) {
        close_listeners();
        return 1;
    }
    publish_online();                // nobody yet, but the web view can tell that from no list
    log_event("Server is started");

    while (!s_stop) {
        // Wake up at least every SWEEP_INTERVAL_MS to delete expired sandboxes.
        sweep_sandboxes();
        if (poll(s_poll, POLL_COUNT + (accounts_ready() ? MAX_CLIENTS_CAP : 0), SWEEP_INTERVAL_MS) < 0) {
            continue;                // EINTR; the wake pipe is readable now
        }
        while (read(s_poll[POLL_WAKE].fd, drain, sizeof(drain)) > 0) {
        }
        if (s_stop) {
            break;
        }
        reap_sessions();             // before accepting, so freed slots are available
        reload_tls();                // and new sessions inherit the latest certificate
        // One request each, so that no session can keep the others waiting.
        for (i = 0; i < MAX_CLIENTS_CAP; i++) {
            if (s_poll[POLL_COUNT + i].fd >= 0 && s_poll[POLL_COUNT + i].revents != 0 &&
                answer_session(i, s_poll[POLL_COUNT + i].fd, &s_children[i].peer, s_children[i].sandbox) < 0) {
                close_channel(i);
            }
        }
        for (i = POLL_LISTEN; i < POLL_COUNT; i++) {
            if (s_poll[i].revents != 0) {
                accept_client(s_poll[i].fd);
            }
        }
    }

    shutdown_server();
    return 0;
}
