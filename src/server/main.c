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
} sChildren[MAX_CLIENTS_CAP];

// One byte per slot, shared with its session, which sets it once its sandbox is
// complete to tell the parent to keep it for the web view. Each is a mapping of
// its own: a session unmaps the others, and cannot grow its own to reach them.
static volatile char *sKeep[MAX_CLIENTS_CAP];

// What the main loop waits for; poll ignores an entry whose fd is -1.
// Each family has its own listener, so IPv4 clients never show up as ::ffff:a.b.c.d.
enum { POLL_WAKE, POLL_LISTEN, POLL_LISTEN6, POLL_COUNT };
static struct pollfd sPoll[POLL_COUNT] = {
    [POLL_WAKE] = { .fd = -1 },
    [POLL_LISTEN] = { .fd = -1 },
    [POLL_LISTEN6] = { .fd = -1 },
};

static int sWakeFd = -1;             // write end of the pipe behind POLL_WAKE
static volatile sig_atomic_t sStop;  // set by SIGTERM or SIGINT

/** Return a positive integer from an environment variable, or def. */
int envPositive(const char *name, int def) {
    const char *v = getenv(name);
    int n = (v != NULL) ? atoi(v) : 0;

    return n > 0 ? n : def;
}

/** Wake the main loop, which does the work a signal asks for. */
static void onSignal(int signo) {
    int savedErrno = errno;
    ssize_t n;

    if (signo != SIGCHLD) {
        sStop = 1;
    }
    n = write(sWakeFd, "", 1);       // fails only when the pipe is full, which wakes the loop too
    (void)n;
    errno = savedErrno;
}

/** Turn O_NONBLOCK on or off. */
static int setNonblock(int fd, int on) {
    int flags = fcntl(fd, F_GETFL);

    return flags < 0 ? -1 : fcntl(fd, F_SETFL, on ? flags | O_NONBLOCK : flags & ~O_NONBLOCK);
}

/** Create the wake pipe and install the signal handlers. */
static int initSignals(void) {
    static const int signals[] = { SIGCHLD, SIGTERM, SIGINT };
    struct sigaction sa;
    int fds[2];
    size_t i;

    if (pipe(fds) < 0 || setNonblock(fds[0], 1) < 0 || setNonblock(fds[1], 1) < 0) {
        return -1;
    }
    sPoll[POLL_WAKE].fd = fds[0];
    sPoll[POLL_WAKE].events = POLLIN;
    sWakeFd = fds[1];

    signal(SIGPIPE, SIG_IGN);        // aborted transfers must not kill the session
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = onSignal;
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
static int initKeep(void) {
    void *p;
    int i;

    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        p = mmap(NULL, 1, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            return -1;
        }
        sKeep[i] = p;
    }
    return 0;
}

/** Free the slot of a finished session and settle its sandbox. */
static void endSession(int slot) {
    endSandbox(sChildren[slot].sandbox, *sKeep[slot]);
    memset(&sChildren[slot], 0, sizeof(sChildren[slot]));
}

/** Clean up after every session process that has finished, however it ended. */
static void reapSessions(void) {
    char msg[128];
    pid_t pid;
    int status;
    int i;

    while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
        for (i = 0; i < MAX_CLIENTS_CAP && sChildren[i].pid != pid; i++) {
        }
        if (i == MAX_CLIENTS_CAP) {
            continue;                // not a session: PID 1 also inherits orphans
        }
        if (WIFSIGNALED(status)) {
            snprintf(msg, sizeof(msg), "Session process %ld was killed by signal %d",
                     (long)pid, WTERMSIG(status));
            logEvent(msg);
        } else if (WEXITSTATUS(status) != 0) {
            snprintf(msg, sizeof(msg), "Session process %ld failed with status %d",
                     (long)pid, WEXITSTATUS(status));
            logEvent(msg);
        }
        endSession(i);
    }
}

/**
 * Find a free session slot for a client, or return -1 and set why to the reply.
 * An IPv4 address or an IPv6 /64 counts as one network. A network may hold
 * MYFTP_MAX_PER_IP sessions, but gets no more than MYFTP_BUSY_PER_IP once half
 * of all slots are taken. A /48 is easy to get and holds 65536 /64s, so one
 * may hold at most half of the slots.
 */
static int reserveSlot(const struct sockaddr_storage *peer, const char **why) {
    int maxClients = envPositive("MYFTP_MAX_CLIENTS", DEFAULT_MAX_CLIENTS);
    int maxPerNet = envPositive("MYFTP_MAX_PER_IP", DEFAULT_MAX_PER_IP);
    int busyPerNet = envPositive("MYFTP_BUSY_PER_IP", DEFAULT_BUSY_PER_IP);
    int isV6 = peer->ss_family == AF_INET6;
    int total = 0;
    int sameNet = 0;
    int sameSite = 0;
    int freeSlot = -1;
    int i;

    if (maxClients > MAX_CLIENTS_CAP) {
        maxClients = MAX_CLIENTS_CAP;
    }
    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        if (sChildren[i].pid == 0) {
            if (freeSlot < 0) {
                freeSlot = i;
            }
            continue;
        }
        total++;
        sameNet += samePrefix(&sChildren[i].peer, peer, isV6 ? 64 : 32);
        sameSite += isV6 && samePrefix(&sChildren[i].peer, peer, 48);
    }

    if (total >= maxClients) {
        *why = "421 The server is full, try again later.\r\n";
        return -1;
    }
    if (total * 2 >= maxClients && busyPerNet < maxPerNet) {
        maxPerNet = busyPerNet;
    }
    if (sameNet >= maxPerNet || (sameSite > 0 && sameSite >= maxClients / 2)) {
        *why = "421 Too many connections from your network, try again later.\r\n";
        return -1;
    }
    return freeSlot;
}

/**
 * Open the listening socket of one family. Returns -1 with errno set after
 * printing the reason, or silently if this host does not have the family.
 */
static int openListener(int family, unsigned short port) {
    struct sockaddr_storage addr;
    const char *error = "socket() error!!\n";
    int opt = 1;
    int savedErrno;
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
    setAddrPort(&addr, port);
    if (bind(fd, (struct sockaddr *)&addr, addrLen(&addr)) < 0) {
        goto fail;
    }
    // Nonblocking, so a client that is gone before accept() cannot stall the loop.
    error = "listen() error!!\n";
    if (listen(fd, SOMAXCONN) < 0 || setNonblock(fd, 1) < 0) {
        goto fail;
    }
    return fd;

fail:
    savedErrno = errno;
    if (savedErrno != EAFNOSUPPORT && savedErrno != EADDRNOTAVAIL) {
        writeStrFd(STDERR_FILENO, error);
    }
    if (fd >= 0) {
        close(fd);
    }
    errno = savedErrno;
    return -1;
}

/**
 * Listen on IPv4 and IPv6. A host without one of them is served on the other;
 * any other failure, such as a port in use, returns -1.
 */
static int openListeners(unsigned short port) {
    static const int families[] = { AF_INET, AF_INET6 };
    int missing = 0;
    int i;

    for (i = 0; i < 2; i++) {
        sPoll[POLL_LISTEN + i].fd = openListener(families[i], port);
        sPoll[POLL_LISTEN + i].events = POLLIN;
        if (sPoll[POLL_LISTEN + i].fd >= 0) {
            continue;
        }
        if (errno != EAFNOSUPPORT && errno != EADDRNOTAVAIL) {
            return -1;
        }
        missing++;
        logEvent(families[i] == AF_INET ? "IPv4 is not available" : "IPv6 is not available");
    }
    if (missing == 2) {
        writeStrFd(STDERR_FILENO, "neither IPv4 nor IPv6 is available\n");
        return -1;
    }
    return 0;
}

/** Close the listening sockets. */
static void closeListeners(void) {
    int i;

    for (i = POLL_LISTEN; i < POLL_COUNT; i++) {
        if (sPoll[i].fd >= 0) {
            close(sPoll[i].fd);
            sPoll[i].fd = -1;
        }
    }
}

/** In the child: drop what belongs to the parent, serve one client and exit. */
static void runSession(int slot, int connfd, const struct sockaddr_storage *peer,
                       const sigset_t *mask) {
    static const struct rlimit noCore = { 0, 0 };
    char sandbox[PATH_LEN];
    volatile char *p = (volatile char *)sChildren;
    size_t i;

    signal(SIGCHLD, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    sigprocmask(SIG_SETMASK, mask, NULL);
    closeListeners();
    close(sPoll[POLL_WAKE].fd);
    close(sWakeFd);

    // The table names every live sandbox, and the name is the key to its web view.
    // volatile keeps the compiler from dropping a wipe that nothing reads back.
    strcpy(sandbox, sChildren[slot].sandbox);
    for (i = 0; i < sizeof(sChildren); i++) {
        p[i] = 0;
    }
    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        if (i != (size_t)slot) {
            munmap((void *)sKeep[i], 1);
        }
    }

    // A core file would land in the sandbox, with the password in it.
    if (setrlimit(RLIMIT_CORE, &noCore) < 0 || createSandbox(sandbox, sKeep[slot]) < 0 ||
        confineSession() < 0) {
        writeStrFd(connfd, "421 Cannot start a session, try again later.\r\n");
        _exit(1);                    // the parent logs the status
    }
    processClientSession(connfd, peer);
    _exit(0);
}

/** Accept one client and start a process for its session. */
static void acceptClient(int listenfd) {
    struct sockaddr_storage peer = { 0 };
    socklen_t peerLen = sizeof(peer);
    sigset_t all;
    sigset_t prev;
    pid_t pid = -1;
    const char *why;
    int slot;
    int connfd = accept(listenfd, (struct sockaddr *)&peer, &peerLen);

    if (connfd < 0) {
        return;
    }
    setNonblock(connfd, 0);          // BSD and macOS pass on the listener's O_NONBLOCK

    slot = reserveSlot(&peer, &why);
    if (slot < 0) {
        writeStrFd(connfd, why);
        close(connfd);
        return;
    }

    // Settled before fork, so the parent can clean up even if the child dies at once.
    *sKeep[slot] = 0;
    if (newSandboxPath(sChildren[slot].sandbox, sizeof(sChildren[slot].sandbox)) == 0) {
        // A signal sent to the child waits until it has dropped the parent's handlers.
        sigfillset(&all);
        sigprocmask(SIG_BLOCK, &all, &prev);
        pid = forkSession();
        if (pid == 0) {
            runSession(slot, connfd, &peer, &prev);
        }
        sigprocmask(SIG_SETMASK, &prev, NULL);
    }
    if (pid < 0) {
        writeStrFd(connfd, "421 Cannot start a session, try again later.\r\n");
        memset(&sChildren[slot], 0, sizeof(sChildren[slot]));
    } else {
        sChildren[slot].pid = pid;
        sChildren[slot].peer = peer;
    }
    close(connfd);
}

/**
 * Stop the server: end the live sessions and delete every sandbox, since no
 * parent will be left to delete them when their time is up.
 */
static void shutdownServer(void) {
    int i;

    closeListeners();
    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        if (sChildren[i].pid != 0) {
            kill(sChildren[i].pid, SIGKILL);  // sessions have no cleanup of their own
        }
    }
    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        if (sChildren[i].pid != 0) {
            while (waitpid(sChildren[i].pid, NULL, 0) < 0 && errno == EINTR) {
            }
        }
    }
    clearSandboxes();
    logEvent("Server is terminated");
}

/** Accept clients and fork a process for each session. */
int main(int argc, char **argv) {
    char drain[64];
    int i;

    if (argc != 2) {
        writeStrFd(STDERR_FILENO, "Usage: ./srv <port>\n       ./srv hashpw\n");
        return 1;
    }
    if (strcmp(argv[1], "hashpw") == 0) {
        return hashPasswordMain();
    }
    if (checkPasswdFile() < 0) {
        return 1;
    }

    if (initKeep() < 0 || initSignals() < 0) {
        writeStrFd(STDERR_FILENO, "Startup error: cannot set up session tracking\n");
        return 1;
    }

    openLog();
    if (initTls() < 0) {
        return 1;
    }
    if (openListeners((unsigned short)atoi(argv[1])) < 0) {
        closeListeners();
        return 1;
    }
    if (initSandboxes() < 0) {
        writeStrFd(STDERR_FILENO, "MYFTP_SANDBOX error: cannot create it, its path is too long, or it is inside MYFTP_ROOT\n");
        closeListeners();
        return 1;
    }
    if (initConfinement() < 0) {
        closeListeners();
        return 1;
    }
    logEvent("Server is started");

    while (!sStop) {
        // Wake up at least every SWEEP_INTERVAL_MS to delete expired sandboxes.
        sweepSandboxes();
        if (poll(sPoll, POLL_COUNT, SWEEP_INTERVAL_MS) < 0) {
            continue;                // EINTR; the wake pipe is readable now
        }
        while (read(sPoll[POLL_WAKE].fd, drain, sizeof(drain)) > 0) {
        }
        if (sStop) {
            break;
        }
        reapSessions();              // before accepting, so freed slots are available
        reloadTls();                 // and new sessions inherit the latest certificate
        for (i = POLL_LISTEN; i < POLL_COUNT; i++) {
            if (sPoll[i].revents != 0) {
                acceptClient(sPoll[i].fd);
            }
        }
    }

    shutdownServer();
    return 0;
}
