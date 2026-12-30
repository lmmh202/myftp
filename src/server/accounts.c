// self-registered accounts and the list of who is online
//
// Only the parent opens the accounts file. A session asks it over a socket pair
// of its own, so that a session taken over by a client cannot read every hash.

#include "session.h"

#include <limits.h>
#include <strings.h>

#define ATTEMPT_WINDOW_MS (10 * 60 * 1000LL)
#define SIGNUP_WINDOW_MS (24 * 60 * 60 * 1000LL)
#define DEFAULT_ATTEMPTS_PER_IP 20
#define DEFAULT_SIGNUPS_PER_IP 3
#define DEFAULT_MAX_ACCOUNTS 1000
#define SITE_FACTOR 4                // a /48 gets this many times the limit of one /64
#define NETWORKS_MAX 512             // networks remembered for the limits
#define ACCOUNTS_FILE_MAX (16 * 1024 * 1024)
#define REPLY_TIMEOUT_S 5
#define ONLINE_LINE (USER_NAME_LEN + 24) // a name and its login time for the web view
#define WHO_PAGE 16                  // keeps a reply under the 2048 bytes macOS sends at once

enum { OP_LOOKUP, OP_CHECK, OP_REGISTER, OP_ONLINE, OP_WHO };

struct request {
    uint32_t seq;                    // repeated in the reply, to tell a late one apart
    int op;
    int slot;                        // OP_WHO: where to go on
    char name[USER_NAME_LEN];
    struct pw_hash pw;               // OP_REGISTER
};

struct online {
    char name[USER_NAME_LEN];
    long long since;                 // in the parent monotonic_ms() of the login, in a reply the seconds since
};

struct reply {
    uint32_t seq;
    int status;
    int next;                        // OP_WHO: the slot to ask for next, or -1
    int count;
    uint32_t cost;                   // OP_LOOKUP: highest iteration count in the file
    struct pw_hash pw;
    struct online online[WHO_PAGE];
};

// Uses counted from the first one until the window is over.
struct window {
    long long since;
    int count;
};

enum { USE_ATTEMPT, USE_SIGNUP, USE_KINDS };

struct network {
    struct sockaddr_storage peer;    // any address of it; ss_family 0 when unused
    long long last;
    struct window uses[USE_KINDS];
};

static const long long s_spans[USE_KINDS] = { ATTEMPT_WINDOW_MS, SIGNUP_WINDOW_MS };

static const char *s_file;           // NULL when registration is off

// In the parent only; a session wipes them when it starts.
static struct network s_networks[NETWORKS_MAX];
static struct online s_online[MAX_CLIENTS_CAP];
static long long s_login_time[MAX_CLIENTS_CAP]; // time() of the login, for the web view
static char s_looked_up[MAX_CLIENTS_CAP][USER_NAME_LEN]; // the account that the last request asked for

static int s_channel = -1;           // in a session: its end of the socket pair

/** Clear memory that a session must not inherit; volatile keeps the compiler from dropping it. */
void wipe(void *mem, size_t len) {
    volatile char *p = mem;

    while (len-- > 0) {
        *p++ = 0;
    }
}

/** Return whether clients can register. */
int accounts_ready(void) {
    return s_file != NULL;
}

/** Return whether a name may be registered: 3 to 20 of a-z, 0-9, '_' and '-'. */
int valid_account_name(const char *name) {
    size_t len = strlen(name);

    return len >= ACCOUNT_NAME_MIN && len <= ACCOUNT_NAME_MAX &&
           strspn(name, "abcdefghijklmnopqrstuvwxyz0123456789_-") == len;
}

/** Read the whole accounts file; the caller wipes and frees it. Returns NULL on failure. */
static char *load_file(int fd, size_t *len) {
    struct stat st;
    char *text;
    ssize_t n = 0;

    if (fstat(fd, &st) < 0 || st.st_size > ACCOUNTS_FILE_MAX ||
        (text = malloc((size_t)st.st_size + 1)) == NULL) {
        return NULL;
    }
    for (*len = 0; *len < (size_t)st.st_size; *len += (size_t)n) {
        n = pread(fd, text + *len, (size_t)st.st_size - *len, (off_t)*len);
        if (n <= 0) {
            break;
        }
    }
    if (n < 0) {
        wipe(text, *len);
        free(text);
        return NULL;
    }
    text[*len] = '\0';
    return text;
}

/** Return the text of the next line and move *p past it, or NULL at the end. */
static char *next_line(char **p) {
    char *line = *p;
    size_t len = strcspn(line, "\n");

    if (line[0] == '\0') {
        return NULL;
    }
    *p = line + len + (line[len] == '\n');
    line[len] = '\0';
    return line;
}

/**
 * Look for a name in the accounts. Returns 1 with its hash, 0 if it is not
 * there, or -1. Also reports the number of accounts and the highest cost.
 */
static int find_account(int fd, const char *name, struct pw_hash *out, int *count, uint32_t *cost) {
    struct pw_hash pw;
    size_t len;
    char *text = load_file(fd, &len);
    char *p = text;
    char *line;
    int found = 0;

    *count = 0;
    *cost = PW_ITERATIONS;
    if (text == NULL) {
        return -1;
    }
    while ((line = next_line(&p)) != NULL) {
        if (parse_passwd_line(line, &pw) < 0) {
            continue;
        }
        (*count)++;
        if (pw.iterations > *cost) {
            *cost = pw.iterations;
        }
        if (!found && strcmp(line, name) == 0) {
            *out = pw;
            found = 1;
        }
    }
    wipe(&pw, sizeof(pw));
    wipe(text, len);
    free(text);
    return found;
}

/**
 * Check every account at startup, reporting problems by line number only. A
 * last line without a newline that is no account was cut off by a crash while
 * it was written, so it is removed.
 */
static int check_accounts(int fd) {
    struct pw_hash pw;
    size_t len;
    char *text = load_file(fd, &len);
    char *p = text;
    char *line;
    char msg[128];
    int cut;
    int line_no = 0;
    int rc = 0;

    if (text == NULL) {
        write_str_fd(STDERR_FILENO, "MYFTP_ACCOUNTS error: cannot read the file\n");
        return -1;
    }
    cut = len > 0 && text[len - 1] != '\n';
    while ((line = next_line(&p)) != NULL) {
        line_no++;
        if (line[0] == '\0' || (parse_passwd_line(line, &pw) == 0 && valid_account_name(line))) {
            continue;
        }
        if (cut && *p == '\0') {
            log_event("Removing an incomplete last line from the accounts file");
            if (ftruncate(fd, line - text) < 0) {
                rc = -1;
            }
            continue;
        }
        snprintf(msg, sizeof(msg), "MYFTP_ACCOUNTS error: line %d is not a valid name:hash entry\n", line_no);
        write_str_fd(STDERR_FILENO, msg);
        rc = -1;
    }
    wipe(&pw, sizeof(pw));
    wipe(text, len);
    free(text);
    return rc;
}

/** Return whether a file lies inside a directory. */
static int is_inside(const char *file, const char *dir) {
    char real_file[PATH_MAX];
    char real_dir[PATH_MAX];
    size_t len;

    if (realpath(file, real_file) == NULL || realpath(dir, real_dir) == NULL) {
        return 0;
    }
    len = strlen(real_dir);
    return strncmp(real_file, real_dir, len) == 0 && (real_file[len] == '/' || len == 1);
}

/**
 * At server start, after init_tls: read MYFTP_ACCOUNTS and check or create the
 * file. Returns -1 after printing the reason if the server must not start.
 */
int init_accounts(void) {
    const char *file = getenv("MYFTP_ACCOUNTS");
    const char *root = getenv("MYFTP_ROOT");
    int fd;
    int rc;

    if (file == NULL || file[0] == '\0') {
        return 0;
    }
    if (!tls_ready()) {
        write_str_fd(STDERR_FILENO, "MYFTP_ACCOUNTS error: it needs MYFTP_TLS_CERT and MYFTP_TLS_KEY, "
                     "or passwords would be sent in clear\n");
        return -1;
    }
    fd = open(file, O_RDWR | O_CREAT | O_APPEND, 0600);
    if (fd < 0) {
        write_str_fd(STDERR_FILENO, "MYFTP_ACCOUNTS error: cannot open or create the file\n");
        return -1;
    }
    if (is_inside(file, root != NULL ? root : ".")) {
        write_str_fd(STDERR_FILENO, "MYFTP_ACCOUNTS error: the file is inside the directory that clients see\n");
        close(fd);
        return -1;
    }
    rc = check_accounts(fd);
    close(fd);                       // sessions would inherit it
    if (rc == 0) {
        s_file = file;
        log_event("Clients can register accounts");
    }
    return rc;
}

/** Return how often a network used something in the current window. */
static int recent_uses(const struct network *net, int kind) {
    const struct window *w = &net->uses[kind];

    return w->count > 0 && monotonic_ms() - w->since < s_spans[kind] ? w->count : 0;
}

/**
 * Return whether the network of a client has reached a limit. As for the
 * connection limits, that is an IPv4 address or an IPv6 /64, and the /64s of
 * one /48 share SITE_FACTOR times the limit.
 */
static int over_limit(const struct sockaddr_storage *peer, int kind, int limit) {
    int is_v6 = peer->ss_family == AF_INET6;
    int same_net = 0;
    int same_site = 0;
    int i;

    for (i = 0; i < NETWORKS_MAX; i++) {
        if (s_networks[i].peer.ss_family != peer->ss_family) {
            continue;
        }
        if (same_prefix(&s_networks[i].peer, peer, is_v6 ? 64 : 32)) {
            same_net += recent_uses(&s_networks[i], kind);
        }
        if (is_v6 && same_prefix(&s_networks[i].peer, peer, 48)) {
            same_site += recent_uses(&s_networks[i], kind);
        }
    }
    return same_net >= limit || same_site / SITE_FACTOR >= limit;
}

/** Count one use, or take one back with -1. A full table forgets the network seen longest ago. */
static void count_use(const struct sockaddr_storage *peer, int kind, int change) {
    struct network *net = &s_networks[0];
    struct window *w;
    int i;

    for (i = 0; i < NETWORKS_MAX; i++) {
        if (s_networks[i].peer.ss_family == peer->ss_family &&
            same_prefix(&s_networks[i].peer, peer, peer->ss_family == AF_INET6 ? 64 : 32)) {
            net = &s_networks[i];
            break;
        }
        if (s_networks[i].last < net->last) {
            net = &s_networks[i];
        }
    }
    if (i == NETWORKS_MAX) {
        memset(net, 0, sizeof(*net));
        net->peer = *peer;
    }
    net->last = monotonic_ms();
    w = &net->uses[kind];
    if (recent_uses(net, kind) == 0) {
        w->since = net->last;
        w->count = 0;
    }
    if (w->count + change >= 0) {
        w->count += change;
    }
}

/** Append an account. The line is written at once, and taken back if that fails halfway. */
static int append_account(int fd, const char *name, const struct pw_hash *pw) {
    char field[PW_FIELD_LEN];
    char line[ACCOUNT_NAME_MAX + PW_FIELD_LEN + 32];
    char date[16];
    char last = '\n';
    time_t now = time(NULL);
    struct stat st;
    int len;
    int rc = 0;

    if (fstat(fd, &st) < 0 || (st.st_size > 0 && pread(fd, &last, 1, st.st_size - 1) != 1)) {
        return -1;
    }
    strftime(date, sizeof(date), "%Y-%m-%d", gmtime(&now));
    format_pw_hash(pw, field, sizeof(field));
    // An editor may have left the last line without a newline.
    len = snprintf(line, sizeof(line), "%s%s:%s:%s\n", last == '\n' ? "" : "\n", name, field, date);
    if (write(fd, line, (size_t)len) != len || fsync(fd) < 0) {
        rc = -1;
        if (ftruncate(fd, st.st_size) < 0) {
            log_event("Cannot remove an incomplete line from the accounts file");
        }
    }
    wipe(field, sizeof(field));
    wipe(line, sizeof(line));
    return rc;
}

/** Look up, check or register a name for a session, within the limits of its network. */
static int use_accounts(const struct request *req, const struct sockaddr_storage *peer, struct reply *out) {
    struct pw_hash pw = { 0 };
    int count;
    int found;
    int fd;
    int status = ACCOUNT_FAILED;

    if (over_limit(peer, USE_ATTEMPT, env_positive("MYFTP_ATTEMPTS_PER_IP", DEFAULT_ATTEMPTS_PER_IP)) ||
        (req->op != OP_LOOKUP &&
         over_limit(peer, USE_SIGNUP, env_positive("MYFTP_SIGNUPS_PER_IP", DEFAULT_SIGNUPS_PER_IP)))) {
        return ACCOUNT_LIMITED;
    }
    count_use(peer, USE_ATTEMPT, 1);
    if (!valid_account_name(req->name)) {
        return ACCOUNT_UNKNOWN;
    }
    if ((fd = open(s_file, O_RDWR | O_CREAT | O_APPEND, 0600)) < 0) {
        return ACCOUNT_FAILED;
    }
    found = find_account(fd, req->name, &pw, &count, &out->cost);
    if (req->op == OP_LOOKUP) {
        status = found == 1 ? ACCOUNT_OK : found == 0 ? ACCOUNT_UNKNOWN : ACCOUNT_FAILED;
        out->pw = pw;
    } else if (found == 1 || in_passwd(req->name)) {
        status = ACCOUNT_TAKEN;
    } else if (found == 0 && count >= env_positive("MYFTP_MAX_ACCOUNTS", DEFAULT_MAX_ACCOUNTS)) {
        status = ACCOUNT_FULL;
    } else if (found == 0 && req->op == OP_CHECK) {
        status = ACCOUNT_OK;
    } else if (found == 0 && req->pw.iterations == PW_ITERATIONS && append_account(fd, req->name, &req->pw) == 0) {
        status = ACCOUNT_OK;
        count_use(peer, USE_SIGNUP, 1);
        count_use(peer, USE_ATTEMPT, -2); // this request and its OP_CHECK
    }
    wipe(&pw, sizeof(pw));
    close(fd);
    return status;
}

/** Fill a reply with the next sessions that are logged in. */
static void list_online(int slot, struct reply *out) {
    long long now = monotonic_ms();

    out->next = -1;
    for (slot = slot < 0 ? 0 : slot; slot < MAX_CLIENTS_CAP; slot++) {
        if (s_online[slot].name[0] == '\0') {
            continue;
        }
        if (out->count == WHO_PAGE) {
            out->next = slot;
            return;
        }
        out->online[out->count] = s_online[slot];
        out->online[out->count].since = (now - s_online[slot].since) / 1000;
        out->count++;
    }
}

/** Write "<login time> <name>" for a session. The name has no line break: mask_control has seen it. */
static int format_online(int slot, char *out, size_t cap) {
    return snprintf(out, cap, "%lld %s\n", s_login_time[slot], s_online[slot].name);
}

/** In the parent: tell the web view who is logged in, one line per session. */
void publish_online(void) {
    char text[MAX_CLIENTS_CAP * ONLINE_LINE] = "";
    size_t len = 0;
    int i;

    if (!accounts_ready()) {
        return;
    }
    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        if (s_online[i].name[0] != '\0') {
            len += (size_t)format_online(i, text + len, sizeof(text) - len);
        }
    }
    share_online(text);
    wipe(text, len);                 // sessions inherit the stack
}

/** In the parent: note that a session has logged in. */
static void add_online(int slot, const char *name, const char *sandbox) {
    char line[ONLINE_LINE];

    snprintf(s_online[slot].name, sizeof(s_online[slot].name), "%s", name);
    mask_control(s_online[slot].name);
    s_online[slot].since = monotonic_ms();
    s_login_time[slot] = (long long)time(NULL);
    format_online(slot, line, sizeof(line));
    share_user(sandbox, line);
    publish_online();
}

/**
 * In the parent: answer one request of a session, which is not trusted.
 * Returns -1 once the session has closed its end.
 */
int answer_session(int slot, int fd, const struct sockaddr_storage *peer, const char *sandbox) {
    struct request req;
    struct reply out;
    ssize_t n = recv(fd, &req, sizeof(req), 0);
    int same_name;

    if (n < 0) {
        return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? 0 : -1;
    }
    if (n != (ssize_t)sizeof(req)) {
        return -1;
    }
    memset(&out, 0, sizeof(out));    // padding must not carry the parent's memory either
    out.seq = req.seq;
    req.name[sizeof(req.name) - 1] = '\0';
    // Only a login to the account just looked up takes the attempt back: after a wrong
    // password for one account, a login to another must not.
    same_name = req.name[0] != '\0' && strcmp(s_looked_up[slot], req.name) == 0;
    s_looked_up[slot][0] = '\0';
    if (req.op == OP_WHO) {
        list_online(req.slot, &out);
    } else if (req.op != OP_ONLINE) {
        out.status = use_accounts(&req, peer, &out);
        if (req.op == OP_LOOKUP && out.status == ACCOUNT_OK) {
            memcpy(s_looked_up[slot], req.name, sizeof(req.name));
        }
    } else if (s_online[slot].name[0] == '\0' && req.name[0] != '\0') {
        add_online(slot, req.name, sandbox);
        if (same_name) {
            count_use(peer, USE_ATTEMPT, -1); // only failed logins count
        }
    }
    if (send(fd, &out, sizeof(out), 0) < 0) {
        n = -1;
    }
    wipe(&req, sizeof(req));
    wipe(&out, sizeof(out));
    return n < 0 ? -1 : 0;
}

/** In the parent: forget a session that has ended. */
void forget_online(int slot) {
    int was_online = s_online[slot].name[0] != '\0';

    memset(&s_online[slot], 0, sizeof(s_online[slot]));
    s_looked_up[slot][0] = '\0';
    if (was_online) {
        publish_online();
    }
}

/** In a session: keep its end of the socket pair and drop what the parent knows about others. */
void enter_channel(int fd) {
    struct timeval tv = { .tv_sec = REPLY_TIMEOUT_S };

    wipe(s_networks, sizeof(s_networks));
    wipe(s_online, sizeof(s_online));
    wipe(s_login_time, sizeof(s_login_time));
    wipe(s_looked_up, sizeof(s_looked_up));
    s_channel = fd;
    if (fd >= 0) {
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
}

/** In a session: send a request to the parent and wait for its reply. */
static int ask_parent(struct request *req, struct reply *out) {
    static uint32_t seq;

    req->seq = ++seq;
    if (s_channel < 0 || send(s_channel, req, sizeof(*req), 0) != (ssize_t)sizeof(*req)) {
        return -1;
    }
    do {
        if (recv(s_channel, out, sizeof(*out), 0) != (ssize_t)sizeof(*out)) {
            return -1;
        }
    } while (out->seq != req->seq);  // the answer to a request that timed out
    return 0;
}

/** In a session: get the hash of an account and the cost to spend on any name. */
int look_up_account(const char *name, struct pw_hash *pw, uint32_t *cost) {
    struct request req = { .op = OP_LOOKUP };
    struct reply out;

    snprintf(req.name, sizeof(req.name), "%s", name);
    if (ask_parent(&req, &out) < 0) {
        return ACCOUNT_FAILED;
    }
    *pw = out.pw;
    *cost = out.cost;
    return out.status;
}

/** In a session: register an account. The hash is made only if the name can still be had. */
int register_account(const char *name, const char *password) {
    struct request req = { .op = OP_CHECK };
    struct reply out;

    snprintf(req.name, sizeof(req.name), "%s", name);
    if (ask_parent(&req, &out) < 0) {
        return ACCOUNT_FAILED;
    }
    if (out.status != ACCOUNT_OK) {
        return out.status;
    }
    req.op = OP_REGISTER;
    if (make_pw_hash(password, &req.pw) < 0 || ask_parent(&req, &out) < 0) {
        return ACCOUNT_FAILED;
    }
    return out.status;
}

/** In a session: tell the parent who has logged in. */
void report_online(const char *name) {
    struct request req = { .op = OP_ONLINE };
    struct reply out;

    if (accounts_ready()) {
        snprintf(req.name, sizeof(req.name), "%s", name);
        if (ask_parent(&req, &out) < 0) {
            log_client(name, "is missing from the list of who is online");
        }
    }
}

/** Order sessions by login, the latest first. */
static int cmp_since(const void *a, const void *b) {
    long long x = ((const struct online *)a)->since;
    long long y = ((const struct online *)b)->since;

    return (x > y) - (x < y);
}

/** SITE WHO: one line per logged-in session, with its name and the seconds since its login. */
static int exec_who(int connfd) {
    static struct online online[MAX_CLIENTS_CAP];
    char line[USER_NAME_LEN + 64];
    struct request req = { .op = OP_WHO };
    struct reply out;
    int count = 0;
    int i;

    do {
        if (ask_parent(&req, &out) < 0) {
            return send_reply(connfd, 450, "Cannot tell who is online, try again later.");
        }
        for (i = 0; i < out.count && count < MAX_CLIENTS_CAP; i++) {
            online[count++] = out.online[i];
        }
        req.slot = out.next;
    } while (out.next >= 0);
    qsort(online, (size_t)count, sizeof(online[0]), cmp_since);

    snprintf(line, sizeof(line), "200-%d online\r\n", count);
    if (net_write_full(connfd, line, strlen(line)) < 0) {
        return -1;
    }
    for (i = 0; i < count; i++) {
        snprintf(line, sizeof(line), " %s %lld\r\n", online[i].name, online[i].since);
        if (net_write_full(connfd, line, strlen(line)) < 0) {
            return -1;
        }
    }
    return send_reply(connfd, 200, "End.");
}

/** Return the password of a SITE REGISTER argument, "" if it is missing, or NULL for another command. */
const char *register_password(const char *arg) {
    size_t len = strlen("REGISTER");

    if (arg == NULL || strncasecmp(arg, "REGISTER", len) != 0 || (arg[len] != ' ' && arg[len] != '\0')) {
        return NULL;
    }
    return arg[len] == ' ' ? arg + len + 1 : arg + len;
}

/** SITE after login. */
int exec_site(int connfd, char *arg) {
    if (accounts_ready() && register_password(arg) != NULL) {
        return send_reply(connfd, 503, "Already logged in.");
    }
    arg = trim_arg(arg);
    if (accounts_ready() && arg != NULL && strcasecmp(arg, "WHO") == 0) {
        return exec_who(connfd);
    }
    return send_reply(connfd, 502, "Command not implemented.");
}
