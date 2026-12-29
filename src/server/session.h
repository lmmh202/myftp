#ifndef MYFTP_SESSION_H
#define MYFTP_SESSION_H

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <errno.h>
#include <pwd.h>
#include <grp.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <signal.h>
#include <sys/wait.h>
#include <poll.h>
#include <sys/time.h>
#include "addr.h"
#include "io.h"
#include "net.h"
#include "sha256.h"
#include "tls.h"

#define BUF_SIZE 4096
#define LIST_SORT_MAX 16384          // names held in memory and sorted at once
#define LIST_OUT_SIZE 16384
#define LIST_LINE_SIZE (BUF_SIZE + 1024) // longest name argument plus the other fields
#define LIST_RECENT_S 15778476       // six months; older entries list the year
#define PATH_LEN 512
#define MAX_CMD_LINE 4096            // longest accepted command line, with CRLF
#define MAX_REPLY_TEXT 900           // clients read reply lines into small buffers
#define USER_NAME_LEN 64
#define LOG_NAME "logfile"
#define PASV_ACCEPT_TIMEOUT_MS 10000
#define PORT_CONNECT_TIMEOUT_MS 10000
#define TLS_HANDSHAKE_TIMEOUT_MS 10000
#define PATH_FOLLOW 0
#define PATH_ENTRY 1
#define SANDBOX_DEFAULT_QUOTA (10 * 1024 * 1024)
#define SANDBOX_MAX_ENTRIES 100
#define SANDBOX_TOKEN_BYTES 16
#define SANDBOX_DEFAULT_GRACE_S 600
#define SANDBOX_DEFAULT_MAX_ENDED 20
#define SWEEP_INTERVAL_MS 30000
#define STORE_QUOTA (-2)
#define DEFAULT_MAX_CLIENTS 20
#define DEFAULT_MAX_PER_IP 6
#define DEFAULT_BUSY_PER_IP 3
#define MAX_CLIENTS_CAP 256
#define DEFAULT_IDLE_TIMEOUT_S 300
#define DEFAULT_LOGIN_TIMEOUT_S 60
#define DEFAULT_DATA_TIMEOUT_S 60
#define AUTH_FAIL_DELAY_S 1
#define AUTH_MAX_FAILS 3
#define PW_SALT_LEN 16
#define PW_ITERATIONS 600000
#define PW_MAX_ITERATIONS 5000000
#define PW_MAX_LEN 1024
#define PW_FIELD_LEN 160             // room for a formatted hash
#define ACCOUNT_NAME_MIN 3
#define ACCOUNT_NAME_MAX 20
#define ACCOUNT_PW_MIN 8

// State of the one client session handled by this forked process.
struct session {
    int connfd;                      // client control socket; -1 if none
    int data_connfd;                 // active data socket after PORT
    int pasv_listenfd;               // passive listener awaiting the client
    int epsv_only;                   // 1 after EPSV ALL (RFC 2428)
    off_t rest_offset;               // pending REST offset for next transfer
    char transfer_type;              // 'I' binary, 'A' ascii
    int pbsz_done;                   // 1 after PBSZ, which PROT needs first
    int data_tls;                    // 1 after PROT P: data connections use TLS
    size_t unread_bytes;             // received after the command line being run
    int logged_in;
    long long login_deadline;        // monotonic_ms() at which a login is too late
    int auth_fail_count;
    char client_user[USER_NAME_LEN];
    struct sockaddr_storage peer;    // client address of the control connection
    char client_ip[INET6_ADDRSTRLEN + 2]; // its text for the log only, IPv6 in brackets
    unsigned short client_port;      // client TCP port for logging
    time_t session_start;            // session start time for LOG_OUT duration
    char rnfr_buf[PATH_LEN];         // path saved between RNFR and RNTO
    int waiting_rnto;                // 1 if RNFR received, RNTO expected next
    char root[PATH_LEN];             // resolved root the client cannot leave; "" for "/"
    int root_fd;                     // descriptor of root; valid after login
    char sandbox[PATH_LEN];          // this session's sandbox directory; "" if none
};

extern struct session g_session;

// Password hash field of a passwd entry.
struct pw_hash {
    uint32_t iterations;
    unsigned char salt[PW_SALT_LEN];
    unsigned char hash[SHA256_LEN];
};

// What the parent answers to a session that asks for an account.
enum {
    ACCOUNT_OK,
    ACCOUNT_UNKNOWN,                 // no such account, or a name that cannot be one
    ACCOUNT_TAKEN,
    ACCOUNT_LIMITED,                 // too many attempts or registrations from this network
    ACCOUNT_FULL,
    ACCOUNT_FAILED,
};

// main.c
int env_positive(const char *name, int def);

// confine.c
int init_confinement(void);
pid_t fork_session(void);
int confine_session(void);

// session.c
long long login_time_left(void);
void split_cmd(char *line, char **cmd, char **arg);
char *trim_arg(char *arg);
int dispatch_ftp_cmd(int connfd, char *cmd, char *arg);
void process_client_session(int connfd, const struct sockaddr_storage *peer);

// accounts.c
int accounts_ready(void);
int valid_account_name(const char *name);
int init_accounts(void);
void wipe(void *mem, size_t len);
int answer_session(int slot, int fd, const struct sockaddr_storage *peer, const char *sandbox);
void publish_online(void);
void forget_online(int slot);
void enter_channel(int fd);
int look_up_account(const char *name, struct pw_hash *pw, uint32_t *cost);
int register_account(const char *name, const char *password);
void report_online(const char *name);
const char *register_password(const char *arg);
int exec_site(int connfd, char *arg);

// auth.c
int ip_octet_match(const char *pattern_oct, const char *client_oct);
int ip_pattern_match(const char *pattern, const char *client_ip);
int check_client_access(const struct sockaddr_storage *client);
int parse_passwd_line(char *line, struct pw_hash *pw);
int check_passwd_file(void);
int in_passwd(const char *user);
int user_match(const char *user, const char *passwd);
int read_motd_welcome(char *out, size_t out_sz);
int handle_auth_cmd(int connfd, char *cmd, char *arg1);

// secure.c
int init_tls(void);
void reload_tls(void);
int tls_ready(void);
int tls_missing(int connfd);
int data_tls_missing(void);
int exec_auth(int connfd, const char *arg);
int exec_pbsz(int connfd, const char *arg);
int exec_prot(int connfd, const char *arg);
int secure_data_conn(void);

// pwhash.c
int random_bytes(unsigned char *out, size_t len);
void to_hex(const unsigned char *raw, size_t len, char *out);
int parse_pw_hash(const char *field, struct pw_hash *out);
int make_pw_hash(const char *password, struct pw_hash *out);
void format_pw_hash(const struct pw_hash *pw, char *out, size_t out_sz);
int pw_hash_match(const struct pw_hash *pw, uint32_t cost, const char *password);
int hash_password_main(void);

// reply.c
void write_str_fd(int fd, const char *s);
int send_reply(int connfd, int code, const char *msg);
int send_reply_logged(int connfd, int code, const char *msg, size_t xfer_bytes);
void int_to_str(long long val, char *buf);
int send_550_not_found(int connfd, const char *arg);
int send_550_no_such_path(int connfd, const char *arg);

// log.c
void open_log(void);
void log_event(const char *comment);
void log_client(const char *user, const char *comment);
void log_session_out(void);
void log_cmd_line(const char *cmd, const char *arg);
void mask_control(char *s);

// datachan.c
void close_data_conn(void);
int finish_data_conn(void);
int data_channel_ready(void);
int attach_data_conn(void);
void set_data_timeout(int fd);
int exec_pasv(int connfd, int extended, const char *arg);
char *convert_str_to_addr(char *str, unsigned int *port);
int exec_port(int connfd, int extended, const char *arg);

// transfer.c
int exec_rest(int connfd, const char *arg);
int exec_retr(int connfd, char *file_name);
int exec_stor(int connfd, char *file_name, int append);

// listing.c
int cmp_str(const void *a, const void *b);
void get_perm_str(const struct stat *st, char *perm_buf);
void fill_owner_group_names(const struct stat *st, char *user_buf, size_t user_buf_sz, char *grp_buf, size_t grp_buf_sz);
void format_long_list_line(const struct stat *st, const char *name, char *buf, size_t buf_sz);
int exec_dir_list_xfer(int connfd, char *arg, int is_list);

// fsops.c
int exec_pwd(int connfd);
int exec_cwd(int connfd, char *path);
int exec_cdup(int connfd);
int exec_mkd(int connfd, char *dir_name);
int exec_dele(int connfd, char *file_name);
int exec_rmd(int connfd, char *dir_name);
int exec_rnfr(int connfd, char *name);
int exec_rnto(int connfd, char *new_name);

// path.c
int init_session_root(void);
int virtual_cwd(char *out, size_t out_sz);
int resolve_path(const char *arg, int mode, char *out, size_t out_sz);
int open_parent(const char *path, const char **name);
int open_resolved(const char *path, int flags, mode_t mode);
int open_dir_resolved(const char *path);
int stat_resolved(const char *path, struct stat *st);
int stat_entry(int dir_fd, const char *dir_path, const char *name, struct stat *st);
int chdir_resolved(const char *path);
int mkdir_resolved(const char *path, mode_t mode);
int unlink_resolved(const char *path, int flags);
int rename_resolved(const char *from, const char *to);

// sandbox.c
int init_sandboxes(void);
int clear_sandboxes(void);
int new_sandbox_path(char *out, size_t out_sz);
int create_sandbox(const char *path, volatile char *keep);
int enter_sandbox(void);
void end_sandbox(const char *path, int keep);
void share_online(const char *text);
void share_user(const char *sandbox, const char *line);
void sweep_sandboxes(void);
off_t sandbox_bytes_left(int *entries);
int sandbox_can_create(void);
const char *sandbox_token(void);

// meta.c
int exec_size(int connfd, const char *name);
int exec_mdtm(int connfd, const char *name);
int exec_feat(int connfd);
int exec_type(int connfd, char *type_arg);

#endif // MYFTP_SESSION_H
