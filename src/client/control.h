#ifndef MYFTP_CONTROL_H
#define MYFTP_CONTROL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <netdb.h>
#include <poll.h>
#include "addr.h"
#include "io.h"
#include "net.h"

#define BUF_SIZE 1024
#define FTP_LINE_CAP 4097            // longest command line the server takes, CRLF and NUL included
#define DATA_BUF_SIZE 65536
#define MAX_TOKENS 64
#define DATA_PORT_MIN 10001
#define DATA_PORT_MAX 60000
#define DATA_PORT_TRIES 200
#define CONNECT_TIMEOUT_MS 5000      // per server address, while there are more to try
#define LAST_CONNECT_TIMEOUT_MS 10000
#define DATA_CONNECT_TIMEOUT_MS 10000 // passive mode: connect to the server
#define ACCEPT_TIMEOUT_MS 10000      // active mode: wait for the server to connect
#define TLS_HANDSHAKE_TIMEOUT_MS 10000
#define UPLOAD_END_TIMEOUT_MS 10000  // TLS: wait for the server to take the end of an upload
#define KEEPALIVE_S 60               // NOOP interval while waiting for input
#define KEEPALIVE_MAX_S (30 * 60)    // stop keeping an unattended session alive
#define UNASKED_REPLY_MS 200         // wait for a reply that has begun to arrive at the prompt

// tokenize_line errors
#define TOKEN_UNCLOSED (-1)
#define TOKEN_TOO_MANY (-2)

// results of the data transfer functions
#define XFER_OK 0
#define XFER_FAILED 1                // failed for good, already reported
#define XFER_NO_DATA 2               // no working data connection, and no data moved
#define XFER_NET 3                   // the data connection broke
#define XFER_LOCAL 4                 // the local file or terminal failed

// what the user chose in the start menu, as typed
#define CHOICE_LOG_IN '1'
#define CHOICE_SIGN_UP '2'
#define CHOICE_DEMO '3'

struct login {
    char choice;
    char *name;                      // both buffers are grown by getline
    size_t name_cap;
    char *pass;
    size_t pass_cap;
};

extern int g_sockfd;
extern char g_transfer_type;
extern int g_passive;
extern char g_last_reply[BUF_SIZE];
extern int g_abandoned_xfer;
extern int g_conn_lost;
extern volatile sig_atomic_t g_sigint;

// main.c
void on_sigint(int signo);
void cleanup_send_quit(void);

// control.c
int read_line(int fd, char *buf, size_t cap);
int read_reply_rest(int fd, char *buf, size_t cap);
int read_reply(int fd, char *buf, size_t cap);
int get_reply_code(const char *line);
void print_reply_line(const char *line);
int read_reply_code(void);
int read_unasked_reply(void);
int format_ftp_line(char *out, size_t cap, const char *verb, const char *arg);
int start_ftp_line(const char *line);
int send_ftp_line(const char *line);
int ftp_login(const char *user, const char *pass);

// accounts.c
int ask_login(struct login *l, int has_demo);
int ftp_register(const char *name, const char *pass);
int show_online(void);

// datachan.c
unsigned short pick_data_port(int listenfd, struct sockaddr_storage *addr);
int listen_data_port(void);
int accept_data_conn(int listenfd, int *code);
int setup_data_passive(void);

// secure.c
int prepare_tls(const char *ca_file);
int secure_control_conn(const char *host);
int secure_data_conn(int fd);

// transfer.c
mode_t get_create_mode(void);
int run_data_receive(int data_connfd, int out_fd, size_t *total_bytes);
int run_data_send(int data_connfd, int in_fd, size_t *total_bytes);
int finish_data_cmd(int status, size_t total_bytes, int is_send);
int run_data_ftp_cmd(const char *ftp_line, int out_fd, int in_fd, const char *save_name, off_t offset);

// commands.c
int handle_ls(int argc, char **argv);
int handle_dir(int argc, char **argv);
int handle_pwd(int argc, char **argv);
int handle_cd(int argc, char **argv);
int handle_multi_arg_cmd(int argc, char **argv, const char *cmd);
int handle_mkdir(int argc, char **argv);
int handle_delete(int argc, char **argv);
int handle_rmdir(int argc, char **argv);
int handle_rename(int argc, char **argv);
int handle_type_cmd(const char *ftp_line, char type_ch);
int handle_bin(int argc, char **argv);
int handle_ascii(int argc, char **argv);
int handle_type(int argc, char **argv);
int handle_passive(int argc, char **argv);
int handle_quit(int argc, char **argv);
int tokenize_line(char *line, char *argv_out[], int maxargv);
int dispatch_user_cmd(int uargc, char **uargv);

// commands_xfer.c
int handle_get(int argc, char **argv);
int handle_put(int argc, char **argv);
int handle_reget(int argc, char **argv);
int handle_reput(int argc, char **argv);

// util.c
void write_error(const char *msg);
void write_errno(const char *msg);
void write_str(const char *msg);
void strip_newline(char *s);
int read_input(char **line, size_t *cap);
int read_password(const char *prompt, char **line, size_t *cap);

#endif // MYFTP_CONTROL_H
