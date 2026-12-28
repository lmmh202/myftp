#ifndef MYFTP_TLS_H
#define MYFTP_TLS_H

#include <stddef.h>
#include <sys/types.h>

// TLS with OpenSSL, which only tls.c knows about. Without MYFTP_TLS (make TLS=1)
// tls_built() returns 0 and nothing here can be started. Once a handshake is done,
// give the connection to net_start_tls and use the net.h functions.

struct tls_conn;                     // one connection after its handshake

int tls_built(void);
const char *tls_error(void);
int tls_load_server(const char *cert_file, const char *key_file);
int tls_load_client(const char *ca_file);
struct tls_conn *tls_accept(int fd, int is_data, long long timeout_ms);
struct tls_conn *tls_connect(int fd, const char *host, int is_data, long long timeout_ms);
ssize_t tls_read(struct tls_conn *conn, void *buf, size_t len, int wait);
int tls_write_full(struct tls_conn *conn, const void *buf, size_t len);
int tls_pending(const struct tls_conn *conn);
int tls_shutdown(struct tls_conn *conn);
void tls_conn_free(struct tls_conn *conn);

#endif // MYFTP_TLS_H
