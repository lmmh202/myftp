#ifndef MYFTP_ADDR_H
#define MYFTP_ADDR_H

#include <netinet/in.h>
#include <stddef.h>
#include <sys/socket.h>

// Every address is a sockaddr_storage holding an AF_INET or AF_INET6 address.

socklen_t addr_len(const struct sockaddr_storage *a);
unsigned short addr_port(const struct sockaddr_storage *a);
void set_addr_port(struct sockaddr_storage *a, unsigned short port);
int same_prefix(const struct sockaddr_storage *a, const struct sockaddr_storage *b, unsigned int bits);
int same_host(const struct sockaddr_storage *a, const struct sockaddr_storage *b);
int parse_addr(const char *text, struct sockaddr_storage *out);
void addr_to_str(const struct sockaddr_storage *a, char *out, size_t out_sz);
int connect_addr(const struct sockaddr_storage *to, const struct sockaddr_storage *from, int timeout_ms);

#endif // MYFTP_ADDR_H
