#ifndef MYFTP_IO_H
#define MYFTP_IO_H

#include <stddef.h>

int write_full(int fd, const void *buf, size_t len);

#endif // MYFTP_IO_H
