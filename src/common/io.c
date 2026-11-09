// I/O helpers shared by the server and the client

#include "io.h"

#include <unistd.h>

///////////////////////////////////////////////////////////////////////////////
// writeFull                                                                 //
// ========================================================================= //
// Input: int fd -> socket or file descriptor,                               //
//        const void *buf -> data buffer,                                    //
//        size_t len -> byte count to write                                  //
// Output: int - 0 ok, -1 fail                                               //
// Purpose: Write exactly len bytes to fd                                    //
///////////////////////////////////////////////////////////////////////////////
int writeFull(int fd, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    size_t left = len;

    while (left > 0) {
        ssize_t w = write(fd, p, left);
        if (w <= 0) {
            return -1;
        } // end of if
        p += (size_t)w;
        left -= (size_t)w;
    } // end of while
    return 0;
} // end of writeFull
