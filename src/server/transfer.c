// RETR, STOR, APPE and REST

#include "session.h"

/** REST <offset>: remember where the next RETR/STOR starts (binary only). */
int exec_rest(int connfd, const char *arg) {
    char msg[BUF_SIZE];
    char *end;
    long long offset;

    if (g_session.transfer_type != 'I') {
        return send_reply(connfd, 504, "REST requires binary mode.");
    }
    errno = 0;
    offset = (arg != NULL && arg[0] >= '0' && arg[0] <= '9') ? strtoll(arg, &end, 10) : -1;
    if (offset < 0 || errno != 0 || *end != '\0') {
        return send_reply(connfd, 501, "Invalid restart offset.");
    }

    g_session.rest_offset = (off_t)offset;
    snprintf(msg, sizeof(msg), "Restarting at %lld. Send RETR or STOR.", offset);
    return send_reply(connfd, 350, msg);
}

// ASCII bytes not sent yet: one write per byte would also mean one TLS record per byte.
static struct {
    unsigned char buf[BUF_SIZE];
    size_t len;
} s_ascii;

/** Send the collected ASCII bytes. */
static int ascii_flush(int datafd) {
    size_t len = s_ascii.len;

    s_ascii.len = 0;
    return len == 0 ? 0 : net_write_full(datafd, s_ascii.buf, len);
}

/** Collect one byte for the data connection and count it. */
static int xfer_write_byte(int datafd, unsigned char b, size_t *total) {
    if (s_ascii.len == sizeof(s_ascii.buf) && ascii_flush(datafd) < 0) {
        return -1;
    }
    s_ascii.buf[s_ascii.len++] = b;
    (*total)++;
    return 0;
}

/**
 * Write upload bytes, never past the sandbox quota. left is the number of
 * bytes still allowed, or -1 for no limit. Returns 0, -1 or STORE_QUOTA.
 */
static int store_write(int fd, const void *buf, size_t len, size_t *total, off_t *left) {
    if (*left >= 0) {
        if ((off_t)len > *left) {
            return STORE_QUOTA;
        }
        *left -= (off_t)len;
    }
    if (write_full(fd, buf, len) < 0) {
        return -1;
    }
    *total += len;
    return 0;
}

/** Send a file over the data channel, converting line endings in ASCII mode. */
int exec_retr(int connfd, char *file_name) {
    int fd;
    char msg[BUF_SIZE];
    char read_buf[BUF_SIZE];
    ssize_t n;
    size_t total;
    unsigned char prev_cr;
    int i;
    struct stat st;
    char real[PATH_LEN];

    if (file_name == NULL || strlen(file_name) == 0) {
        return send_550_not_found(connfd, "");
    }

    if (!data_channel_ready()) {
        return send_reply(connfd, 425, "Use PORT or PASV first.");
    }

    fd = -1;
    if (resolve_path(file_name, PATH_FOLLOW, real, sizeof(real)) == 0) {
        fd = open_resolved(real, O_RDONLY, 0);
    }
    if (fd < 0) {
        return send_550_not_found(connfd, file_name);
    }

    if (fstat(fd, &st) < 0) {
        close(fd);
        return send_550_not_found(connfd, file_name);
    }
    if (g_session.rest_offset > st.st_size) {
        close(fd);
        return send_reply(connfd, 550, "Restart offset is beyond end of file.");
    }
    lseek(fd, g_session.rest_offset, SEEK_SET);

    if (g_session.transfer_type == 'A') {
        snprintf(msg, sizeof(msg),
                 "Opening ascii mode data connection for %s.", file_name);
    } else {
        snprintf(msg, sizeof(msg),
                 "Opening binary mode data connection for %s.", file_name);
    }

    if (send_reply(connfd, 150, msg) < 0) {
        close(fd);
        return -1;
    }

    if (attach_data_conn() < 0) {
        close(fd);
        return send_reply(connfd, 425, "Cannot open data connection.");
    }

    total = 0;
    prev_cr = 0;
    s_ascii.len = 0;

    while ((n = read(fd, read_buf, sizeof(read_buf))) > 0) {
        if (g_session.transfer_type == 'I') {
            if (net_write_full(g_session.data_connfd, read_buf, (size_t)n) < 0) {
                close(fd);
                close_data_conn();
                return send_reply(connfd, 550, "Failed transmission.");
            }
            total += (size_t)n;
        } else {
            for (i = 0; i < n; i++) {
                unsigned char c = (unsigned char)read_buf[i];

                // A bare LF becomes CRLF; every CR is sent as it is.
                if ((c == '\n' && !prev_cr &&
                     xfer_write_byte(g_session.data_connfd, '\r', &total) < 0) ||
                    xfer_write_byte(g_session.data_connfd, c, &total) < 0) {
                    close(fd);
                    close_data_conn();
                    return send_reply(connfd, 550, "Failed transmission.");
                }
                prev_cr = c == '\r';
            }
        }
    }

    if (n < 0) {                     // the file could not be read to its end
        close(fd);
        close_data_conn();
        return send_reply(connfd, 550, "Failed transmission.");
    }

    close(fd);
    if (ascii_flush(g_session.data_connfd) < 0) {
        close_data_conn();
        return send_reply(connfd, 550, "Failed transmission.");
    }
    if (finish_data_conn() < 0) {
        return send_reply(connfd, 550, "Failed transmission.");
    }

    return send_reply_logged(connfd, 226, "Complete transmission.", total);
}

/** Store or append a file received over the data channel. */
int exec_stor(int connfd, char *file_name, int append) {
    int fd;
    char msg[BUF_SIZE];
    char read_buf[BUF_SIZE];
    ssize_t n;
    size_t total;
    mode_t fmode;
    int i;
    int pending_cr;
    int rc;
    int entries;
    off_t left;
    struct stat st;
    char real[PATH_LEN];

    if (file_name == NULL || strlen(file_name) == 0) {
        return send_550_not_found(connfd, "");
    }

    if (!data_channel_ready()) {
        return send_reply(connfd, 425, "Use PORT or PASV first.");
    }

    if (g_session.transfer_type == 'A') {
        fmode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    } else {
        fmode = S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IROTH;
    }

    fd = -1;
    if (resolve_path(file_name, PATH_ENTRY, real, sizeof(real)) == 0) {
        if (stat_resolved(real, &st) < 0 && !sandbox_can_create()) {
            return send_reply(connfd, 552, "Exceeded storage allocation.");
        }
        fd = open_resolved(real, O_RDWR | O_CREAT, fmode);
    }
    if (fd < 0) {
        return send_550_not_found(connfd, file_name);
    }

    if (fstat(fd, &st) < 0) {
        close(fd);
        return send_550_not_found(connfd, file_name);
    }
    if (append) {
        lseek(fd, 0, SEEK_END);
    } else if (g_session.rest_offset > st.st_size) {
        close(fd);
        return send_reply(connfd, 550, "Restart offset is beyond end of file.");
    } else {
        // Drop the old content, or the stale bytes after the restart marker.
        if (ftruncate(fd, g_session.rest_offset) < 0) {
            close(fd);
            return send_reply(connfd, 550, "Failed transmission.");
        }
        lseek(fd, g_session.rest_offset, SEEK_SET);
    }

    if (g_session.transfer_type == 'A') {
        snprintf(msg, sizeof(msg),
                 "Opening ascii mode data connection for %s.", file_name);
    } else {
        snprintf(msg, sizeof(msg),
                 "Opening binary mode data connection for %s.", file_name);
    }

    if (send_reply(connfd, 150, msg) < 0) {
        close(fd);
        return -1;
    }

    if (attach_data_conn() < 0) {
        close(fd);
        return send_reply(connfd, 425, "Cannot open data connection.");
    }

    // Measured after truncation, so the bytes kept in the target already count.
    left = sandbox_bytes_left(&entries);

    total = 0;
    pending_cr = 0;
    rc = 0;

    while (rc == 0 && (n = net_read(g_session.data_connfd, read_buf, sizeof(read_buf))) > 0) {
        if (g_session.transfer_type == 'I') {
            rc = store_write(fd, read_buf, (size_t)n, &total, &left);
            continue;
        }
        // ASCII: CRLF becomes LF; any other CR is kept.
        for (i = 0; rc == 0 && i < n; i++) {
            unsigned char c = (unsigned char)read_buf[i];

            if (pending_cr) {
                pending_cr = 0;
                if (c == '\n') {
                    rc = store_write(fd, "\n", 1, &total, &left);
                    continue;
                }
                rc = store_write(fd, "\r", 1, &total, &left);
            }
            if (rc == 0) {
                if (c == '\r') {
                    pending_cr = 1;
                } else {
                    rc = store_write(fd, &c, 1, &total, &left);
                }
            }
        }
    }
    if (rc == 0 && n < 0) {
        rc = -1;                     // the data connection failed or stalled
    }
    if (rc == 0 && g_session.transfer_type == 'A' && pending_cr) {
        rc = store_write(fd, "\r", 1, &total, &left);
    }
    close(fd);

    if (rc == STORE_QUOTA) {
        // Drain the rest so the client finishes sending and reads the reply.
        while ((n = net_read(g_session.data_connfd, read_buf, sizeof(read_buf))) > 0) {
        }
    }
    // Everything the client sent has arrived, so answer its end of the stream even if the
    // file was refused, or it would see a TLS error instead of the reply. Whether that
    // answer gets through no longer matters for an upload.
    if (n == 0) {
        finish_data_conn();
    } else {
        close_data_conn();
    }

    if (rc == STORE_QUOTA) {
        return send_reply(connfd, 552, "Exceeded storage allocation.");
    }
    if (rc < 0) {
        return send_reply(connfd, 550, "Failed transmission.");
    }

    return send_reply_logged(connfd, 226, "Complete transmission.", total);
}
