// data channel send and receive

#include "control.h"

/** Return the file creation mode for the current transfer type. */
mode_t get_create_mode(void) {
    if (g_transfer_type == 'A') {
        return (mode_t)(S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    }
    return (mode_t)(S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IROTH);
}

/** Report a failed read or write on the data connection. */
static int report_data_error(void) {
    if (g_sigint) {
        write_error("Transfer interrupted.\n");
    } else {
        write_errno("data connection failed");
    }
    return XFER_NET;
}

/**
 * Read the payload from the data connection until EOF, into out_fd or, if it
 * is negative, to the terminal. Returns XFER_OK, XFER_NET or XFER_LOCAL.
 */
int run_data_receive(int data_connfd, int out_fd, size_t *total_bytes) {
    char data_buf[DATA_BUF_SIZE];
    ssize_t n_read;
    int target_fd = (out_fd >= 0) ? out_fd : STDOUT_FILENO;

    while ((n_read = net_read(data_connfd, data_buf, sizeof(data_buf))) != 0) {
        if (n_read < 0 || g_sigint) {
            if (errno == EINTR && !g_sigint) {
                continue;
            }
            return report_data_error();
        }
        if (write_full(target_fd, data_buf, (size_t)n_read) < 0) {
            write_errno((out_fd >= 0) ? "cannot write local file" : "cannot write output");
            return XFER_LOCAL;
        }
        *total_bytes += (size_t)n_read;
    }
    return XFER_OK;
}

/** Send a local file's contents on the data connection. Returns XFER_OK, XFER_NET or XFER_LOCAL. */
int run_data_send(int data_connfd, int in_fd, size_t *total_bytes) {
    char data_buf[DATA_BUF_SIZE];
    ssize_t n_read;

    while ((n_read = read(in_fd, data_buf, sizeof(data_buf))) > 0) {
        if (g_sigint || net_write_full(data_connfd, data_buf, (size_t)n_read) < 0) {
            return report_data_error();
        }
        *total_bytes += (size_t)n_read;
    }
    if (n_read < 0) {
        write_errno("cannot read local file");
        return XFER_LOCAL;
    }
    if (net_finish(data_connfd, UPLOAD_END_TIMEOUT_MS) < 0) {
        return report_data_error();
    }
    return XFER_OK;
}

/**
 * Read the final reply of a transfer that ended with status, and print a
 * summary if both sides succeeded. Returns XFER_OK, XFER_FAILED or XFER_NO_DATA.
 */
int finish_data_cmd(int status, size_t total_bytes, int is_send) {
    char ok_line[BUF_SIZE];
    int code;

    code = read_reply_code();
    if (code == 226 && status == XFER_OK) {
        snprintf(ok_line, sizeof(ok_line), "OK. %zu bytes is %s.\n", total_bytes,
                 is_send ? "sent" : "received");
        write_str(ok_line);
        return XFER_OK;
    }
    // 425: the server never had a data connection, whatever was written to ours.
    if (code == 425 || (code > 0 && total_bytes == 0 && (code == 426 || status == XFER_NET))) {
        return XFER_NO_DATA;
    }
    return XFER_FAILED;
}

/** Run a data transfer command once, in the current data channel mode. */
static int try_data_ftp_cmd(const char *ftp_line, int out_fd, int in_fd,
                            const char *save_name, off_t offset) {
    int listenfd = -1;               // active mode, until the server connects
    int data_connfd = -1;
    int saved_fd = -1;               // local file opened for save_name
    size_t total_bytes = 0;          // bytes read or sent on data socket
    int code = 0;                    // last reply to ftp_line, 0 before the first
    int status;
    // out_fd >= 0: write received data to file; in_fd >= 0: send file on data

    if (g_passive) {
        data_connfd = setup_data_passive();
    } else {
        listenfd = listen_data_port();
    }
    if (data_connfd < 0 && listenfd < 0) {
        return XFER_NO_DATA;
    }

    if (offset > 0) {
        char offset_arg[32];
        char rest_line[64];

        snprintf(offset_arg, sizeof(offset_arg), "%lld", (long long)offset);
        if (format_ftp_line(rest_line, sizeof(rest_line), "REST", offset_arg) < 0 ||
            send_ftp_line(rest_line) != 350) {
            net_close(g_passive ? data_connfd : listenfd, 0);
            return XFER_FAILED;
        }
    }

    if (start_ftp_line(ftp_line) < 0) {
        net_close(g_passive ? data_connfd : listenfd, 0);
        write_error("Error: socket I/O failed\n");
        return XFER_FAILED;
    }
    if (listenfd >= 0) {
        data_connfd = accept_data_conn(listenfd, &code);
        close(listenfd);
        if (data_connfd < 0 && code >= 0 && code < 300) {
            return XFER_NO_DATA;     // timeout, or success claimed without a connection
        }
    }
    if (data_connfd >= 0 && code == 0) {
        code = read_reply_code();
    }
    if (code / 100 != 1) {
        if (data_connfd >= 0) {
            net_close(data_connfd, 0);
        }
        if (code < 0) {
            write_error("Error: socket I/O failed\n");
        }
        return (code == 425 || code == 426) ? XFER_NO_DATA : XFER_FAILED;
    }

    // From here on both modes are the same: a 1xx reply was read and data_connfd is connected.
    if (secure_data_conn(data_connfd) < 0) {
        net_close(data_connfd, 0);
        read_reply_code();           // the server's own report of the failure
        return XFER_FAILED;
    }

    // Create the local file only now, so a failed RETR leaves no file.
    if (save_name != NULL) {
        saved_fd = open(save_name, O_WRONLY | O_CREAT | (offset > 0 ? 0 : O_TRUNC),
                        get_create_mode());
        if (saved_fd < 0 || (offset > 0 && lseek(saved_fd, offset, SEEK_SET) < 0)) {
            write_errno("cannot create local file");
            if (saved_fd >= 0) {
                close(saved_fd);
            }
            net_close(data_connfd, 0);
            finish_data_cmd(XFER_LOCAL, 0, 0);
            return XFER_FAILED;
        }
        out_fd = saved_fd;
    }

    if (in_fd >= 0) {
        status = run_data_send(data_connfd, in_fd, &total_bytes);
    } else {
        status = run_data_receive(data_connfd, out_fd, &total_bytes);
    }
    // Some file systems report a failed write only at close.
    if (saved_fd >= 0 && close(saved_fd) < 0 && status == XFER_OK) {
        write_errno("cannot write local file");
        status = XFER_LOCAL;
    }
    net_close(data_connfd, status == XFER_OK);

    return finish_data_cmd(status, total_bytes, in_fd >= 0);
}

/**
 * Run a data transfer command from channel setup through the final reply. If
 * active mode gets no data connection (NAT, firewall), switch the session to
 * passive mode and try once more.
 */
int run_data_ftp_cmd(const char *ftp_line, int out_fd, int in_fd,
                     const char *save_name, off_t offset) {
    int rc;

    if (in_fd >= 0 && offset > 0 && lseek(in_fd, offset, SEEK_SET) < 0) {
        write_errno("cannot read local file");
        return 1;
    }
    rc = try_data_ftp_cmd(ftp_line, out_fd, in_fd, save_name, offset);
    if (rc == XFER_NO_DATA && !g_passive && !g_sigint) {
        write_str("Active mode failed. Switching to passive mode (\"passive off\" to switch back).\n");
        g_passive = 1;
        if (in_fd >= 0 && lseek(in_fd, offset, SEEK_SET) < 0) {
            write_errno("cannot read local file");
            return 1;
        }
        rc = try_data_ftp_cmd(ftp_line, out_fd, in_fd, save_name, offset);
    }
    return (rc == XFER_OK) ? 0 : 1;
}
