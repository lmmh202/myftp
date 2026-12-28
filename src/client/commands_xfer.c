// get, put, reget and reput commands

#include "control.h"

/** Download a remote file into the local working directory under its base name. */
int handle_get(int argc, char **argv) {
    char line[FTP_LINE_CAP];
    const char *local_name;
    const char *slash;

    if (argc < 2) {
        write_error("Error: argument is required\n");
        return 1;
    }

    if (argv[1][0] == '-') {
        write_error("Error: invalid option\n");
        return 1;
    }

    if (argc > 2) {
        write_error("Error: too many arguments\n");
        return 1;
    }

    if (format_ftp_line(line, sizeof(line), "RETR", argv[1]) < 0) {
        return 1;
    }

    // RETR uses full remote path, local save uses basename only in client CWD
    slash = strrchr(argv[1], '/');
    if (slash == NULL) {
        local_name = argv[1];      // e.g. get exam1 -> save as ./exam1
    } else {
        local_name = slash + 1;    // e.g. get dir/exam1 -> save as ./exam1
    }
    if (local_name[0] == '\0') {
        write_error("Error: invalid remote path\n"); // reject get dir/ with no file name
        return 1;
    }

    return run_data_ftp_cmd(line, -1, -1, local_name, 0);
}

/** Upload a file from the local working directory. */
int handle_put(int argc, char **argv) {
    char line[FTP_LINE_CAP];
    int in_fd;
    int rc;

    if (argc < 2) {
        write_error("Error: argument is required\n");
        return 1;
    }

    if (argv[1][0] == '-') {
        write_error("Error: invalid option\n");
        return 1;
    }

    if (argc > 2) {
        write_error("Error: too many arguments\n");
        return 1;
    }

    if (format_ftp_line(line, sizeof(line), "STOR", argv[1]) < 0) {
        return 1;
    }

    if (access(argv[1], F_OK) < 0) {
        write_error("Error: '");
        write_error(argv[1]);
        write_error("' does not exist\n");
        return 1;
    }

    in_fd = open(argv[1], O_RDONLY);
    if (in_fd < 0) {
        write_error("Error: cannot open local file\n");
        return 1;
    }

    rc = run_data_ftp_cmd(line, -1, in_fd, NULL, 0);
    close(in_fd);
    return rc;
}

/** Ask the server for a file's size; returns -1 if unavailable. */
static long long query_remote_size(const char *name) {
    char line[FTP_LINE_CAP];

    if (format_ftp_line(line, sizeof(line), "SIZE", name) < 0 || send_ftp_line(line) != 213) {
        return -1;
    }
    return strtoll(g_last_reply + 4, NULL, 10);
}

/** Check that a resume command has one file name and binary mode is set. */
static int require_one_arg_binary(int argc) {
    if (argc != 2) {
        write_error("Error: exactly one file name is required\n");
        return -1;
    }
    if (g_transfer_type != 'I') {
        write_error("Error: resume requires binary mode (use bin)\n");
        return -1;
    }
    return 0;
}

/** reget: continue a partial download from the local file's size. */
int handle_reget(int argc, char **argv) {
    char line[FTP_LINE_CAP];
    const char *slash;
    const char *local_name;
    struct stat st;
    long long local_size;
    long long remote_size;

    if (require_one_arg_binary(argc) < 0 ||
        format_ftp_line(line, sizeof(line), "RETR", argv[1]) < 0) {
        return 1;
    }
    slash = strrchr(argv[1], '/');
    local_name = (slash == NULL) ? argv[1] : slash + 1;
    if (local_name[0] == '\0') {
        write_error("Error: invalid remote path\n");
        return 1;
    }

    local_size = (stat(local_name, &st) == 0) ? (long long)st.st_size : 0;
    remote_size = query_remote_size(argv[1]);
    if (remote_size < 0) {
        return 1;
    }
    if (local_size > remote_size) {
        write_error("Error: local file is larger than remote file\n");
        return 1;
    }
    if (local_size == remote_size) {
        write_str("Already complete.\n");
        return 0;
    }

    return run_data_ftp_cmd(line, -1, -1, local_name, (off_t)local_size);
}

/** reput: continue a partial upload from the remote file's size. */
int handle_reput(int argc, char **argv) {
    char line[FTP_LINE_CAP];
    struct stat st;
    long long remote_size;
    int in_fd;
    int rc;

    if (require_one_arg_binary(argc) < 0 ||
        format_ftp_line(line, sizeof(line), "STOR", argv[1]) < 0) {
        return 1;
    }
    in_fd = open(argv[1], O_RDONLY);
    if (in_fd < 0 || fstat(in_fd, &st) < 0) {
        write_error("Error: cannot open local file\n");
        if (in_fd >= 0) {
            close(in_fd);
        }
        return 1;
    }

    remote_size = query_remote_size(argv[1]);
    if (remote_size < 0) {
        remote_size = 0;             // nothing uploaded yet: plain STOR
    }
    if (remote_size > (long long)st.st_size) {
        write_error("Error: remote file is larger than local file\n");
        close(in_fd);
        return 1;
    }
    if (remote_size == (long long)st.st_size && remote_size > 0) {
        write_str("Already complete.\n");
        close(in_fd);
        return 0;
    }

    rc = run_data_ftp_cmd(line, -1, in_fd, NULL, (off_t)remote_size);
    close(in_fd);
    return rc;
}
