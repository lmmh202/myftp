// user command dispatch and general commands

#include "control.h"

/** Run the ls command by sending NLST with optional flags and path. */
int handle_ls(int argc, char **argv) {
    char line[FTP_LINE_CAP];
    int arg_idx;
    const char *verb;                // "NLST" with its flags, if any
    char *path_arg;                  // optional path or NULL
    int has_a;
    int has_l;

    verb = "NLST";
    path_arg = NULL;
    arg_idx = 1;
    has_a = 0;
    has_l = 0;

    while (arg_idx < argc && argv[arg_idx][0] == '-') {
        if (strcmp(argv[arg_idx], "-a") == 0) {
            has_a = 1;
        } else if (strcmp(argv[arg_idx], "-l") == 0) {
            has_l = 1;
        } else if (strcmp(argv[arg_idx], "-al") == 0 || strcmp(argv[arg_idx], "-la") == 0) {
            has_a = 1;
            has_l = 1;
        } else {
            write_error("Error: invalid option\n");
            return 1;
        }
        arg_idx++;
    }

    if (has_a && has_l) {
        verb = "NLST -al";
    } else if (has_a) {
        verb = "NLST -a";
    } else if (has_l) {
        verb = "NLST -l";
    }

    if (arg_idx < argc) {
        path_arg = argv[arg_idx];
        arg_idx++;
    }

    if (arg_idx < argc) {
        write_error("Error: too many arguments\n");
        return 1;
    }

    if (format_ftp_line(line, sizeof(line), verb, path_arg) < 0) {
        return 1;
    }
    return run_data_ftp_cmd(line, -1, -1, NULL, 0);
}

/** Run the dir command by sending LIST. */
int handle_dir(int argc, char **argv) {
    char line[FTP_LINE_CAP];
    char *path_arg;

    path_arg = NULL;

    if (argc > 2) {
        write_error("Error: too many arguments\n");
        return 1;
    }

    if (argc == 2) {
        if (argv[1][0] == '-') {
            write_error("Error: invalid option\n");
            return 1;
        }
        path_arg = argv[1];
    }

    if (format_ftp_line(line, sizeof(line), "LIST", path_arg) < 0) {
        return 1;
    }
    return run_data_ftp_cmd(line, -1, -1, NULL, 0);
}

/** Print the remote working directory using PWD. */
int handle_pwd(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            write_error("Error: invalid option\n");
        } else {
            write_error("Error: argument is not required\n");
        }
        return 1;
    }

    if (send_ftp_line("PWD\r\n") < 0) {
        write_error("Error: socket I/O failed\n");
        return 1;
    }
    return 0;
}

/** Change the remote working directory using CWD or CDUP. */
int handle_cd(int argc, char **argv) {
    char line[FTP_LINE_CAP];
    int is_parent;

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

    is_parent = strcmp(argv[1], "..") == 0;
    if (format_ftp_line(line, sizeof(line), is_parent ? "CDUP" : "CWD",
                        is_parent ? NULL : argv[1]) < 0) {
        return 1;
    }
    if (send_ftp_line(line) < 0) {
        write_error("Error: socket I/O failed\n");
        return 1;
    }
    return 0;
}

/** Send a remote MKD, DELE or RMD command for each path argument, or none if any is unusable. */
int handle_multi_arg_cmd(int argc, char **argv, const char *cmd) {
    char line[FTP_LINE_CAP];
    int i;

    if (argc < 2) {
        write_error("Error: argument is required\n");
        return 1;
    }

    if (argv[1][0] == '-') {
        write_error("Error: invalid option\n");
        return 1;
    }

    for (i = 1; i < argc; i++) {
        if (format_ftp_line(line, sizeof(line), cmd, argv[i]) < 0) {
            return 1;
        }
    }
    for (i = 1; i < argc; i++) {
        if (format_ftp_line(line, sizeof(line), cmd, argv[i]) < 0 || send_ftp_line(line) < 0) {
            write_error("Error: socket I/O failed\n");
            return 1;
        }
    }

    return 0;
}

/** Create remote directories with MKD. */
int handle_mkdir(int argc, char **argv) {
    return handle_multi_arg_cmd(argc, argv, "MKD");
}

/** Delete remote files with DELE. */
int handle_delete(int argc, char **argv) {
    return handle_multi_arg_cmd(argc, argv, "DELE");
}

/** Remove remote directories with RMD. */
int handle_rmdir(int argc, char **argv) {
    return handle_multi_arg_cmd(argc, argv, "RMD");
}

/** Rename a remote path with RNFR followed by RNTO. */
int handle_rename(int argc, char **argv) {
    char from_line[FTP_LINE_CAP];
    char to_line[FTP_LINE_CAP];
    int code;

    if (argc < 3) {
        write_error("Error: two arguments are required\n");
        return 1;
    }

    if (argc > 3) {
        write_error("Error: too many arguments\n");
        return 1;
    }

    if (format_ftp_line(from_line, sizeof(from_line), "RNFR", argv[1]) < 0 ||
        format_ftp_line(to_line, sizeof(to_line), "RNTO", argv[2]) < 0) {
        return 1;
    }
    code = send_ftp_line(from_line);
    if (code < 0) {
        write_error("Error: socket I/O failed\n");
        return 1;
    }
    if (code != 350) {
        return 1;
    }

    if (send_ftp_line(to_line) < 0) {
        write_error("Error: socket I/O failed\n");
        return 1;
    }

    return 0;
}

/** Send a TYPE command and update g_transfer_type on a 201 reply. */
int handle_type_cmd(const char *ftp_line, char type_ch) {
    int code;

    code = send_ftp_line(ftp_line);
    if (code < 0) {
        write_error("Error: socket I/O failed\n");
        return 1;
    }
    if (code != 201) {
        return 1;
    }
    g_transfer_type = type_ch;
    return 0;
}

/** Switch to binary transfers with TYPE I. */
int handle_bin(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            write_error("Error: invalid option\n");
        } else {
            write_error("Error: argument is not required\n");
        }
        return 1;
    }
    return handle_type_cmd("TYPE I\r\n", 'I');
}

/** Switch to ASCII transfers with TYPE A. */
int handle_ascii(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            write_error("Error: invalid option\n");
        } else {
            write_error("Error: argument is not required\n");
        }
        return 1;
    }
    return handle_type_cmd("TYPE A\r\n", 'A');
}

/** Switch the transfer type by name, binary or ascii. */
int handle_type(int argc, char **argv) {
    if (argc < 2) {
        write_error("Error: argument is required\n");
        return 1;
    }
    if (argc > 2) {
        write_error("Error: too many arguments\n");
        return 1;
    }

    if (strcmp(argv[1], "binary") == 0) {
        return handle_type_cmd("TYPE I\r\n", 'I');
    } else if (strcmp(argv[1], "ascii") == 0) {
        return handle_type_cmd("TYPE A\r\n", 'A');
    }

    write_error("Error: invalid argument\n");
    return 1;
}

/** Send a one-file query such as SIZE or MDTM and print the 213 reply. */
static int handle_file_query(int argc, char **argv, const char *verb) {
    char line[FTP_LINE_CAP];

    if (argc != 2) {
        write_error("Error: exactly one file name is required\n");
        return 1;
    }
    if (format_ftp_line(line, sizeof(line), verb, argv[1]) < 0) {
        return 1;
    }
    return (send_ftp_line(line) == 213) ? 0 : 1;
}

/** passive [on|off]: choose the data channel mode; no argument toggles. */
int handle_passive(int argc, char **argv) {
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "on") != 0 &&
                     strcmp(argv[1], "off") != 0)) {
        write_error("Error: usage: passive [on|off]\n");
        return 1;
    }
    g_passive = (argc == 2) ? (strcmp(argv[1], "on") == 0) : !g_passive;
    write_str(g_passive ? "Passive mode: on\n" : "Passive mode: off\n");
    return 0;
}

/** Show who is logged in to the server. */
static int handle_who(int argc) {
    if (argc > 1) {
        write_error("Error: argument is not required\n");
        return 1;
    }
    return show_online();
}

/** Send QUIT and leave reading the final reply to the caller. */
int handle_quit(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            write_error("Error: invalid option\n");
        } else {
            write_error("Error: argument is not required\n");
        }
        return 1;
    }

    if (send_ftp_line("QUIT\r\n") < 0) {
        write_error("Error: socket I/O failed\n");
        return 1;
    }
    return 0;
}

/**
 * Split a line into words in place. Double quotes group words, with \" and \\
 * as escapes inside them; outside quotes a backslash escapes only a space, a
 * tab, a double quote or a backslash and is otherwise literal. Returns the
 * word count, TOKEN_UNCLOSED or TOKEN_TOO_MANY.
 */
int tokenize_line(char *line, char *argv_out[], int maxargv) {
    char *in = line;
    char *out = line;                // never ahead of in
    int argc = 0;
    int quoted;

    while (1) {
        while (*in == ' ' || *in == '\t') {
            in++;
        }
        if (*in == '\0') {
            break;
        }
        if (argc == maxargv - 1) {
            return TOKEN_TOO_MANY;
        }
        argv_out[argc++] = out;
        quoted = 0;
        for (; *in != '\0' && (quoted || (*in != ' ' && *in != '\t')); in++) {
            if (*in == '"') {
                quoted = !quoted;
                continue;
            }
            if (*in == '\\' && in[1] != '\0' &&
                strchr(quoted ? "\"\\" : " \t\"\\", in[1]) != NULL) {
                in++;
            }
            *out++ = *in;
        }
        if (quoted) {
            return TOKEN_UNCLOSED;
        }
        if (*in != '\0') {
            in++;                    // step over the separator before out overwrites it
        }
        *out++ = '\0';
    }
    argv_out[argc] = NULL;
    return argc;
}

/** Call the handler for a user command. */
int dispatch_user_cmd(int uargc, char **uargv) {
    char *cmd;

    if (uargc < 1) {
        return 0;
    }
    cmd = uargv[0];

    if (strcmp(cmd, "ls") == 0) {
        return handle_ls(uargc, uargv);
    } else if (strcmp(cmd, "dir") == 0) {
        return handle_dir(uargc, uargv);
    } else if (strcmp(cmd, "pwd") == 0) {
        return handle_pwd(uargc, uargv);
    } else if (strcmp(cmd, "cd") == 0) {
        return handle_cd(uargc, uargv);
    } else if (strcmp(cmd, "mkdir") == 0) {
        return handle_mkdir(uargc, uargv);
    } else if (strcmp(cmd, "delete") == 0) {
        return handle_delete(uargc, uargv);
    } else if (strcmp(cmd, "rmdir") == 0) {
        return handle_rmdir(uargc, uargv);
    } else if (strcmp(cmd, "rename") == 0) {
        return handle_rename(uargc, uargv);
    } else if (strcmp(cmd, "bin") == 0) {
        return handle_bin(uargc, uargv);
    } else if (strcmp(cmd, "ascii") == 0) {
        return handle_ascii(uargc, uargv);
    } else if (strcmp(cmd, "type") == 0) {
        return handle_type(uargc, uargv);
    } else if (strcmp(cmd, "get") == 0) {
        return handle_get(uargc, uargv);
    } else if (strcmp(cmd, "put") == 0) {
        return handle_put(uargc, uargv);
    } else if (strcmp(cmd, "reget") == 0) {
        return handle_reget(uargc, uargv);
    } else if (strcmp(cmd, "reput") == 0) {
        return handle_reput(uargc, uargv);
    } else if (strcmp(cmd, "size") == 0) {
        return handle_file_query(uargc, uargv, "SIZE");
    } else if (strcmp(cmd, "modtime") == 0) {
        return handle_file_query(uargc, uargv, "MDTM");
    } else if (strcmp(cmd, "passive") == 0) {
        return handle_passive(uargc, uargv);
    } else if (strcmp(cmd, "who") == 0) {
        return handle_who(uargc);
    } else if (strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0) {
        write_str("ls [-a|-l|-al] [path]   list names        dir [path]          long listing\n"
                  "cd <dir>, pwd           change, show dir  mkdir/rmdir <dir>   make, remove dirs\n"
                  "get <file>              download          put <file>          upload\n"
                  "reget, reput <file>     resume transfer   delete <file>       remove files\n"
                  "rename <from> <to>      rename            size, modtime <f>   file info\n"
                  "bin, ascii, type        transfer mode     passive [on|off]    data channel\n"
                  "who                     who is online     quit                disconnect\n"
                  "Names with spaces: \"my file.txt\" or my\\ file.txt; inside quotes write \\\" and \\\\.\n");
        return 0;
    } else if (strcmp(cmd, "quit") == 0) {
        if (handle_quit(uargc, uargv) != 0) {
            return 1;
        }
        return 2;
    } else {
        write_error("Error: unknown command\n");
        return 1;
    }
}
