// user command dispatch and general commands

#include "control.h"

/** Run the ls command by sending NLST with optional flags and path. */
int handleLs(int argc, char **argv) {
    char buf[BUF_SIZE];              // built "NLST ...\n" line
    int argIdx;
    char *optArg;                     // "-a" / "-l" / "-al" for NLST or NULL
    char *pathArg;                   // optional path or NULL
    int hasA;
    int hasL;

    optArg = NULL;
    pathArg = NULL;
    argIdx = 1;
    hasA = 0;
    hasL = 0;

    while (argIdx < argc && argv[argIdx][0] == '-') {
        if (strcmp(argv[argIdx], "-a") == 0) {
            hasA = 1;
        } else if (strcmp(argv[argIdx], "-l") == 0) {
            hasL = 1;
        } else if (strcmp(argv[argIdx], "-al") == 0 || strcmp(argv[argIdx], "-la") == 0) {
            hasA = 1;
            hasL = 1;
        } else {
            writeError("Error: invalid option\n");
            return 1;
        }
        argIdx++;
    }

    if (hasA && hasL) {
        optArg = "-al";
    } else if (hasA) {
        optArg = "-a";
    } else if (hasL) {
        optArg = "-l";
    }

    if (argIdx < argc) {
        pathArg = argv[argIdx];
        argIdx++;
    }

    if (argIdx < argc) {
        writeError("Error: too many arguments\n");
        return 1;
    }

    memset(buf, 0, sizeof(buf));
    strcat(buf, "NLST");
    if (optArg != NULL) {
        strcat(buf, " ");
        strcat(buf, optArg);
    }
    if (pathArg != NULL) {
        strcat(buf, " ");
        strcat(buf, pathArg);
    }
    strcat(buf, "\n");

    return runDataFtpCmd(buf, -1, -1, NULL, 0);
}

/** Run the dir command by sending LIST. */
int handleDir(int argc, char **argv) {
    char buf[BUF_SIZE];
    char *pathArg;

    pathArg = NULL;

    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    }

    if (argc == 2) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
            return 1;
        }
        pathArg = argv[1];
    }

    memset(buf, 0, sizeof(buf));
    strcat(buf, "LIST");
    if (pathArg != NULL) {
        strcat(buf, " ");
        strcat(buf, pathArg);
    }
    strcat(buf, "\n");

    return runDataFtpCmd(buf, -1, -1, NULL, 0);
}

/** Print the remote working directory using PWD. */
int handlePwd(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
        } else {
            writeError("Error: argument is not required\n");
        }
        return 1;
    }

    if (sendFtpLine("PWD\n") < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    }
    return 0;
}

/** Change the remote working directory using CWD or CDUP. */
int handleCd(int argc, char **argv) {
    char buf[BUF_SIZE];

    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    }

    if (argv[1][0] == '-') {
        writeError("Error: invalid option\n");
        return 1;
    }

    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    }

    memset(buf, 0, sizeof(buf));
    if (strcmp(argv[1], "..") == 0) {
        strcat(buf, "CDUP\n");
    } else {
        strcat(buf, "CWD ");
        strcat(buf, argv[1]);
        strcat(buf, "\n");
    }

    if (sendFtpLine(buf) < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    }
    return 0;
}

/** Send a remote MKD, DELE or RMD command for each path argument. */
int handleMultiArgCmd(int argc, char **argv, const char *cmd) {
    char buf[BUF_SIZE];
    int i;

    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    }

    if (argv[1][0] == '-') {
        writeError("Error: invalid option\n");
        return 1;
    }

    for (i = 1; i < argc; i++) {
        memset(buf, 0, sizeof(buf));
        strcat(buf, cmd);
        strcat(buf, argv[i]);
        strcat(buf, "\n");
        if (sendFtpLine(buf) < 0) {
            writeError("Error: socket I/O failed\n");
            return 1;
        }
    }

    return 0;
}

/** Create remote directories with MKD. */
int handleMkdir(int argc, char **argv) {
    return handleMultiArgCmd(argc, argv, "MKD ");
}

/** Delete remote files with DELE. */
int handleDelete(int argc, char **argv) {
    return handleMultiArgCmd(argc, argv, "DELE ");
}

/** Remove remote directories with RMD. */
int handleRmdir(int argc, char **argv) {
    return handleMultiArgCmd(argc, argv, "RMD ");
}

/** Rename a remote path with RNFR followed by RNTO. */
int handleRename(int argc, char **argv) {
    char buf[BUF_SIZE];
    int code;

    if (argc < 3) {
        writeError("Error: two arguments are required\n");
        return 1;
    }

    if (argc > 3) {
        writeError("Error: too many arguments\n");
        return 1;
    }

    memset(buf, 0, sizeof(buf));
    strcat(buf, "RNFR ");
    strcat(buf, argv[1]);
    strcat(buf, "\n");
    code = sendFtpLine(buf);
    if (code < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    }
    if (code != 350) {
        return 1;
    }

    memset(buf, 0, sizeof(buf));
    strcat(buf, "RNTO ");
    strcat(buf, argv[2]);
    strcat(buf, "\n");
    if (sendFtpLine(buf) < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    }

    return 0;
}

/** Send a TYPE command and update gTransferType on a 201 reply. */
int handleTypeCmd(const char *ftpLine, char typeCh) {
    int code;

    code = sendFtpLine(ftpLine);
    if (code < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    }
    if (code != 201) {
        return 1;
    }
    gTransferType = typeCh;
    return 0;
}

/** Switch to binary transfers with TYPE I. */
int handleBin(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
        } else {
            writeError("Error: argument is not required\n");
        }
        return 1;
    }
    return handleTypeCmd("TYPE I\n", 'I');
}

/** Switch to ASCII transfers with TYPE A. */
int handleAscii(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
        } else {
            writeError("Error: argument is not required\n");
        }
        return 1;
    }
    return handleTypeCmd("TYPE A\n", 'A');
}

/** Switch the transfer type by name, binary or ascii. */
int handleType(int argc, char **argv) {
    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    }
    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    }

    if (strcmp(argv[1], "binary") == 0) {
        return handleTypeCmd("TYPE I\n", 'I');
    } else if (strcmp(argv[1], "ascii") == 0) {
        return handleTypeCmd("TYPE A\n", 'A');
    }

    writeError("Error: invalid argument\n");
    return 1;
}

/** Send a one-file query such as SIZE or MDTM and print the 213 reply. */
static int handleFileQuery(int argc, char **argv, const char *verb) {
    char buf[BUF_SIZE];

    if (argc != 2) {
        writeError("Error: exactly one file name is required\n");
        return 1;
    }
    snprintf(buf, sizeof(buf), "%s %s\n", verb, argv[1]);
    return (sendFtpLine(buf) == 213) ? 0 : 1;
}

/** passive [on|off]: choose PASV or PORT; no argument toggles. */
int handlePassive(int argc, char **argv) {
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "on") != 0 &&
                     strcmp(argv[1], "off") != 0)) {
        writeError("Error: usage: passive [on|off]\n");
        return 1;
    }
    gPassive = (argc == 2) ? (strcmp(argv[1], "on") == 0) : !gPassive;
    writeStr(gPassive ? "Passive mode: on\n" : "Passive mode: off\n");
    return 0;
}

/** Send QUIT and leave reading the final reply to the caller. */
int handleQuit(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
        } else {
            writeError("Error: argument is not required\n");
        }
        return 1;
    }

    if (sendFtpLine("QUIT\n") < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    }
    return 0;
}

/** Split a line into argv-style tokens. */
int tokenizeLine(char *line, char *argvOut[], int maxargv) {
    int argc;
    char *tok;

    argc = 0;
    tok = strtok(line, " \t\r\n");
    while (tok != NULL && argc < maxargv - 1) {
        argvOut[argc++] = tok;
        tok = strtok(NULL, " \t\r\n");
    }
    argvOut[argc] = NULL;
    return argc;
}

/** Call the handler for a user command. */
int dispatchUserCmd(int uargc, char **uargv) {
    char *cmd;

    if (uargc < 1) {
        return 0;
    }
    cmd = uargv[0];

    if (strcmp(cmd, "ls") == 0) {
        return handleLs(uargc, uargv);
    } else if (strcmp(cmd, "dir") == 0) {
        return handleDir(uargc, uargv);
    } else if (strcmp(cmd, "pwd") == 0) {
        return handlePwd(uargc, uargv);
    } else if (strcmp(cmd, "cd") == 0) {
        return handleCd(uargc, uargv);
    } else if (strcmp(cmd, "mkdir") == 0) {
        return handleMkdir(uargc, uargv);
    } else if (strcmp(cmd, "delete") == 0) {
        return handleDelete(uargc, uargv);
    } else if (strcmp(cmd, "rmdir") == 0) {
        return handleRmdir(uargc, uargv);
    } else if (strcmp(cmd, "rename") == 0) {
        return handleRename(uargc, uargv);
    } else if (strcmp(cmd, "bin") == 0) {
        return handleBin(uargc, uargv);
    } else if (strcmp(cmd, "ascii") == 0) {
        return handleAscii(uargc, uargv);
    } else if (strcmp(cmd, "type") == 0) {
        return handleType(uargc, uargv);
    } else if (strcmp(cmd, "get") == 0) {
        return handleGet(uargc, uargv);
    } else if (strcmp(cmd, "put") == 0) {
        return handlePut(uargc, uargv);
    } else if (strcmp(cmd, "reget") == 0) {
        return handleReget(uargc, uargv);
    } else if (strcmp(cmd, "reput") == 0) {
        return handleReput(uargc, uargv);
    } else if (strcmp(cmd, "size") == 0) {
        return handleFileQuery(uargc, uargv, "SIZE");
    } else if (strcmp(cmd, "modtime") == 0) {
        return handleFileQuery(uargc, uargv, "MDTM");
    } else if (strcmp(cmd, "passive") == 0) {
        return handlePassive(uargc, uargv);
    } else if (strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0) {
        writeStr("ls [-a|-l|-al] [path]   list names        dir [path]          long listing\n"
                 "cd <dir>, pwd           change, show dir  mkdir/rmdir <dir>   make, remove dirs\n"
                 "get <file>              download          put <file>          upload\n"
                 "reget, reput <file>     resume transfer   delete <file>       remove files\n"
                 "rename <from> <to>      rename            size, modtime <f>   file info\n"
                 "bin, ascii, type        transfer mode     passive [on|off]    data channel\n"
                 "quit                    disconnect\n");
        return 0;
    } else if (strcmp(cmd, "quit") == 0) {
        if (handleQuit(uargc, uargv) != 0) {
            return 1;
        }
        return 2;
    } else {
        writeError("Error: unknown command\n");
        return 1;
    }
}
