// user command dispatch and general commands

#include "control.h"

///////////////////////////////////////////////////////////////////////////////
// handleLs                                                                  //
// ========================================================================= //
// Input: int argc, char **argv (argv[0] is "ls")                            //
// Output: int - 0 success, 1 fail                                           //
// Purpose: ls -> PORT + NLST with optional flags and path                   //
///////////////////////////////////////////////////////////////////////////////
int handleLs(int argc, char **argv) {
    char buf[BUF_SIZE];              // built "NLST ...\n" line
    int argIdx;                      // walk argv[] after command
    char *optArg;                     // "-a" / "-l" / "-al" for NLST or NULL
    char *pathArg;                   // optional path or NULL
    int hasA;                        // user asked -a
    int hasL;                        // user asked -l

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
        } // end of if
        argIdx++;
    } // end of while

    if (hasA && hasL) {
        optArg = "-al";
    } else if (hasA) {
        optArg = "-a";
    } else if (hasL) {
        optArg = "-l";
    } // end of if

    if (argIdx < argc) {
        pathArg = argv[argIdx];
        argIdx++;
    } // end of if

    if (argIdx < argc) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    memset(buf, 0, sizeof(buf));
    strcat(buf, "NLST");
    if (optArg != NULL) {
        strcat(buf, " ");
        strcat(buf, optArg);
    } // end of if
    if (pathArg != NULL) {
        strcat(buf, " ");
        strcat(buf, pathArg);
    } // end of if
    strcat(buf, "\n");

    return runDataFtpCmd(buf, -1, -1, NULL, 0);
} // end of handleLs

///////////////////////////////////////////////////////////////////////////////
// handleDir                                                                 //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: dir -> PORT + LIST                                               //
///////////////////////////////////////////////////////////////////////////////
int handleDir(int argc, char **argv) {
    char buf[BUF_SIZE];
    char *pathArg;

    pathArg = NULL;

    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    if (argc == 2) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
            return 1;
        } // end of if
        pathArg = argv[1];
    } // end of if

    memset(buf, 0, sizeof(buf));
    strcat(buf, "LIST");
    if (pathArg != NULL) {
        strcat(buf, " ");
        strcat(buf, pathArg);
    } // end of if
    strcat(buf, "\n");

    return runDataFtpCmd(buf, -1, -1, NULL, 0);
} // end of handleDir

///////////////////////////////////////////////////////////////////////////////
// handlePwd                                                                 //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: PWD on control connection                                        //
///////////////////////////////////////////////////////////////////////////////
int handlePwd(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
        } else {
            writeError("Error: argument is not required\n");
        } // end of if
        return 1;
    } // end of if

    if (sendFtpLine("PWD\n") < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if
    return 0;
} // end of handlePwd

///////////////////////////////////////////////////////////////////////////////
// handleCd                                                                  //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: CWD / CDUP conversion                                            //
///////////////////////////////////////////////////////////////////////////////
int handleCd(int argc, char **argv) {
    char buf[BUF_SIZE];

    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    } // end of if

    if (argv[1][0] == '-') {
        writeError("Error: invalid option\n");
        return 1;
    } // end of if

    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    memset(buf, 0, sizeof(buf));
    if (strcmp(argv[1], "..") == 0) {
        strcat(buf, "CDUP\n");
    } else {
        strcat(buf, "CWD ");
        strcat(buf, argv[1]);
        strcat(buf, "\n");
    } // end of if

    if (sendFtpLine(buf) < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if
    return 0;
} // end of handleCd

///////////////////////////////////////////////////////////////////////////////
// handleMultiArgCmd                                                         //
// ========================================================================= //
// Input: int argc, char **argv, const char *cmd -> "MKD "/"DELE "/"RMD "    //
// Output: int - 0 success, 1 fail                                           //
// Purpose: MKD / DELE / RMD on remote rely on server 250/550 replies        //
///////////////////////////////////////////////////////////////////////////////
int handleMultiArgCmd(int argc, char **argv, const char *cmd) {
    char buf[BUF_SIZE];
    int i;

    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    } // end of if

    if (argv[1][0] == '-') {
        writeError("Error: invalid option\n");
        return 1;
    } // end of if

    for (i = 1; i < argc; i++) {
        memset(buf, 0, sizeof(buf));
        strcat(buf, cmd);
        strcat(buf, argv[i]);
        strcat(buf, "\n");
        if (sendFtpLine(buf) < 0) {
            writeError("Error: socket I/O failed\n");
            return 1;
        } // end of if
    } // end of for

    return 0;
} // end of handleMultiArgCmd

///////////////////////////////////////////////////////////////////////////////
// handleMkdir                                                               //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: mkdir -> MKD                                                     //
///////////////////////////////////////////////////////////////////////////////
int handleMkdir(int argc, char **argv) {
    return handleMultiArgCmd(argc, argv, "MKD ");
} // end of handleMkdir

///////////////////////////////////////////////////////////////////////////////
// handleDelete                                                              //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: delete -> DELE                                                   //
///////////////////////////////////////////////////////////////////////////////
int handleDelete(int argc, char **argv) {
    return handleMultiArgCmd(argc, argv, "DELE ");
} // end of handleDelete

///////////////////////////////////////////////////////////////////////////////
// handleRmdir                                                               //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: rmdir -> RMD                                                     //
///////////////////////////////////////////////////////////////////////////////
int handleRmdir(int argc, char **argv) {
    return handleMultiArgCmd(argc, argv, "RMD ");
} // end of handleRmdir

///////////////////////////////////////////////////////////////////////////////
// handleRename                                                              //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: RNFR then RNTO on control connection                             //
///////////////////////////////////////////////////////////////////////////////
int handleRename(int argc, char **argv) {
    char buf[BUF_SIZE];
    int code;

    if (argc < 3) {
        writeError("Error: two arguments are required\n");
        return 1;
    } // end of if

    if (argc > 3) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    memset(buf, 0, sizeof(buf));
    strcat(buf, "RNFR ");
    strcat(buf, argv[1]);
    strcat(buf, "\n");
    code = sendFtpLine(buf);
    if (code < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if
    if (code != 350) {
        return 1;
    } // end of if

    memset(buf, 0, sizeof(buf));
    strcat(buf, "RNTO ");
    strcat(buf, argv[2]);
    strcat(buf, "\n");
    if (sendFtpLine(buf) < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if

    return 0;
} // end of handleRename

///////////////////////////////////////////////////////////////////////////////
// handleTypeCmd                                                             //
// ========================================================================= //
// Input: const char *ftpLine -> TYPE I or TYPE A line,                      //
//        char typeCh -> 'I' or 'A'                                          //
// Output: int - 0 success, 1 fail                                           //
// Purpose: Send TYPE command and update gTransferType on 201                //
///////////////////////////////////////////////////////////////////////////////
int handleTypeCmd(const char *ftpLine, char typeCh) {
    int code;

    code = sendFtpLine(ftpLine);
    if (code < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if
    if (code != 201) {
        return 1;
    } // end of if
    gTransferType = typeCh;
    return 0;
} // end of handleTypeCmd

///////////////////////////////////////////////////////////////////////////////
// handleBin                                                                 //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: bin -> TYPE I                                                    //
///////////////////////////////////////////////////////////////////////////////
int handleBin(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
        } else {
            writeError("Error: argument is not required\n");
        } // end of if
        return 1;
    } // end of if
    return handleTypeCmd("TYPE I\n", 'I');
} // end of handleBin

///////////////////////////////////////////////////////////////////////////////
// handleAscii                                                               //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: ascii -> TYPE A                                                  //
///////////////////////////////////////////////////////////////////////////////
int handleAscii(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
        } else {
            writeError("Error: argument is not required\n");
        } // end of if
        return 1;
    } // end of if
    return handleTypeCmd("TYPE A\n", 'A');
} // end of handleAscii

///////////////////////////////////////////////////////////////////////////////
// handleType                                                                //
// ========================================================================= //
// Input: int argc, char **argv (type binary|ascii)                          //
// Output: int - 0 success, 1 fail                                           //
// Purpose: type binary|ascii -> TYPE I|A                                    //
///////////////////////////////////////////////////////////////////////////////
int handleType(int argc, char **argv) {
    if (argc < 2) {
        writeError("Error: argument is required\n");
        return 1;
    } // end of if
    if (argc > 2) {
        writeError("Error: too many arguments\n");
        return 1;
    } // end of if

    if (strcmp(argv[1], "binary") == 0) {
        return handleTypeCmd("TYPE I\n", 'I');
    } else if (strcmp(argv[1], "ascii") == 0) {
        return handleTypeCmd("TYPE A\n", 'A');
    } // end of if

    writeError("Error: invalid argument\n");
    return 1;
} // end of handleType

static int handleFileQuery(int argc, char **argv, const char *verb) {
    char buf[BUF_SIZE];

    if (argc != 2) {
        writeError("Error: exactly one file name is required\n");
        return 1;
    } // end of if
    snprintf(buf, sizeof(buf), "%s %s\n", verb, argv[1]);
    return (sendFtpLine(buf) == 213) ? 0 : 1;
} // end of handleFileQuery

// passive [on|off]: choose PASV or PORT; no argument toggles.
int handlePassive(int argc, char **argv) {
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "on") != 0 &&
                     strcmp(argv[1], "off") != 0)) {
        writeError("Error: usage: passive [on|off]\n");
        return 1;
    } // end of if
    gPassive = (argc == 2) ? (strcmp(argv[1], "on") == 0) : !gPassive;
    writeStr(gPassive ? "Passive mode: on\n" : "Passive mode: off\n");
    return 0;
} // end of handlePassive

///////////////////////////////////////////////////////////////////////////////
// handleQuit                                                                //
// ========================================================================= //
// Input: int argc, char **argv                                              //
// Output: int - 0 success, 1 fail                                           //
// Purpose: Send QUIT; caller reads final reply via dispatch return 2        //
///////////////////////////////////////////////////////////////////////////////
int handleQuit(int argc, char **argv) {
    if (argc > 1) {
        if (argv[1][0] == '-') {
            writeError("Error: invalid option\n");
        } else {
            writeError("Error: argument is not required\n");
        } // end of if
        return 1;
    } // end of if

    if (sendFtpLine("QUIT\n") < 0) {
        writeError("Error: socket I/O failed\n");
        return 1;
    } // end of if
    return 0;
} // end of handleQuit

///////////////////////////////////////////////////////////////////////////////
// tokenizeLine                                                             //
// ========================================================================= //
// Input: char *line -> mutable line,                                        //
//        char *argvOut[] -> token pointers,                                //
//        int maxargv -> capacity                                            //
// Output: int argc                                                          //
// Purpose: Split line into argv-like tokens                                 //
///////////////////////////////////////////////////////////////////////////////
int tokenizeLine(char *line, char *argvOut[], int maxargv) {
    int argc;
    char *tok;

    argc = 0;
    tok = strtok(line, " \t\r\n");
    while (tok != NULL && argc < maxargv - 1) {
        argvOut[argc++] = tok;
        tok = strtok(NULL, " \t\r\n");
    } // end of while
    argvOut[argc] = NULL;
    return argc;
} // end of tokenizeLine

///////////////////////////////////////////////////////////////////////////////
// dispatchUserCmd                                                         //
// ========================================================================= //
// Input: int uargc, char **uargv                                            //
// Output: int - 2 quit, 1 fail, 0 ok                                        //
// Purpose: Map user command to handlers                                    //
///////////////////////////////////////////////////////////////////////////////
int dispatchUserCmd(int uargc, char **uargv) {
    char *cmd;

    if (uargc < 1) {
        return 0;
    } // end of if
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
    } else if (strcmp(cmd, "quit") == 0) {
        if (handleQuit(uargc, uargv) != 0) {
            return 1;
        } // end of if
        return 2;
    } else {
        writeError("Error: unknown command\n");
        return 1;
    } // end of if
} // end of dispatchUserCmd
