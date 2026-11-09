// server log file

#include "session.h"

///////////////////////////////////////////////////////////////////////////////
// initLogPath                                                               //
// ========================================================================= //
// Input: None                                                               //
// Output: None                                                              //
// Purpose: Set gLogPath to logfile beside srv executable (not CWD)          //
///////////////////////////////////////////////////////////////////////////////
void initLogPath(void) {
    char dirPath[PATH_LEN];
    ssize_t n;
    char *slash;

    // Sessions chdir(), so the log path must be absolute.
    n = readlink("/proc/self/exe", dirPath, sizeof(dirPath) - 1);
    if (n > 0) {
        dirPath[n] = '\0';
        slash = strrchr(dirPath, '/');
        if (slash != NULL) {
            *slash = '\0';
            snprintf(gLogPath, sizeof(gLogPath), "%s/%s", dirPath, LOG_NAME);
            return;
        } // end of if
    } // end of if

    // No /proc (macOS): fall back to the startup directory.
    if (getcwd(dirPath, sizeof(dirPath)) != NULL) {
        snprintf(gLogPath, sizeof(gLogPath), "%s/%s", dirPath, LOG_NAME);
    } else {
        snprintf(gLogPath, sizeof(gLogPath), "%s", LOG_NAME);
    } // end of if
} // end of initLogPath

///////////////////////////////////////////////////////////////////////////////
// logEvent                                                                  //
// ========================================================================= //
// Input: const char *comment -> log comment without IP prefix               //
// Output: None                                                              //
// Purpose: Append server start/terminate line to logfile                    //
///////////////////////////////////////////////////////////////////////////////
void logEvent(const char *comment) {
    FILE *fp;
    time_t now;
    char *ct;
    char line[512];

    fp = fopen(gLogPath, "a");      // append mode
    if (fp == NULL) {
        return;
    } // end of if

    now = time(NULL);
    ct = ctime(&now);
    if (ct == NULL) {
        fclose(fp);
        return;
    } // end of if
    if (ct[strlen(ct) - 1] == '\n') {
        ct[strlen(ct) - 1] = '\0';
    } // end of if

    snprintf(line, sizeof(line), "%s %s\n", ct, comment);
    fputs(line, fp);
    fclose(fp);
} // end of logEvent

///////////////////////////////////////////////////////////////////////////////
// logClient                                                                 //
// ========================================================================= //
// Input: const char *user -> username or empty,                             //
//        const char *comment -> command or reply text                       //
// Output: None                                                              //
// Purpose: Append client session line to logfile                            //
///////////////////////////////////////////////////////////////////////////////
void logClient(const char *user, const char *comment) {
    FILE *fp;
    time_t now;
    char *ct;
    char line[1024];

    fp = fopen(gLogPath, "a");
    if (fp == NULL) {
        return;
    } // end of if

    now = time(NULL);
    ct = ctime(&now);
    if (ct == NULL) {
        fclose(fp);
        return;
    } // end of if
    if (ct[strlen(ct) - 1] == '\n') {
        ct[strlen(ct) - 1] = '\0';
    } // end of if

    // if user is not NULL and not empty, log user and comment, otherwise log comment only
    if (user != NULL && user[0] != '\0') {
        snprintf(line, sizeof(line), "%s [%s:%u] %s %s\n", ct, gSession.clientIp,
                 (unsigned)gSession.clientPort, user, comment);
    } else {
        snprintf(line, sizeof(line), "%s [%s:%u]  %s\n", ct, gSession.clientIp,
                 (unsigned)gSession.clientPort, comment);
    } // end of if

    fputs(line, fp);
    fclose(fp);
} // end of logClient

///////////////////////////////////////////////////////////////////////////////
// logSessionOut                                                             //
// ========================================================================= //
// Input: None                                                               //
// Output: None                                                              //
// Purpose: Log LOG_OUT and total service time on disconnect                   //
///////////////////////////////////////////////////////////////////////////////
void logSessionOut(void) {
    char comment[128];
    long elapsed;

    if (!gSession.loggedIn) {
        return;
    } // end of if

    elapsed = (long)(time(NULL) - gSession.sessionStart);
    snprintf(comment, sizeof(comment),
             "LOG_OUT [total service time : %ld sec]", elapsed);
    logClient(gSession.clientUser, comment);
} // end of logSessionOut

///////////////////////////////////////////////////////////////////////////////
// logCmdLine                                                                //
// ========================================================================= //
// Input: const char *line -> full command line text                         //
// Output: None                                                              //
// Purpose: Log received FTP command before processing                         //
///////////////////////////////////////////////////////////////////////////////
void logCmdLine(const char *line) {
    if (strncmp(line, "PASS", 4) == 0) {
        logClient("", "PASS ****");  // never write credentials to the log
    } else if (gSession.loggedIn) {
        logClient(gSession.clientUser, line);
    } else {
        logClient("", line);
    } // end of if
} // end of logCmdLine
