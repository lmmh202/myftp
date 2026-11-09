// output and string helpers

#include "control.h"

///////////////////////////////////////////////////////////////////////////////
// writeError                                                                //
// ========================================================================= //
// Input: const char *msg -> error message                                   //
// Output: None                                                              //
// Purpose: Write message to stderr with write()                             //
///////////////////////////////////////////////////////////////////////////////
void writeError(const char *msg) {
    if (write(STDERR_FILENO, msg, strlen(msg)) < 0) {
        return;                      // terminal output is best-effort
    } // end of if
} // end of writeError

///////////////////////////////////////////////////////////////////////////////
// writeStr                                                                  //
// ========================================================================= //
// Input: const char *msg -> null-terminated string                          //
// Output: None                                                              //
// Purpose: Write full string to stdout                                      //
///////////////////////////////////////////////////////////////////////////////
void writeStr(const char *msg) {
    if (write(STDOUT_FILENO, msg, strlen(msg)) < 0) {
        return;                      // terminal output is best-effort
    } // end of if
} // end of writeStr

///////////////////////////////////////////////////////////////////////////////
// stripNewline                                                              //
// ========================================================================= //
// Input: char *s -> mutable input line                                      //
// Output: None                                                              //
// Purpose: Remove trailing newline from fgets buffer                          //
///////////////////////////////////////////////////////////////////////////////
void stripNewline(char *s) {
    size_t len = strlen(s);

    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r')) {
        s[len - 1] = '\0';
        len--;
    } // end of while
} // end of stripNewline
