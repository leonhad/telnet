#ifndef TELNET_TELNET_H
#define TELNET_TELNET_H

#include "bytebuf.h"

#include <stddef.h>

/* Telnet option codes (RFC 854 and friends). */
enum {
    TEL_OPT_ECHO = 1,
    TEL_OPT_SGA = 3,
    TEL_OPT_STATUS = 5,
    TEL_OPT_TERM = 24,
    TEL_OPT_NAWS = 31,
    TEL_OPT_LINEMODE = 34,
    TEL_OPT_ENVIRON = 36,
    TEL_OPT_NEW_ENVIRON = 39
};

enum {
    TELNET_MAX_SUBNEGOTIATION = 4096
};

enum {
    TELNET_ECHO_AUTO = 0,
    TELNET_ECHO_ON = 1,
    TELNET_ECHO_OFF = 2
};

typedef struct {
    ByteBuf out; /* protocol reply bytes, ready to send */
    ByteBuf text; /* display bytes extracted from the stream */
    ByteBuf sub; /* subnegotiation payload being collected */

    int state;
    int subopt; /* -1 until the subnegotiation option byte is seen */

    int echo_mode;
    int local_echo;
    int remote_echo;

    int naws_requested;
    int term_requested;
    int newenv_requested;
    int newenv_user_requested;
    int newenv_lang_requested;
    int env_option; /* NEW_ENVIRON or ENVIRON, matching the server's request */
    int env_negotiated; /* 0, ENVIRON or NEW_ENVIRON once one is accepted */

    char term[64];
    char user[128];
} Telnet;

void telnet_init(Telnet *t, const char *term, int echo_mode);

void telnet_free(Telnet *t);

/* Set the login name advertised through NEW-ENVIRON/ENVIRON USER. */
void telnet_set_user(Telnet *t, const char *user);

/* Feed bytes received from the server. Replies land in t->out, printable
 * data lands in t->text. The parser keeps its state across calls. */
void telnet_feed(Telnet *t, const unsigned char *data, size_t len);

/* Queue protocol requests/replies in t->out. */
void telnet_send_naws(Telnet *t, int cols, int rows);

void telnet_send_term(Telnet *t);

void telnet_send_newenv(Telnet *t);

/* Escape IAC bytes and queue user input in t->out. */
void telnet_send_data(Telnet *t, const unsigned char *data, size_t len);

#endif /* TELNET_TELNET_H */
