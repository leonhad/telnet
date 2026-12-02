#include "telnet.h"

#include <string.h>

/* NEW-ENVIRON subnegotiation bytes (RFC 1572). */
enum {
    NEWENV_IS = 0,
    NEWENV_SEND = 1,
    NEWENV_INFO = 2,
    NEWENV_VAR = 0,
    NEWENV_VALUE = 1,
    NEWENV_ESC = 2,
    NEWENV_USERVAR = 3
};

/* Telnet protocol bytes. */
enum {
    IAC = 255,
    DONT = 254,
    DO = 253,
    WONT = 252,
    WILL = 251,
    SB = 250,
    SE = 240,
    NOP = 241,
    DM = 242,
    BRK = 243,
    IP = 244,
    AO = 245,
    AYT = 246,
    EC = 247,
    EL = 248,
    GA = 249
};

typedef enum {
    STATE_DATA = 0,
    STATE_IAC,
    STATE_WILL,
    STATE_WONT,
    STATE_DO,
    STATE_DONT,
    STATE_SUB,
    STATE_SUB_IAC,
    STATE_SUB_DISCARD,
    STATE_SUB_DISCARD_IAC
} ParseState;

static void neg(Telnet *t, const unsigned char verb, const unsigned char opt) {
    (void) buf_putc_inline(&t->out, IAC);
    (void) buf_putc_inline(&t->out, verb);
    (void) buf_putc_inline(&t->out, opt);
}

static void literal(Telnet *t, const char *s) {
    (void) buf_append(&t->out, s, strlen(s));
}

/* Append data inside a subnegotiation, doubling IAC so a literal 0xff is not
 * mistaken for the start of a Telnet command (RFC 854/1073/1572). */
static void append_escaped(Telnet *t, const unsigned char *data, const size_t len) {
    size_t start = 0;
    for (size_t i = 0; i < len; ++i) {
        if (data[i] == IAC) {
            if (i > start) (void) buf_append(&t->out, data + start, i - start);
            (void) buf_putc_inline(&t->out, IAC);
            (void) buf_putc_inline(&t->out, IAC);
            start = i + 1;
        }
    }
    if (len > start) (void) buf_append(&t->out, data + start, len - start);
}

static void handle_will(Telnet *t, const unsigned char opt) {
    switch (opt) {
        case TEL_OPT_ECHO:
            t->remote_echo = 1;
            if (t->echo_mode == TELNET_ECHO_AUTO) {
                t->local_echo = 0;
            }
            neg(t, DO, opt);
            break;
        case TEL_OPT_SGA:
            neg(t, DO, opt);
            break;
        case TEL_OPT_STATUS:
            /* The client does not need server status reports. */
        default:
            /* Includes options we must never enable (LINEMODE, NAWS, TERM). */
            neg(t, DONT, opt);
            break;
    }
}

static void handle_wont(Telnet *t, const unsigned char opt) {
    if (opt == TEL_OPT_ECHO) {
        t->remote_echo = 0;
        if (t->echo_mode == TELNET_ECHO_AUTO) {
            t->local_echo = 1;
        }
    }
    /* RFC 854: WONT/DONT are acknowledgements here; do not answer them. */
}

static void handle_do(Telnet *t, const unsigned char opt) {
    switch (opt) {
        case TEL_OPT_SGA:
            neg(t, WILL, opt);
            break;
        case TEL_OPT_TERM:
            neg(t, WILL, opt);
            t->term_requested = 1;
            break;
        case TEL_OPT_NAWS:
            neg(t, WILL, opt);
            t->naws_requested = 1;
            break;
        case TEL_OPT_ENVIRON:
        case TEL_OPT_NEW_ENVIRON:
            /* Support the first environment option the server offers. Accepting
             * both makes some telnetd versions wait for a reply on the option
             * they did not send a SEND for. */
            if (t->env_negotiated != 0 && t->env_negotiated != opt) {
                neg(t, WONT, opt);
            } else {
                t->env_negotiated = opt;
                t->env_option = opt;
                neg(t, WILL, opt);
            }
            break;
        default:
            /* DO asks us to enable an option; the correct refusal is WONT, not
             * DONT. Answering DONT here makes real telnetd wait forever. */
            neg(t, WONT, opt);
            break;
    }
}

static void handle_dont(const Telnet *t, const unsigned char opt) {
    (void) t;
    (void) opt;
    /* No reply, to avoid acknowledgement loops. */
}

static void begin_subnegotiation(Telnet *t) {
    buf_clear(&t->sub);
    t->subopt = -1;
    t->state = STATE_SUB;
}

static int append_subnegotiation_byte(Telnet *t, const unsigned char c) {
    if (t->sub.len >= TELNET_MAX_SUBNEGOTIATION || buf_putc_inline(&t->sub, c) != 0) {
        buf_free(&t->sub);
        t->subopt = -1;
        t->state = STATE_SUB_DISCARD;
        return -1;
    }
    return 0;
}

/* Compare a NEW-ENVIRON variable name (between start and end) with name,
 * undoing ESC quoting (RFC 1572). */
static int newenv_name_is(const Telnet *t, size_t start, const size_t end,
                          const char *name) {
    size_t n = 0;

    for (size_t i = start; i < end; ++i) {
        unsigned char c = t->sub.data[i];
        if (c == NEWENV_ESC && i + 1 < end) {
            c = t->sub.data[++i];
        }
        if (name[n] == '\0' || c != (unsigned char) name[n]) {
            return 0;
        }
        ++n;
    }
    return name[n] == '\0';
}

/* Record which variables a NEW-ENVIRON SEND request actually asked for. A
 * SEND with no variable names asks for everything. */
static void parse_newenv_request(Telnet *t) {
    size_t i = 1;
    int all = 1;

    t->newenv_user_requested = 0;
    t->newenv_lang_requested = 0;

    while (i < t->sub.len) {
        const unsigned char kind = t->sub.data[i++];

        if (kind != NEWENV_VAR && kind != NEWENV_USERVAR) {
            continue;
        }
        all = 0;
        const size_t start = i;
        while (i < t->sub.len && t->sub.data[i] != NEWENV_VAR &&
               t->sub.data[i] != NEWENV_USERVAR) {
            if (t->sub.data[i] == NEWENV_ESC && i + 1 < t->sub.len) {
                ++i;
            }
            ++i;
        }
        const size_t end = i;

        if (end == start) {
            /* No name after VAR/USERVAR: send every variable we have. */
            t->newenv_user_requested = 1;
            t->newenv_lang_requested = 1;
            break;
        }
        if (newenv_name_is(t, start, end, "USER")) {
            t->newenv_user_requested = 1;
        }
        if (newenv_name_is(t, start, end, "LANG")) {
            t->newenv_lang_requested = 1;
        }
    }

    if (all) {
        t->newenv_user_requested = 1;
        t->newenv_lang_requested = 1;
    }
}

static void finish_subnegotiation(Telnet *t) {
    if (t->subopt == TEL_OPT_TERM) {
        t->term_requested = 1;
    } else if (t->subopt == TEL_OPT_NAWS) {
        t->naws_requested = 1;
    } else if ((t->subopt == TEL_OPT_NEW_ENVIRON ||
                t->subopt == TEL_OPT_ENVIRON) && t->sub.len > 0 &&
               t->sub.data[0] == NEWENV_SEND) {
        t->newenv_requested = 1;
        t->env_option = t->subopt;
        parse_newenv_request(t);
    }
    buf_clear(&t->sub);
    t->subopt = -1;
    t->state = STATE_DATA;
}

static void handle_command(Telnet *t, const unsigned char c) {
    unsigned char next_state;

    switch (c) {
        case WILL: next_state = STATE_WILL;
            break;
        case WONT: next_state = STATE_WONT;
            break;
        case DO: next_state = STATE_DO;
            break;
        case DONT: next_state = STATE_DONT;
            break;
        case SB: next_state = STATE_SUB;
            buf_clear(&t->sub);
            t->subopt = -1;
            break;
        case IAC:
            (void) buf_putc_inline(&t->text, IAC);
            t->state = STATE_DATA;
            return;
        case AYT:
            literal(t, "Yes\r\n");
            t->state = STATE_DATA;
            return;
        case NOP:
        case DM:
        case BRK:
        case IP:
        case AO:
        case EC:
        case EL:
        case GA:
        case SE:
        default:
            t->state = STATE_DATA;
            return;
    }
    t->state = (ParseState) next_state;
}

void telnet_init(Telnet *t, const char *term, const int echo_mode) {
    memset(t, 0, sizeof(*t));
    t->state = STATE_DATA;
    t->subopt = -1;
    t->env_option = TEL_OPT_NEW_ENVIRON;
    t->echo_mode = echo_mode;
    t->local_echo = echo_mode != TELNET_ECHO_OFF;
    t->remote_echo = 0;

    if (term != NULL && *term != '\0') {
        size_t i;
        for (i = 0; term[i] != '\0' && i + 1 < sizeof(t->term); ++i) {
            t->term[i] = term[i];
        }

        t->term[i] = '\0';
    } else {
        memcpy(t->term, "xterm", 6);
    }
}

void telnet_set_user(Telnet *t, const char *user) {
    size_t i;

    t->user[0] = '\0';
    if (user == NULL) {
        return;
    }
    for (i = 0; user[i] != '\0' && i + 1 < sizeof(t->user); ++i) {
        t->user[i] = user[i];
    }
    t->user[i] = '\0';
}

void telnet_free(Telnet *t) {
    buf_free(&t->out);
    buf_free(&t->text);
    buf_free(&t->sub);
}

void telnet_feed(Telnet *t, const unsigned char *data, const size_t len) {
    for (size_t i = 0; i < len; ++i) {
        const unsigned char c = data[i];

        switch (t->state) {
            case STATE_DATA:
                if (c == IAC) {
                    t->state = STATE_IAC;
                } else {
                    size_t start = i;
                    while (i + 1 < len && data[i + 1] != IAC) {
                        ++i;
                    }
                    (void) buf_append(&t->text, data + start, i - start + 1);
                }
                break;

            case STATE_IAC:
                handle_command(t, c);
                break;

            case STATE_WILL:
                handle_will(t, c);
                t->state = STATE_DATA;
                break;

            case STATE_WONT:
                handle_wont(t, c);
                t->state = STATE_DATA;
                break;

            case STATE_DO:
                handle_do(t, c);
                t->state = STATE_DATA;
                break;

            case STATE_DONT:
                handle_dont(t, c);
                t->state = STATE_DATA;
                break;

            case STATE_SUB:
                if (c == IAC) {
                    t->state = STATE_SUB_IAC;
                } else if (t->subopt < 0) {
                    t->subopt = c;
                } else {
                    (void) append_subnegotiation_byte(t, c);
                }
                break;

            case STATE_SUB_IAC:
                if (c == SE) {
                    finish_subnegotiation(t);
                } else if (c == IAC) {
                    if (append_subnegotiation_byte(t, IAC) == 0) {
                        t->state = STATE_SUB;
                    }
                } else {
                    /* Malformed subnegotiation: resynchronize. */
                    buf_clear(&t->sub);
                    t->subopt = -1;
                    if (c == SB) {
                        begin_subnegotiation(t);
                    } else {
                        t->state = STATE_DATA;
                    }
                }
                break;

            case STATE_SUB_DISCARD:
                if (c == IAC) {
                    t->state = STATE_SUB_DISCARD_IAC;
                }
                break;

            case STATE_SUB_DISCARD_IAC:
                if (c == SE) {
                    t->state = STATE_DATA;
                } else if (c == IAC) {
                    t->state = STATE_SUB_DISCARD;
                } else if (c == SB) {
                    begin_subnegotiation(t);
                } else {
                    t->state = STATE_DATA;
                }
                break;

            default:
                break;
        }
    }
}

void telnet_send_naws(Telnet *t, int cols, int rows) {
    unsigned char size[4];

    if (cols < 0) cols = 0;
    if (rows < 0) rows = 0;
    if (cols > 65535) cols = 65535;
    if (rows > 65535) rows = 65535;

    size[0] = (unsigned char) (cols >> 8);
    size[1] = (unsigned char) (cols & 0xff);
    size[2] = (unsigned char) (rows >> 8);
    size[3] = (unsigned char) (rows & 0xff);

    (void) buf_putc_inline(&t->out, IAC);
    (void) buf_putc_inline(&t->out, SB);
    (void) buf_putc_inline(&t->out, TEL_OPT_NAWS);
    append_escaped(t, size, sizeof(size));
    (void) buf_putc_inline(&t->out, IAC);
    (void) buf_putc_inline(&t->out, SE);
}

void telnet_send_term(Telnet *t) {
    (void) buf_putc_inline(&t->out, IAC);
    (void) buf_putc_inline(&t->out, SB);
    (void) buf_putc_inline(&t->out, TEL_OPT_TERM);
    (void) buf_putc_inline(&t->out, 0); /* IS */
    append_escaped(t, (const unsigned char *) t->term, strlen(t->term));
    (void) buf_putc_inline(&t->out, IAC);
    (void) buf_putc_inline(&t->out, SE);
}

/* Append a NEW-ENVIRON name or value. VAR, VALUE, ESC and USERVAR bytes inside
 * the data must be quoted with ESC; IAC is doubled as in every subnegotiation. */
static void append_env_text(Telnet *t, const char *s) {
    for (size_t i = 0; s[i] != '\0'; ++i) {
        const unsigned char c = (unsigned char) s[i];
        if (c == IAC) {
            (void) buf_putc_inline(&t->out, IAC);
        } else if (c <= NEWENV_USERVAR) {
            (void) buf_putc_inline(&t->out, NEWENV_ESC);
        }
        (void) buf_putc_inline(&t->out, c);
    }
}

static void append_env(Telnet *t, const char *name, const char *value) {
    (void) buf_putc_inline(&t->out, NEWENV_VAR);
    append_env_text(t, name);
    (void) buf_putc_inline(&t->out, NEWENV_VALUE);
    append_env_text(t, value);
}

void telnet_send_newenv(Telnet *t) {
    static const char user[] = "USER";
    static const char lang[] = "LANG";
    static const char utf8[] = "C.UTF-8";

    (void) buf_putc_inline(&t->out, IAC);
    (void) buf_putc_inline(&t->out, SB);
    (void) buf_putc_inline(&t->out, (unsigned char) t->env_option);
    (void) buf_putc_inline(&t->out, NEWENV_IS);
    if (t->newenv_user_requested && t->user[0] != '\0') {
        append_env(t, user, t->user);
    }
    if (t->newenv_lang_requested) {
        append_env(t, lang, utf8);
    }
    (void) buf_putc_inline(&t->out, IAC);
    (void) buf_putc_inline(&t->out, SE);
}

void telnet_send_data(Telnet *t, const unsigned char *data, const size_t len) {
    size_t start = 0;
    for (size_t i = 0; i < len; ++i) {
        if (data[i] == IAC) {
            if (i > start) (void) buf_append(&t->out, data + start, i - start);
            (void) buf_putc_inline(&t->out, IAC);
            (void) buf_putc_inline(&t->out, IAC);
            start = i + 1;
        }
    }
    if (len > start) (void) buf_append(&t->out, data + start, len - start);
}
