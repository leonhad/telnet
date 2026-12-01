#include "port.h"
#include "special.h"
#include "telnet.h"
#include "tls.h"
#include "utf8.h"

#include <ctype.h>
#include <locale.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <netinet/tcp.h>
#include <sys/select.h>
#endif

#define INPUT_CHUNK 4096
#define ESC_CHAR 0x1d /* Ctrl-] */

static volatile sig_atomic_t g_stop = 0;

#ifndef _WIN32
static void on_signal(int sig) {
    (void) sig;
    g_stop = 1;
}
#endif

static void print_help(const char *prog) {
    printf("Usage: %s [options] <host> [port]\n"
           "\n"
           "Connect to a Telnet server (default port: 23).\n"
           "\n"
           "Options:\n"
           "  -4, --ipv4        Force IPv4\n"
           "  -6, --ipv6        Force IPv6\n"
           "  -t, --term NAME   Terminal type to advertise (default: $TERM or xterm)\n"
           "  -l, --login USER  Advertise USER through Telnet NEW-ENVIRON/ENVIRON\n"
           "      --tls         Wrap the session in TLS (default port: 992)\n"
           "      --insecure    Do not verify the server certificate (with --tls)\n"
           "      --echo        Always echo typed characters locally\n"
           "      --no-echo     Never echo typed characters locally\n"
           "  -h, --help        Show this help and exit\n"
           "  -v, --version     Show version and exit\n"
           "\n"
           "While connected, press Ctrl-] for a local command prompt\n"
           "(quit, close, help, status, term NAME).\n",
           prog);
}

static int ieq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char) *a) != tolower((unsigned char) *b)) {
            return 0;
        }
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

#ifndef _WIN32
/* Wait until sock is readable/writable, or the timeout expires. Returns 0 when
 * ready, -1 on timeout, error or an fd select cannot represent. */
static int wait_fd(const NetSocket sock, const int for_write, const int timeout_ms) {
    for (;;) {
        fd_set fds;
        struct timeval tv;
        struct timeval *tvp = NULL;
        int n;

        if (sock < 0 || sock >= FD_SETSIZE) {
            errno = EINVAL;
            return -1;
        }
        FD_ZERO(&fds);
        FD_SET(sock, &fds);
        if (timeout_ms >= 0) {
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            tvp = &tv;
        }
        n = select(sock + 1, for_write ? NULL : &fds,
                   for_write ? &fds : NULL, NULL, tvp);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n == 0) {
            errno = ETIMEDOUT;
        }
        return n > 0 ? 0 : -1;
    }
}
#endif

/* Connect with a bounded wait. Windows keeps the socket blocking (its TLS
 * handshake and WSAEventSelect paths depend on that); POSIX sockets stay
 * non-blocking so every later send/recv is covered by select deadlines. */
static int connect_with_timeout(const NetSocket sock, const struct sockaddr *addr,
                                const socklen_t addrlen, const int timeout_ms) {
#ifdef _WIN32
    (void) timeout_ms;
    (void) net_set_blocking(sock, 1);
    return connect(sock, addr, (int) addrlen);
#else
    int error = 0;
    socklen_t error_len = sizeof(error);

    if (net_set_blocking(sock, 0) != 0) {
        return -1;
    }
    if (connect(sock, addr, addrlen) == 0) {
        return 0;
    }
    if (errno != EINPROGRESS) {
        return -1;
    }
    if (wait_fd(sock, 1, timeout_ms) != 0) {
        errno = ETIMEDOUT;
        return -1;
    }
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &error_len) != 0) {
        return -1;
    }
    if (error != 0) {
        errno = error;
        return -1;
    }
    return 0;
#endif
}

static NetSocket connect_to(const char *host, const char *port, const int family) {
    struct addrinfo hints;
    struct addrinfo *result;
    NetSocket sock = NET_BAD_SOCKET;
    int last_error = 0;
    char error_buffer[256];

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    if (getaddrinfo(host, port, &hints, &result) != 0) {
        fprintf(stderr, "telnet: cannot resolve %s:%s\n", host, port);
        return NET_BAD_SOCKET;
    }

    /* getaddrinfo typically returns IPv6 first. On many home networks that
     * address is reachable only as a filtered route, so trying it first adds a
     * multi-second timeout before falling back to IPv4. Prefer IPv4 unless the
     * user explicitly requested IPv6, then try the other family. */
    for (int pass = 0; pass < (family == AF_UNSPEC ? 2 : 1) &&
                       sock == NET_BAD_SOCKET; ++pass) {
        const int want = family != AF_UNSPEC ? family : pass == 0 ? AF_INET : AF_INET6;

        for (const struct addrinfo *rp = result; rp != NULL; rp = rp->ai_next) {
            char one = 1;

            if (rp->ai_family != want) {
                continue;
            }

            sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
            if (sock == NET_BAD_SOCKET) {
                last_error = net_last_error();
                continue;
            }

            if (connect_with_timeout(sock, rp->ai_addr,
                                     (socklen_t) rp->ai_addrlen, 10000) == 0) {
                /* Telnet sends many tiny writes; avoid Nagle/delayed-ACK
                 * stalls during negotiation and keystrokes. */
                (void) setsockopt(sock, IPPROTO_TCP, TCP_NODELAY,
                                  &one, sizeof(one));
                break;
            }

            last_error = net_last_error();
            net_close(sock);
            sock = NET_BAD_SOCKET;
        }
    }
    freeaddrinfo(result);

    if (sock == NET_BAD_SOCKET) {
        net_format_error(last_error, error_buffer, sizeof(error_buffer));
        fprintf(stderr, "telnet: cannot connect to %s:%s: %s\n",
                host, port, error_buffer);
    }
    return sock;
}

static int would_block(void) {
#ifdef _WIN32
    return net_last_error() == WSAEWOULDBLOCK;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

/* Windows sockets stay non-blocking after WSAEventSelect, so sends must be
 * prepared for WSAEWOULDBLOCK. POSIX sockets are non-blocking too; both wait a
 * bounded time so a peer that stops reading cannot hang the client. */
static int wait_writable(const NetSocket sock) {
#ifdef _WIN32
    fd_set write_fds;
    struct timeval tv;

    FD_ZERO(&write_fds);
    FD_SET(sock, &write_fds);
    tv.tv_sec = 0;
    tv.tv_usec = 200000;
    return select(0, NULL, &write_fds, NULL, &tv) > 0 ? 0 : -1;
#else
    return wait_fd(sock, 1, 200);
#endif
}

static int transport_send(TlsContext *tls, const NetSocket sock,
                          const unsigned char *buf, const size_t len) {
    if (tls != NULL) {
        return tls_send(tls, buf, len);
    }

    for (;;) {
        const int n = send(sock, (const char *) buf, (int) len, 0);
        if (n >= 0) {
            return n;
        }
        if (!would_block() || wait_writable(sock) != 0) {
            return -1;
        }
    }
}

static int transport_recv(TlsContext *tls, const NetSocket sock, unsigned char *buf, const size_t len) {
    if (tls != NULL) {
        return tls_recv(tls, buf, len);
    }

    const int n = recv(sock, (char *) buf, (int) len, 0);
    if (n < 0 && would_block()) {
        return NET_WOULD_BLOCK;
    }

    return n;
}

static int flush_out(Telnet *tel, TlsContext *tls, const NetSocket sock) {
    size_t offset = 0;
    char error_buffer[256];

    while (offset < tel->out.len) {
        const int n = transport_send(tls, sock, tel->out.data + offset,
                                     tel->out.len - offset);
        if (n <= 0) {
            if (tls != NULL) {
                fprintf(stderr, "telnet: send failed: %s\n", tls_error(tls));
            } else {
                net_format_error(net_last_error(), error_buffer, sizeof(error_buffer));
                fprintf(stderr, "telnet: send failed: %s\n", error_buffer);
            }
            return -1;
        }
        offset += (size_t) n;
    }
    buf_clear(&tel->out);
    return 0;
}

/* Render the Network Virtual Terminal stream: CRLF is a newline, CR NUL is a
 * bare carriage return, and a lone LF is treated as a newline. */
static void display_text(PortTerminal *term, Telnet *tel, int *last_cr) {
    static const unsigned char crlf[] = {'\r', '\n'};

    for (size_t i = 0; i < tel->text.len; ++i) {
        unsigned char c = tel->text.data[i];

        if (c == '\r') {
            /* NVT CR starts either CRLF (newline) or CR NUL (bare CR). Emit
             * the CR now and decide what to do with the next byte. */
            port_write_utf8(term, &c, 1);
            *last_cr = 1;
        } else if (c == '\n') {
            /* A LF after CR completes the newline; only the LF is needed
             * because the CR was already written. A lone LF needs both. */
            if (*last_cr) {
                port_write_utf8(term, &c, 1);
            } else {
                port_write_utf8(term, crlf, sizeof(crlf));
            }
            *last_cr = 0;
        } else if (c == '\0') {
            /* NVT padding after CR; stray NULs are not printable either. */
            *last_cr = 0;
        } else {
            port_write_utf8(term, &c, 1);
            *last_cr = 0;
        }
    }
    if (tel->text.len > 0) {
        port_flush_utf8(term);
    }
    buf_clear(&tel->text);
}

#define ECHO_WIDTH_MAX 256

/* Tracks the UTF-8 units accumulated from input and the columns occupied by
 * locally echoed text, so backspace erases a whole character. */
typedef struct {
    unsigned char seq[4];
    size_t len;
    size_t expected;
    unsigned char widths[ECHO_WIDTH_MAX]; /* ring of recent column widths */
    size_t width_count;
    size_t width_pos;
} EchoState;

static void echo_init(EchoState *e) {
    memset(e, 0, sizeof(*e));
}

/* Remember the column width of one echoed codepoint. The ring keeps the most
 * recent ECHO_WIDTH_MAX widths correct even on very long input lines. */
static void echo_record_width(EchoState *e, const int width) {
    if (width <= 0) {
        return;
    }
    e->widths[e->width_pos] = (unsigned char) width;
    e->width_pos = (e->width_pos + 1) % ECHO_WIDTH_MAX;
    if (e->width_count < ECHO_WIDTH_MAX) {
        ++e->width_count;
    }
}

static size_t echo_pop_width(EchoState *e) {
    size_t width = 1;

    if (e->width_count > 0) {
        e->width_pos = (e->width_pos + ECHO_WIDTH_MAX - 1) % ECHO_WIDTH_MAX;
        width = e->widths[e->width_pos];
        --e->width_count;
    }
    return width;
}

static void echo_erase(PortTerminal *term, EchoState *e, int *last_cr) {
    static const unsigned char backspace[] = {'\b'};
    static const unsigned char space[] = {' '};
    size_t width = echo_pop_width(e);
    size_t i;

    for (i = 0; i < width; ++i) {
        port_write_utf8(term, backspace, 1);
    }
    for (i = 0; i < width; ++i) {
        port_write_utf8(term, space, 1);
    }
    for (i = 0; i < width; ++i) {
        port_write_utf8(term, backspace, 1);
    }
    *last_cr = 0;
    port_flush_utf8(term);
}

/* Echoes one input byte. Returns 1 when the byte belongs to displayed text. */
static int echo_feed(PortTerminal *term, EchoState *e, const unsigned char c, int *last_cr) {
    static const unsigned char crlf[] = {'\r', '\n'};
    int width;

    if (e->len > 0) {
        e->seq[e->len++] = c;
        if (e->len < e->expected) {
            return 1;
        }

        const size_t n = utf8_seqlen(e->seq, e->len);
        width = n == e->len ? utf8_width(e->seq, e->len) : -1;
        e->len = 0;
        e->expected = 0;
        if (width >= 0) {
            port_write_utf8(term, e->seq, n);
            echo_record_width(e, width);
            *last_cr = 0;
            port_flush_utf8(term);
        }
        return width >= 0;
    }

    if (c == '\r' || c == '\n') {
        if (!(*last_cr && c == '\n')) {
            port_write_utf8(term, crlf, sizeof(crlf));
        }
        *last_cr = c == '\r' ? 1 : 0;
        e->width_count = 0;
        e->width_pos = 0;
        port_flush_utf8(term);
        return 0;
    }
    if (c == '\b' || c == 0x7f) {
        echo_erase(term, e, last_cr);
        return 0;
    }

    e->expected = utf8_expected(c);
    if (e->expected == 0) {
        return 0;
    }
    if (e->expected == 1) {
        width = utf8_width(&c, 1);
        e->expected = 0;
        if (width >= 0) {
            port_write_utf8(term, &c, 1);
            echo_record_width(e, width);
            *last_cr = 0;
            port_flush_utf8(term);
        }
        return width >= 0;
    }
    e->seq[0] = c;
    e->len = 1;
    return 1;
}

static int pump_socket(PortTerminal *term, const NetSocket sock, TlsContext *tls,
                       Telnet *tel, int *last_cr, const int *cols, const int *rows) {
    unsigned char buf[INPUT_CHUNK];
    char error_buffer[256];
    const int n = transport_recv(tls, sock, buf, sizeof(buf));

    if (n == NET_WOULD_BLOCK) {
        return 0;
    }

    if (n < 0) {
        if (tls != NULL) {
            fprintf(stderr, "telnet: receive failed: %s\r\n", tls_error(tls));
        } else {
            net_format_error(net_last_error(), error_buffer, sizeof(error_buffer));
            fprintf(stderr, "telnet: receive failed: %s\r\n", error_buffer);
        }
        return -1;
    }

    if (n == 0) {
        fputs("\r\nConnection closed by foreign host.\r\n", stdout);
        return -1;
    }

    telnet_feed(tel, buf, (size_t) n);
    if (tel->naws_requested) {
        telnet_send_naws(tel, *cols, *rows);
        tel->naws_requested = 0;
    }
    if (tel->term_requested) {
        telnet_send_term(tel);
        tel->term_requested = 0;
    }
    if (tel->newenv_requested) {
        telnet_send_newenv(tel);
        tel->newenv_requested = 0;
    }
    if (flush_out(tel, tls, sock) != 0) {
        return -1;
    }
    display_text(term, tel, last_cr);
    return 0;
}

typedef enum {
    CMD_AGAIN,
    CMD_RESUME,
    CMD_QUIT
} CommandResult;

static void print_command_help(void) {
    fputs("\r\nCommands:\r\n"
          "  quit, q, exit     Close the connection and exit\r\n"
          "  close, c          Close the connection and exit\r\n"
          "  status, s         Show connection information\r\n"
          "  term NAME         Change the advertised terminal type\r\n"
          "  help, ?           Show this list\r\n"
          "  <empty>           Return to the session\r\n",
          stdout);
}

static void print_status(Telnet *tel, const int cols, const int rows) {
    fprintf(stdout,
            "\r\n  Terminal:    %s\r\n"
            "  Window:      %d x %d\r\n"
            "  Local echo:  %s\r\n"
            "  Remote echo: %s\r\n",
            tel->term, cols, rows,
            tel->local_echo ? "on" : "off",
            tel->remote_echo ? "on" : "off");
}

static CommandResult command_mode(PortTerminal *term, const NetSocket sock, TlsContext *tls,
                                  Telnet *tel, int *cols, int *rows, int *last_cr) {
    for (;;) {
        ByteBuf line = {0};
        EchoState echo;
        int done = 0;
        CommandResult result = CMD_AGAIN;

        echo_init(&echo);
        fputs("\r\ntelnet> ", stdout);
        fflush(stdout);

        while (!done && !g_stop) {
            unsigned char buf[INPUT_CHUNK];
            int stdin_ready = 0;
            int sock_ready = 0;
            int resized = 0;

            const size_t pending = tls_pending(tls);
            if (tls_failed(tls)) {
                fprintf(stderr, "telnet: receive failed: %s\r\n", tls_error(tls));
                result = CMD_QUIT;
                break;
            }
            if (port_wait(term, sock, pending > 0 ? 0 : 100,
                          &stdin_ready, &sock_ready, &resized) != 0) {
                result = CMD_QUIT;
                break;
            }
            if (pending > 0) {
                sock_ready = 1;
            }
            if (resized) {
                port_get_size(cols, rows);
                telnet_send_naws(tel, *cols, *rows);
                if (flush_out(tel, tls, sock) != 0) {
                    result = CMD_QUIT;
                    break;
                }
            }
            if (sock_ready && pump_socket(term, sock, tls, tel, last_cr, cols, rows) != 0) {
                result = CMD_QUIT;
                break;
            }
            if (!stdin_ready) {
                continue;
            }

            const int n = port_read_input(term, buf, sizeof(buf));
            if (n < 0) {
                result = CMD_QUIT;
                break;
            }
            if (n == 0) {
                continue;
            }

            for (int i = 0; i < n && !done; ++i) {
                const unsigned char c = buf[i];

                if (c == '\r' || c == '\n') {
                    (void) echo_feed(term, &echo, c, last_cr);
                    done = 1;
                } else if (c == '\b' || c == 0x7f) {
                    if (line.len > 0) {
                        line.len = utf8_prev(line.data, line.len);
                        echo_erase(term, &echo, last_cr);
                    }
                } else if (echo_feed(term, &echo, c, last_cr)) {
                    (void) buf_putc(&line, c);
                }
            }
        }

        if (result == CMD_QUIT || g_stop) {
            buf_free(&line);
            return CMD_QUIT;
        }

        if (buf_putc(&line, '\0') == 0) {
            ByteBuf decoded = {0};

            if (special_decode_string((const char *) line.data, &decoded) != 0 ||
                buf_putc(&decoded, '\0') != 0) {
                buf_free(&decoded);
                buf_free(&line);
                return CMD_QUIT;
            }

            char *cmd = (char *) decoded.data;
            while (*cmd != '\0' && isspace((unsigned char) *cmd)) {
                ++cmd;
            }

            char *arg = cmd + strlen(cmd);
            while (arg > cmd && isspace((unsigned char) arg[-1])) {
                --arg;
            }
            *arg = '\0';

            arg = cmd;
            while (*arg != '\0' && !isspace((unsigned char) *arg)) {
                ++arg;
            }
            if (*arg != '\0') {
                *arg++ = '\0';
                while (*arg != '\0' && isspace((unsigned char) *arg)) {
                    ++arg;
                }
            }

            if (*cmd == '\0' || ieq(cmd, "resume") || ieq(cmd, "r")) {
                result = CMD_RESUME;
            } else if (ieq(cmd, "quit") || ieq(cmd, "q") ||
                       ieq(cmd, "exit") || ieq(cmd, "close") || ieq(cmd, "c")) {
                result = CMD_QUIT;
            } else if (ieq(cmd, "help") || strcmp(cmd, "?") == 0) {
                print_command_help();
            } else if (ieq(cmd, "status") || ieq(cmd, "s")) {
                print_status(tel, *cols, *rows);
            } else if (ieq(cmd, "term") && *arg != '\0') {
                size_t j;
                for (j = 0; arg[j] != '\0' && j + 1 < sizeof(tel->term); ++j) {
                    tel->term[j] = arg[j];
                }
                tel->term[j] = '\0';
                telnet_send_term(tel);
                if (flush_out(tel, tls, sock) != 0) {
                    result = CMD_QUIT;
                }
            } else {
                fputs("\r\ntelnet: unknown command (try 'help')\r\n", stdout);
            }
            buf_free(&decoded);
        }

        buf_free(&line);
        if (result != CMD_AGAIN) {
            return result;
        }
    }
}

int main(int argc, char **argv) {
    const char *prog = argc > 0 ? argv[0] : "telnet";
    const char *host = NULL;
    const char *port = "23";
    const char *term_override = NULL;
    const char *login_user = NULL;
    const char *term;
    int positional = 0;
    int port_explicit = 0;
    int family = AF_UNSPEC;
    int echo_mode = TELNET_ECHO_AUTO;
    int use_tls = 0;
    int verify_cert = 1;
    int cols = 80;
    int rows = 24;
    int last_cr = 0;
    int quit = 0;
    int i;
    char errbuf[256];
    NetSocket sock;
    PortTerminal *terminal;
    TlsContext *tls = NULL;
    Telnet tel;
    EchoState echo_state;
    SpecialState special;

    (void) setlocale(LC_ALL, "");
    echo_init(&echo_state);
    special_init(&special);

    for (i = 1; i < argc; ++i) {
        const char *arg = argv[i];

        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            print_help(prog);
            return 0;
        }
        if (strcmp(arg, "-v") == 0 || strcmp(arg, "--version") == 0) {
            puts("telnet 1.0");
            return 0;
        }
        if (strcmp(arg, "-4") == 0 || strcmp(arg, "--ipv4") == 0) {
            family = AF_INET;
        } else if (strcmp(arg, "-6") == 0 || strcmp(arg, "--ipv6") == 0) {
            family = AF_INET6;
        } else if (strcmp(arg, "--tls") == 0) {
            use_tls = 1;
        } else if (strcmp(arg, "--insecure") == 0) {
            verify_cert = 0;
        } else if (strcmp(arg, "--echo") == 0) {
            echo_mode = TELNET_ECHO_ON;
        } else if (strcmp(arg, "--no-echo") == 0) {
            echo_mode = TELNET_ECHO_OFF;
        } else if (strcmp(arg, "-t") == 0 || strcmp(arg, "--term") == 0) {
            if (++i >= argc) {
                fprintf(stderr, "telnet: %s requires a terminal name\n", arg);
                return 1;
            }
            term_override = argv[i];
        } else if (strcmp(arg, "-l") == 0 || strcmp(arg, "--login") == 0) {
            if (++i >= argc) {
                fprintf(stderr, "telnet: %s requires a user name\n", arg);
                return 1;
            }
            login_user = argv[i];
        } else if (arg[0] == '-' && arg[1] != '\0') {
            fprintf(stderr, "telnet: unknown option '%s' (try --help)\n", arg);
            return 1;
        } else if (positional == 0) {
            host = arg;
            positional = 1;
        } else if (positional == 1) {
            port = arg;
            port_explicit = 1;
            positional = 2;
        } else {
            fprintf(stderr, "telnet: too many arguments (try --help)\n");
            return 1;
        }
    }

    if (host == NULL) {
        print_help(prog);
        return 1;
    }
    if (!port_explicit) {
        port = use_tls ? "992" : "23";
    }
    if (!use_tls && !verify_cert) {
        fprintf(stderr, "telnet: --insecure only applies with --tls\n");
        return 1;
    }

#ifndef _WIN32
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_signal;
        sigemptyset(&sa.sa_mask);
        /* Restore the terminal on externally delivered signals too. Keyboard
         * Ctrl-C is data in raw mode, so these only arrive from outside. */
        sigaction(SIGTERM, &sa, NULL);
        sigaction(SIGINT, &sa, NULL);
        sigaction(SIGQUIT, &sa, NULL);
        sigaction(SIGHUP, &sa, NULL);
        /* A peer that resets the connection must not kill the client before
         * the terminal modes are restored. */
        signal(SIGPIPE, SIG_IGN);
    }
#endif

    if (net_init() != 0) {
        net_format_error(net_last_error(), errbuf, sizeof(errbuf));
        fprintf(stderr, "telnet: network initialisation failed: %s\n", errbuf);
        return 1;
    }

    sock = connect_to(host, port, family);
    if (sock == NET_BAD_SOCKET) {
        net_cleanup();
        return 1;
    }

    if (use_tls) {
        tls = tls_connect(sock, host, verify_cert, errbuf, sizeof(errbuf));
        if (tls == NULL) {
            fprintf(stderr, "telnet: %s\n", errbuf);
            net_close(sock);
            net_cleanup();
            return 1;
        }
    }

    terminal = port_terminal_enter();
    if (terminal == NULL) {
        fprintf(stderr, "telnet: terminal mode unavailable (stdin/stdout must be a TTY)\r\n");
        tls_free(tls);
        net_close(sock);
        net_cleanup();
        return 1;
    }

    port_get_size(&cols, &rows);
    term = term_override != NULL ? term_override : getenv("TERM");
    telnet_init(&tel, term, echo_mode);
    telnet_set_user(&tel, login_user);
    telnet_send_term(&tel);
    telnet_send_naws(&tel, cols, rows);
    if (flush_out(&tel, tls, sock) != 0) {
        quit = 1;
    }

    fprintf(stdout, "Connected to %s:%s%s. Escape character is '^]'.\r\n\r\n",
            host, port, use_tls ? " (TLS)" : "");
    fflush(stdout);

    while (!quit && !g_stop) {
        unsigned char buf[INPUT_CHUNK];
        ByteBuf pending = {0};
        int stdin_ready = 0;
        int sock_ready = 0;
        int resized = 0;
        size_t tls_ready;

        tls_ready = tls_pending(tls);
        if (tls_failed(tls)) {
            fprintf(stderr, "telnet: receive failed: %s\r\n", tls_error(tls));
            break;
        }
        if (port_wait(terminal, sock, tls_ready > 0 ? 0 : 200,
                      &stdin_ready, &sock_ready, &resized) != 0) {
            if (!g_stop) {
                net_format_error(net_last_error(), errbuf, sizeof(errbuf));
                fprintf(stderr, "telnet: wait failed: %s\r\n", errbuf);
            }
            break;
        }
        if (tls_ready > 0) {
            sock_ready = 1;
        }
        if (resized) {
            port_get_size(&cols, &rows);
            telnet_send_naws(&tel, cols, rows);
        }
        if (sock_ready && pump_socket(terminal, sock, tls, &tel, &last_cr, &cols, &rows) != 0) {
            break;
        }

        if (stdin_ready) {
            int n = port_read_input(terminal, buf, sizeof(buf));
            if (n < 0) {
                fputs("\r\nInput closed.\r\n", stdout);
                break;
            }
            if (n == 0) {
                continue;
            }

            for (int readyLoop = 0; readyLoop < n && !quit; ++readyLoop) {
                unsigned char c = buf[readyLoop];
                unsigned char decoded[8];
                size_t count;
                size_t j;

                if (c == ESC_CHAR) {
                    count = special_flush(&special, decoded, sizeof(decoded));
                    for (j = 0; j < count && !quit; ++j) {
                        if (buf_putc(&pending, decoded[j]) != 0) {
                            quit = 1;
                        }
                    }
                    if (pending.len > 0) {
                        telnet_send_data(&tel, pending.data, pending.len);
                        buf_clear(&pending);
                    }
                    if (flush_out(&tel, tls, sock) != 0) {
                        quit = 1;
                        break;
                    }
                    if (command_mode(terminal, sock, tls, &tel, &cols, &rows,
                                     &last_cr) == CMD_QUIT) {
                        quit = 1;
                    }
                    echo_init(&echo_state);
                    continue;
                }

                count = special_feed_key(&special, c, decoded, sizeof(decoded));
                for (j = 0; j < count && !quit; ++j) {
                    if (tel.local_echo) {
                        (void) echo_feed(terminal, &echo_state, decoded[j], &last_cr);
                    }
                    if (buf_putc(&pending, decoded[j]) != 0) {
                        quit = 1;
                    }
                }
            }
        }

        if (pending.len > 0 && !quit) {
            telnet_send_data(&tel, pending.data, pending.len);
        }
        buf_free(&pending);

        if (tel.naws_requested) {
            telnet_send_naws(&tel, cols, rows);
            tel.naws_requested = 0;
        }
        if (tel.term_requested) {
            telnet_send_term(&tel);
            tel.term_requested = 0;
        }
        if (tel.newenv_requested) {
            telnet_send_newenv(&tel);
            tel.newenv_requested = 0;
        }
        if (flush_out(&tel, tls, sock) != 0) {
            quit = 1;
        }
    }

    if (tls != NULL) {
        tls_shutdown(tls);
    }
    (void) shutdown(sock, NET_SHUT_WR);
    net_close(sock);
    fputs("\r\nConnection closed.\r\n", stdout);
    fflush(stdout);
    port_flush_utf8(terminal);
    port_terminal_leave(terminal);
    tls_free(tls);
    telnet_free(&tel);
    net_cleanup();
    return 0;
}
