#include "port.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>

struct PortTerminal {
    struct termios saved;
    int active;
    volatile sig_atomic_t resized;
    struct sigaction old_winch;
};

static PortTerminal *g_active_term;

static void on_winch(int sig)
{
    (void)sig;
    if (g_active_term != NULL) {
        g_active_term->resized = 1;
    }
}

int net_init(void)
{
    return 0;
}

void net_cleanup(void)
{
}

int net_last_error(void)
{
    return errno;
}

void net_format_error(int err, char *buf, size_t len)
{
    const char *msg;
    size_t n;

    if (len == 0) {
        return;
    }
    msg = strerror(err);
    n = strlen(msg);
    if (n >= len) n = len - 1;
    memcpy(buf, msg, n);
    buf[n] = '\0';
}

int net_set_blocking(NetSocket sock, int blocking)
{
    int flags = fcntl(sock, F_GETFL, 0);
    int new_flags;

    if (flags < 0) {
        return -1;
    }
    new_flags = blocking ? (flags & ~O_NONBLOCK) : (flags | O_NONBLOCK);
    return fcntl(sock, F_SETFL, new_flags);
}

void port_write_utf8(PortTerminal *term, const unsigned char *data, size_t len)
{
    (void)term;
    if (len > 0) {
        (void)fwrite(data, 1, len, stdout);
    }
}

void port_flush_utf8(PortTerminal *term)
{
    (void)term;
    fflush(stdout);
}

PortTerminal *port_terminal_enter(void)
{
    PortTerminal *term;
    struct termios raw;
    struct sigaction sa;

    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        return NULL;
    }

    term = (PortTerminal *)calloc(1, sizeof(*term));
    if (term == NULL) {
        return NULL;
    }
    if (tcgetattr(STDIN_FILENO, &term->saved) != 0) {
        free(term);
        return NULL;
    }

    raw = term->saved;
    raw.c_iflag &= (tcflag_t)~(IGNBRK | BRKINT | PARMRK | ISTRIP |
                               INLCR | IGNCR | ICRNL | IXON);
    raw.c_oflag &= (tcflag_t)~OPOST;
    raw.c_lflag &= (tcflag_t)~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    raw.c_cflag |= CS8;
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;

    if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) {
        free(term);
        return NULL;
    }

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_winch;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGWINCH, &sa, &term->old_winch);

    term->active = 1;
    g_active_term = term;
    return term;
}

void port_terminal_leave(PortTerminal *term)
{
    if (term == NULL || !term->active) {
        return;
    }
    if (g_active_term == term) {
        g_active_term = NULL;
    }
    sigaction(SIGWINCH, &term->old_winch, NULL);
    tcsetattr(STDIN_FILENO, TCSANOW, &term->saved);
    term->active = 0;
    free(term);
}

int port_wait(PortTerminal *term, NetSocket sock, int timeout_ms,
              int *stdin_ready, int *sock_ready, int *resized)
{
    fd_set readfds;
    struct timeval tv;
    int nfds;
    int result;

    *stdin_ready = 0;
    *sock_ready = 0;
    *resized = port_size_changed(term);

    FD_ZERO(&readfds);
    FD_SET(STDIN_FILENO, &readfds);
    FD_SET(sock, &readfds);
    nfds = (sock > STDIN_FILENO ? sock : STDIN_FILENO) + 1;

    if (timeout_ms >= 0) {
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
    }

    result = select(nfds, &readfds, NULL, NULL, timeout_ms >= 0 ? &tv : NULL);
    if (result < 0) {
        return (errno == EINTR) ? 0 : -1;
    }
    if (result > 0) {
        *stdin_ready = FD_ISSET(STDIN_FILENO, &readfds) ? 1 : 0;
        *sock_ready = FD_ISSET(sock, &readfds) ? 1 : 0;
    }
    return 0;
}

int port_read_input(PortTerminal *term, unsigned char *buf, size_t len,
                    int *interrupted)
{
    ssize_t n;
    ssize_t i;
    size_t kept = 0;

    (void)term;
    if (interrupted != NULL) {
        *interrupted = 0;
    }
    n = read(STDIN_FILENO, buf, len);
    if (n < 0) {
        return (errno == EINTR || errno == EAGAIN) ? 0 : -1;
    }
    if (n == 0) {
        return -1;
    }
    /* ISIG is disabled in raw mode, so Ctrl+C arrives as byte 0x03. */
    for (i = 0; i < n; ++i) {
        if (buf[i] == 0x03) {
            if (interrupted != NULL) {
                *interrupted = 1;
            }
        } else {
            /* Some terminals send BS for Backspace; Telnet line discipline
             * expects DEL. Typed \b is decoded later and stays a raw BS. */
            if (buf[i] == '\b') {
                buf[kept++] = 0x7f;
            } else {
                buf[kept++] = buf[i];
            }
        }
    }
    return (int)kept;
}

int port_size_changed(PortTerminal *term)
{
    int changed;

    if (term == NULL) {
        return 0;
    }
    changed = term->resized ? 1 : 0;
    term->resized = 0;
    return changed;
}

void port_get_size(int *cols, int *rows)
{
    struct winsize ws;

    *cols = 80;
    *rows = 24;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
        if (ws.ws_col > 0) *cols = ws.ws_col;
        if (ws.ws_row > 0) *rows = ws.ws_row;
    }
}
