#ifndef TELNET_PORT_H
#define TELNET_PORT_H

#ifndef _WIN32
/* Strict C modes hide the POSIX interfaces used by the terminal layer. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#endif

#include <stddef.h>

/* transport_recv/tls_recv return this when a non-blocking socket has no data. */
#define NET_WOULD_BLOCK (-2)

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

typedef SOCKET NetSocket;
#define NET_BAD_SOCKET INVALID_SOCKET
#define net_close(s) closesocket(s)
#define NET_SHUT_WR SD_SEND
#else
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <termios.h>
#include <unistd.h>

typedef int NetSocket;
#define NET_BAD_SOCKET (-1)
#define net_close(s) close(s)
#define NET_SHUT_WR SHUT_WR
#endif

typedef struct PortTerminal PortTerminal;

int net_init(void);
void net_cleanup(void);
int net_last_error(void);
void net_format_error(int err, char *buf, size_t len);
int net_set_blocking(NetSocket sock, int blocking);

/* Puts the terminal in character-at-a-time mode and saves its old state.
 * Returns NULL on failure. */
PortTerminal *port_terminal_enter(void);
void port_terminal_leave(PortTerminal *term);

/* Wait for stdin and/or the socket. Timeout is in milliseconds; a negative
 * timeout waits indefinitely. Output flags are set to 0/1. Returns 0 on
 * success, -1 on error (EINTR is reported as success with no flags set). */
int port_wait(PortTerminal *term, NetSocket sock, int timeout_ms,
              int *stdin_ready, int *sock_ready, int *resized);

/* Write UTF-8 bytes to the terminal. On Windows consoles, complete sequences
 * are emitted with WriteConsoleW so rendering never depends on the console's
 * output code page. Incomplete sequences are buffered until the next call. */
void port_write_utf8(PortTerminal *term, const unsigned char *data, size_t len);
void port_flush_utf8(PortTerminal *term);

/* Read bytes from stdin. Ctrl+C is consumed and reported through interrupted.
 * Returns byte count, 0 when nothing is available, or -1 on EOF/error. */
int port_read_input(PortTerminal *term, unsigned char *buf, size_t len,
                    int *interrupted);

/* Report (and consume) a terminal resize notification. */
int port_size_changed(PortTerminal *term);

/* Current terminal size, with a sensible fallback for redirected output. */
void port_get_size(int *cols, int *rows);

#endif /* TELNET_PORT_H */
