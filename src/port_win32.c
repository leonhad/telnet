#include "port.h"
#include "utf8.h"

#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct PortTerminal {
    HANDLE input;
    HANDLE output;
    DWORD saved_input_mode;
    DWORD saved_output_mode;
    UINT saved_input_cp;
    UINT saved_output_cp;
    int console_input;
    int console_output;
    int active;
    WSAEVENT net_event;
    COORD last_size;
    int have_size;
    WCHAR pending_high;
    unsigned char utf8_pending[4];
    size_t utf8_pending_len;
    size_t utf8_pending_need;
};

/* Convert one UTF-16 unit to UTF-8, joining surrogate pairs when they arrive
 * in separate console records. An unpaired surrogate becomes U+FFFD. */
static void append_utf16(PortTerminal *term, const WCHAR ch, unsigned char *buf,
                         const size_t len, size_t *used) {
    WCHAR units[2];
    int count = 1;
    char utf8[8];
    int n;

    if (term->pending_high != 0) {
        if (ch >= 0xDC00 && ch <= 0xDFFF) {
            units[0] = term->pending_high;
            units[1] = ch;
            count = 2;
            term->pending_high = 0;
        } else {
            const WCHAR replacement = 0xFFFD;
            n = WideCharToMultiByte(CP_UTF8, 0, &replacement, 1,
                                    utf8, sizeof(utf8), NULL, NULL);
            if (n > 0 && *used + (size_t) n <= len) {
                memcpy(buf + *used, utf8, (size_t) n);
                *used += (size_t) n;
            }
            term->pending_high = 0;
            units[0] = ch;
        }
    } else if (ch >= 0xD800 && ch <= 0xDBFF) {
        term->pending_high = ch;
        return;
    } else if (ch >= 0xDC00 && ch <= 0xDFFF) {
        units[0] = 0xFFFD;
    } else {
        units[0] = ch;
    }

    n = WideCharToMultiByte(CP_UTF8, 0, units, count, utf8, sizeof(utf8), NULL, NULL);
    if (n > 0 && *used + (size_t) n <= len) {
        memcpy(buf + *used, utf8, (size_t) n);
        *used += (size_t) n;
    }
}

/* Write UTF-16 directly to a Windows console. This bypasses the console
 * output code page entirely, so UTF-8 text cannot be rendered as Latin-1. */
static void write_wide(const PortTerminal *term, const WCHAR *wide, size_t count) {
    DWORD written;

    while (count > 0) {
        if (WriteConsoleW(term->output, wide, count, &written, NULL) &&
            written > 0) {
            wide += written;
            count -= written;
            continue;
        }
        /* Not a console handle after all: keep the bytes usable when stdout
         * is redirected by converting them back to UTF-8. */
        {
            const int bytes = WideCharToMultiByte(CP_UTF8, 0, wide, (int) count, NULL, 0, NULL, NULL);
            if (bytes > 0) {
                char *utf8 = malloc((size_t) bytes);
                if (utf8 != NULL) {
                    const int n = WideCharToMultiByte(CP_UTF8, 0, wide, (int) count, utf8, bytes, NULL, NULL);
                    if (n > 0) {
                        (void) fwrite(utf8, 1, (size_t) n, stdout);
                    }

                    free(utf8);
                }
            }
        }
        return;
    }
}

static void write_replacement(const PortTerminal *term) {
    const WCHAR replacement = 0xFFFD;
    write_wide(term, &replacement, 1);
}

static void emit_utf8(const PortTerminal *term, const unsigned char *seq, const size_t len) {
    WCHAR wide[4];
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                      (const char *) seq, (int) len, wide, 4);

    if (n > 0) {
        write_wide(term, wide, (size_t) n);
    } else {
        write_replacement(term);
    }
}

static void flush_ascii(PortTerminal *term, const unsigned char *data, size_t len) {
    WCHAR wide[1024];
    while (len > 0) {
        size_t n = len < sizeof(wide) / sizeof(wide[0]) ? len : sizeof(wide) / sizeof(wide[0]);
        for (size_t i = 0; i < n; ++i) {
            wide[i] = data[i];
        }
        write_wide(term, wide, n);
        data += n;
        len -= n;
    }
}

void port_write_utf8(PortTerminal *term, const unsigned char *data, const size_t len) {
    if (term == NULL || !term->console_output) {
        if (len > 0) {
            (void) fwrite(data, 1, len, stdout);
        }
        return;
    }

    /* ASCII text around these calls may still be written with stdio. */
    fflush(stdout);

    for (size_t i = 0; i < len; ++i) {
        const unsigned char c = data[i];

        if (term->utf8_pending_len > 0) {
            if ((c & 0xC0) == 0x80 &&
                term->utf8_pending_len < term->utf8_pending_need) {
                term->utf8_pending[term->utf8_pending_len++] = c;
                if (term->utf8_pending_len == term->utf8_pending_need) {
                    const size_t n = term->utf8_pending_len;
                    if (utf8_seqlen(term->utf8_pending, n) == n) {
                        emit_utf8(term, term->utf8_pending, n);
                    } else {
                        write_replacement(term);
                    }
                    term->utf8_pending_len = 0;
                    term->utf8_pending_need = 0;
                }
                continue;
            }

            /* The pending sequence was cut short. When ASCII follows, the
             * server most likely truncated it (for example by flushing its
             * output on Ctrl+C), so drop the fragment instead of showing a
             * replacement character before the text. */
            if (c >= 0x80) {
                write_replacement(term);
            }
            term->utf8_pending_len = 0;
            term->utf8_pending_need = 0;
        }

        if (c < 0x80) {
            size_t start = i;
            while (i < len && data[i] < 0x80) {
                ++i;
            }
            flush_ascii(term, data + start, i - start);
            --i;
            continue;
        }

        term->utf8_pending_need = utf8_expected(c);
        if (term->utf8_pending_need <= 1) {
            write_replacement(term);
            term->utf8_pending_need = 0;
            continue;
        }

        term->utf8_pending[0] = c;
        term->utf8_pending_len = 1;
    }
}

void port_flush_utf8(PortTerminal *term) {
    /* An incomplete sequence stays buffered: its remaining bytes may arrive in
     * the next network read, and a truncated one is dropped silently when
     * ASCII text follows it. */
    (void) term;
    fflush(stdout);
}

int net_init(void) {
    WSADATA data;
    return WSAStartup(MAKEWORD(2, 2), &data);
}

void net_cleanup(void) {
    WSACleanup();
}

int net_last_error(void) {
    return WSAGetLastError();
}

void net_format_error(const int err, char *buf, const size_t len) {
    if (len == 0) {
        return;
    }

    DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                             NULL, (DWORD) err, 0, buf, len, NULL);
    if (n == 0) {
        snprintf(buf, len, "error %d", err);
        return;
    }
    while (n > 0 && (buf[n - 1] == '\r' || buf[n - 1] == '\n')) {
        buf[--n] = '\0';
    }
}

int net_set_blocking(const NetSocket sock, const int blocking) {
    u_long mode = blocking ? 0 : 1;
    return ioctlsocket(sock, FIONBIO, &mode);
}

PortTerminal *port_terminal_enter(void) {
    int cols;
    int rows;

    PortTerminal *term = calloc(1, sizeof(*term));
    if (term == NULL) {
        return NULL;
    }

    term->input = GetStdHandle(STD_INPUT_HANDLE);
    term->output = GetStdHandle(STD_OUTPUT_HANDLE);
    term->console_input = GetConsoleMode(term->input, &term->saved_input_mode) != 0;
    term->console_output = GetConsoleMode(term->output, &term->saved_output_mode) != 0;

    if (term->console_input) {
        const DWORD mode = ENABLE_EXTENDED_FLAGS | ENABLE_WINDOW_INPUT;
        if (!SetConsoleMode(term->input, mode)) {
            free(term);
            return NULL;
        }
    }
    if (term->console_output) {
        /* Let the console render ANSI/VT sequences (colors, cursor moves)
         * and control characters such as tab and bell from the server. */
        (void) SetConsoleMode(term->output,
                              term->saved_output_mode |
                              ENABLE_PROCESSED_OUTPUT |
                              ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }

    /* Console I/O is UTF-8 so bytes written by the client render as text and
     * ReadConsoleInputW results can be converted to UTF-8 losslessly. */
    if (term->console_input) {
        term->saved_input_cp = GetConsoleCP();
        (void) SetConsoleCP(CP_UTF8);
    }

    if (term->console_output) {
        term->saved_output_cp = GetConsoleOutputCP();
        (void) SetConsoleOutputCP(CP_UTF8);
    }

    term->net_event = WSACreateEvent();
    if (term->net_event == WSA_INVALID_EVENT) {
        if (term->console_input) {
            (void) SetConsoleMode(term->input, term->saved_input_mode);
            (void) SetConsoleCP(term->saved_input_cp);
        }
        if (term->console_output) {
            (void) SetConsoleMode(term->output, term->saved_output_mode);
            (void) SetConsoleOutputCP(term->saved_output_cp);
        }
        free(term);
        return NULL;
    }

    port_get_size(&cols, &rows);
    term->last_size.X = (SHORT) cols;
    term->last_size.Y = (SHORT) rows;
    term->have_size = 1;
    term->active = 1;
    return term;
}

void port_terminal_leave(PortTerminal *term) {
    if (term == NULL || !term->active) {
        return;
    }
    if (term->console_input) {
        (void) SetConsoleMode(term->input, term->saved_input_mode);
        (void) SetConsoleCP(term->saved_input_cp);
    }
    if (term->console_output) {
        (void) SetConsoleMode(term->output, term->saved_output_mode);
        (void) SetConsoleOutputCP(term->saved_output_cp);
    }
    if (term->net_event != WSA_INVALID_EVENT) {
        WSACloseEvent(term->net_event);
    }
    term->active = 0;
    free(term);
}

int port_wait(PortTerminal *term, const NetSocket sock, int timeout_ms,
              int *stdin_ready, int *sock_ready, int *resized) {
    HANDLE handles[2];
    DWORD result;
    u_long pending = 0;
    int cols;
    int rows;

    *stdin_ready = 0;
    *sock_ready = 0;

    (void) WSAResetEvent(term->net_event);
    /* WSAEventSelect puts the socket in non-blocking mode. Do not switch it
     * back to blocking here: that cancels event notification on Windows. */
    (void) WSAEventSelect(sock, term->net_event, FD_READ | FD_CLOSE);

    /* Data may already be buffered before the event is registered (for
     * example, the server's first reply arriving during the TLS handshake). */
    if (ioctlsocket(sock, FIONREAD, &pending) == 0 && pending > 0) {
        *sock_ready = 1;
        timeout_ms = 0;
    }

    if (!term->console_input) {
        /* A redirected stdin pipe can look signaled with no data buffered.
         * Peek before reading so the main loop never blocks in ReadFile. */
        DWORD avail = 0;

        if (!PeekNamedPipe(term->input, NULL, 0, NULL, &avail, NULL) ||
            avail > 0) {
            *stdin_ready = 1;
            timeout_ms = 0;
        }
        result = WaitForSingleObject(term->net_event,
                                     timeout_ms < 0 ? INFINITE : (DWORD) timeout_ms);
        if (result == WAIT_OBJECT_0) {
            *sock_ready = 1;
        } else if (result != WAIT_TIMEOUT) {
            return -1;
        }
    } else {
        handles[0] = term->input;
        handles[1] = term->net_event;
        result = WaitForMultipleObjects(2, handles, FALSE,
                                        timeout_ms < 0 ? INFINITE : (DWORD) timeout_ms);
        if (result == WAIT_OBJECT_0) {
            *stdin_ready = 1;
        } else if (result == WAIT_OBJECT_0 + 1) {
            *sock_ready = 1;
        } else if (result == WAIT_TIMEOUT) {
            /* Polling timeout; the main loop will wait again. */
        } else if (result == WAIT_FAILED ||
                   (result >= WAIT_ABANDONED_0 &&
                    result < WAIT_ABANDONED_0 + 2)) {
            return -1;
        }
    }

    port_get_size(&cols, &rows);
    if (!term->have_size ||
        term->last_size.X != (SHORT) cols || term->last_size.Y != (SHORT) rows) {
        *resized = 1;
        term->last_size.X = (SHORT) cols;
        term->last_size.Y = (SHORT) rows;
        term->have_size = 1;
    } else {
        *resized = 0;
    }
    return 0;
}

/* xterm encodes modifier chords on cursor keys as CSI 1 ; <modifier> <final>
 * (or CSI <number> ; <modifier> ~ for the editing keys). The modifier is
 * 1 + Shift (1) + Alt (2) + Ctrl (4). */
static unsigned console_key_modifier(const DWORD state) {
    unsigned mod = 1;

    if ((state & SHIFT_PRESSED) != 0) {
        mod += 1;
    }
    if ((state & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) != 0) {
        mod += 2;
    }
    if ((state & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0) {
        mod += 4;
    }
    return mod;
}

/* Console navigation keys do not produce a Unicode character. Send the VT
 * sequences expected by remote shells and line editors instead of dropping
 * them (or emitting NUL). Modifiers are preserved so Ctrl-Left/Ctrl-Right
 * reach readline as word motion instead of a plain cursor move.
 * Returns the sequence length, or 0 when the key is not a navigation key. */
static size_t console_key_sequence(const WORD vk, const DWORD state,
                                   unsigned char *out, const size_t cap) {
    static const struct {
        WORD vk;
        unsigned char plain[4];
        size_t len;
        unsigned char final;
        unsigned char number;
    } keys[] = {
        {VK_UP, {0x1B, '[', 'A'}, 3, 'A', 0},
        {VK_DOWN, {0x1B, '[', 'B'}, 3, 'B', 0},
        {VK_RIGHT, {0x1B, '[', 'C'}, 3, 'C', 0},
        {VK_LEFT, {0x1B, '[', 'D'}, 3, 'D', 0},
        {VK_HOME, {0x1B, '[', 'H'}, 3, 'H', 0},
        {VK_END, {0x1B, '[', 'F'}, 3, 'F', 0},
        {VK_PRIOR, {0x1B, '[', '5', '~'}, 4, 0, '5'},
        {VK_NEXT, {0x1B, '[', '6', '~'}, 4, 0, '6'},
        {VK_INSERT, {0x1B, '[', '2', '~'}, 4, 0, '2'},
        {VK_DELETE, {0x1B, '[', '3', '~'}, 4, 0, '3'},
    };
    const unsigned mod = console_key_modifier(state);

    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
        if (keys[i].vk != vk) {
            continue;
        }
        if (mod == 1) {
            if (keys[i].len > cap) {
                return 0;
            }
            memcpy(out, keys[i].plain, keys[i].len);
            return keys[i].len;
        }
        if (cap < 6) {
            return 0;
        }
        out[0] = 0x1B;
        out[1] = '[';
        /* The console modifier value is 1..8, so a single digit fits. */
        if (keys[i].final != 0) {
            out[2] = '1';
            out[3] = ';';
            out[4] = (unsigned char) ('0' + mod);
            out[5] = keys[i].final;
        } else {
            out[2] = keys[i].number;
            out[3] = ';';
            out[4] = (unsigned char) ('0' + mod);
            out[5] = '~';
        }
        return 6;
    }
    return 0;
}

int port_read_input(PortTerminal *term, unsigned char *buf, const size_t len) {
    if (!term->console_input) {
        DWORD n = 0;
        if (!ReadFile(term->input, buf, len, &n, NULL) || n == 0) {
            return -1;
        }
        return (int) n;
    }

    INPUT_RECORD records[64];
    DWORD count = 0;
    size_t used = 0;

    if (!ReadConsoleInputW(term->input, records, 64, &count)) {
        return -1;
    }

    for (DWORD i = 0; i < count; ++i) {
        unsigned char seq[6];
        size_t seq_len;
        WORD repeat;

        if (records[i].EventType != KEY_EVENT) {
            continue;
        }

        const KEY_EVENT_RECORD *key = &records[i].Event.KeyEvent;
        if (!key->bKeyDown || key->wRepeatCount == 0) {
            continue;
        }

        seq_len = console_key_sequence(key->wVirtualKeyCode,
                                       key->dwControlKeyState, seq,
                                       sizeof(seq));
        if (seq_len > 0) {
            /* A pending UTF-16 high surrogate cannot be completed by a
                 * navigation key, so discard it rather than corrupting the
                 * next printable character. */
            term->pending_high = 0;
            repeat = key->wRepeatCount;
            while (repeat-- > 0 && used + seq_len <= len) {
                memcpy(buf + used, seq, seq_len);
                used += seq_len;
            }
            continue;
        }

        /* Modifier-only keys (Alt, Shift, Ctrl, Caps Lock) have no Unicode
             * character. Emitting their NUL would show up as ^@ remotely. */
        if (key->uChar.UnicodeChar == 0 &&
            key->wVirtualKeyCode != VK_BACK) {
            continue;
        }
        repeat = key->wRepeatCount;
        while (repeat-- > 0) {
            WCHAR ch = key->uChar.UnicodeChar;

            /* Telnet/VT line discipline uses DEL as ERASE. A console
                 * Backspace produces BS (0x08), which a remote server echoes
                 * literally as ^H; send DEL instead. Typed \b still emits a
                 * raw BS through the escape decoder. */
            if (key->wVirtualKeyCode == VK_BACK) {
                ch = 0x7f;
            }
            append_utf16(term, ch, buf, len, &used);
        }
    }
    return (int) used;
}

int port_size_changed(PortTerminal *term) {
    (void) term;
    /* Windows checks for resizes in port_wait, which also waits on input. */
    return 0;
}

void port_get_size(int *cols, int *rows) {
    CONSOLE_SCREEN_BUFFER_INFO info;

    *cols = 80;
    *rows = 24;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info)) {
        const int w = info.srWindow.Right - info.srWindow.Left + 1;
        const int h = info.srWindow.Bottom - info.srWindow.Top + 1;
        if (w > 0 && w <= 32767) {
            *cols = w;
        }

        if (h > 0 && h <= 32767) {
            *rows = h;
        }
    }
}
