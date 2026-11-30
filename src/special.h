#ifndef TELNET_SPECIAL_H
#define TELNET_SPECIAL_H

#include "bytebuf.h"

#include <stddef.h>

/* Incremental decoder for typed escape sequences and Telnet NVT input rules. */
typedef struct {
    int escape;
    int hex;
    unsigned char hex_value;
    int hex_digits;
    int skip_lf;
} SpecialState;

void special_init(SpecialState *st);

/* Feed a byte typed by the user. Backslash escapes are decoded and NVT rules
 * applied (CR/LF become CRLF, explicit CR becomes CR NUL). Decoded bytes are
 * written to out, at most 8. */
size_t special_feed_key(SpecialState *st, unsigned char c,
                        unsigned char *out, size_t out_cap);

/* Emit a pending, incomplete escape sequence as literal bytes. */
size_t special_flush(SpecialState *st, unsigned char *out, size_t out_cap);

/* Decode escapes in a NUL-terminated string without NVT translation. */
int special_decode_string(const char *s, ByteBuf *out);

#endif /* TELNET_SPECIAL_H */
