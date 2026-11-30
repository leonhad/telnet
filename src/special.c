#include "special.h"

#include <string.h>

enum {
    SPECIAL_OUTPUT_MAX = 8
};

static void put(unsigned char *out, const size_t cap, size_t *count, const unsigned char c) {
    if (*count < cap) {
        out[(*count)++] = c;
    }
}

/* Telnet NVT: LF must be sent as CRLF and an explicit CR as CR NUL. A CR sent
 * by the Enter key becomes CRLF, and an immediately following LF is ignored. */
static void emit_nvt(SpecialState *st, const unsigned char c, const int literal,
                     unsigned char *out, const size_t cap, size_t *count) {
    if (!literal && st->skip_lf && c == '\n') {
        st->skip_lf = 0;
        return;
    }
    st->skip_lf = 0;

    if (c == '\r') {
        put(out, cap, count, '\r');
        if (literal) {
            put(out, cap, count, '\0');
        } else {
            put(out, cap, count, '\n');
            st->skip_lf = 1;
        }
        return;
    }
    if (c == '\n') {
        put(out, cap, count, '\r');
        put(out, cap, count, '\n');
        return;
    }
    put(out, cap, count, c);
}

static int hex_digit(const unsigned char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static void emit_decoded(SpecialState *st, const unsigned char c, const int nvt,
                         unsigned char *out, const size_t cap, size_t *count) {
    if (nvt) {
        emit_nvt(st, c, 1, out, cap, count);
    } else {
        put(out, cap, count, c);
    }
}

static void feed_escaped(SpecialState *st, const unsigned char c, const int nvt,
                         unsigned char *out, const size_t cap, size_t *count) {
    unsigned char value;

    st->escape = 0;
    switch (c) {
        case 'n': value = '\n';
            break;
        case 'r': value = '\r';
            break;
        case 't': value = '\t';
            break;
        case 'b': value = '\b';
            break;
        case 'a': value = 0x07;
            break;
        case 'e': value = 0x1B;
            break;
        case '0': value = 0x00;
            break;
        case '\\': value = '\\';
            break;
        case 'x':
            st->hex = 1;
            st->hex_digits = 0;
            st->hex_value = 0;
            return;
        default:
            emit_decoded(st, '\\', nvt, out, cap, count);
            emit_decoded(st, c, nvt, out, cap, count);
            return;
    }
    emit_decoded(st, value, nvt, out, cap, count);
}

static void feed_hex(SpecialState *st, const unsigned char c, const int nvt,
                     unsigned char *out, const size_t cap, size_t *count) {
    const int digit = hex_digit(c);

    if (digit < 0) {
        st->hex = 0;
        emit_decoded(st, '\\', nvt, out, cap, count);
        emit_decoded(st, 'x', nvt, out, cap, count);
        if (st->hex_digits > 0) {
            emit_decoded(st, st->hex_value, nvt, out, cap, count);
        }
        st->hex_digits = 0;
        emit_decoded(st, c, nvt, out, cap, count);
        return;
    }
    st->hex_value = (unsigned char) ((st->hex_value << 4) | (unsigned char) digit);
    if (++st->hex_digits == 2) {
        st->hex = 0;
        emit_decoded(st, st->hex_value, nvt, out, cap, count);
    }
}

static size_t feed(SpecialState *st, const unsigned char c, unsigned char *out,
                   const size_t cap, const int nvt) {
    size_t count = 0;

    if (st->hex) {
        feed_hex(st, c, nvt, out, cap, &count);
    } else if (st->escape) {
        feed_escaped(st, c, nvt, out, cap, &count);
    } else if (c == '\\') {
        st->escape = 1;
    } else if (nvt) {
        emit_nvt(st, c, 0, out, cap, &count);
    } else {
        put(out, cap, &count, c);
    }
    return count;
}

void special_init(SpecialState *st) {
    memset(st, 0, sizeof(*st));
}

size_t special_feed_key(SpecialState *st, const unsigned char c,
                        unsigned char *out, const size_t out_cap) {
    return feed(st, c, out, out_cap, 1);
}

size_t special_flush(SpecialState *st, unsigned char *out, const size_t out_cap) {
    size_t count = 0;

    if (st->hex) {
        emit_decoded(st, '\\', 1, out, out_cap, &count);
        emit_decoded(st, 'x', 1, out, out_cap, &count);
        if (st->hex_digits > 0) {
            emit_decoded(st, st->hex_value, 1, out, out_cap, &count);
        }
        st->hex = 0;
        st->hex_digits = 0;
    } else if (st->escape) {
        emit_decoded(st, '\\', 1, out, out_cap, &count);
        st->escape = 0;
    }
    st->skip_lf = 0;
    return count;
}

int special_decode_string(const char *s, ByteBuf *out) {
    SpecialState st;
    unsigned char tmp[SPECIAL_OUTPUT_MAX];

    special_init(&st);
    for (size_t i = 0; s[i] != '\0'; ++i) {
        const size_t n = feed(&st, (unsigned char) s[i], tmp, sizeof(tmp), 0);
        if (buf_append(out, tmp, n) != 0) {
            return -1;
        }
    }
    /* An incomplete escape at the end of a command argument is discarded. */
    return 0;
}
