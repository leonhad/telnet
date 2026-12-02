#ifndef TELNET_BYTEBUF_H
#define TELNET_BYTEBUF_H

#include <stddef.h>

typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
} ByteBuf;

int buf_reserve(ByteBuf *buf, size_t extra);

int buf_append(ByteBuf *buf, const void *src, size_t n);

int buf_putc(ByteBuf *buf, unsigned char c);

static inline int buf_putc_inline(ByteBuf *buf, const unsigned char c) {
    if (buf->len < buf->cap) {
        buf->data[buf->len++] = c;
        return 0;
    }
    return buf_putc(buf, c);
}

void buf_clear(ByteBuf *buf);

void buf_free(ByteBuf *buf);

#endif /* TELNET_BYTEBUF_H */
