#ifndef TELNET_BYTEBUF_H
#define TELNET_BYTEBUF_H

#include <stddef.h>

typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
} ByteBuf;

int buf_append(ByteBuf *buf, const void *src, size_t n);

int buf_putc(ByteBuf *buf, unsigned char c);

void buf_clear(ByteBuf *buf);

void buf_free(ByteBuf *buf);

#endif /* TELNET_BYTEBUF_H */
