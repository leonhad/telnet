#include "bytebuf.h"

#include <stdlib.h>
#include <string.h>

static int buf_reserve(ByteBuf *buf, const size_t extra) {
    if (extra > (size_t) -1 - buf->len) {
        return -1;
    }

    const size_t need = buf->len + extra;
    if (need <= buf->cap) {
        return 0;
    }

    size_t cap = buf->cap ? buf->cap : 128;
    while (cap < need) {
        if (cap > (size_t) -1 / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }

    unsigned char *new_data = realloc(buf->data, cap);
    if (new_data == NULL) {
        return -1;
    }

    buf->data = new_data;
    buf->cap = cap;
    return 0;
}

int buf_append(ByteBuf *buf, const void *src, const size_t n) {
    if (n == 0) {
        return 0;
    }
    if (buf_reserve(buf, n) != 0) {
        return -1;
    }
    memcpy(buf->data + buf->len, src, n);
    buf->len += n;
    return 0;
}

int buf_putc(ByteBuf *buf, const unsigned char c) {
    return buf_append(buf, &c, 1);
}

void buf_clear(ByteBuf *buf) {
    buf->len = 0;
}

void buf_free(ByteBuf *buf) {
    free(buf->data);
    buf->data = NULL;
    buf->len = 0;
    buf->cap = 0;
}
