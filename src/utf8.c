#include "utf8.h"

size_t utf8_expected(const unsigned char lead) {
    if (lead < 0x80) {
        return 1;
    }
    if (lead >= 0xC2 && lead <= 0xDF) {
        return 2;
    }
    if (lead >= 0xE0 && lead <= 0xEF) {
        return 3;
    }
    if (lead >= 0xF0 && lead <= 0xF4) {
        return 4;
    }
    return 0;
}

size_t utf8_seqlen(const unsigned char *s, const size_t len) {
    if (s == NULL || len == 0) {
        return 0;
    }
    const size_t need = utf8_expected(s[0]);
    if (need == 0 || len < need) {
        return 0;
    }
    if (need == 1) {
        return 1;
    }

    unsigned long cp = (unsigned long) (s[0] & (0x7F >> need));
    for (size_t i = 1; i < need; ++i) {
        if ((s[i] & 0xC0) != 0x80) {
            return 0;
        }
        cp = (cp << 6) | (unsigned long) (s[i] & 0x3F);
    }
    /* Reject overlong forms, UTF-16 surrogates and values above U+10FFFF. */
    if ((need == 2 && cp < 0x80) ||
        (need == 3 && cp < 0x800) ||
        (need == 4 && cp < 0x10000) ||
        cp > 0x10FFFF ||
        (cp >= 0xD800 && cp <= 0xDFFF)) {
        return 0;
    }
    return need;
}

static int is_wide(const unsigned long cp) {
    return (cp >= 0x1100 && cp <= 0x115F) ||
           (cp >= 0x2329 && cp <= 0x232A) ||
           (cp >= 0x2E80 && cp <= 0xA4CF && cp != 0x303F) ||
           (cp >= 0xAC00 && cp <= 0xD7A3) ||
           (cp >= 0xF900 && cp <= 0xFAFF) ||
           (cp >= 0xFE10 && cp <= 0xFE19) ||
           (cp >= 0xFE30 && cp <= 0xFE6F) ||
           (cp >= 0xFF00 && cp <= 0xFF60) ||
           (cp >= 0xFFE0 && cp <= 0xFFE6) ||
           (cp >= 0x1F300 && cp <= 0x1FAFF) ||
           (cp >= 0x20000 && cp <= 0x3FFFD);
}

static int is_zero_width(const unsigned long cp) {
    return (cp >= 0x0300 && cp <= 0x036F) ||
           (cp >= 0x1AB0 && cp <= 0x1AFF) ||
           (cp >= 0x1DC0 && cp <= 0x1DFF) ||
           (cp >= 0x20D0 && cp <= 0x20FF) ||
           (cp >= 0xFE20 && cp <= 0xFE2F) ||
           cp == 0x200B || cp == 0x200C || cp == 0x200D || cp == 0xFEFF;
}

int utf8_width(const unsigned char *s, const size_t len) {
    const size_t n = utf8_seqlen(s, len);

    if (n == 0) {
        return -1;
    }
    if (n == 1) {
        return s[0] >= 0x20 && s[0] != 0x7F ? 1 : -1;
    }
    unsigned long cp = (unsigned long) (s[0] & (0x7F >> n));
    for (size_t i = 1; i < n; ++i) {
        cp = (cp << 6) | (unsigned long) (s[i] & 0x3F);
    }
    if (cp < 0x20 || (cp >= 0x7F && cp < 0xA0)) {
        return -1;
    }
    if (is_zero_width(cp)) {
        return 0;
    }
    return is_wide(cp) ? 2 : 1;
}

size_t utf8_prev(const unsigned char *s, const size_t len) {
    if (s == NULL || len == 0) {
        return 0;
    }
    size_t start = len - 1;
    /* A UTF-8 codepoint has at most four bytes, including continuation ones. */
    while (start > 0 && (s[start] & 0xC0) == 0x80 && len - start <= 4) {
        --start;
    }
    if (utf8_seqlen(s + start, len - start) == len - start) {
        return start;
    }
    return len - 1;
}
