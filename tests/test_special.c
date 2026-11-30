#include "special.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

static void expect_input(const unsigned char *input, const size_t len,
                         const unsigned char *expected, const size_t expected_len)
{
    SpecialState st;
    ByteBuf got = {0};
    unsigned char tmp[8];
    size_t n;

    special_init(&st);
    for (size_t i = 0; i < len; ++i) {
        n = special_feed_key(&st, input[i], tmp, sizeof(tmp));
        CHECK(buf_append(&got, tmp, n) == 0);
    }
    n = special_flush(&st, tmp, sizeof(tmp));
    CHECK(buf_append(&got, tmp, n) == 0);

    CHECK(got.len == expected_len);
    CHECK(memcmp(got.data, expected, expected_len) == 0);
    buf_free(&got);
}

static void expect_typed(const char *text,
                         const unsigned char *expected, const size_t expected_len)
{
    expect_input((const unsigned char *)text, strlen(text), expected, expected_len);
}

static void expect_decoded(const char *text,
                           const unsigned char *expected, const size_t expected_len)
{
    ByteBuf got = {0};

    CHECK(special_decode_string(text, &got) == 0);
    CHECK(got.len == expected_len);
    CHECK(memcmp(got.data, expected, expected_len) == 0);
    buf_free(&got);
}

int main(void)
{
    static const unsigned char crlf[] = {'\r', '\n'};
    static const unsigned char crnul[] = {'\r', 0};
    static const unsigned char tab[] = {'\t'};
    static const unsigned char bs[] = {'\b'};
    static const unsigned char nul[] = {0};
    static const unsigned char slash[] = {'\\'};
    static const unsigned char esc_color[] = {0x1B, '[', '3', '1', 'm'};
    static const unsigned char esc_reset[] = {0x1B, '[', '0', 'm'};
    static const unsigned char esc_only[] = {0x1B};
    static const unsigned char letter_a[] = {'A'};
    static const unsigned char unknown[] = {'\\', 'q'};
    static const unsigned char raw_crlf[] = {'\r', '\n'};

    expect_typed("\\n", crlf, sizeof(crlf));
    expect_typed("\\r", crnul, sizeof(crnul));
    expect_typed("\\t", tab, sizeof(tab));
    expect_typed("\\b", bs, sizeof(bs));
    expect_typed("\\0", nul, sizeof(nul));
    expect_typed("\\\\", slash, sizeof(slash));
    expect_typed("\\e[31m", esc_color, sizeof(esc_color));
    expect_typed("\\x41", letter_a, sizeof(letter_a));
    expect_typed("\\x1b", esc_only, sizeof(esc_only));
    expect_typed("\\q", unknown, sizeof(unknown));
    expect_typed("\\\\n", (const unsigned char *)"\\n", 2);

    /* Enter (CR) becomes CRLF and a following LF is not sent twice. */
    expect_input(raw_crlf, sizeof(raw_crlf), crlf, sizeof(crlf));
    expect_input((const unsigned char *)"\n", 1, crlf, sizeof(crlf));
    expect_input((const unsigned char *)"\r", 1, crlf, sizeof(crlf));

    /* An incomplete escape at end of input is emitted literally. */
    expect_typed("\\", slash, sizeof(slash));

    /* Command arguments decode escapes without NVT newline translation. */
    expect_decoded("a\\nb", (const unsigned char *)"a\nb", 3);
    expect_decoded("\\x1b[0m", esc_reset, sizeof(esc_reset));
    expect_decoded("c:\\\\tmp", (const unsigned char *)"c:\\tmp", 6);

    puts("special character tests passed");
    return 0;
}
