#include "utf8.h"

/* Test checks must run in every build type, including Release where the
 * compiler would otherwise define NDEBUG and drop the assertions. */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void check_seq(const char *text, const size_t expected_len, const int expected_width) {
    const unsigned char *s = (const unsigned char *) text;
    const size_t len = strlen(text);
    const size_t n = utf8_seqlen(s, len);

    assert(n == expected_len);
    assert(utf8_expected(s[0]) == expected_len);
    assert(utf8_width(s, len) == expected_width);
    for (size_t i = 1; i < n; ++i) {
        assert(utf8_seqlen(s + i, len - i) == 0);
    }
}

int main(void) {
    static const unsigned char invalid_lead[] = {0x80, 'a'};
    static const unsigned char overlong[] = {0xC0, 0xAF};
    static const unsigned char surrogate[] = {0xED, 0xA0, 0x80};
    static const unsigned char too_large[] = {0xF4, 0x90, 0x80, 0x80};
    static const unsigned char truncated[] = {0xE2, 0x82};
    static const unsigned char bad_continuation[] = {0xE2, 0x28, 0xA1};

    check_seq("a", 1, 1);
    check_seq("\xC3\xA9", 2, 1); /* é */
    check_seq("\xE2\x82\xAC", 3, 1); /* € */
    check_seq("\xE4\xB8\xAD", 3, 2); /* 中 (wide) */
    check_seq("\xF0\x9F\x98\x80", 4, 2); /* 😀 (wide) */
    check_seq("\xCC\x81", 2, 0); /* combining acute accent */

    assert(utf8_width((const unsigned char *)"\x01", 1) == -1);
    assert(utf8_seqlen(invalid_lead, sizeof(invalid_lead)) == 0);
    assert(utf8_expected(invalid_lead[0]) == 0);
    assert(utf8_seqlen(overlong, sizeof(overlong)) == 0);
    assert(utf8_expected(overlong[0]) == 0);
    assert(utf8_seqlen(surrogate, sizeof(surrogate)) == 0);
    assert(utf8_seqlen(too_large, sizeof(too_large)) == 0);
    assert(utf8_seqlen(truncated, sizeof(truncated)) == 0);
    assert(utf8_seqlen(bad_continuation, sizeof(bad_continuation)) == 0);
    assert(utf8_expected(0xF5) == 0);

    assert(utf8_prev((const unsigned char *)"abc", 3) == 2);
    assert(utf8_prev((const unsigned char *)"a\xC3\xA9", 3) == 1);
    assert(utf8_prev((const unsigned char *)"\xF0\x9F\x98\x80", 4) == 0);
    assert(utf8_prev((const unsigned char *)"x\x80", 2) == 1);
    assert(utf8_prev((const unsigned char *)"", 0) == 0);

    puts("UTF-8 tests passed");
    return 0;
}
