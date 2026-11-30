#include "telnet.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#define IAC 255
#define DONT 254
#define DO 253
#define WONT 252
#define WILL 251
#define SB 250
#define SE 240
#define NAWS 31
#define NEW_ENVIRON 39

static void expect_buf(const ByteBuf *buf, const unsigned char *expected, const size_t n)
{
    assert(buf->len == n);
    assert(memcmp(buf->data, expected, n) == 0);
}

static void feed_literal(Telnet *t, const char *s)
{
    telnet_feed(t, (const unsigned char *)s, strlen(s));
}

int main(void)
{
    Telnet t;
    static const unsigned char data[] = "hello\r\n";
    static const unsigned char iac_iac[] = {IAC, IAC};
    static const unsigned char expect_hello[] = "hello\r\n";
    static const unsigned char expect_ff[] = {IAC};
    static const unsigned char do_naws[] = {IAC, DO, NAWS};
    static const unsigned char expect_naws_reply[] = {IAC, WILL, NAWS};
    static const unsigned char expect_echo_reply[] = {IAC, DO, 1};
    static const unsigned char term_query[] = {IAC, 250, 24, 0, IAC, 240};
    static const unsigned char typed[] = {IAC, 'a'};
    static const unsigned char expect_typed[] = {IAC, IAC, 'a'};
    static const unsigned char expect_winsize[] = {IAC, 250, 31, 0, 80, 0, 24, IAC, 240};
    static const unsigned char ayt[] = {IAC, 246};

    telnet_init(&t, "vt100", TELNET_ECHO_AUTO);
    assert(t.local_echo == 1);
    assert(strcmp(t.term, "vt100") == 0);

    telnet_feed(&t, data, sizeof(data) - 1);
    expect_buf(&t.text, expect_hello, sizeof(expect_hello) - 1);
    assert(t.out.len == 0);
    buf_clear(&t.text);

    /* Escaped IAC becomes a literal 0xff in the displayed stream. */
    telnet_feed(&t, iac_iac, sizeof(iac_iac));
    expect_buf(&t.text, expect_ff, sizeof(expect_ff));
    buf_clear(&t.text);

    /* Negotiation split across reads must still be recognised. */
    telnet_feed(&t, do_naws, 1);
    assert(t.out.len == 0);
    telnet_feed(&t, do_naws + 1, 1);
    assert(t.out.len == 0);
    telnet_feed(&t, do_naws + 2, 1);
    expect_buf(&t.out, expect_naws_reply, sizeof(expect_naws_reply));
    assert(t.naws_requested == 1);
    buf_clear(&t.out);
    t.naws_requested = 0;

    /* A DO request we decline must be answered with WONT, not DONT. */
    {
        static const unsigned char do_echo[] = {IAC, DO, 1};
        static const unsigned char expect_wont_echo[] = {IAC, WONT, 1};
        telnet_feed(&t, do_echo, sizeof(do_echo));
        expect_buf(&t.out, expect_wont_echo, sizeof(expect_wont_echo));
        assert(t.local_echo == 1);
        buf_clear(&t.out);
    }

    /* Server enables remote echo: we accept and stop echoing locally. */
    {
        static const unsigned char will_echo[] = {IAC, WILL, 1};
        telnet_feed(&t, will_echo, sizeof(will_echo));
        expect_buf(&t.out, expect_echo_reply, sizeof(expect_echo_reply));
        assert(t.remote_echo == 1);
        assert(t.local_echo == 0);
        buf_clear(&t.out);
    }

    /* Status reports are offered by real telnetd; decline them. */
    {
        static const unsigned char will_status[] = {IAC, WILL, 5};
        static const unsigned char expect_dont_status[] = {IAC, DONT, 5};
        telnet_feed(&t, will_status, sizeof(will_status));
        expect_buf(&t.out, expect_dont_status, sizeof(expect_dont_status));
        buf_clear(&t.out);
    }

    /* WONT is an acknowledgement, so it must not trigger another reply. */
    {
        static const unsigned char wont_echo[] = {IAC, 252, 1};
        telnet_feed(&t, wont_echo, sizeof(wont_echo));
        assert(t.out.len == 0);
        assert(t.remote_echo == 0);
        assert(t.local_echo == 1);
    }

    /* A terminal-type query asks us to answer again. */
    telnet_feed(&t, term_query, sizeof(term_query));
    assert(t.term_requested == 1);
    t.term_requested = 0;

    /* NEW-ENVIRON: accept the option, then answer SEND with a UTF-8 locale. */
    {
        static const unsigned char do_newenv[] = {IAC, DO, NEW_ENVIRON};
        static const unsigned char expect_will_newenv[] = {IAC, WILL, NEW_ENVIRON};
        static const unsigned char send_newenv[] = {IAC, SB, NEW_ENVIRON, 1, IAC, SE};
        static const unsigned char expect_newenv[] = {
            IAC, SB, NEW_ENVIRON, 0,
            1, 'U', 'S', 'E', 'R', 2, 'a', 'l', 'i', 'c', 'e',
            1, 'L', 'A', 'N', 'G', 2,
            'C', '.', 'U', 'T', 'F', '-', '8', IAC, SE
        };

        telnet_feed(&t, do_newenv, sizeof(do_newenv));
        expect_buf(&t.out, expect_will_newenv, sizeof(expect_will_newenv));
        buf_clear(&t.out);
        assert(t.newenv_requested == 0);

        telnet_feed(&t, send_newenv, sizeof(send_newenv));
        assert(t.out.len == 0);
        assert(t.newenv_requested == 1);
        t.newenv_requested = 0;

        telnet_set_user(&t, "alice");
        telnet_send_newenv(&t);
        expect_buf(&t.out, expect_newenv, sizeof(expect_newenv));
        buf_clear(&t.out);
    }

    /* Are-you-there gets a short reply; NOP is silently ignored. */
    telnet_feed(&t, ayt, sizeof(ayt));
    assert(t.out.len == strlen("Yes\r\n"));
    assert(memcmp(t.out.data, "Yes\r\n", t.out.len) == 0);
    buf_clear(&t.out);
    {
        static const unsigned char nop[] = {IAC, 241};
        telnet_feed(&t, nop, sizeof(nop));
        assert(t.out.len == 0);
        assert(t.text.len == 0);
    }

    buf_clear(&t.out);
    telnet_send_data(&t, typed, sizeof(typed));
    expect_buf(&t.out, expect_typed, sizeof(expect_typed));
    buf_clear(&t.out);

    telnet_send_naws(&t, 80, 24);
    expect_buf(&t.out, expect_winsize, sizeof(expect_winsize));
    buf_clear(&t.out);

    telnet_send_term(&t);
    assert(t.out.len > 5);
    assert(memcmp(t.out.data + 4, "vt100", 5) == 0);

    /* Subnegotiation storage is bounded and oversized requests are ignored. */
    {
        static const unsigned char start_sub[] = {IAC, SB, NEW_ENVIRON, 1};
        static const unsigned char end_sub[] = {IAC, SE};
        static const unsigned char valid_send[] = {IAC, SB, NEW_ENVIRON, 1, IAC, SE};
        unsigned char boundary_payload[TELNET_MAX_SUBNEGOTIATION - 1] = {0};
        unsigned char payload[512] = {0};

        t.newenv_requested = 0;
        telnet_feed(&t, start_sub, sizeof(start_sub));
        telnet_feed(&t, boundary_payload, sizeof(boundary_payload));
        assert(t.sub.len == TELNET_MAX_SUBNEGOTIATION);
        assert(t.sub.cap <= TELNET_MAX_SUBNEGOTIATION);
        telnet_feed(&t, end_sub, sizeof(end_sub));
        assert(t.newenv_requested == 1);

        t.newenv_requested = 0;
        telnet_feed(&t, start_sub, sizeof(start_sub));
        for (size_t i = 0; i < 16; ++i) {
            telnet_feed(&t, payload, sizeof(payload));
            assert(t.sub.len <= TELNET_MAX_SUBNEGOTIATION);
            assert(t.sub.cap <= TELNET_MAX_SUBNEGOTIATION);
        }
        telnet_feed(&t, end_sub, sizeof(end_sub));
        assert(t.sub.len == 0);
        assert(t.newenv_requested == 0);

        telnet_feed(&t, valid_send, sizeof(valid_send));
        assert(t.newenv_requested == 1);
        t.newenv_requested = 0;
    }

    feed_literal(&t, "plain");
    expect_buf(&t.text, (const unsigned char *)"plain", 5);

    telnet_free(&t);
    puts("telnet protocol tests passed");
    return 0;
}
