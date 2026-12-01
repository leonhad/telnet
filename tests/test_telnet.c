#include "telnet.h"

/* Test checks must run in every build type, including Release where the
 * compiler would otherwise define NDEBUG and drop the assertions. */
#undef NDEBUG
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
#define TERM 24
#define ENVIRON 36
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
            IAC, SB, NEW_ENVIRON, 0 /* IS */,
            0 /* VAR */, 'U', 'S', 'E', 'R',
            1 /* VALUE */, 'a', 'l', 'i', 'c', 'e',
            0 /* VAR */, 'L', 'A', 'N', 'G',
            1 /* VALUE */, 'C', '.', 'U', 'T', 'F', '-', '8', IAC, SE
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

    /* Option 0 (TRANSMIT-BINARY) is a valid subnegotiation option. Its first
     * payload byte must not be mistaken for the option code. */
    {
        static const unsigned char sub_binary[] = {IAC, SB, 0, 'x'};
        static const unsigned char end_sub[] = {IAC, SE};
        telnet_feed(&t, sub_binary, sizeof(sub_binary));
        assert(t.subopt == 0);
        assert(t.sub.len == 1);
        assert(t.sub.data[0] == 'x');
        telnet_feed(&t, end_sub, sizeof(end_sub));
        assert(t.subopt == -1);
        assert(t.sub.len == 0);
    }

    /* A NAWS dimension byte of 0xff must be doubled inside the subnegotiation. */
    {
        static const unsigned char expect_escaped_naws[] = {
            IAC, SB, NAWS, 0, IAC, IAC, 0, 0, IAC, SE
        };
        buf_clear(&t.out);
        telnet_send_naws(&t, 255, 0);
        expect_buf(&t.out, expect_escaped_naws, sizeof(expect_escaped_naws));
        buf_clear(&t.out);
    }

    /* NEW-ENVIRON must answer only the variables the server requested. */
    {
        static const unsigned char send_lang_only[] = {
            IAC, SB, NEW_ENVIRON, 1, 0, 'L', 'A', 'N', 'G', IAC, SE
        };
        static const unsigned char expect_lang_only[] = {
            IAC, SB, NEW_ENVIRON, 0 /* IS */,
            0 /* VAR */, 'L', 'A', 'N', 'G',
            1 /* VALUE */, 'C', '.', 'U', 'T', 'F', '-', '8',
            IAC, SE
        };

        telnet_set_user(&t, "alice");
        telnet_feed(&t, send_lang_only, sizeof(send_lang_only));
        assert(t.newenv_requested == 1);
        assert(t.newenv_user_requested == 0);
        assert(t.newenv_lang_requested == 1);
        telnet_send_newenv(&t);
        expect_buf(&t.out, expect_lang_only, sizeof(expect_lang_only));
        buf_clear(&t.out);
    }
    {
        static const unsigned char send_user_only[] = {
            IAC, SB, NEW_ENVIRON, 1, 0, 'U', 'S', 'E', 'R', IAC, SE
        };
        static const unsigned char expect_user_only[] = {
            IAC, SB, NEW_ENVIRON, 0 /* IS */,
            0 /* VAR */, 'U', 'S', 'E', 'R', 1 /* VALUE */,
            'a', 'l', 'i', 'c', 'e',
            IAC, SE
        };

        telnet_feed(&t, send_user_only, sizeof(send_user_only));
        assert(t.newenv_user_requested == 1);
        assert(t.newenv_lang_requested == 0);
        telnet_send_newenv(&t);
        expect_buf(&t.out, expect_user_only, sizeof(expect_user_only));
        buf_clear(&t.out);
    }
    {
        static const unsigned char send_unknown[] = {
            IAC, SB, NEW_ENVIRON, 1, 0, 'N', 'O', 'P', 'E', IAC, SE
        };
        static const unsigned char expect_empty[] = {
            IAC, SB, NEW_ENVIRON, 0, IAC, SE
        };

        telnet_feed(&t, send_unknown, sizeof(send_unknown));
        assert(t.newenv_user_requested == 0);
        assert(t.newenv_lang_requested == 0);
        telnet_send_newenv(&t);
        expect_buf(&t.out, expect_empty, sizeof(expect_empty));
        buf_clear(&t.out);
    }

    /* Older ENVIRON (RFC 1408) uses the same encoding; reply with the option
     * the server actually negotiated. Use a fresh client because this session
     * already accepted NEW-ENVIRON and must decline the conflicting option. */
    {
        static const unsigned char do_environ[] = {IAC, DO, ENVIRON};
        static const unsigned char expect_will_environ[] = {IAC, WILL, ENVIRON};
        static const unsigned char send_environ[] = {IAC, SB, ENVIRON, 1, IAC, SE};
        static const unsigned char expect_environ[] = {
            IAC, SB, ENVIRON, 0 /* IS */,
            0 /* VAR */, 'U', 'S', 'E', 'R', 1 /* VALUE */,
            'a', 'l', 'i', 'c', 'e',
            0 /* VAR */, 'L', 'A', 'N', 'G',
            1 /* VALUE */, 'C', '.', 'U', 'T', 'F', '-', '8',
            IAC, SE
        };
        Telnet env_t;

        telnet_init(&env_t, "vt100", TELNET_ECHO_AUTO);
        telnet_set_user(&env_t, "alice");

        telnet_feed(&env_t, do_environ, sizeof(do_environ));
        expect_buf(&env_t.out, expect_will_environ, sizeof(expect_will_environ));
        buf_clear(&env_t.out);

        telnet_feed(&env_t, send_environ, sizeof(send_environ));
        assert(env_t.newenv_requested == 1);
        assert(env_t.env_option == ENVIRON);
        telnet_send_newenv(&env_t);
        expect_buf(&env_t.out, expect_environ, sizeof(expect_environ));
        telnet_free(&env_t);
    }

    {
        /* A second environment option must be declined, not acknowledged. */
        static const unsigned char do_environ[] = {IAC, DO, ENVIRON};
        static const unsigned char expect_wont_environ[] = {IAC, WONT, ENVIRON};

        buf_clear(&t.out);
        telnet_feed(&t, do_environ, sizeof(do_environ));
        expect_buf(&t.out, expect_wont_environ, sizeof(expect_wont_environ));
        buf_clear(&t.out);
    }

    /* A TERM string containing 0xff must also be IAC-escaped. */
    {
        static const unsigned char expect_term_escaped[] = {
            IAC, SB, TERM, 0, IAC, IAC, 'x', IAC, SE
        };

        t.term[0] = (char) 0xff;
        t.term[1] = 'x';
        t.term[2] = '\0';
        telnet_send_term(&t);
        expect_buf(&t.out, expect_term_escaped, sizeof(expect_term_escaped));
        buf_clear(&t.out);
    }

    telnet_free(&t);
    puts("telnet protocol tests passed");
    return 0;
}
