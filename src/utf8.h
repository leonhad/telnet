#ifndef TELNET_UTF8_H
#define TELNET_UTF8_H

#include <stddef.h>

/* Number of bytes expected for a UTF-8 sequence starting with lead, or 0 if
 * lead cannot start a valid sequence. */
size_t utf8_expected(unsigned char lead);

/* Length of the valid UTF-8 sequence at s, or 0 if it is invalid or
 * incomplete. */
size_t utf8_seqlen(const unsigned char *s, size_t len);

/* Display width in terminal columns of the codepoint at s: 0 for zero-width
 * (combining) characters, 1 or 2 for printable characters, and -1 for control
 * characters or invalid sequences. */
int utf8_width(const unsigned char *s, size_t len);

/* Offset of the start of the last codepoint in s[0...len), or len - 1 when the
 * trailing byte is not part of a valid sequence. */
size_t utf8_prev(const unsigned char *s, size_t len);

#endif /* TELNET_UTF8_H */
