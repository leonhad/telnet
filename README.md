# telnet

A small, cross-platform Telnet client written in C11. It puts the terminal in
character-at-a-time mode, handles the Telnet protocol (option negotiation,
subnegotiation, IAC escaping), and supports terminal-size updates. Sessions can
optionally be wrapped in TLS (Telnet over TLS, traditionally port 992).

## Build

Requires CMake 3.16+ and a C11 compiler. TLS uses native APIs: Schannel
(`secur32`) on Windows and OpenSSL on all other platforms. Install OpenSSL
development headers/libraries (for example `libssl-dev`) on POSIX systems;
CMake will fail at configure time if they are missing.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

On Windows any generator works, for example:

```bat
cmake -S . -B build -G "MinGW Makefiles"
cmake --build build
ctest --test-dir build --output-on-failure
```

The executable is `build/telnet` (`build/telnet.exe` on Windows).

## Usage

```text
telnet [options] <host> [port]

  -4, --ipv4        Force IPv4
  -6, --ipv6        Force IPv6
  -t, --term NAME   Terminal type to advertise (default: $TERM or xterm)
      --tls         Wrap the session in TLS (default port: 992)
      --insecure    Do not verify the server certificate (with --tls)
      --echo        Always echo typed characters locally
      --no-echo     Never echo typed characters locally
  -h, --help        Show help
  -v, --version     Show version
```

Examples:

```sh
telnet example.com
telnet -4 example.com 2323
telnet -6 example.com 2323
telnet --term vt100 localhost 23
telnet --tls secure.example.com          # TLS on port 992
telnet --tls --insecure 192.0.2.1 992    # skip certificate checks
```

`--tls` negotiates TLS immediately after the TCP connection, then runs the same
Telnet session over the encrypted channel. Certificate chain and host name are
verified by default; `--insecure` disables both checks and should only be used
with servers you trust. An explicit port always overrides the TLS default.

## UTF-8

Input and output are UTF-8 by default. On Windows the console code pages are
switched to UTF-8 while connected and restored on exit; UTF-16 console keys,
including surrogate pairs used by emoji, are converted to UTF-8. UTF-8 output
is written with `WriteConsoleW`, so rendering does not depend on the console
output code page. On POSIX the
client calls `setlocale(LC_ALL, "")` and relies on the terminal locale (for
example `LANG=en_US.UTF-8`).

Local echo and command-line editing understand multi-byte characters:
backspace removes a whole codepoint, and East Asian/emoji characters are
treated as two columns. Telnet IAC escaping works on bytes, so UTF-8 passes
through the protocol unchanged.

## Special characters

Typed input supports backslash escapes:

| Sequence | Byte(s) sent |
| --- | --- |
| `\n` | CRLF |
| `\r` | CR NUL (literal carriage return) |
| `\t` | TAB |
| `\b` | BS |
| `\a` | BEL |
| `\e` | ESC |
| `\0` | NUL |
| `\\` | backslash |
| `\xNN` | byte `NN` in hexadecimal |

Raw Enter/LF input is translated to CRLF; a CR followed by LF is sent once.
The Backspace key sends DEL (`0x7f`), which is the ERASE character expected by
Telnet/VT line discipline; type `\b` to send a raw BS (`0x08`) instead.
Arrow and navigation keys are sent as standard VT sequences (`ESC [ A`,
`ESC [ B`, `ESC [ C`, `ESC [ D`, Home/End, Page Up/Down, Insert and Delete),
so remote shells and editors can handle them. Command-mode arguments use the
same escapes without newline translation, so `term x\x1b[0m` passes the ESC
byte through.

ANSI/VT sequences received from the server (colors, cursor movement, and other
control sequences) are passed to the terminal. Windows enables virtual terminal
processing while connected; POSIX terminals normally interpret them already.

Press **Ctrl+C** to interrupt and close the session; the terminal state is
restored before exit. To send the raw ETX byte (`0x03`) to the remote server,
type `\x03` instead.

Press **Ctrl-]** for a local command prompt:

```text
quit, q, exit   close the connection and exit
close, c        close the connection and exit
status, s       show terminal/echo/size information
term NAME       change the advertised terminal type
help, ?         list commands
<empty>         return to the session
```

## Features

- TCP connection via `getaddrinfo` (IPv4 preferred, IPv6 fallback) with
  `TCP_NODELAY` for responsive interactive input.
- Raw/cbreak terminal mode with full state restoration on exit.
- Telnet state machine that survives split reads:
  - accepts server `WILL ECHO` / `WILL SGA` and declines unwanted options;
  - advertises `TERM`, `NAWS` and `SGA`, escapes IAC in outgoing data;
  - answers terminal-type, window-size and NEW-ENVIRON queries (exports
    `LANG=C.UTF-8` so remote shells handle UTF-8 correctly).
- NAWS updates on terminal resize.
- Network Virtual Terminal input/output translation (`CRLF`, `CR NUL`, lone `LF`).
- Typed backslash escapes for newlines, control characters and raw bytes.
- Ctrl+C interrupts the session and restores the terminal state.
- ANSI/VT sequences from the server rendered by the local terminal.
- Local echo that yields to remote echo during negotiation, with an override.
- Optional TLS transport with certificate/host verification (Schannel on
  Windows, OpenSSL elsewhere); all Telnet behaviour is unchanged over TLS.
- UTF-8 input, output and local echo, including wide characters and emoji.
- Winsock on Windows, BSD sockets/POSIX termios elsewhere.

