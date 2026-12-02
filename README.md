# telnet

A small, cross-platform Telnet client written in C11. It puts the terminal in character-at-a-time mode, handles the Telnet protocol (option negotiation, subnegotiation, IAC escaping), and supports terminal-size updates. Sessions can optionally be wrapped in TLS (Telnet over TLS, traditionally port 992).

## Build

Requires CMake 3.16+ and a C11 compiler. TLS uses native APIs: Schannel (`secur32`) on Windows and OpenSSL on all other platforms. Install OpenSSL development headers/libraries (for example `libssl-dev`) on POSIX systems; CMake will fail at configure time if they are missing.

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

`--tls` negotiates TLS immediately after the TCP connection, then runs the same Telnet session over the encrypted channel. Certificate chain and host name are verified by default, and TLS 1.2 or newer is required; `--insecure` disables certificate checks and should only be used with servers you trust. An explicit port always overrides the TLS default.

## Features

- TCP connection via `getaddrinfo` (IPv4 preferred, IPv6 fallback) with `TCP_NODELAY` for responsive interactive input.
- Raw/cbreak terminal mode with full state restoration on exit.
- Telnet state machine that survives split reads:
  - accepts server `WILL ECHO` / `WILL SGA` and declines unwanted options;
  - advertises `TERM`, `NAWS` and `SGA`, escapes IAC in outgoing data;
  - answers terminal-type, window-size and NEW-ENVIRON/ENVIRON queries (exports `USER` when `--login` is given and `LANG=C.UTF-8` so remote shells handle UTF-8 correctly).
- NAWS updates on terminal resize.
- Network Virtual Terminal input/output translation (`CRLF`, `CR NUL`, lone `LF`).
- Typed backslash escapes for newlines, control characters and raw bytes.
- ANSI/VT sequences from the server rendered by the local terminal.
- Local echo that yields to remote echo during negotiation, with an override.
- Optional TLS transport with certificate/host verification (Schannel on Windows, OpenSSL elsewhere); all Telnet behavior is unchanged over TLS.
- UTF-8 input, output and local echo, including wide characters and emoji.
- Winsock on Windows, BSD sockets/POSIX termios elsewhere.

* * *

Copyright (C) 2026 Leonardo Alves da Costa.

Copying and distribution of this file, with or without modification, are permitted in any medium without royalty provided the copyright notice and this notice are preserved. This file is offered as-is, without warranty of any kind.
