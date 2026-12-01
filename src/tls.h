#ifndef TELNET_TLS_H
#define TELNET_TLS_H

#include "port.h"

#include <stddef.h>

typedef struct TlsContext TlsContext;

/* Wrap an already-connected TCP socket in TLS. When verify is non-zero the
 * server certificate chain and host name are checked. On failure errbuf gets
 * a human-readable reason. */
TlsContext *tls_connect(NetSocket sock, const char *host, int verify, char *errbuf, size_t errlen);

/* Plaintext bytes already decrypted and buffered locally. */
size_t tls_pending(const TlsContext *ctx);

/* Non-zero when a decryption error was recorded while polling for data, so a
 * caller that relies on tls_pending() can surface it instead of spinning. */
int tls_failed(const TlsContext *ctx);

/* I/O through the TLS layer. Returns >0 bytes transferred, 0 on clean close,
 * NET_WOULD_BLOCK when no data is available yet, or -1 on error. */
int tls_send(TlsContext *ctx, const void *buf, size_t len);

int tls_recv(TlsContext *ctx, void *buf, size_t len);

/* Best-effort close_notify before the socket is closed. */
void tls_shutdown(TlsContext *ctx);

const char *tls_error(const TlsContext *ctx);

void tls_free(TlsContext *ctx);

#endif /* TELNET_TLS_H */
