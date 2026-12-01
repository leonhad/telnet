#include "tls.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>

struct TlsContext {
    NetSocket net_sock;
    SSL_CTX *ssl_ctx;
    SSL *ssl;
    int verify;
    char last_error[256];
};

static void set_error(char *buf, size_t len, const char *fmt, ...)
{
    va_list ap;

    if (len == 0) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(buf, len, fmt, ap);
    va_end(ap);
}

static void openssl_error(char *buf, size_t len, const char *prefix)
{
    unsigned long code = ERR_get_error();
    char detail[256];

    if (code == 0) {
        set_error(buf, len, "%s (no OpenSSL error available)", prefix);
        return;
    }
    ERR_error_string_n(code, detail, sizeof(detail));
    set_error(buf, len, "%s: %s", prefix, detail);
}

/* Wait for a non-blocking TLS socket. Returns 0 when ready, -1 on timeout or
 * error. */
static int ssl_wait(SSL *ssl, const int for_write, const int timeout_ms)
{
    const int fd = SSL_get_fd(ssl);

    if (fd < 0 || fd >= FD_SETSIZE) {
        errno = EINVAL;
        return -1;
    }
    for (;;) {
        fd_set fds;
        struct timeval tv;
        struct timeval *tvp = NULL;
        int n;

        FD_ZERO(&fds);
        FD_SET(fd, &fds);
        if (timeout_ms >= 0) {
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            tvp = &tv;
        }
        n = select(fd + 1, for_write ? NULL : &fds,
                   for_write ? &fds : NULL, NULL, tvp);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n == 0) {
            errno = ETIMEDOUT;
        }
        return n > 0 ? 0 : -1;
    }
}

TlsContext *tls_connect(NetSocket sock, const char *host, int verify,
                        char *errbuf, size_t errlen)
{
    TlsContext *ctx;
    long result;

    (void)set_error(errbuf, errlen, "TLS handshake failed");
    ctx = (TlsContext *)calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        set_error(errbuf, errlen, "out of memory");
        return NULL;
    }
    ctx->net_sock = sock;
    ctx->verify = verify;

    ctx->ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (ctx->ssl_ctx == NULL) {
        openssl_error(errbuf, errlen, "cannot create TLS context");
        tls_free(ctx);
        return NULL;
    }
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
    if (SSL_CTX_set_min_proto_version(ctx->ssl_ctx, TLS1_2_VERSION) != 1) {
        openssl_error(errbuf, errlen, "cannot require TLS 1.2");
        tls_free(ctx);
        return NULL;
    }
#endif
#ifdef SSL_OP_NO_RENEGOTIATION
    (void)SSL_CTX_set_options(ctx->ssl_ctx, SSL_OP_NO_RENEGOTIATION);
#endif

    if (verify) {
        SSL_CTX_set_verify(ctx->ssl_ctx, SSL_VERIFY_PEER, NULL);
        if (SSL_CTX_set_default_verify_paths(ctx->ssl_ctx) != 1) {
            openssl_error(errbuf, errlen, "cannot load trusted CA certificates");
            tls_free(ctx);
            return NULL;
        }
    } else {
        SSL_CTX_set_verify(ctx->ssl_ctx, SSL_VERIFY_NONE, NULL);
    }

    ctx->ssl = SSL_new(ctx->ssl_ctx);
    if (ctx->ssl == NULL) {
        openssl_error(errbuf, errlen, "cannot create TLS session");
        tls_free(ctx);
        return NULL;
    }
    if (SSL_set_fd(ctx->ssl, (int)sock) != 1) {
        openssl_error(errbuf, errlen, "cannot attach socket to TLS session");
        tls_free(ctx);
        return NULL;
    }
    SSL_set_mode(ctx->ssl, SSL_MODE_ENABLE_PARTIAL_WRITE |
                            SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    (void)SSL_set_tlsext_host_name(ctx->ssl, host);
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
    if (verify && SSL_set1_host(ctx->ssl, host) != 1) {
        openssl_error(errbuf, errlen, "cannot set expected host name");
        tls_free(ctx);
        return NULL;
    }
#else
    if (verify) {
        X509_VERIFY_PARAM *param = SSL_get0_param(ctx->ssl);
        if (param == NULL || X509_VERIFY_PARAM_set1_host(param, host, 0) != 1) {
            openssl_error(errbuf, errlen, "cannot set expected host name");
            tls_free(ctx);
            return NULL;
        }
    }
#endif

    for (;;) {
        result = SSL_connect(ctx->ssl);
        if (result == 1) {
            return ctx;
        }
        {
            const int err = SSL_get_error(ctx->ssl, (int) result);
            if ((err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) &&
                ssl_wait(ctx->ssl, err == SSL_ERROR_WANT_WRITE, 30000) == 0) {
                continue;
            }
        }
        break;
    }

    if (verify) {
        long vr = SSL_get_verify_result(ctx->ssl);
        if (vr != X509_V_OK) {
            set_error(errbuf, errlen, "certificate verification failed: %s",
                      X509_verify_cert_error_string(vr));
            tls_free(ctx);
            return NULL;
        }
    }
    openssl_error(errbuf, errlen, "TLS handshake failed");
    tls_free(ctx);
    return NULL;
}

size_t tls_pending(const TlsContext *ctx)
{
    if (ctx == NULL || ctx->ssl == NULL) {
        return 0;
    }
    return (size_t)SSL_pending(ctx->ssl);
}

int tls_send(TlsContext *ctx, const void *buf, size_t len)
{
    const unsigned char *data = (const unsigned char *)buf;
    size_t sent = 0;

    if (ctx == NULL || ctx->ssl == NULL) {
        return -1;
    }
    while (sent < len) {
        int n = SSL_write(ctx->ssl, data + sent, (int)(len - sent));
        if (n <= 0) {
            const int err = SSL_get_error(ctx->ssl, n);
            if ((err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) &&
                ssl_wait(ctx->ssl, err == SSL_ERROR_WANT_WRITE, 200) == 0) {
                continue;
            }
            openssl_error(ctx->last_error, sizeof(ctx->last_error), "TLS write failed");
            return -1;
        }
        sent += (size_t)n;
    }
    return (int)sent;
}

int tls_failed(const TlsContext *ctx)
{
    (void)ctx;
    return 0;
}

int tls_recv(TlsContext *ctx, void *buf, size_t len)
{
    int n;

    if (ctx == NULL || ctx->ssl == NULL) {
        return 0;
    }
    n = SSL_read(ctx->ssl, buf, (int)len);
    if (n < 0) {
        int err = SSL_get_error(ctx->ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            return NET_WOULD_BLOCK;
        }
        openssl_error(ctx->last_error, sizeof(ctx->last_error), "TLS read failed");
    }
    return n;
}

void tls_shutdown(TlsContext *ctx)
{
    if (ctx == NULL || ctx->ssl == NULL) {
        return;
    }
    (void)SSL_shutdown(ctx->ssl);
}

const char *tls_error(const TlsContext *ctx)
{
    return (ctx != NULL && ctx->last_error[0] != '\0') ? ctx->last_error : "TLS error";
}

void tls_free(TlsContext *ctx)
{
    if (ctx == NULL) {
        return;
    }
    if (ctx->ssl != NULL) {
        SSL_free(ctx->ssl);
    }
    if (ctx->ssl_ctx != NULL) {
        SSL_CTX_free(ctx->ssl_ctx);
    }
    free(ctx);
}
