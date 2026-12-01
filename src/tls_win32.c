#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif

#include "tls.h"

#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <security.h>
#include <schannel.h>
#include <sspi.h>

enum {
    RAW_CHUNK = 16384
};

struct TlsContext {
    NetSocket net_sock;
    CredHandle cred;
    CtxtHandle ctxt;
    int cred_valid;
    int ctxt_valid;
    int closed;
    int error_pending;

    unsigned char *raw;
    size_t raw_len;
    size_t raw_cap;

    unsigned char *plain;
    size_t plain_len;
    size_t plain_off;
    size_t plain_cap;

    unsigned char *frame;
    size_t frame_cap;

    SecPkgContext_StreamSizes sizes;
    char last_error[256];
};

static void set_error(char *buf, const size_t len, const char *fmt, ...) {
    va_list ap;

    if (len == 0) {
        return;
    }
    va_start(ap, fmt);
    (void) vsnprintf(buf, len, fmt, ap);
    va_end(ap);
}

static void set_ctx_error(TlsContext *ctx, const char *fmt, ...) {
    va_list ap;

    va_start(ap, fmt);
    (void) vsnprintf(ctx->last_error, sizeof(ctx->last_error), fmt, ap);
    va_end(ap);
}

static void sspi_error(const SECURITY_STATUS status, char *buf, const size_t len) {
    DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                             NULL, (DWORD) status, 0, buf, len, NULL);
    if (n == 0) {
        set_error(buf, len, "SSPI status 0x%08lx", (unsigned long) status);
        return;
    }
    while (n > 0 && (buf[n - 1] == '\r' || buf[n - 1] == '\n')) {
        buf[--n] = '\0';
    }

    char suffix[64];
    const size_t used = strlen(buf);

    (void) snprintf(suffix, sizeof(suffix), " (0x%08lx)", (unsigned long) status);
    const size_t extra = strlen(suffix);
    if (used + extra < len) {
        memcpy(buf + used, suffix, extra + 1);
    }
}

static int wait_writable(const NetSocket sock) {
    fd_set writefds;
    struct timeval tv;

    FD_ZERO(&writefds);
    FD_SET(sock, &writefds);
    tv.tv_sec = 0;
    tv.tv_usec = 200000;
    return select(0, NULL, &writefds, NULL, &tv) > 0 ? 0 : -1;
}

static int raw_send_all(const NetSocket sock, const void *data, size_t len) {
    const char *p = data;

    while (len > 0) {
        const int n = send(sock, p, (int) (len > (size_t) INT_MAX ? (size_t) INT_MAX : len), 0);
        if (n == 0) {
            return -1;
        }
        if (n < 0) {
            if (net_last_error() == WSAEWOULDBLOCK && wait_writable(sock) == 0) {
                continue;
            }
            return -1;
        }
        p += n;
        len -= (size_t) n;
    }
    return 0;
}

static int grow_buffer(unsigned char **buf, size_t *cap, const size_t need,
                       TlsContext *ctx) {
    size_t new_cap = *cap ? *cap : RAW_CHUNK;

    if (need > *cap) {
        while (new_cap < need) {
            if (new_cap > SIZE_MAX / 2) {
                new_cap = need;
                break;
            }
            new_cap *= 2;
        }
        unsigned char *p = realloc(*buf, new_cap);
        if (p == NULL) {
            set_ctx_error(ctx, "out of memory");
            return -1;
        }
        *buf = p;
        *cap = new_cap;
    }
    return 0;
}

static int ensure_raw(TlsContext *ctx, const size_t extra) {
    if (extra > SIZE_MAX - ctx->raw_len) {
        set_ctx_error(ctx, "TLS buffer size overflow");
        return -1;
    }
    return grow_buffer(&ctx->raw, &ctx->raw_cap, ctx->raw_len + extra, ctx);
}

static int ensure_plain(TlsContext *ctx, const size_t extra) {
    if (extra > SIZE_MAX - ctx->plain_len) {
        set_ctx_error(ctx, "TLS buffer size overflow");
        return -1;
    }
    return grow_buffer(&ctx->plain, &ctx->plain_cap, ctx->plain_len + extra, ctx);
}

static int decrypt_available(TlsContext *ctx) {
    SecBuffer bufs[4];
    SecBufferDesc desc;

    if (ctx->plain_off > 0) {
        memmove(ctx->plain, ctx->plain + ctx->plain_off,
                ctx->plain_len - ctx->plain_off);
        ctx->plain_len -= ctx->plain_off;
        ctx->plain_off = 0;
    }

    while (ctx->raw_len > 0) {
        const SecBuffer *extra = NULL;

        if (ensure_plain(ctx, ctx->sizes.cbMaximumMessage) != 0) {
            ctx->error_pending = 1;
            return -1;
        }
        memset(bufs, 0, sizeof(bufs));
        desc.ulVersion = SECBUFFER_VERSION;
        desc.cBuffers = 4;
        desc.pBuffers = bufs;
        bufs[0].BufferType = SECBUFFER_DATA;
        bufs[0].pvBuffer = ctx->raw;
        bufs[0].cbBuffer = (unsigned long) ctx->raw_len;

        const SECURITY_STATUS status = DecryptMessage(&ctx->ctxt, &desc, 0, NULL);
        if (status == SEC_E_INCOMPLETE_MESSAGE) {
            break;
        }
        if (status == SEC_I_CONTEXT_EXPIRED) {
            ctx->closed = 1;
            break;
        }
        if (status == SEC_I_RENEGOTIATE) {
            set_ctx_error(ctx, "TLS renegotiation is not supported");
            ctx->error_pending = 1;
            return -1;
        }
        if (status != SEC_E_OK) {
            sspi_error(status, ctx->last_error, sizeof(ctx->last_error));
            ctx->error_pending = 1;
            return -1;
        }

        for (size_t i = 0; i < 4; ++i) {
            if (bufs[i].BufferType == SECBUFFER_DATA &&
                bufs[i].cbBuffer > 0 && bufs[i].pvBuffer != ctx->raw) {
                memcpy(ctx->plain + ctx->plain_len,
                       bufs[i].pvBuffer, bufs[i].cbBuffer);
                ctx->plain_len += bufs[i].cbBuffer;
            }
            if (bufs[i].BufferType == SECBUFFER_EXTRA) {
                extra = &bufs[i];
            }
        }
        if (extra != NULL && extra->cbBuffer > 0) {
            memmove(ctx->raw, extra->pvBuffer, extra->cbBuffer);
            ctx->raw_len = extra->cbBuffer;
        } else {
            ctx->raw_len = 0;
        }
    }
    return 0;
}

TlsContext *tls_connect(const NetSocket sock, const char *host, const int verify,
                        char *errbuf, const size_t errlen) {
    SCHANNEL_CRED creds;
    SecBuffer in_bufs[2];
    SecBuffer out_bufs[1];
    SecBufferDesc in_desc;
    SecBufferDesc out_desc;
    TimeStamp expiry;
    ULONG attrs = 0;
    ULONG flags = ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONFIDENTIALITY |
                  ISC_REQ_INTEGRITY | ISC_REQ_STREAM |
                  ISC_REQ_USE_SUPPLIED_CREDS;
    int incomplete_creds = 0;

    /* Schannel only disables automatic server-certificate validation when the
     * context request says so. Setting SCH_CRED_MANUAL_CRED_VALIDATION on the
     * credential alone still lets InitializeSecurityContext fail with
     * SEC_E_UNTRUSTED_ROOT before we can opt out. */
    if (!verify) {
        flags |= ISC_REQ_MANUAL_CRED_VALIDATION;
    }

    set_error(errbuf, errlen, "TLS handshake failed");
    TlsContext *ctx = calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        set_error(errbuf, errlen, "out of memory");
        return NULL;
    }
    ctx->net_sock = sock;

    /* The handshake uses blocking recv; bound it so a server that accepts TCP
     * but never completes TLS cannot hang the client indefinitely. Later the
     * socket is switched to non-blocking for WSAEventSelect, so this timeout
     * only applies while the handshake runs. */
    {
        const DWORD handshake_timeout = 30000;
        (void) setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO,
                          (const char *) &handshake_timeout,
                          (int) sizeof(handshake_timeout));
    }

    memset(&creds, 0, sizeof(creds));
    creds.dwVersion = SCHANNEL_CRED_VERSION;
    /* This client has no client-certificate configuration, so never let
     * Schannel pick an arbitrary certificate from the user's store. */
    creds.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;
    /* Require at least TLS 1.2, matching the OpenSSL backend. Offer TLS 1.3
     * when the OS supports it; some systems reject that bit in the legacy
     * credential structure, so fall back to TLS 1.2 only. */
    creds.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT;
    if (!verify) {
        creds.dwFlags |= SCH_CRED_MANUAL_CRED_VALIDATION |
                SCH_CRED_NO_SERVERNAME_CHECK;
    } else {
        creds.dwFlags |= SCH_CRED_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
    }
    SECURITY_STATUS status = AcquireCredentialsHandleA(NULL, UNISP_NAME_A, SECPKG_CRED_OUTBOUND,
                                                       NULL, &creds, NULL, NULL, &ctx->cred,
                                                       &expiry);
    if (status != SEC_E_OK &&
        creds.grbitEnabledProtocols != SP_PROT_TLS1_2_CLIENT) {
        creds.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
        status = AcquireCredentialsHandleA(NULL, UNISP_NAME_A, SECPKG_CRED_OUTBOUND,
                                           NULL, &creds, NULL, NULL, &ctx->cred,
                                           &expiry);
    }
    if (status != SEC_E_OK) {
        sspi_error(status, errbuf, errlen);
        tls_free(ctx);
        return NULL;
    }
    ctx->cred_valid = 1;

    for (;;) {
        memset(in_bufs, 0, sizeof(in_bufs));
        memset(out_bufs, 0, sizeof(out_bufs));
        in_desc.ulVersion = SECBUFFER_VERSION;
        in_desc.cBuffers = 2;
        in_desc.pBuffers = in_bufs;
        in_bufs[0].BufferType = SECBUFFER_TOKEN;
        in_bufs[0].pvBuffer = ctx->raw;
        in_bufs[0].cbBuffer = (unsigned long) ctx->raw_len;
        in_bufs[1].BufferType = SECBUFFER_EMPTY;

        out_desc.ulVersion = SECBUFFER_VERSION;
        out_desc.cBuffers = 1;
        out_desc.pBuffers = out_bufs;
        out_bufs[0].BufferType = SECBUFFER_TOKEN;

        status = InitializeSecurityContextA(&ctx->cred,
                                            ctx->ctxt_valid ? &ctx->ctxt : NULL,
                                            (SEC_CHAR *) host, flags, 0,
                                            SECURITY_NETWORK_DREP,
                                            &in_desc, 0, &ctx->ctxt,
                                            &out_desc, &attrs, &expiry);
        ctx->ctxt_valid = 1;

        /* The server asked for a client certificate. We deliberately never
         * supply one; calling InitializeSecurityContext again with the same
         * input makes Schannel send an empty certificate list and continue.
         * Keeping ctx->raw untouched is essential: the server may already
         * have sent the rest of its handshake flight. */
        if (status == SEC_I_INCOMPLETE_CREDENTIALS) {
            if (++incomplete_creds > 1) {
                set_error(errbuf, errlen,
                          "server requires a client certificate");
                if (out_bufs[0].pvBuffer != NULL) {
                    FreeContextBuffer(out_bufs[0].pvBuffer);
                }
                tls_free(ctx);
                return NULL;
            }
            if (out_bufs[0].pvBuffer != NULL) {
                FreeContextBuffer(out_bufs[0].pvBuffer);
            }
            continue;
        }

        if (status == SEC_I_COMPLETE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE) {
            const SECURITY_STATUS complete_status = CompleteAuthToken(&ctx->ctxt, &out_desc);
            if (complete_status != SEC_E_OK) {
                sspi_error(complete_status, errbuf, errlen);
                if (out_bufs[0].pvBuffer != NULL) FreeContextBuffer(out_bufs[0].pvBuffer);
                tls_free(ctx);
                return NULL;
            }
        }

        if (out_bufs[0].pvBuffer != NULL) {
            if (out_bufs[0].cbBuffer > 0 &&
                raw_send_all(sock, out_bufs[0].pvBuffer, out_bufs[0].cbBuffer) != 0) {
                set_error(errbuf, errlen, "failed to send TLS handshake data");
                FreeContextBuffer(out_bufs[0].pvBuffer);
                tls_free(ctx);
                return NULL;
            }
            FreeContextBuffer(out_bufs[0].pvBuffer);
        }

        if (status == SEC_E_INCOMPLETE_MESSAGE) {
            /* The handshake message spans multiple TCP reads (common for
             * certificate chains). Keep the bytes already buffered and read
             * the rest instead of treating it as a fatal error. */
            if (ensure_raw(ctx, RAW_CHUNK) != 0) {
                set_error(errbuf, errlen, "out of memory");
                tls_free(ctx);
                return NULL;
            }
            const int n = recv(sock, (char *) ctx->raw + ctx->raw_len,
                               (int) (ctx->raw_cap - ctx->raw_len), 0);
            if (n <= 0) {
                set_error(errbuf, errlen,
                          n == 0 ? "server closed during TLS handshake"
                                 : "TLS handshake read failed");
                tls_free(ctx);
                return NULL;
            }
            ctx->raw_len += (size_t) n;
            continue;
        }

        if (ctx->raw_len > 0 && in_bufs[1].BufferType == SECBUFFER_EXTRA &&
            in_bufs[1].cbBuffer > 0) {
            memmove(ctx->raw, in_bufs[1].pvBuffer, in_bufs[1].cbBuffer);
            ctx->raw_len = in_bufs[1].cbBuffer;
        } else {
            ctx->raw_len = 0;
        }

        if (status == SEC_E_OK) {
            break;
        }
        if (status != SEC_I_CONTINUE_NEEDED && status != SEC_I_COMPLETE_AND_CONTINUE) {
            sspi_error(status, errbuf, errlen);
            tls_free(ctx);
            return NULL;
        }

        if (ensure_raw(ctx, RAW_CHUNK) != 0) {
            set_error(errbuf, errlen, "out of memory");
            tls_free(ctx);
            return NULL;
        }
        const int n = recv(sock, (char *) ctx->raw + ctx->raw_len,
                           (int) (ctx->raw_cap - ctx->raw_len), 0);
        if (n <= 0) {
            set_error(errbuf, errlen,
                      n == 0 ? "server closed during TLS handshake" : "TLS handshake read failed");
            tls_free(ctx);
            return NULL;
        }
        ctx->raw_len += (size_t) n;
    }

    status = QueryContextAttributesA(&ctx->ctxt, SECPKG_ATTR_STREAM_SIZES, &ctx->sizes);
    if (status != SEC_E_OK) {
        sspi_error(status, errbuf, errlen);
        tls_free(ctx);
        return NULL;
    }
    if (ctx->sizes.cbMaximumMessage == 0) {
        set_error(errbuf, errlen, "invalid TLS stream sizes");
        tls_free(ctx);
        return NULL;
    }

    const ULONGLONG frame_cap = (ULONGLONG) ctx->sizes.cbHeader +
                                (ULONGLONG) ctx->sizes.cbMaximumMessage +
                                (ULONGLONG) ctx->sizes.cbTrailer;
    if (frame_cap == 0 || frame_cap > (ULONGLONG) SIZE_MAX) {
        set_error(errbuf, errlen, "invalid TLS stream sizes");
        tls_free(ctx);
        return NULL;
    }
    ctx->frame_cap = (size_t) frame_cap;
    ctx->frame = (unsigned char *) malloc(ctx->frame_cap);
    if (ctx->frame == NULL) {
        set_error(errbuf, errlen, "out of memory");
        tls_free(ctx);
        return NULL;
    }
    return ctx;
}

size_t tls_pending(const TlsContext *ctx) {
    TlsContext *mutable_ctx = (TlsContext *) ctx;

    if (ctx == NULL || ctx->closed || ctx->error_pending) {
        return 0;
    }
    if (ctx->raw_len > 0 && decrypt_available(mutable_ctx) != 0) {
        return 0;
    }
    return ctx->plain_len - ctx->plain_off;
}

int tls_failed(const TlsContext *ctx) {
    return ctx != NULL && ctx->error_pending;
}

int tls_send(TlsContext *ctx, const void *buf, const size_t len) {
    const unsigned char *data = buf;
    size_t sent = 0;

    if (ctx == NULL || ctx->closed) {
        return -1;
    }
    while (sent < len) {
        SecBuffer bufs[4];
        SecBufferDesc desc;
        size_t chunk = len - sent;

        if (chunk > ctx->sizes.cbMaximumMessage) {
            chunk = ctx->sizes.cbMaximumMessage;
        }
        memset(bufs, 0, sizeof(bufs));
        desc.ulVersion = SECBUFFER_VERSION;
        desc.cBuffers = 4;
        desc.pBuffers = bufs;
        bufs[0].BufferType = SECBUFFER_STREAM_HEADER;
        bufs[0].pvBuffer = ctx->frame;
        bufs[0].cbBuffer = ctx->sizes.cbHeader;
        bufs[1].BufferType = SECBUFFER_DATA;
        bufs[1].pvBuffer = ctx->frame + ctx->sizes.cbHeader;
        bufs[1].cbBuffer = (unsigned long) chunk;
        bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;
        bufs[2].pvBuffer = ctx->frame + ctx->sizes.cbHeader + chunk;
        bufs[2].cbBuffer = ctx->sizes.cbTrailer;
        bufs[3].BufferType = SECBUFFER_EMPTY;
        memcpy(ctx->frame + ctx->sizes.cbHeader, data + sent, chunk);

        const SECURITY_STATUS status = EncryptMessage(&ctx->ctxt, 0, &desc, 0);
        if (status != SEC_E_OK) {
            sspi_error(status, ctx->last_error, sizeof(ctx->last_error));
            return -1;
        }
        const unsigned long total = bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer;
        if (raw_send_all(ctx->net_sock, ctx->frame, total) != 0) {
            set_ctx_error(ctx, "failed to send TLS data");
            return -1;
        }
        sent += chunk;
    }
    return (int) sent;
}

int tls_recv(TlsContext *ctx, void *buf, const size_t len) {
    if (ctx == NULL) {
        return 0;
    }
    if (ctx->error_pending) {
        return -1;
    }
    if (ctx->closed) {
        return 0;
    }
    if (decrypt_available(ctx) != 0) {
        return -1;
    }
    size_t avail = ctx->plain_len - ctx->plain_off;
    if (avail == 0) {
        if (ensure_raw(ctx, RAW_CHUNK) != 0) {
            return -1;
        }
        const int n = recv(ctx->net_sock, (char *) ctx->raw + ctx->raw_len,
                           (int) (ctx->raw_cap - ctx->raw_len), 0);
        if (n < 0) {
            if (net_last_error() == WSAEWOULDBLOCK) {
                return NET_WOULD_BLOCK;
            }
            net_format_error(net_last_error(), ctx->last_error,
                             sizeof(ctx->last_error));
            ctx->error_pending = 1;
            return -1;
        }
        if (n == 0) {
            /* Bytes still buffered at EOF are a truncated TLS stream, not a
             * clean close. Reporting the error also avoids a select() spin on
             * the already-closed socket. */
            if (ctx->raw_len > 0) {
                set_ctx_error(ctx, "TLS stream truncated");
                ctx->error_pending = 1;
                return -1;
            }
            return 0;
        }
        ctx->raw_len += (size_t) n;
        if (decrypt_available(ctx) != 0) {
            return -1;
        }
        if (ctx->closed) {
            return 0;
        }
        avail = ctx->plain_len - ctx->plain_off;
    }
    if (avail == 0) {
        /* Only part of a record has arrived; keep waiting for the rest
         * instead of reporting a clean connection close. */
        return NET_WOULD_BLOCK;
    }
    if (avail > len) {
        avail = len;
    }
    memcpy(buf, ctx->plain + ctx->plain_off, avail);
    ctx->plain_off += avail;
    return (int) avail;
}

void tls_shutdown(TlsContext *ctx) {
    DWORD shutdown_type = SCHANNEL_SHUTDOWN;
    SecBuffer control_buf;
    SecBufferDesc control_desc;
    SecBuffer out_buf;
    SecBufferDesc out_desc;
    TimeStamp expiry;
    ULONG attrs = 0;

    if (ctx == NULL || !ctx->ctxt_valid || ctx->closed) {
        return;
    }
    memset(&control_buf, 0, sizeof(control_buf));
    control_buf.BufferType = SECBUFFER_TOKEN;
    control_buf.pvBuffer = &shutdown_type;
    control_buf.cbBuffer = sizeof(shutdown_type);
    control_desc.ulVersion = SECBUFFER_VERSION;
    control_desc.cBuffers = 1;
    control_desc.pBuffers = &control_buf;
    (void) ApplyControlToken(&ctx->ctxt, &control_desc);

    memset(&out_buf, 0, sizeof(out_buf));
    out_buf.BufferType = SECBUFFER_TOKEN;
    out_desc.ulVersion = SECBUFFER_VERSION;
    out_desc.cBuffers = 1;
    out_desc.pBuffers = &out_buf;
    const SECURITY_STATUS status = InitializeSecurityContextA(&ctx->cred, &ctx->ctxt, NULL, 0, 0,
                                                              SECURITY_NETWORK_DREP, NULL, 0,
                                                              &ctx->ctxt, &out_desc, &attrs, &expiry);
    if (out_buf.pvBuffer != NULL) {
        if (out_buf.cbBuffer > 0) {
            (void) raw_send_all(ctx->net_sock, out_buf.pvBuffer, out_buf.cbBuffer);
        }
        FreeContextBuffer(out_buf.pvBuffer);
    }
    (void) status;
    ctx->closed = 1;
}

const char *tls_error(const TlsContext *ctx) {
    return ctx != NULL && ctx->last_error[0] != '\0' ? ctx->last_error : "TLS error";
}

void tls_free(TlsContext *ctx) {
    if (ctx == NULL) {
        return;
    }
    if (ctx->ctxt_valid) {
        DeleteSecurityContext(&ctx->ctxt);
    }
    if (ctx->cred_valid) {
        FreeCredentialsHandle(&ctx->cred);
    }
    free(ctx->raw);
    free(ctx->plain);
    free(ctx->frame);
    free(ctx);
}
