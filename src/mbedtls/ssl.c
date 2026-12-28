/* ssl.c
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfPSA.
 *
 * wolfPSA is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfPSA is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

/* Mbed TLS 4.x TLS API on wolfSSL (MBEDTLS_COMPAT=1). */

/* Plain names for the fields Mbed TLS makes private */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif /* HAVE_CONFIG_H */

#include "psa_config.h"

#if defined(WOLFSSL_PSA_ENGINE) && defined(WOLFPSA_MBEDTLS_COMPAT)

#include <mbedtls/ssl.h>

/* The generated config has MBEDTLS_SSL_TLS_C with wolfSSL's TLS and SNI, and
 * MBEDTLS_X509_CRT_PARSE_C */
#if defined(MBEDTLS_SSL_TLS_C) != (defined(MBEDTLS_X509_CRT_PARSE_C) && \
        !defined(WOLFCRYPT_ONLY) && defined(HAVE_SNI))
    #error "MBEDTLS_SSL_TLS_C does not match WOLFCRYPT_ONLY and HAVE_SNI"
#endif /* MBEDTLS_SSL_TLS_C != (X509_CRT_PARSE_C && TLS && SNI) */

#if defined(MBEDTLS_SSL_TLS_C)

#include <limits.h>
#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>
#include <wolfssl/wolfcrypt/misc.h>
#ifndef NO_INLINE
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif /* !NO_INLINE */
#include <wolfssl/wolfio.h>
#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfpsa/psa_engine.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl_cache.h>
#include "mbedtls_compat_internal.h"
#include "psa_tf_psa_internal.h"

/* MbedVerifyCb() needs the call for the peer's certificate when it passes */
#ifndef WOLFSSL_ALWAYS_VERIFY_CB
    #error "wolfPSA: MBEDTLS_COMPAT needs WOLFSSL_ALWAYS_VERIFY_CB"
#endif /* !WOLFSSL_ALWAYS_VERIFY_CB */
/* Mbed TLS ends a chain at the first CA from the CA list */
#ifndef WOLFSSL_ALT_CERT_CHAINS
    #error "wolfPSA: MBEDTLS_COMPAT needs WOLFSSL_ALT_CERT_CHAINS"
#endif /* !WOLFSSL_ALT_CERT_CHAINS */
/* MbedCertSetupCb() lets a server load its certificate at setup */
#if defined(MBEDTLS_SSL_SRV_C) && !defined(WOLFSSL_CERT_SETUP_CB)
    #error "wolfPSA: MBEDTLS_SSL_SRV_C needs WOLFSSL_CERT_SETUP_CB"
#endif /* MBEDTLS_SSL_SRV_C && !WOLFSSL_CERT_SETUP_CB */
/* wolfSSL sends and receives records of up to MAX_RECORD_SIZE */
#if MBEDTLS_SSL_IN_CONTENT_LEN != MAX_RECORD_SIZE || \
        MBEDTLS_SSL_OUT_CONTENT_LEN != MAX_RECORD_SIZE
    #error "wolfPSA: MBEDTLS_SSL_IN/OUT_CONTENT_LEN must be MAX_RECORD_SIZE"
#endif /* MBEDTLS_SSL_IN/OUT_CONTENT_LEN != MAX_RECORD_SIZE */
/* A PSK fits in wolfSSL's buffer */
#if defined(MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED) && \
        MBEDTLS_PSK_MAX_LEN > MAX_PSK_KEY_LEN
    #error "wolfPSA: MBEDTLS_PSK_MAX_LEN must be at most MAX_PSK_KEY_LEN"
#endif /* MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED && PSK_MAX_LEN too long */

/* Unknown codes map to the last entry */
int MbedIoErr(int code, int dir, int toWolf)
{
    static const struct {
        int wolf;
        int mbed[2];
    } map[] = {
        { WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ),
            { MBEDTLS_ERR_SSL_WANT_READ, MBEDTLS_ERR_SSL_WANT_WRITE } },
        { WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_CONN_RST),
            { MBEDTLS_ERR_NET_CONN_RESET, MBEDTLS_ERR_NET_CONN_RESET } },
        /* A receive of 0 bytes is EOF */
        { WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_CONN_CLOSE),
            { 0, MBEDTLS_ERR_NET_CONN_RESET } },
        { WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT),
            { MBEDTLS_ERR_SSL_TIMEOUT, MBEDTLS_ERR_SSL_TIMEOUT } },
        { WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_ISR),
            { MBEDTLS_ERR_SSL_WANT_READ, MBEDTLS_ERR_SSL_WANT_WRITE } },
        { WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL),
            { MBEDTLS_ERR_NET_RECV_FAILED, MBEDTLS_ERR_NET_SEND_FAILED } }
    };
    const size_t last = XELEM_CNT(map) - 1;
    size_t i;

    if (toWolf) {
        for (i = 0; i < last; i++) {
            if (map[i].mbed[dir] == code) {
                break;
            }
        }
        return map[i].wolf;
    }

    for (i = 0; i < last; i++) {
        if (map[i].wolf == code) {
            break;
        }
    }
    return map[i].mbed[dir];
}

int MbedIoLen(size_t len, int max)
{
    return (len > (size_t)max) ? max : (int)len;
}

/* Mbed TLS checks these apart from the chain and fails with
 * MBEDTLS_ERR_SSL_BAD_CERTIFICATE */
#define MBED_USAGE_FLAGS \
    (MBEDTLS_X509_BADCERT_KEY_USAGE | MBEDTLS_X509_BADCERT_EXT_KEY_USAGE)

/* Map the wolfSSL error behind a failed call to an Mbed TLS return code */
static int MbedSslCallErr(const mbedtls_ssl_context* ssl, int ret)
{
    static const struct {
        int wolf;
        int mbed;
    } map[] = {
        /* A zero-length read or write */
        { WOLFSSL_ERROR_NONE, 0 },
        { WOLFSSL_ERROR_WANT_READ, MBEDTLS_ERR_SSL_WANT_READ },
        { WOLFSSL_ERROR_WANT_WRITE, MBEDTLS_ERR_SSL_WANT_WRITE },
        { WOLFSSL_ERROR_ZERO_RETURN, MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY },
        { WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E), MBEDTLS_ERR_SSL_CONN_EOF },
        { WC_NO_ERR_TRACE(UNKNOWN_ALPN_PROTOCOL_NAME_E),
            MBEDTLS_ERR_SSL_NO_APPLICATION_PROTOCOL },
        { WC_NO_ERR_TRACE(NO_PEER_CERT),
            MBEDTLS_ERR_SSL_NO_CLIENT_CERTIFICATE },
        /* A peer without RFC 5746, refused as LEGACY_BREAK_HANDSHAKE does */
        { WC_NO_ERR_TRACE(SECURE_RENEGOTIATION_E),
            MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE },
        /* No group in common, TLS 1.2 and TLS 1.3 */
        { WC_NO_ERR_TRACE(ECC_CURVE_ERROR),
            MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE },
        { WC_NO_ERR_TRACE(KEY_SHARE_ERROR),
            MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE },
        /* A server without a certificate, see MbedCertSetupCb() */
        { WC_NO_ERR_TRACE(CLIENT_CERT_CB_ERROR),
            MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE },
        /* The peer's certificate changed in a renegotiation */
        { WC_NO_ERR_TRACE(SCR_DIFFERENT_CERT_E),
            MBEDTLS_ERR_SSL_BAD_CERTIFICATE },
        /* Data before the peer's reply to a renegotiation */
        { WC_NO_ERR_TRACE(APP_DATA_READY),
            MBEDTLS_ERR_SSL_WAITING_SERVER_HELLO_RENEGO }
    };
    int err = wolfSSL_get_error(ssl->ssl, ret);
    size_t i;

    /* The BIO's error behind a failed call, a reset, or a call to retry */
    if (ssl->io_err != 0 && (err == WC_NO_ERR_TRACE(SOCKET_ERROR_E) ||
            err == WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E) ||
            err == WOLFSSL_ERROR_WANT_READ ||
            err == WOLFSSL_ERROR_WANT_WRITE)) {
        return ssl->io_err;
    }
    /* FATAL_ERROR is also wolfSSL's error after its own fatal alert */
    if (err == WC_NO_ERR_TRACE(FATAL_ERROR) && ssl->ssl->options.fatalAlert &&
            ssl->ssl->alert_history.last_tx.level != alert_fatal) {
        return MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE;
    }
    /* The server's PSK lookup rejected the client's identity */
    if (err == WC_NO_ERR_TRACE(PSK_KEY_ERROR) && ssl->psk_rejected) {
        return MBEDTLS_ERR_SSL_UNKNOWN_IDENTITY;
    }
    /* A TLS 1.2 server's group the client refuses, see MbedGroupRefused() */
    if (err == WC_NO_ERR_TRACE(ECC_CURVE_ERROR) &&
            ssl->ssl->options.side == WOLFSSL_CLIENT_END) {
        return MBEDTLS_ERR_SSL_ILLEGAL_PARAMETER;
    }
    for (i = 0; i < XELEM_CNT(map); i++) {
        if (map[i].wolf == err) {
            return map[i].mbed;
        }
    }
    /* wolfSSL codes overlap Mbed TLS and PSA codes */
    return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

/* As MbedSslCallErr(), but prioritize a callback's own error and failed
 * verification */
static int MbedSslErr(const mbedtls_ssl_context* ssl, int ret)
{
    if (ssl->verify_ret != 0) {
        return ssl->verify_ret;
    }
    if (ssl->ticket_ret != 0) {
        return ssl->ticket_ret;
    }
    /* A failed verify with VERIFY_REQUIRED is what ended the handshake */
    if (ssl->verify_flags != 0 &&
            ssl->authmode == MBEDTLS_SSL_VERIFY_REQUIRED) {
        return ssl->verify_late ? MBEDTLS_ERR_SSL_BAD_CERTIFICATE :
            MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
    }
    return MbedSslCallErr(ssl, ret);
}

/* WOLFSSL_SUCCESS becomes 0. WOLFSSL_FAILURE is 0, a success for
 * wolfPSA_MbedRet(). */
static int MbedRet(int ret, int fallback)
{
    if (ret == WOLFSSL_SUCCESS) {
        return 0;
    }
    return (ret == WOLFSSL_FAILURE) ? fallback :
        wolfPSA_MbedRet(ret, fallback);
}

/* conf->err index of each kind of conf call. Each call sets its own, 0 on
 * success, apart from a method change, which only config_defaults clears. */
enum {
    MBED_CONF_ERR_METHOD,
    MBED_CONF_ERR_AUTHMODE,
    MBED_CONF_ERR_CA,
    MBED_CONF_ERR_KINDS
};
wc_static_assert(MBED_CONF_ERR_KINDS ==
    XELEM_CNT(((mbedtls_ssl_config*)0)->err));

static int MbedConfErr(const mbedtls_ssl_config* conf)
{
    size_t i;

    for (i = 0; i < XELEM_CNT(conf->err); i++) {
        if (conf->err[i] != 0) {
            return conf->err[i];
        }
    }
    return 0;
}

/* The BIO call's result for wolfSSL. Keeps an error for MbedSslErr(). */
static int MbedIoRet(mbedtls_ssl_context* s, int ret, int dir)
{
    s->io_err = (ret < 0) ? ret : 0;
    return (ret > 0) ? ret : MbedIoErr(ret, dir, 1);
}

/* wolfSSL's callbacks find the context by its address. Set it before each
 * call that can reach them, since a context can be moved between calls. */
static void MbedSslBind(mbedtls_ssl_context* ssl)
{
    wolfSSL_SetIOReadCtx(ssl->ssl, ssl);
    wolfSSL_SetIOWriteCtx(ssl->ssl, ssl);
    wolfSSL_SetCertCbCtx(ssl->ssl, ssl);
}

/* As wolfSSL does with its own errors, drops a BIO error to retry */
static void MbedIoStart(mbedtls_ssl_context* ssl)
{
    MbedSslBind(ssl);
    if (ssl->io_err == MBEDTLS_ERR_SSL_WANT_READ ||
            ssl->io_err == MBEDTLS_ERR_SSL_WANT_WRITE ||
            ssl->io_err == MBEDTLS_ERR_SSL_TIMEOUT) {
        ssl->io_err = 0;
    }
}

/* As mbedtls_ssl_set_timer(): a delay of 0 stops the timer */
static void MbedSetTimer(const mbedtls_ssl_context* ssl, uint32_t ms)
{
    if (ssl->f_set_timer != NULL) {
        ssl->f_set_timer(ssl->p_timer, ms / 4, ms);
    }
}

static int MbedRecvCb(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    mbedtls_ssl_context* s = (mbedtls_ssl_context*)ctx;
    int ret = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;

    /* A flush skips receive, and a new ticket ends mbedtls_ssl_read() */
    if ((s->reading && s->new_ticket) || s->flushing) {
        return WOLFSSL_CBIO_ERR_WANT_READ;
    }
    /* As in Mbed TLS, a timeout once the read timer expires (2) */
    if (s->f_get_timer != NULL && s->f_get_timer(s->p_timer) == 2) {
        ret = MBEDTLS_ERR_SSL_TIMEOUT;
    }
    else if (s->f_recv_timeout != NULL) {
        ret = s->f_recv_timeout(s->p_bio, (unsigned char*)buf, (size_t)sz,
            s->conf->read_timeout);
    }
    else if (s->f_recv != NULL) {
        ret = s->f_recv(s->p_bio, (unsigned char*)buf, (size_t)sz);
    }
    ret = MbedIoRet(s, ret, MBED_IO_RECV);
    /* wolfSSL resends a DTLS flight on a timeout. Otherwise, as in Mbed TLS,
     * the next call goes on. */
    if (ret == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT) &&
            (s->conf->transport == MBEDTLS_SSL_TRANSPORT_STREAM ||
             wolfSSL_is_init_finished(ssl))) {
        ret = WOLFSSL_CBIO_ERR_WANT_READ;
    }
    return ret;
}

/* wolfSSL sends a ClientHello in one record, even one too long for it */
static int MbedHelloTooLong(const WOLFSSL* ssl, const byte* buf, int sz)
{
    word32 len = 0;

    /* A plaintext ClientHello: a renegotiation's is encrypted */
    if (ssl->options.side == WOLFSSL_CLIENT_END && !ssl->options.dtls &&
            !IsEncryptionOn(ssl, 1) &&
            ssl->options.serverState < SERVER_HELLO_COMPLETE &&
            ssl->buffers.outputBuffer.idx == 0 &&
            sz >= RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ &&
            buf[0] == handshake && buf[RECORD_HEADER_SZ] == client_hello) {
        c24to32(buf + RECORD_HEADER_SZ + 1, &len);
    }
    return HANDSHAKE_HEADER_SZ + len > MBEDTLS_SSL_OUT_CONTENT_LEN;
}

/* As in Mbed TLS, a TLS 1.2 client with a group list refuses a server's
 * ECDHE group not in it. wolfSSL takes any group the build has. */
static int MbedGroupRefused(const mbedtls_ssl_context* s)
{
    int refused = 0;
#if defined(MBEDTLS_SSL_CLI_C) && defined(MBEDTLS_SSL_PROTO_TLS1_2) && \
    defined(HAVE_SUPPORTED_CURVES)
    WOLFSSL* ssl = s->ssl;
    word16 group = 0;

#ifdef HAVE_ECC
    group = GetCurveByOID((int)ssl->ecdhCurveOID);
#endif /* HAVE_ECC */
#ifdef HAVE_CURVE25519
    if (ssl->ecdhCurveOID == ECC_X25519_OID) {
        group = WOLFSSL_ECC_X25519;
    }
#endif /* HAVE_CURVE25519 */
#ifdef HAVE_CURVE448
    if (ssl->ecdhCurveOID == ECC_X448_OID) {
        group = WOLFSSL_ECC_X448;
    }
#endif /* HAVE_CURVE448 */
    /* A resumed handshake has no ServerKeyExchange */
    refused = s->conf->group_list != NULL &&
        ssl->options.side == WOLFSSL_CLIENT_END && !ssl->options.resuming &&
        ssl->options.serverState == SERVER_HELLODONE_COMPLETE &&
        (ssl->specs.kea == ecc_diffie_hellman_kea ||
         ssl->specs.kea == ecdhe_psk_kea) &&
        !TLSX_SupportedCurve_IsSupported(ssl, group);
#endif /* MBEDTLS_SSL_CLI_C && MBEDTLS_SSL_PROTO_TLS1_2 &&
        * HAVE_SUPPORTED_CURVES */

    (void)s;
    return refused;
}

/* Drops a server's session not yet cached */
static void MbedCacheDrop(mbedtls_ssl_context* ssl)
{
    wolfSSL_SESSION_free(ssl->cache_session);
    ssl->cache_session = NULL;
}

#if defined(MBEDTLS_SSL_SRV_C) && defined(MBEDTLS_SSL_CACHE_C)
/* As in Mbed TLS, cached once all queued output is sent; dropped on error */
static void MbedCacheSent(mbedtls_ssl_context* s, int ret, int sz)
{
    const mbedtls_ssl_config* conf = s->conf;
    mbedtls_ssl_session cached;
    const int all = ret == sz &&
        (word32)sz == s->ssl->buffers.outputBuffer.length;

    if (s->cache_session == NULL) {
        return;
    }
    if (all && conf->f_set_cache != NULL) {
        mbedtls_ssl_session_init(&cached);
        cached.session = s->cache_session;
        cached.verify_result = mbedtls_ssl_get_verify_result(s);
        /* As in Mbed TLS, a failed set is ignored */
        (void)conf->f_set_cache(conf->p_cache, s->cache_session->sessionID,
            s->cache_session->sessionIDSz, &cached);
    }
    if (all || (ret <= 0 && ret != MBEDTLS_ERR_SSL_WANT_WRITE)) {
        MbedCacheDrop(s);
    }
}
#endif /* MBEDTLS_SSL_SRV_C && MBEDTLS_SSL_CACHE_C */

/* MBEDTLS_THREADING_C is on pthreads, which have a static initializer */
#ifdef MBEDTLS_THREADING_C
static wolfSSL_Mutex mbedTicketHintMutex =
    WOLFSSL_MUTEX_INITIALIZER(mbedTicketHintMutex);
#define MBED_TICKET_HINT_LOCK()   (void)wc_LockMutex(&mbedTicketHintMutex)
#define MBED_TICKET_HINT_UNLOCK() (void)wc_UnLockMutex(&mbedTicketHintMutex)
#else
#define MBED_TICKET_HINT_LOCK()   WC_DO_NOTHING
#define MBED_TICKET_HINT_UNLOCK() WC_DO_NOTHING
#endif /* MBEDTLS_THREADING_C */

/* Once wolfSSL has read the hint of MbedTicketHint(): when it sends, or
 * returns */
static void MbedTicketHintDone(mbedtls_ssl_context* ssl)
{
    if (ssl->ticket_hint_locked) {
        ssl->ticket_hint_locked = 0;
        MBED_TICKET_HINT_UNLOCK();
    }
}

static int MbedSendCb(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    mbedtls_ssl_context* s = (mbedtls_ssl_context*)ctx;
    int ret = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;

    MbedTicketHintDone(s);
    /* As in Mbed TLS, none of it is sent */
    if (MbedHelloTooLong(ssl, (const byte*)buf, sz)) {
        ret = MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
    }
    else if (MbedGroupRefused(s)) {
        ret = MBEDTLS_ERR_SSL_ILLEGAL_PARAMETER;
    }
    else if (s->f_send != NULL) {
        ret = s->f_send(s->p_bio, (const unsigned char*)buf, (size_t)sz);
    }
#if defined(MBEDTLS_SSL_SRV_C) && defined(MBEDTLS_SSL_CACHE_C)
    MbedCacheSent(s, ret, sz);
#endif /* MBEDTLS_SSL_SRV_C && MBEDTLS_SSL_CACHE_C */
    return MbedIoRet(s, ret, MBED_IO_SEND);
}

/* Unknown codes map to the last entry */
static uint32_t MbedVerifyFlag(int err)
{
    static const struct {
        int wolf;
        uint32_t mbed;
    } map[] = {
        { WC_NO_ERR_TRACE(ASN_AFTER_DATE_E), MBEDTLS_X509_BADCERT_EXPIRED },
        { WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E), MBEDTLS_X509_BADCERT_FUTURE },
        { WC_NO_ERR_TRACE(ASN_NO_SIGNER_E), MBEDTLS_X509_BADCERT_NOT_TRUSTED },
        { WC_NO_ERR_TRACE(ASN_SELF_SIGNED_E),
            MBEDTLS_X509_BADCERT_NOT_TRUSTED },
        { WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E),
            MBEDTLS_X509_BADCERT_NOT_TRUSTED },
        { WC_NO_ERR_TRACE(DOMAIN_NAME_MISMATCH),
            MBEDTLS_X509_BADCERT_CN_MISMATCH },
        { WC_NO_ERR_TRACE(IPADDR_MISMATCH), MBEDTLS_X509_BADCERT_CN_MISMATCH },
        { WC_NO_ERR_TRACE(CRL_CERT_REVOKED), MBEDTLS_X509_BADCERT_REVOKED },
        { WC_NO_ERR_TRACE(OCSP_CERT_REVOKED), MBEDTLS_X509_BADCERT_REVOKED },
        { WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR), MBEDTLS_X509_BADCRL_EXPIRED },
        { WC_NO_ERR_TRACE(KEYUSE_SIGNATURE_E),
            MBEDTLS_X509_BADCERT_KEY_USAGE },
        { WC_NO_ERR_TRACE(KEYUSE_ENCIPHER_E), MBEDTLS_X509_BADCERT_KEY_USAGE },
        { WC_NO_ERR_TRACE(EXTKEYUSE_AUTH_E),
            MBEDTLS_X509_BADCERT_EXT_KEY_USAGE },
        { WC_NO_ERR_TRACE(RSA_KEY_SIZE_E), MBEDTLS_X509_BADCERT_BAD_KEY },
        { WC_NO_ERR_TRACE(ECC_KEY_SIZE_E), MBEDTLS_X509_BADCERT_BAD_KEY },
        { 0, MBEDTLS_X509_BADCERT_OTHER }
    };
    const size_t last = XELEM_CNT(map) - 1;
    size_t i;

    for (i = 0; i < last; i++) {
        if (map[i].wolf == err) {
            break;
        }
    }
    return map[i].mbed;
}

static int MbedChainNew(mbedtls_ssl_context* ssl, int len)
{
    const size_t sz = (size_t)len * sizeof(*ssl->chain_flags);

    ssl->chain_flags = (uint32_t*)XMALLOC(sz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (ssl->chain_flags == NULL) {
        return MBEDTLS_ERR_X509_ALLOC_FAILED;
    }
    XMEMSET(ssl->chain_flags, 0, sz);
    ssl->chain_len = len;
    return 0;
}

static void MbedChainFree(mbedtls_ssl_context* ssl)
{
    XFREE(ssl->chain_flags, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ssl->chain_flags = NULL;
    ssl->chain_len = 0;
}

/* Keeps the chain the peer sent, for the verify callback and get_peer_cert */
static int MbedPeerCertSet(mbedtls_ssl_context* ssl,
    const WOLFSSL_X509_STORE_CTX* store)
{
    int ret = 0;
    int i;

    mbedtls_x509_crt_free(&ssl->peer_cert);
    for (i = 0; ret == 0 && i < store->totalCerts; i++) {
        ret = mbedtls_x509_crt_parse_der(&ssl->peer_cert,
            store->certs[i].buffer, store->certs[i].length);
    }
    return ret;
}

/* The allowed_pks id of each key type the profile checks */
static const struct {
    int pkType;
    int id;
} mbedProfilePks[] = {
    { PK_TYPE_RSA_PUBLIC, MBED_PK_ID_RSA },
    { PK_TYPE_MLDSA_PUBLIC, MBED_PK_ID_ML_DSA }
};

/* The profile's flags for crt's key. Only RSA and ML-DSA keys are checked. */
static uint32_t MbedKeyFlags(const mbedtls_x509_crt_profile* profile,
    const mbedtls_x509_crt* crt)
{
    uint32_t flags = 0;
    size_t i;

    for (i = 0; crt != NULL && i < XELEM_CNT(mbedProfilePks); i++) {
        if (crt->pk.type == mbedProfilePks[i].pkType &&
                (profile->allowed_pks &
                    MBEDTLS_X509_ID_FLAG(mbedProfilePks[i].id)) == 0) {
            flags |= MBEDTLS_X509_BADCERT_BAD_PK;
        }
    }
    if (crt != NULL && crt->pk.type == PK_TYPE_RSA_PUBLIC &&
            mbedtls_pk_get_bitlen(&crt->pk) < profile->rsa_min_bitlen) {
        flags |= MBEDTLS_X509_BADCERT_BAD_KEY;
    }
    return flags;
}

#if defined(MBEDTLS_SSL_PROTO_TLS1_2) && defined(HAVE_ECC)
/* The group of each curve Mbed TLS takes for a peer's EC key */
static const struct {
    uint16_t group;
    psa_ecc_family_t family;
    size_t bits;
} mbedCertGroups[] = {
    { MBEDTLS_SSL_IANA_TLS_GROUP_SECP256K1, PSA_ECC_FAMILY_SECP_K1, 256 },
    { MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1, PSA_ECC_FAMILY_SECP_R1, 256 },
    { MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1, PSA_ECC_FAMILY_SECP_R1, 384 },
    { MBEDTLS_SSL_IANA_TLS_GROUP_SECP521R1, PSA_ECC_FAMILY_SECP_R1, 521 },
    { MBEDTLS_SSL_IANA_TLS_GROUP_BP256R1, PSA_ECC_FAMILY_BRAINPOOL_P_R1, 256 },
    { MBEDTLS_SSL_IANA_TLS_GROUP_BP384R1, PSA_ECC_FAMILY_BRAINPOOL_P_R1, 384 },
    { MBEDTLS_SSL_IANA_TLS_GROUP_BP512R1, PSA_ECC_FAMILY_BRAINPOOL_P_R1, 512 }
};
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 && HAVE_ECC */

/* As Mbed TLS: in TLS 1.2 the peer's EC key must be on a listed curve */
static uint32_t MbedCurveFlags(const mbedtls_ssl_context* ssl)
{
    uint32_t flags = 0;
#if defined(MBEDTLS_SSL_PROTO_TLS1_2) && defined(HAVE_ECC)
    const mbedtls_pk_context* pk = &ssl->peer_cert.pk;
    const psa_key_type_t type = mbedtls_pk_get_key_type(pk);
    const uint16_t* id = ssl->conf->group_list;
    uint16_t group = MBEDTLS_SSL_IANA_TLS_GROUP_NONE;
    size_t i;

    if (id != NULL && !IsAtLeastTLSv1_3(ssl->ssl->version) &&
            PSA_KEY_TYPE_IS_ECC(type)) {
        for (i = 0; i < XELEM_CNT(mbedCertGroups); i++) {
            if (mbedCertGroups[i].family ==
                    PSA_KEY_TYPE_ECC_GET_FAMILY(type) &&
                    mbedCertGroups[i].bits == mbedtls_pk_get_bitlen(pk)) {
                group = mbedCertGroups[i].group;
            }
        }
        while (*id != MBEDTLS_SSL_IANA_TLS_GROUP_NONE && *id != group) {
            id++;
        }
        if (*id == MBEDTLS_SSL_IANA_TLS_GROUP_NONE) {
            flags = MBEDTLS_X509_BADCERT_BAD_KEY;
        }
    }
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 && HAVE_ECC */

    (void)ssl;
    return flags;
}

/* As Mbed TLS does once it has checked the chain: calls the verify callback
 * for each certificate on the path from the top down, with its flags and the
 * certificates the peer sent after it, the CA from the CA list first */
static int MbedVerifyChain(mbedtls_ssl_context* ssl)
{
    int (*f_vrfy)(void*, mbedtls_x509_crt*, int, uint32_t*) = ssl->f_vrfy;
    void* p_vrfy = ssl->p_vrfy;
    const mbedtls_x509_crt_profile* profile = ssl->conf->cert_profile;
    const uint32_t* chain = ssl->chain_flags;
    MbedPathCert* path;
    mbedtls_x509_crt* ca = NULL;
    mbedtls_x509_crt* parent;
    mbedtls_x509_crt* crt;
    uint32_t pathFlags = 0;
    uint32_t flags = 0;
    uint32_t usage;
    uint32_t late;
    int trusted = 0;
    int untrusted;
    int len = 0;
    int depth;
    int i;
    int ret;

    if (f_vrfy == NULL) {
        f_vrfy = ssl->conf->f_vrfy;
        p_vrfy = ssl->conf->p_vrfy;
    }
    if (profile == NULL) {
        profile = &mbedtls_x509_crt_profile_default;
    }
    path = (MbedPathCert*)XMALLOC((size_t)ssl->chain_len * sizeof(*path), NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ret = (path == NULL) ? MBEDTLS_ERR_X509_ALLOC_FAILED :
        MbedCertPath(&ssl->peer_cert, ssl->chain_len, ssl->conf->ca_chain,
            ssl->conf->ca_loaded, ssl->conf->ca_count, path, &len, &ca,
            &trusted);
    for (i = 0; ret == 0 && i < len; i++) {
        pathFlags |= chain[path[i].at];
    }
    /* wolfSSL also trusts CAs kept from earlier handshakes, Mbed TLS does not.
     * Nothing to add if wolfSSL already flagged the path as not trusted. */
    untrusted = !trusted &&
        (pathFlags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) == 0;
    if (ret == 0 && ca != NULL && f_vrfy != NULL) {
        ret = f_vrfy(p_vrfy, ca, len, &flags);
    }
    ssl->verify_flags = flags;

    for (depth = len - 1, parent = ca; ret == 0 && depth >= 0; depth--) {
        crt = path[depth].crt;
        i = path[depth].at;
        usage = (depth == 0) ? (chain[0] & MBED_USAGE_FLAGS) : 0;
        /* As Mbed TLS: the key that signed each one, and the peer's own */
        flags = (chain[i] & ~usage) | MbedKeyFlags(profile, parent);
        if (depth == 0) {
            flags |= MbedKeyFlags(profile, crt);
        }
        if (depth == len - 1 && untrusted) {
            flags |= MBEDTLS_X509_BADCERT_NOT_TRUSTED;
        }
#if defined(MBEDTLS_X509_CRL_PARSE_C)
        /* As Mbed TLS: the CRLs of the CA that signed it */
        ret = MbedCrlFlags(crt, parent, ssl->conf->ca_crl, &flags);
#endif /* MBEDTLS_X509_CRL_PARSE_C */
        if (ret == 0 && f_vrfy != NULL) {
            ret = f_vrfy(p_vrfy, crt, depth, &flags);
        }
        ssl->verify_flags |= flags;
        parent = crt;
    }
    XFREE(path, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    /* As Mbed TLS: after the chain, unseen by the callback */
    if (ret == 0) {
        late = (chain[0] & MBED_USAGE_FLAGS) | MbedCurveFlags(ssl);
        ssl->verify_late = ssl->verify_flags == 0 && late != 0;
        ssl->verify_flags |= late;
    }

    /* As in Mbed TLS, so it does not read as a failed verify */
    return (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) ?
        MBEDTLS_ERR_X509_FATAL_ERROR : ret;
}

/* Mbed TLS 4.x fails a VERIFY_REQUIRED client without a host name set */
static int MbedNoHostname(const mbedtls_ssl_context* ssl)
{
    return ssl->conf->endpoint == MBEDTLS_SSL_IS_CLIENT &&
        ssl->authmode == MBEDTLS_SSL_VERIFY_REQUIRED &&
        !ssl->hostname_at_start;
}

/* wolfSSL calls this for each failed check in the peer's chain, top down,
 * then last for the peer's certificate. Until then it records the flag and
 * accepts, so the app's callback and the result see the whole chain, as in
 * Mbed TLS. A chain CA accepted here is trusted only by this connection. */
static int MbedVerifyCb(int preverify, WOLFSSL_X509_STORE_CTX* store)
{
    mbedtls_ssl_context* s = (mbedtls_ssl_context*)store->userCtx;
    const int depth = store->error_depth;
    int ret = 0;

    if (store->totalCerts <= 0) {
        if (!preverify) {
            s->verify_flags |= MbedVerifyFlag(store->error);
        }
        return preverify || s->authmode == MBEDTLS_SSL_VERIFY_OPTIONAL;
    }
    /* With OPENSSL_EXTRA, an extra verify callback is called for the CA at
     * the top of the chain, already in the store. Proceed past it. */
    if (depth == store->totalCerts) {
        return 1;
    }
    if (s->chain_flags == NULL) {
        ret = MbedChainNew(s, store->totalCerts);
    }
    if (ret == 0 && (s->chain_len != store->totalCerts || depth < 0 ||
            depth >= s->chain_len)) {
        ret = MBEDTLS_ERR_X509_FATAL_ERROR;
    }
    if (ret == 0 && !preverify) {
        s->chain_flags[depth] |= MbedVerifyFlag(store->error);
    }
    if (ret == 0 && (depth > 0 ||
            s->ssl->options.asyncState != TLS_ASYNC_FINALIZE)) {
        return 1;
    }

    if (ret == 0) {
        ret = MbedPeerCertSet(s, store);
    }
    if (ret == 0 && MbedNoHostname(s)) {
        ret = MBEDTLS_ERR_SSL_CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME;
    }
    /* As in Mbed TLS, VERIFY_NONE keeps the chain without checking it */
    if (ret == 0 && s->authmode != MBEDTLS_SSL_VERIFY_NONE) {
        ret = MbedVerifyChain(s);
    }
    MbedChainFree(s);
    if (ret != 0) {
        s->verify_ret = ret;
        s->verify_flags = 0xFFFFFFFF;
    }
    return ret == 0 && (s->verify_flags == 0 ||
        s->authmode == MBEDTLS_SSL_VERIFY_OPTIONAL);
}

void mbedtls_ssl_config_init(mbedtls_ssl_config* conf)
{
    WOLFSSL_ENTER("mbedtls_ssl_config_init");

    if (conf != NULL) {
        XMEMSET(conf, 0, sizeof(*conf));
    }
}

void mbedtls_ssl_config_free(mbedtls_ssl_config* conf)
{
    WOLFSSL_ENTER("mbedtls_ssl_config_free");

    if (conf != NULL) {
        wolfSSL_CTX_free(conf->ctx);
        XFREE(conf->ca_loaded, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        /* The identity is in the same allocation */
        mbedtls_platform_zeroize(conf->psk, conf->psk_len);
        XFREE(conf->psk, NULL, DYNAMIC_TYPE_SECRET);
        XMEMSET(conf, 0, sizeof(*conf));
    }
}

void mbedtls_ssl_conf_authmode(mbedtls_ssl_config* conf, int authmode)
{
    static const struct {
        int mbed;
        int wolf;
    } modes[] = {
        { MBEDTLS_SSL_VERIFY_NONE, WOLFSSL_VERIFY_NONE },
        { MBEDTLS_SSL_VERIFY_OPTIONAL, WOLFSSL_VERIFY_PEER },
        /* As in Mbed TLS, a server asks for no certificate with a PSK */
        { MBEDTLS_SSL_VERIFY_REQUIRED,
            WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_EXCEPT_PSK }
    };
    size_t i;

    WOLFSSL_ENTER("mbedtls_ssl_conf_authmode");

    if (conf == NULL) {
        return;
    }
    conf->changes++;
    for (i = 0; i < XELEM_CNT(modes); i++) {
        if (modes[i].mbed == authmode) {
            break;
        }
    }
    if (i == XELEM_CNT(modes)) {
        conf->err[MBED_CONF_ERR_AUTHMODE] = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
        return;
    }
    conf->err[MBED_CONF_ERR_AUTHMODE] = 0;
    conf->authmode = authmode;
    if (conf->ctx != NULL) {
        wolfSSL_CTX_set_verify(conf->ctx, modes[i].wolf, MbedVerifyCb);
    }
}

/* Loads crt into ctx and sets *loaded to whether wolfSSL took it */
static int MbedCaLoad(WOLFSSL_CTX* ctx, const mbedtls_x509_crt* crt,
    byte* loaded)
{
    const int ret = (crt->raw.p == NULL) ? WOLFSSL_FAILURE :
        wolfSSL_CTX_load_verify_buffer(ctx, crt->raw.p, (long)crt->raw.len,
            WOLFSSL_FILETYPE_ASN1);

    *loaded = ret == WOLFSSL_SUCCESS;
    return (ret == WC_NO_ERR_TRACE(MEMORY_E)) ?
        MBEDTLS_ERR_SSL_ALLOC_FAILED : 0;
}

/* Loads conf->ca_chain into the WOLFSSL_CTX. Mbed TLS checks a CA only when
 * it is used, so a CA that wolfSSL rejects on load, such as an expired one,
 * is left out. ca_loaded has the ones loaded, for MbedCertPath(). */
static void MbedConfCAs(mbedtls_ssl_config* conf)
{
    const mbedtls_x509_crt* crt;
    size_t n = 0;
    int ret;

    XFREE(conf->ca_loaded, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    conf->ca_loaded = NULL;
    conf->ca_count = 0;
    for (crt = conf->ca_chain; crt != NULL; crt = crt->next) {
        n++;
    }
    ret = MbedRet(wolfSSL_CTX_UnloadCAs(conf->ctx),
        MBEDTLS_ERR_SSL_BAD_INPUT_DATA);
    if (ret == 0 && n > 0) {
        conf->ca_loaded = (byte*)XMALLOC(n, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (conf->ca_loaded == NULL) {
            ret = MBEDTLS_ERR_SSL_ALLOC_FAILED;
        }
    }
    for (crt = conf->ca_chain; ret == 0 && crt != NULL; crt = crt->next) {
        ret = MbedCaLoad(conf->ctx, crt,
            &conf->ca_loaded[conf->ca_count++]);
    }
    conf->err[MBED_CONF_ERR_CA] = ret;
}

static int MbedDerLoaded(const DerBuffer* der)
{
    return der != NULL && der->buffer != NULL;
}

/* As Mbed TLS's mbedtls_ssl_conf_has_static_psk() */
static int MbedStaticPsk(const mbedtls_ssl_config* conf)
{
    return conf->psk != NULL;
}

/* A server's PSK: the config's or the lookup callback */
static int MbedServerPsk(const mbedtls_ssl_config* conf)
{
    return MbedStaticPsk(conf) || conf->f_psk != NULL;
}

/* Ends the server's PSK lookup of the handshake */
static void MbedPskLookupFree(mbedtls_ssl_context* ssl)
{
    if (ssl->psk_lookup != NULL) {
        mbedtls_platform_zeroize(ssl->psk_lookup, MBEDTLS_PSK_MAX_LEN);
        XFREE(ssl->psk_lookup, NULL, DYNAMIC_TYPE_SECRET);
    }
    ssl->psk_lookup = NULL;
    ssl->psk_lookup_len = 0;
    ssl->hs_psk_len = 0;
    ssl->psk_rejected = 0;
}

#ifdef MBEDTLS_SSL_SRV_C
/* LEGACY_BREAK_HANDSHAKE: refuse a TLS 1.2 client without RFC 5746 */
static int MbedLegacyRefused(WOLFSSL* ssl)
{
    int refused = 0;
#ifdef HAVE_SERVER_RENEGOTIATION_INFO
    const mbedtls_ssl_context* s =
        (const mbedtls_ssl_context*)wolfSSL_GetIOReadCtx(ssl);

    refused = s->conf->allow_legacy == MBEDTLS_SSL_LEGACY_BREAK_HANDSHAKE &&
        !IsAtLeastTLSv1_3(ssl->version) &&
        !wolfSSL_SSL_get_secure_renegotiation_support(ssl);
#endif /* HAVE_SERVER_RENEGOTIATION_INFO */

    (void)ssl;
    return refused;
}

/* Lets wolfSSL_new() make a server without a certificate in the CTX. The
 * handshake still fails without one, as without the callback, unless the
 * server has a PSK. In TLS 1.3, as in Mbed TLS, the client must then use a
 * PSK. */
static int MbedCertSetupCb(WOLFSSL* ssl, void* arg)
{
    const mbedtls_ssl_context* s =
        (const mbedtls_ssl_context*)wolfSSL_GetIOReadCtx(ssl);
    const int haveCert = MbedDerLoaded(ssl->buffers.certificate) &&
        MbedDerLoaded(ssl->buffers.key);

    (void)arg;
    if (!haveCert && IsAtLeastTLSv1_3(ssl->version) &&
            !ssl->options.peerAuthGood) {
        (void)SendAlert(ssl, alert_fatal, handshake_failure);
        /* Not 0 or 1: wolfSSL fails without its own alert */
        return 2;
    }
    return (haveCert || MbedServerPsk(s->conf)) && !MbedLegacyRefused(ssl);
}
#endif /* MBEDTLS_SSL_SRV_C */

#ifdef MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED
/* Copies the config's PSK to wolfSSL's buffer. Returns its length. */
static unsigned int MbedPskCopy(const mbedtls_ssl_config* conf,
    unsigned char* key, unsigned int key_max_len)
{
    if (conf->psk == NULL || conf->psk_len > key_max_len) {
        return 0;
    }
    XMEMCPY(key, conf->psk, conf->psk_len);
    return (unsigned int)conf->psk_len;
}

#ifdef MBEDTLS_SSL_CLI_C
/* wolfSSL's buffer has room for a NUL after id_max_len bytes */
static unsigned int MbedPskClientCb(WOLFSSL* ssl, const char* hint,
    char* identity, unsigned int id_max_len, unsigned char* key,
    unsigned int key_max_len)
{
    const mbedtls_ssl_config* conf =
        ((const mbedtls_ssl_context*)wolfSSL_GetIOReadCtx(ssl))->conf;

    /* As in Mbed TLS, the server's hint is ignored */
    (void)hint;
    if (conf->psk_identity_len > id_max_len) {
        return 0;
    }
    XMEMCPY(identity, conf->psk_identity, conf->psk_identity_len);
    identity[conf->psk_identity_len] = '\0';
    return MbedPskCopy(conf, key, key_max_len);
}
#endif /* MBEDTLS_SSL_CLI_C */

#ifdef MBEDTLS_SSL_SRV_C
/* The identity of the handshake's lookup */
static int MbedPskLookedUp(const mbedtls_ssl_context* s, const char* identity,
    size_t len)
{
    return s->psk_lookup != NULL && s->psk_lookup_len == len &&
        XMEMCMP(s->psk_lookup + MBEDTLS_PSK_MAX_LEN, identity, len) == 0;
}

/* As in Mbed TLS: the callback accepts the identity, else it must be the
 * config's. Returns 0 when out of memory. */
static int MbedPskLookup(mbedtls_ssl_context* s, const char* identity,
    size_t len)
{
    const mbedtls_ssl_config* conf = s->conf;
    int ok;

    MbedPskLookupFree(s);
    s->psk_lookup = (unsigned char*)XMALLOC(MBEDTLS_PSK_MAX_LEN + len, NULL,
        DYNAMIC_TYPE_SECRET);
    if (s->psk_lookup == NULL) {
        return 0;
    }
    if (conf->f_psk != NULL) {
        s->in_psk_cb = 1;
        ok = conf->f_psk(conf->p_psk, s, (const unsigned char*)identity,
            len) == 0;
        s->in_psk_cb = 0;
    }
    else {
        ok = len == conf->psk_identity_len &&
            ConstantCompare((const byte*)identity, conf->psk_identity,
                (int)len) == 0;
    }
    XMEMCPY(s->psk_lookup + MBEDTLS_PSK_MAX_LEN, identity, len);
    s->psk_lookup_len = len;
    s->psk_rejected = !ok;
    return 1;
}

/* The PSK of mbedtls_ssl_set_hs_psk(), else the config's. 0 rejects the
 * identity. As in Mbed TLS, one lookup for an identity. */
static unsigned int MbedPskServerCb(WOLFSSL* ssl, const char* identity,
    unsigned char* key, unsigned int key_max_len)
{
    mbedtls_ssl_context* s = (mbedtls_ssl_context*)wolfSSL_GetIOReadCtx(ssl);
    const size_t len = XSTRLEN(identity);
    /* TLS 1.2 calls once a handshake, renegotiations included */
    const int lookedUp = IsAtLeastTLSv1_3(ssl->version) &&
        MbedPskLookedUp(s, identity, len);

    if (!lookedUp && !MbedPskLookup(s, identity, len)) {
        return 0;
    }
    if (s->psk_rejected) {
        return 0;
    }
    if (s->hs_psk_len == 0) {
        return MbedPskCopy(s->conf, key, key_max_len);
    }
    XMEMCPY(key, s->psk_lookup, s->hs_psk_len);
    return (unsigned int)s->hs_psk_len;
}
#endif /* MBEDTLS_SSL_SRV_C */

/* PSK suites for a client with a PSK, and a server with a PSK or callback,
 * as in Mbed TLS. Resets the suites: call before MbedSetVersion(). */
static void MbedSetPsk(WOLFSSL* ssl, const mbedtls_ssl_config* conf)
{
#ifdef MBEDTLS_SSL_CLI_C
    if (conf->endpoint == MBEDTLS_SSL_IS_CLIENT && MbedStaticPsk(conf)) {
        wolfSSL_set_psk_client_callback(ssl, MbedPskClientCb);
    }
#endif /* MBEDTLS_SSL_CLI_C */
#ifdef MBEDTLS_SSL_SRV_C
    if (conf->endpoint == MBEDTLS_SSL_IS_SERVER && MbedServerPsk(conf)) {
        wolfSSL_set_psk_server_callback(ssl, MbedPskServerCb);
    }
#endif /* MBEDTLS_SSL_SRV_C */
}
#endif /* MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED */

#ifdef MBEDTLS_SSL_ALPN
/* The config's names, with a length byte for each */
static size_t MbedAlpnLen(const mbedtls_ssl_config* conf)
{
    const char* const* p;
    size_t len = 0;

    for (p = conf->alpn_list; p != NULL && *p != NULL; p++) {
        len += XSTRLEN(*p) + 1;
    }
    return len;
}

/* The config's list, joined with the commas wolfSSL_UseALPN() splits on */
static int MbedSetAlpn(WOLFSSL* ssl, const mbedtls_ssl_config* conf)
{
    const char* const* p;
    char* list;
    size_t len = MbedAlpnLen(conf);
    size_t n;
    int ret;

    if (len == 0) {
        return 0;
    }
    list = (char*)XMALLOC(len, NULL, DYNAMIC_TYPE_ALPN);
    if (list == NULL) {
        return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    }
    len = 0;
    for (p = conf->alpn_list; *p != NULL; p++) {
        n = XSTRLEN(*p);
        XMEMCPY(list + len, *p, n);
        len += n;
        list[len++] = ',';
    }
    ret = MbedRet(wolfSSL_UseALPN(ssl, list, (word32)(len - 1),
        WOLFSSL_ALPN_FAILED_ON_MISMATCH), MBEDTLS_ERR_SSL_ALLOC_FAILED);
    XFREE(list, NULL, DYNAMIC_TYPE_ALPN);
    return ret;
}
#endif /* MBEDTLS_SSL_ALPN */

#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_CLI_C) && \
    defined(MBEDTLS_SSL_PROTO_TLS1_3)
/* wolfSSL caches a TLS 1.3 client's session for each ticket. As in Mbed TLS,
 * one with zero lifetime is not signaled. */
static int MbedNewSessionCb(WOLFSSL* ssl, WOLFSSL_SESSION* session)
{
    mbedtls_ssl_context* s = (mbedtls_ssl_context*)wolfSSL_GetIOReadCtx(ssl);

    if (s->conf->signal_tickets &&
            wolfSSL_version(ssl) == MBEDTLS_SSL_VERSION_TLS1_3 &&
            wolfSSL_SESSION_get_ticket_lifetime_hint(session) > 0) {
        s->new_ticket = 1;
    }
    return 0;
}
#endif /* MBEDTLS_SSL_SESSION_TICKETS && MBEDTLS_SSL_CLI_C && TLS1_3 */

/* The handshake, or the session it resumed, used the config's or callback's
 * PSK. A TLS 1.3 ticket is a PSK to wolfSSL too. */
static int MbedPskUsed(const WOLFSSL* s)
{
#ifdef MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_SOME_PSK_ENABLED
    if (s->options.pskNegotiated && !s->options.resuming) {
        return 1;
    }
#endif /* MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_SOME_PSK_ENABLED */
    return s->options.usingPSK_cipher;
}

/* Once the peer's certificate is checked, which a server's tickets need
 * before the handshake is over */
static uint32_t MbedVerifyResult(const mbedtls_ssl_context* ssl)
{
    if (ssl->verify_flags != 0) {
        return ssl->verify_flags;
    }
    if ((ssl->session_set || ssl->session_cached) &&
            wolfSSL_session_reused(ssl->ssl)) {
        return ssl->session_verify;
    }
    /* As in Mbed TLS, a PSK handshake checks no certificate */
    if (MbedPskUsed(ssl->ssl)) {
        return 0;
    }
    if (ssl->authmode == MBEDTLS_SSL_VERIFY_NONE) {
        return MBEDTLS_X509_BADCERT_SKIP_VERIFY;
    }
    /* With VERIFY_OPTIONAL, a client may send no certificate */
    if (ssl->peer_cert.raw.p == NULL) {
        return MBEDTLS_X509_BADCERT_MISSING;
    }
    /* No verify result with a session from wolfSSL's own cache */
    return wolfSSL_session_reused(ssl->ssl) ? MBEDTLS_X509_BADCERT_MISSING :
        0;
}

#if defined(MBEDTLS_SSL_SRV_C) && defined(MBEDTLS_SSL_CACHE_C)
/* suites have the session's cipher suite */
static int MbedSuiteIn(const Suites* suites, const WOLFSSL_SESSION* session)
{
    word16 i;

    for (i = 0; suites != NULL && i + 1 < suites->suiteSz; i += 2) {
        if (suites->suites[i] == session->cipherSuite0 &&
                suites->suites[i + 1] == session->cipherSuite) {
            return 1;
        }
    }
    return 0;
}

/* As in Mbed TLS: TLS 1.2, from the config's cache, with a suite that the
 * server allows and the client offers */
static WOLFSSL_SESSION* MbedCacheGetCb(WOLFSSL* ssl, const unsigned char* id,
    int idLen, int* copy)
{
    mbedtls_ssl_context* s = (mbedtls_ssl_context*)wolfSSL_GetIOReadCtx(ssl);
    const mbedtls_ssl_config* conf = s->conf;
    mbedtls_ssl_session session;

    /* wolfSSL frees the session returned */
    *copy = 0;
    if (conf->f_get_cache == NULL || IsAtLeastTLSv1_3(ssl->version)) {
        return NULL;
    }
    mbedtls_ssl_session_init(&session);
    if (conf->f_get_cache(conf->p_cache, id, (size_t)idLen, &session) != 0 ||
            session.session == NULL ||
            !MbedSuiteIn(WOLFSSL_SUITES(ssl), session.session) ||
            !MbedSuiteIn(ssl->clSuites, session.session)) {
        mbedtls_ssl_session_free(&session);
        return NULL;
    }
    /* Not expired by wolfSSL's session timeout */
    session.session->bornOn = LowResTimer();
    s->session_cached = 1;
    s->session_verify = session.verify_result;
    return session.session;
}

/* After a full TLS 1.2 handshake, kept until MbedCacheSent() */
static int MbedCacheSetCb(WOLFSSL* ssl, WOLFSSL_SESSION* session)
{
    mbedtls_ssl_context* s = (mbedtls_ssl_context*)wolfSSL_GetIOReadCtx(ssl);

    if (s->conf->f_set_cache == NULL || IsAtLeastTLSv1_3(ssl->version) ||
            session->sessionIDSz == 0) {
        return 0;
    }
    MbedCacheDrop(s);
    s->cache_session = session;
    /* Keeps the reference wolfSSL took for the call */
    return 1;
}

/* As wolfSSL does with its own cache, a session ended by a fatal alert is
 * not resumed. Only the stock cache can remove it. */
static void MbedCacheRemoveCb(WOLFSSL_CTX* ctx, WOLFSSL_SESSION* session)
{
    /* Set by mbedtls_ssl_config_defaults() */
    const mbedtls_ssl_config* conf = (ctx == NULL) ? NULL :
        (const mbedtls_ssl_config*)ctx->certSetupCbArg;

    if (conf != NULL && conf->f_get_cache == mbedtls_ssl_cache_get &&
            session->sessionIDSz > 0) {
        (void)mbedtls_ssl_cache_remove(conf->p_cache, session->sessionID,
            session->sessionIDSz);
    }
}
#endif /* MBEDTLS_SSL_SRV_C && MBEDTLS_SSL_CACHE_C */

#ifdef MBEDTLS_SSL_TICKET_C
/* The Mbed TLS ticket does not fit in wolfSSL's encrypted field. wolfSSL does
 * not use the contents of its key name, IV or MAC fields, so the ticket is
 * spread across all four:
 *
 *   key name (16)  mark, ticket length (2), ticket[0..12]
 *   IV (16)        mark, ticket[13..27]
 *   encrypted      ticket[28..], at least the size of wolfSSL's state
 *   MAC (32)       mark, rest of the ticket
 *
 * Unused bytes are zero. The marks are nonzero, since wolfSSL requires a
 * non-NULL key name, IV and MAC. */
#define MBED_TICKET_MARK    0x01
#define MBED_TICKET_MARK_SZ 1
#define MBED_TICKET_HDR_SZ  (MBED_TICKET_MARK_SZ + OPAQUE16_LEN)
#define MBED_TICKET_PARTS   4
/* Bytes of the parts outside the encrypted one */
#define MBED_TICKET_OUT_SZ  (WOLFSSL_TICKET_NAME_SZ - MBED_TICKET_HDR_SZ + \
    WOLFSSL_TICKET_IV_SZ - MBED_TICKET_MARK_SZ + \
    WOLFSSL_TICKET_MAC_SZ - MBED_TICKET_MARK_SZ)
/* RFC 8446 4.6.1: 7 days, in seconds */
#define MBED_TICKET_MAX_LIFETIME (7 * 24 * 60 * 60)
/* wolfSSL's TLS 1.3 ticket nonce is one byte */
#define MBED_TICKET_MAX_COUNT 256

typedef struct {
    byte* p;
    word32 sz;
} MbedTicketPart;

static void MbedTicketParts(MbedTicketPart* parts, byte* keyName, byte* iv,
    byte* enc, word32 encLen, byte* mac)
{
    parts[0].p = keyName + MBED_TICKET_HDR_SZ;
    parts[0].sz = WOLFSSL_TICKET_NAME_SZ - MBED_TICKET_HDR_SZ;
    parts[1].p = iv + MBED_TICKET_MARK_SZ;
    parts[1].sz = WOLFSSL_TICKET_IV_SZ - MBED_TICKET_MARK_SZ;
    parts[2].p = enc;
    parts[2].sz = encLen;
    parts[3].p = mac + MBED_TICKET_MARK_SZ;
    parts[3].sz = WOLFSSL_TICKET_MAC_SZ - MBED_TICKET_MARK_SZ;
}

/* len bytes from buf to the parts, zeroing the rest, or from the parts */
static void MbedTicketCopy(const MbedTicketPart* parts, byte* buf,
    word32 len, int toParts)
{
    word32 sz;
    int i;

    for (i = 0; i < MBED_TICKET_PARTS; i++) {
        sz = min(len, parts[i].sz);
        if (toParts) {
            XMEMCPY(parts[i].p, buf, sz);
            XMEMSET(parts[i].p + sz, 0, parts[i].sz - sz);
        }
        else {
            XMEMCPY(buf, parts[i].p, sz);
        }
        buf += sz;
        len -= sz;
    }
}

/* wolfSSL sends the CTX's hint, of at most 7 days. The config's connections
 * share the CTX, so it is locked until MbedTicketHintDone(). */
static void MbedTicketHint(mbedtls_ssl_context* ssl, uint32_t lifetime)
{
    if (!ssl->ticket_hint_locked) {
        MBED_TICKET_HINT_LOCK();
        ssl->ticket_hint_locked = 1;
    }
    (void)wolfSSL_CTX_set_TicketHint(ssl->ssl->ctx,
        (int)min(lifetime, MBED_TICKET_MAX_LIFETIME));
}

/* As in Mbed TLS, f_ticket_write gets the server's session, here wolfSSL's
 * ticket state, and writes the ticket. A TLS 1.2 ticket that fails is sent
 * empty in Mbed TLS: here one that is never parsed. */
static int MbedTicketWrite(mbedtls_ssl_context* s, byte* keyName, byte* iv,
    byte* mac, byte* ticket, int inLen, int* outLen)
{
    const mbedtls_ssl_config* conf = s->conf;
    const word32 room = (word32)*outLen + MBED_TICKET_OUT_SZ;
    MbedTicketPart parts[MBED_TICKET_PARTS];
    mbedtls_ssl_session session;
    uint32_t lifetime = 0;
    size_t tlen = 0;
    byte* buf;
    int ret;

    s->ticket_ret = 0;
    buf = (byte*)XMALLOC(room, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buf == NULL) {
        s->ticket_ret = MBEDTLS_ERR_SSL_ALLOC_FAILED;
        return WOLFSSL_TICKET_RET_FATAL;
    }
    mbedtls_ssl_session_init(&session);
    session.verify_result = MbedVerifyResult(s);
    /* wolfSSL's, not freed */
    session.ticket_state = ticket;
    session.ticket_state_len = (size_t)inLen;
#ifdef MBEDTLS_HAVE_TIME
    session.ticket_creation_time = mbedtls_ms_time();
#endif /* MBEDTLS_HAVE_TIME */
    ret = conf->f_ticket_write(conf->p_ticket, &session, buf, buf + room,
        &tlen, &lifetime);
    if (ret == 0 && tlen > room) {
        ret = MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
    }
    if (ret == 0 && IsAtLeastTLSv1_3(s->ssl->version) &&
            lifetime > MBED_TICKET_MAX_LIFETIME) {
        ret = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    if (ret != 0) {
        tlen = 0;
    }
    if (ret == 0 || !IsAtLeastTLSv1_3(s->ssl->version)) {
        /* As in Mbed TLS, also for a TLS 1.2 ticket that failed */
        MbedTicketHint(s, lifetime);
        keyName[0] = MBED_TICKET_MARK;
        c16toa((word16)tlen, keyName + MBED_TICKET_MARK_SZ);
        iv[0] = MBED_TICKET_MARK;
        mac[0] = MBED_TICKET_MARK;
        *outLen = (int)max((word32)inLen,
            (tlen > MBED_TICKET_OUT_SZ) ? (word32)tlen - MBED_TICKET_OUT_SZ :
            0);
        MbedTicketParts(parts, keyName, iv, ticket, (word32)*outLen, mac);
        MbedTicketCopy(parts, buf, (word32)tlen, 1);
        ret = 0;
    }
    else {
        s->ticket_ret = ret;
    }
    wc_ForceZero(buf, room);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return (ret == 0) ? WOLFSSL_TICKET_RET_OK : WOLFSSL_TICKET_RET_FATAL;
}

/* f_ticket_parse gets the ticket and loads the server's session, whose
 * ticket state replaces it. A ticket it rejects gets a full handshake. */
static int MbedTicketParse(mbedtls_ssl_context* s, byte* keyName, byte* iv,
    byte* mac, byte* ticket, int inLen, int* outLen)
{
    const mbedtls_ssl_config* conf = s->conf;
    MbedTicketPart parts[MBED_TICKET_PARTS];
    mbedtls_ssl_session session;
    word16 tlen;
    byte* buf;
    int ret = WOLFSSL_TICKET_RET_REJECT;

    ato16(keyName + MBED_TICKET_MARK_SZ, &tlen);
    if (conf->f_ticket_parse == NULL || keyName[0] != MBED_TICKET_MARK ||
            tlen == 0 || tlen > (word32)inLen + MBED_TICKET_OUT_SZ) {
        return WOLFSSL_TICKET_RET_REJECT;
    }
    buf = (byte*)XMALLOC(tlen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buf == NULL) {
        return WOLFSSL_TICKET_RET_REJECT;
    }
    MbedTicketParts(parts, keyName, iv, ticket, (word32)inLen, mac);
    MbedTicketCopy(parts, buf, tlen, 0);
    mbedtls_ssl_session_init(&session);
    /* wolfSSL may resume any ticket that parsed: all need one verify result */
    if (conf->f_ticket_parse(conf->p_ticket, &session, buf, tlen) == 0 &&
            session.ticket_state_len >= WOLFSSL_INTERNAL_TICKET_LEN &&
            session.ticket_state_len <= (size_t)inLen &&
            (!s->session_cached ||
                session.verify_result == s->session_verify)) {
        XMEMCPY(ticket, session.ticket_state, session.ticket_state_len);
        *outLen = (int)session.ticket_state_len;
        /* As in Mbed TLS, the callbacks limit a TLS 1.2 ticket's age */
        if (!IsAtLeastTLSv1_3(s->ssl->version)) {
            c32toa(LowResTimer(), ((InternalTicket*)ticket)->timestamp);
        }
        s->session_cached = 1;
        s->session_verify = session.verify_result;
        ret = WOLFSSL_TICKET_RET_OK;
    }
    mbedtls_ssl_session_free(&session);
    wc_ForceZero(buf, tlen);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

static int MbedTicketEncCb(WOLFSSL* ssl,
    unsigned char keyName[WOLFSSL_TICKET_NAME_SZ],
    unsigned char iv[WOLFSSL_TICKET_IV_SZ],
    unsigned char mac[WOLFSSL_TICKET_MAC_SZ], int enc, unsigned char* ticket,
    int inLen, int* outLen, void* userCtx)
{
    mbedtls_ssl_context* s = (mbedtls_ssl_context*)wolfSSL_GetIOReadCtx(ssl);

    (void)userCtx;
    return enc ? MbedTicketWrite(s, keyName, iv, mac, ticket, inLen, outLen) :
        MbedTicketParse(s, keyName, iv, mac, ticket, inLen, outLen);
}

/* The config's ticket callbacks, which decide how long a ticket lasts */
static int MbedServerTickets(mbedtls_ssl_context* ssl)
{
    const mbedtls_ssl_config* conf = ssl->conf;

#ifdef WOLFSSL_TLS13
    /* See MbedNegotiate() */
    ssl->ssl->options.maxTicketTls13 = 0;
#endif /* WOLFSSL_TLS13 */
    /* As in Mbed TLS, TLS 1.3 tickets need f_ticket_write, TLS 1.2 both */
    if (conf->f_ticket_write == NULL || conf->f_ticket_parse == NULL) {
        (void)wolfSSL_NoTicketTLSv12(ssl->ssl);
    }
    if (conf->f_ticket_write == NULL) {
        return 0;
    }
    if (conf->new_session_tickets > MBED_TICKET_MAX_COUNT) {
        return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    }
    ssl->tickets_left = conf->new_session_tickets;
    /* RFC 8446's limit for TLS 1.3, see MbedTicketParse() for TLS 1.2 */
    (void)wolfSSL_set_timeout(ssl->ssl, MBED_TICKET_MAX_LIFETIME);
#ifndef NO_WOLFSSL_CLIENT
    /* As in Mbed TLS, a rejected TLS 1.2 ticket gets a new one. wolfSSL
     * sends it only with the extension set. */
    if (conf->f_ticket_parse != NULL) {
        return MbedRet(wolfSSL_UseSessionTicket(ssl->ssl),
            MBEDTLS_ERR_SSL_ALLOC_FAILED);
    }
#endif /* !NO_WOLFSSL_CLIENT */
    return 0;
}
#endif /* MBEDTLS_SSL_TICKET_C */

/* A server sends tickets through the config's callbacks, see
 * MbedServerTickets(). Without them, as in Mbed TLS, it sends none. */
static void MbedCtxTickets(WOLFSSL_CTX* ctx, int endpoint)
{
#if defined(MBEDTLS_SSL_TICKET_C)
    if (endpoint == MBEDTLS_SSL_IS_SERVER) {
        (void)wolfSSL_CTX_set_TicketEncCb(ctx, MbedTicketEncCb);
    }
#elif defined(HAVE_SESSION_TICKET) && !defined(NO_WOLFSSL_SERVER)
    if (endpoint == MBEDTLS_SSL_IS_SERVER) {
        (void)wolfSSL_CTX_NoTicketTLSv12(ctx);
    #ifdef WOLFSSL_TLS13
        (void)wolfSSL_CTX_no_ticket_TLSv13(ctx);
    #endif /* WOLFSSL_TLS13 */
    }
#endif /* MBEDTLS_SSL_TICKET_C */
#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_CLI_C) && \
    defined(MBEDTLS_SSL_PROTO_TLS1_3)
    if (endpoint == MBEDTLS_SSL_IS_CLIENT) {
        wolfSSL_CTX_sess_set_new_cb(ctx, MbedNewSessionCb);
    }
#endif /* MBEDTLS_SSL_SESSION_TICKETS && MBEDTLS_SSL_CLI_C && TLS1_3 */
    (void)ctx;
    (void)endpoint;
}

/* The 4.x function, also in a library built with WOLFPSA_MBEDTLS_3 */
#undef mbedtls_ssl_config_defaults
int mbedtls_ssl_config_defaults(mbedtls_ssl_config* conf,
    int endpoint, int transport, int preset)
{
    static const struct {
        int endpoint;
        int transport;
        WOLFSSL_METHOD* (*method)(void);
    } methods[] = {
    #ifndef NO_WOLFSSL_CLIENT
        { MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
            wolfTLS_client_method },
    #endif /* !NO_WOLFSSL_CLIENT */
    #ifndef NO_WOLFSSL_SERVER
        { MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
            wolfTLS_server_method },
    #endif /* !NO_WOLFSSL_SERVER */
    #if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT)
        { MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_DATAGRAM,
            wolfDTLS_client_method },
    #endif /* WOLFSSL_DTLS && !NO_WOLFSSL_CLIENT */
    #if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_SERVER)
        { MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_DATAGRAM,
            wolfDTLS_server_method },
    #endif /* WOLFSSL_DTLS && !NO_WOLFSSL_SERVER */
    };
    size_t i;

    WOLFSSL_ENTER("mbedtls_ssl_config_defaults");

    if (conf == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    for (i = 0; i < XELEM_CNT(methods); i++) {
        if (methods[i].endpoint == endpoint &&
                methods[i].transport == transport) {
            break;
        }
    }
    if (i == XELEM_CNT(methods) || preset != MBEDTLS_SSL_PRESET_DEFAULT) {
        return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    }
    if (!wolfPSA_CryptoReady()) {
        return PSA_ERROR_BAD_STATE;
    }

    wolfSSL_CTX_free(conf->ctx);
    conf->changes++;
    XMEMSET(conf->err, 0, sizeof(conf->err));
    conf->endpoint = endpoint;
    conf->transport = transport;
#ifdef MBEDTLS_SSL_PROTO_TLS1_2
    conf->min_tls_version = MBEDTLS_SSL_VERSION_TLS1_2;
#else
    conf->min_tls_version = MBEDTLS_SSL_VERSION_TLS1_3;
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    conf->max_tls_version = MBEDTLS_SSL_VERSION_TLS1_3;
#else
    conf->max_tls_version = MBEDTLS_SSL_VERSION_TLS1_2;
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
    conf->ciphersuites = NULL;
    conf->group_list = NULL;
    conf->session_tickets = MBEDTLS_SSL_SESSION_TICKETS_ENABLED;
    /* As in Mbed TLS 4.x. The 3.6 API turns it off. */
    conf->signal_tickets = 1;
    conf->new_session_tickets = MBEDTLS_SSL_TLS1_3_DEFAULT_NEW_SESSION_TICKETS;
    conf->ctx = wolfSSL_CTX_new(methods[i].method());
    if (conf->ctx == NULL) {
        return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    }
    MbedCtxTickets(conf->ctx, endpoint);
#ifdef MBEDTLS_SSL_SRV_C
    if (endpoint == MBEDTLS_SSL_IS_SERVER) {
        /* conf for MbedCacheRemoveCb(), which has only the CTX */
        wolfSSL_CTX_set_cert_cb(conf->ctx, MbedCertSetupCb, conf);
    #ifdef MBEDTLS_SSL_CACHE_C
        (void)wolfSSL_CTX_set_session_cache_mode(conf->ctx,
            WOLFSSL_SESS_CACHE_NO_INTERNAL);
        wolfSSL_CTX_sess_set_get_cb(conf->ctx, MbedCacheGetCb);
        wolfSSL_CTX_sess_set_new_cb(conf->ctx, MbedCacheSetCb);
        wolfSSL_CTX_sess_set_remove_cb(conf->ctx, MbedCacheRemoveCb);
    #endif /* MBEDTLS_SSL_CACHE_C */
    }
#endif /* MBEDTLS_SSL_SRV_C */
    mbedtls_ssl_conf_authmode(conf,
        (endpoint == MBEDTLS_SSL_IS_CLIENT) ? MBEDTLS_SSL_VERIFY_REQUIRED :
        MBEDTLS_SSL_VERIFY_NONE);
    /* As in Mbed TLS, the CAs set before are kept */
    MbedConfCAs(conf);
    return 0;
}

/* The WOLFSSL_CTX keeps the endpoint and transport of config_defaults */
static void MbedConfMethod(mbedtls_ssl_config* conf, int* field, int value)
{
    if (conf->ctx != NULL && *field != value) {
        conf->err[MBED_CONF_ERR_METHOD] = MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    }
    *field = value;
    conf->changes++;
}

void mbedtls_ssl_conf_endpoint(mbedtls_ssl_config* conf, int endpoint)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_endpoint");

    if (conf != NULL) {
        MbedConfMethod(conf, &conf->endpoint, endpoint);
    }
}

void mbedtls_ssl_conf_transport(mbedtls_ssl_config* conf, int transport)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_transport");

    if (conf != NULL) {
        MbedConfMethod(conf, &conf->transport, transport);
    }
}

int mbedtls_ssl_conf_get_endpoint(const mbedtls_ssl_config* conf)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_get_endpoint");

    return (conf != NULL) ? conf->endpoint : MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
}

void mbedtls_ssl_conf_ca_chain(mbedtls_ssl_config* conf,
    mbedtls_x509_crt* ca_chain, mbedtls_x509_crl* ca_crl)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_ca_chain");

    if (conf == NULL) {
        return;
    }
    conf->changes++;
    conf->ca_chain = ca_chain;
    conf->ca_crl = ca_crl;
    if (conf->ctx != NULL) {
        MbedConfCAs(conf);
    }
}

/* As in Mbed TLS, keeps the pointers. A second call replaces the first. */
int mbedtls_ssl_conf_own_cert(mbedtls_ssl_config* conf,
    mbedtls_x509_crt* own_cert, mbedtls_pk_context* pk_key)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_own_cert");

    if (conf == NULL || (own_cert != NULL && pk_key == NULL)) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    conf->own_cert = own_cert;
    conf->own_key = pk_key;
    conf->changes++;
    return 0;
}

/* Without MBEDTLS_DEBUG_C, Mbed TLS never calls f_dbg either */
void mbedtls_ssl_conf_dbg(mbedtls_ssl_config* conf,
    void (*f_dbg)(void*, int, const char*, int, const char*), void* p_dbg)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_dbg");

    (void)conf;
    (void)f_dbg;
    (void)p_dbg;
}

void mbedtls_ssl_conf_min_tls_version(mbedtls_ssl_config* conf,
    mbedtls_ssl_protocol_version tls_version)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_min_tls_version");

    if (conf != NULL) {
        conf->min_tls_version = tls_version;
        conf->changes++;
    }
}

void mbedtls_ssl_conf_max_tls_version(mbedtls_ssl_config* conf,
    mbedtls_ssl_protocol_version tls_version)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_max_tls_version");

    if (conf != NULL) {
        conf->max_tls_version = tls_version;
        conf->changes++;
    }
}

#ifdef MBEDTLS_SSL_MAX_FRAGMENT_LENGTH
/* By RFC 6066 code, which wolfSSL_UseMaxFragment() takes too */
static const int mbedMflLens[] = { MAX_RECORD_SIZE, 512, 1024, 2048, 4096 };
wc_static_assert(XELEM_CNT(mbedMflLens) == MBEDTLS_SSL_MAX_FRAG_LEN_INVALID);
wc_static_assert(MBEDTLS_SSL_MAX_FRAG_LEN_512 == WOLFSSL_MFL_2_9 &&
    MBEDTLS_SSL_MAX_FRAG_LEN_4096 == WOLFSSL_MFL_2_12);

int mbedtls_ssl_conf_max_frag_len(mbedtls_ssl_config* conf,
    unsigned char mfl_code)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_max_frag_len");

    if (conf == NULL || mfl_code >= MBEDTLS_SSL_MAX_FRAG_LEN_INVALID) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    conf->mfl_code = mfl_code;
    conf->changes++;
    return 0;
}
#endif /* MBEDTLS_SSL_MAX_FRAGMENT_LENGTH */

/* Not copied: the list must stay valid while conf is in use */
void mbedtls_ssl_conf_ciphersuites(mbedtls_ssl_config* conf,
    const int* ciphersuites)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_ciphersuites");

    if (conf != NULL) {
        conf->ciphersuites = ciphersuites;
        conf->changes++;
    }
}

/* Not copied: the list must stay valid while conf is in use */
void mbedtls_ssl_conf_groups(mbedtls_ssl_config* conf, const uint16_t* groups)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_groups");

    if (conf != NULL) {
        conf->group_list = groups;
        conf->changes++;
    }
}

#ifdef MBEDTLS_SSL_ALPN
/* The names and their length bytes, after the extension's headers */
#define MBED_ALPN_LIST_MAX \
    (MBEDTLS_SSL_MAX_ALPN_LIST_LEN - HELLO_EXT_SZ - OPAQUE16_LEN)

/* The 4.x function, not the 3.6 name with WOLFPSA_MBEDTLS_3 */
#undef mbedtls_ssl_conf_alpn_protocols

/* Keeps the caller's pointer, not a copy. NULL clears the list. */
int mbedtls_ssl_conf_alpn_protocols(mbedtls_ssl_config* conf,
    const char* const* protos)
{
    const char* const* p;
    size_t len;
    size_t total = 0;

    WOLFSSL_ENTER("mbedtls_ssl_conf_alpn_protocols");

    if (conf == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    for (p = protos; p != NULL && *p != NULL; p++) {
        len = XSTRLEN(*p);
        total += len + 1;
        /* wolfSSL_UseALPN() takes the names joined with commas */
        if (len == 0 || len > MBEDTLS_SSL_MAX_ALPN_NAME_LEN ||
                total > MBED_ALPN_LIST_MAX ||
                XSTRSTR(*p, ",") != NULL ||
                p - protos >= WOLFSSL_MAX_ALPN_NUMBER) {
            return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
        }
    }
    conf->alpn_list = protos;
    conf->changes++;
    return 0;
}
#endif /* MBEDTLS_SSL_ALPN */

void mbedtls_ssl_conf_cert_profile(mbedtls_ssl_config* conf,
    const mbedtls_x509_crt_profile* profile)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_cert_profile");

    if (conf != NULL) {
        conf->cert_profile = profile;
    }
}

void mbedtls_ssl_conf_verify(mbedtls_ssl_config* conf,
    int (*f_vrfy)(void*, mbedtls_x509_crt*, int, uint32_t*), void* p_vrfy)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_verify");

    if (conf != NULL) {
        conf->f_vrfy = f_vrfy;
        conf->p_vrfy = p_vrfy;
    }
}

void mbedtls_ssl_conf_read_timeout(mbedtls_ssl_config* conf, uint32_t timeout)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_read_timeout");

    if (conf != NULL) {
        conf->read_timeout = timeout;
    }
}

#ifdef MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED
/* wolfSSL takes an identity as a string of up to MAX_PSK_ID_LEN bytes */
static int MbedPskIdentityOk(const unsigned char* id, size_t len)
{
    size_t i = 0;

    if (len == 0 || len > MAX_PSK_ID_LEN) {
        return 0;
    }
    while (i < len && id[i] != 0) {
        i++;
    }
    return i == len;
}

/* As in Mbed TLS, one PSK, copied */
int mbedtls_ssl_conf_psk(mbedtls_ssl_config* conf,
    const unsigned char* psk, size_t psk_len,
    const unsigned char* psk_identity, size_t psk_identity_len)
{
    unsigned char* buf;

    WOLFSSL_ENTER("mbedtls_ssl_conf_psk");

    if (conf == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    if (MbedStaticPsk(conf)) {
        return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    }
    if (psk == NULL || psk_len == 0 || psk_len > MBEDTLS_PSK_MAX_LEN ||
            psk_identity == NULL ||
            !MbedPskIdentityOk(psk_identity, psk_identity_len)) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    /* The PSK, then its identity */
    buf = (unsigned char*)XMALLOC(psk_len + psk_identity_len, NULL,
        DYNAMIC_TYPE_SECRET);
    if (buf == NULL) {
        return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    }
    XMEMCPY(buf, psk, psk_len);
    XMEMCPY(buf + psk_len, psk_identity, psk_identity_len);
    conf->psk = buf;
    conf->psk_len = psk_len;
    conf->psk_identity = buf + psk_len;
    conf->psk_identity_len = psk_identity_len;
    conf->changes++;
    return 0;
}

#ifdef MBEDTLS_SSL_SRV_C
void mbedtls_ssl_conf_psk_cb(mbedtls_ssl_config* conf,
    int (*f_psk)(void*, mbedtls_ssl_context*, const unsigned char*, size_t),
    void* p_psk)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_psk_cb");

    if (conf != NULL) {
        conf->f_psk = f_psk;
        conf->p_psk = p_psk;
        conf->changes++;
    }
}
#endif /* MBEDTLS_SSL_SRV_C */
#endif /* MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED */

#ifdef MBEDTLS_SSL_RENEGOTIATION
/* Both the peer's and mbedtls_ssl_renegotiate(), from the next handshake */
void mbedtls_ssl_conf_renegotiation(mbedtls_ssl_config* conf,
    int renegotiation)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_renegotiation");

    if (conf != NULL) {
        conf->renegotiation = renegotiation;
        conf->changes++;
    }
}

void mbedtls_ssl_conf_renegotiation_enforced(mbedtls_ssl_config* conf,
    int max_records)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_renegotiation_enforced");

    (void)conf;
    (void)max_records;
}

void mbedtls_ssl_conf_renegotiation_period(mbedtls_ssl_config* conf,
    const unsigned char period[8])
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_renegotiation_period");

    (void)conf;
    (void)period;
}
#endif /* MBEDTLS_SSL_RENEGOTIATION */

void mbedtls_ssl_conf_legacy_renegotiation(mbedtls_ssl_config* conf,
    int allow_legacy)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_legacy_renegotiation");

    if (conf != NULL) {
        conf->allow_legacy = allow_legacy;
        conf->changes++;
    }
}

#ifdef MBEDTLS_SSL_SRV_C
/* Used from the next handshake. Without MBEDTLS_SSL_CACHE_C, not called. */
void mbedtls_ssl_conf_session_cache(mbedtls_ssl_config* conf, void* p_cache,
    mbedtls_ssl_cache_get_t* f_get_cache, mbedtls_ssl_cache_set_t* f_set_cache)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_session_cache");

    if (conf != NULL) {
        conf->p_cache = p_cache;
        conf->f_get_cache = f_get_cache;
        conf->f_set_cache = f_set_cache;
    }
}
#endif /* MBEDTLS_SSL_SRV_C */

#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_CLI_C)
/* As in Mbed TLS, TLS 1.2 only: a TLS 1.3 client takes any ticket */
void mbedtls_ssl_conf_session_tickets(mbedtls_ssl_config* conf,
    int use_tickets)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_session_tickets");

    if (conf != NULL) {
        conf->session_tickets = use_tickets;
        conf->changes++;
    }
}
#endif /* MBEDTLS_SSL_SESSION_TICKETS && MBEDTLS_SSL_CLI_C */

#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_SRV_C)
/* Used from the next handshake, see MbedTicketEncCb() */
void mbedtls_ssl_conf_session_tickets_cb(mbedtls_ssl_config* conf,
    mbedtls_ssl_ticket_write_t* f_ticket_write,
    mbedtls_ssl_ticket_parse_t* f_ticket_parse, void* p_ticket)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_session_tickets_cb");

    if (conf != NULL) {
        conf->f_ticket_write = f_ticket_write;
        conf->f_ticket_parse = f_ticket_parse;
        conf->p_ticket = p_ticket;
        conf->changes++;
    }
}

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
/* As in Mbed TLS, 0 sends none */
void mbedtls_ssl_conf_new_session_tickets(mbedtls_ssl_config* conf,
    uint16_t num_tickets)
{
    WOLFSSL_ENTER("mbedtls_ssl_conf_new_session_tickets");

    if (conf != NULL) {
        conf->new_session_tickets = num_tickets;
        conf->changes++;
    }
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
#endif /* MBEDTLS_SSL_SESSION_TICKETS && MBEDTLS_SSL_SRV_C */

#define MBED_SUITES_MAX     (WOLFSSL_MAX_SUITE_SZ / 2)
#define MBED_SUITE_NAME_SZ  64

typedef struct {
    mbedtls_ssl_ciphersuite_t info;
    char name[MBED_SUITE_NAME_SZ];
} MbedSuite;

static int mbedSuiteIds[MBED_SUITES_MAX + 1];
static int mbedSuitesSet = 0;
/* One for each ID, until mbedtls_psa_crypto_free() */
static MbedSuite* mbedSuites = NULL;
/* Init can change the allocator, so a table from before it is kept */
static int mbedSuitesKeep = 0;

/* MBEDTLS_THREADING_C is on pthreads, which have a static initializer */
#ifdef MBEDTLS_THREADING_C
static wolfSSL_Mutex mbedSuitesMutex =
    WOLFSSL_MUTEX_INITIALIZER(mbedSuitesMutex);
#define MBED_SUITES_LOCK()   (void)wc_LockMutex(&mbedSuitesMutex)
#define MBED_SUITES_UNLOCK() (void)wc_UnLockMutex(&mbedSuitesMutex)
#else
#define MBED_SUITES_LOCK()   WC_DO_NOTHING
#define MBED_SUITES_UNLOCK() WC_DO_NOTHING
#endif /* MBEDTLS_THREADING_C */

/* TLS1-3-AES-128-GCM-SHA256 for TLS_AES_128_GCM_SHA256, else the IANA name
 * with dashes */
static void MbedSuiteName(byte cs0, byte cs, char* name, size_t sz)
{
    const char* iana = wolfSSL_get_cipher_name_iana_from_suite(cs0, cs);
    size_t i = 0;

    if (iana == NULL) {
        iana = "unknown";
    }
    if (cs0 == TLS13_BYTE && XSTRNCMP(iana, "TLS_", 4) == 0) {
        XMEMCPY(name, "TLS1-3", 6);
        i = 6;
        iana += 3;
    }
    for (; i + 1 < sz && *iana != '\0'; i++, iana++) {
        name[i] = (*iana == '_') ? '-' : *iana;
    }
    name[i] = '\0';
}

/* wolfSSL's default client suites, most preferred first. No WOLFSSL_CTX, so
 * it works for either side and before psa_crypto_init(). */
static void MbedSuitesFill(void)
{
    Suites suites;
#ifdef WOLFSSL_TLS13
    const ProtocolVersion pv = MakeTLSv1_3();
#else
    const ProtocolVersion pv = MakeTLSv1_2();
#endif /* WOLFSSL_TLS13 */
    size_t n = 0;
    word16 i;
    byte cs0;
    byte cs;

    XMEMSET(&suites, 0, sizeof(suites));
    /* Every key type and PSK, without anonymous suites */
    InitSuites(&suites, pv, 0, TRUE, TRUE, TRUE, TRUE, TRUE, TRUE, TRUE,
        FALSE, TRUE, TRUE, TRUE, TRUE, WOLFSSL_CLIENT_END);
    for (i = 0; i + 1 < suites.suiteSz && n < MBED_SUITES_MAX; i += 2) {
        cs0 = suites.suites[i];
        cs = suites.suites[i + 1];
        if (cs0 == CIPHER_BYTE && cs == TLS_EMPTY_RENEGOTIATION_INFO_SCSV) {
            continue;
        }
        mbedSuiteIds[n++] = (cs0 << 8) | cs;
    }
    mbedSuiteIds[n] = 0;
}

/* Filled on first use, as Mbed TLS does */
const int* mbedtls_ssl_list_ciphersuites(void)
{
    WOLFSSL_ENTER("mbedtls_ssl_list_ciphersuites");

    MBED_SUITES_LOCK();
    if (!mbedSuitesSet) {
        MbedSuitesFill();
        mbedSuitesSet = 1;
    }
    MBED_SUITES_UNLOCK();
    return mbedSuiteIds;
}

/* Index in mbedSuiteIds, or -1 */
static int MbedSuiteIndex(int id)
{
    const int* ids = mbedtls_ssl_list_ciphersuites();
    int i;

    for (i = 0; ids[i] != 0; i++) {
        if (ids[i] == id) {
            return i;
        }
    }
    return -1;
}

static void MbedSuiteSet(MbedSuite* suite, int id)
{
    const byte cs0 = (byte)(id >> 8);

    MbedSuiteName(cs0, (byte)id, suite->name, sizeof(suite->name));
    suite->info.id = id;
    suite->info.name = suite->name;
    suite->info.min_tls_version = (cs0 == TLS13_BYTE) ?
        MBEDTLS_SSL_VERSION_TLS1_3 : MBEDTLS_SSL_VERSION_TLS1_2;
    suite->info.max_tls_version = suite->info.min_tls_version;
}

/* Allocated on first use. Returns NULL when out of memory. */
static const MbedSuite* MbedSuitesGet(void)
{
    const int* ids = mbedtls_ssl_list_ciphersuites();
    const MbedSuite* ret;
    size_t n = 0;
    size_t i;

    MBED_SUITES_LOCK();
    if (mbedSuites == NULL) {
        while (ids[n] != 0) {
            n++;
        }
        mbedSuitesKeep = !wolfPSA_CryptoReady();
        mbedSuites = (MbedSuite*)XMALLOC(n * sizeof(*mbedSuites), NULL,
            DYNAMIC_TYPE_SUITES);
        for (i = 0; mbedSuites != NULL && i < n; i++) {
            MbedSuiteSet(&mbedSuites[i], ids[i]);
        }
    }
    ret = mbedSuites;
    MBED_SUITES_UNLOCK();
    return ret;
}

void wolfPSA_MbedSuitesFree(void)
{
    MBED_SUITES_LOCK();
    if (!mbedSuitesKeep) {
        XFREE(mbedSuites, NULL, DYNAMIC_TYPE_SUITES);
        mbedSuites = NULL;
    }
    MBED_SUITES_UNLOCK();
}

/* NULL when out of memory, too */
const mbedtls_ssl_ciphersuite_t* mbedtls_ssl_ciphersuite_from_id(
    int ciphersuite_id)
{
    const int i = MbedSuiteIndex(ciphersuite_id);
    const MbedSuite* suites = (i >= 0) ? MbedSuitesGet() : NULL;

    WOLFSSL_ENTER("mbedtls_ssl_ciphersuite_from_id");

    return (suites != NULL) ? &suites[i].info : NULL;
}

const mbedtls_ssl_ciphersuite_t* mbedtls_ssl_ciphersuite_from_string(
    const char* ciphersuite_name)
{
    WOLFSSL_ENTER("mbedtls_ssl_ciphersuite_from_string");

    return mbedtls_ssl_ciphersuite_from_id(
        mbedtls_ssl_get_ciphersuite_id(ciphersuite_name));
}

const char* mbedtls_ssl_get_ciphersuite_name(const int ciphersuite_id)
{
    const mbedtls_ssl_ciphersuite_t* info =
        mbedtls_ssl_ciphersuite_from_id(ciphersuite_id);

    WOLFSSL_ENTER("mbedtls_ssl_get_ciphersuite_name");

    return (info != NULL) ? info->name : "unknown";
}

int mbedtls_ssl_get_ciphersuite_id(const char* ciphersuite_name)
{
    const int* ids = mbedtls_ssl_list_ciphersuites();
    char name[MBED_SUITE_NAME_SZ];
    size_t i;

    WOLFSSL_ENTER("mbedtls_ssl_get_ciphersuite_id");

    for (i = 0; ciphersuite_name != NULL && ids[i] != 0; i++) {
        MbedSuiteName((byte)(ids[i] >> 8), (byte)ids[i], name, sizeof(name));
        if (XSTRCMP(name, ciphersuite_name) == 0) {
            return ids[i];
        }
    }
    return 0;
}

int mbedtls_ssl_ciphersuite_uses_psk(const mbedtls_ssl_ciphersuite_t* info)
{
    WOLFSSL_ENTER("mbedtls_ssl_ciphersuite_uses_psk");

    return info != NULL && CipherRequires((byte)(info->id >> 8),
        (byte)info->id, REQUIRES_PSK);
}

size_t mbedtls_ssl_ciphersuite_get_cipher_key_bitlen(
    const mbedtls_ssl_ciphersuite_t* info)
{
    CipherSpecs specs;

    WOLFSSL_ENTER("mbedtls_ssl_ciphersuite_get_cipher_key_bitlen");

    /* As the server: for a client, GetCipherSpec checks the suite is usable */
    if (info == NULL || GetCipherSpec(WOLFSSL_SERVER_END,
            (byte)(info->id >> 8), (byte)info->id, &specs, NULL) != 0 ||
            specs.bulk_cipher_algorithm == wolfssl_cipher_null) {
        return 0;
    }
    return (size_t)specs.key_size * 8;
}

void mbedtls_ssl_init(mbedtls_ssl_context* ssl)
{
    WOLFSSL_ENTER("mbedtls_ssl_init");

    if (ssl != NULL) {
        XMEMSET(ssl, 0, sizeof(*ssl));
    }
}

void mbedtls_ssl_free(mbedtls_ssl_context* ssl)
{
    WOLFSSL_ENTER("mbedtls_ssl_free");

    if (ssl != NULL) {
        MbedChainFree(ssl);
        MbedCacheDrop(ssl);
        mbedtls_x509_crt_free(&ssl->peer_cert);
        wolfSSL_free(ssl->ssl);
        MbedPskLookupFree(ssl);
        XFREE(ssl->hostname, NULL, DYNAMIC_TYPE_DOMAIN);
        XMEMSET(ssl, 0, sizeof(*ssl));
    }
}

/* Eight groups of four hex digits, seven colons and the NUL */
#define MBED_IP_TEXT_SZ 40

/* The IP address in host as wolfSSL prints a certificate's IP addresses for
 * its name check: dotted decimal, or eight groups of four hex digits.
 * Returns 0 when host is not an IP address. */
static int MbedIpText(const char* host, char* text, size_t sz)
{
    byte ip[16];
    int len = 0;

    (void)host;
    (void)text;
    (void)sz;
    (void)ip;
#ifdef AF_INET
    if (XINET_PTON(AF_INET, host, ip) == 1) {
        len = XSNPRINTF(text, sz, "%u.%u.%u.%u", (unsigned)ip[0],
            (unsigned)ip[1], (unsigned)ip[2], (unsigned)ip[3]);
    }
#endif /* AF_INET */
#ifdef AF_INET6
    if (len == 0 && XINET_PTON(AF_INET6, host, ip) == 1) {
        int i;

        for (i = 0; i < 8; i++) {
            len += XSNPRINTF(text + len, sz - (size_t)len, "%02X%02X%s",
                (unsigned)ip[2 * i], (unsigned)ip[2 * i + 1],
                (i < 7) ? ":" : "");
        }
    }
#endif /* AF_INET6 */
    return len;
}

/* RFC 6066 has no IP addresses in server_name, which Mbed TLS sends anyway */
static int MbedSetHostname(WOLFSSL* ssl, const char* hostname)
{
    char ip[MBED_IP_TEXT_SZ];
    int ret;

    if (hostname == NULL) {
        return 0;
    }
    if (MbedIpText(hostname, ip, sizeof(ip)) > 0) {
        return MbedRet(wolfSSL_check_ip_address(ssl, ip),
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA);
    }
    ret = MbedRet(wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, hostname,
        (word16)XSTRLEN(hostname)), MBEDTLS_ERR_SSL_BAD_INPUT_DATA);
    if (ret == 0) {
        ret = MbedRet(wolfSSL_check_domain_name(ssl, hostname),
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA);
    }
    return ret;
}

/* TLS 1.2, TLS 1.3, or both. With a minimum set, wolfSSL_SetVersion() sets
 * the top of the range. */
static int MbedSetVersion(WOLFSSL* ssl, const mbedtls_ssl_config* conf)
{
    static const struct {
        mbedtls_ssl_protocol_version mbed;
        int wolf;
    } map[] = {
        { MBEDTLS_SSL_VERSION_TLS1_2, WOLFSSL_TLSV1_2 },
        { MBEDTLS_SSL_VERSION_TLS1_3, WOLFSSL_TLSV1_3 }
    };
    int minVer = -1;
    int maxVer = -1;
    int ret = MBEDTLS_ERR_SSL_BAD_CONFIG;
    size_t i;

    for (i = 0; i < XELEM_CNT(map); i++) {
        if (map[i].mbed == conf->min_tls_version) {
            minVer = map[i].wolf;
        }
        if (map[i].mbed == conf->max_tls_version) {
            maxVer = map[i].wolf;
        }
    }
    if (minVer >= 0 && minVer <= maxVer) {
        ret = MbedRet(wolfSSL_SetMinVersion(ssl, minVer),
            MBEDTLS_ERR_SSL_BAD_CONFIG);
    }
    if (ret == 0) {
        ret = MbedRet(wolfSSL_SetVersion(ssl, maxVer),
            MBEDTLS_ERR_SSL_BAD_CONFIG);
    }
    return ret;
}

/* The suites of ids that the build has, in wolfSSL's bytes, without PSK suites
 * when noPsk */
static int MbedSuiteBytes(const int* ids, int noPsk, byte* suites, int sz)
{
    int len = 0;

    for (; *ids != 0 && len + 2 <= sz; ids++) {
        if (MbedSuiteIndex(*ids) >= 0 && (!noPsk ||
                !CipherRequires((byte)(*ids >> 8), (byte)*ids,
                REQUIRES_PSK))) {
            suites[len++] = (byte)(*ids >> 8);
            suites[len++] = (byte)*ids;
        }
    }
    return len;
}

/* After MbedSetVersion, which resets the suites */
static int MbedSetSuites(WOLFSSL* ssl, const mbedtls_ssl_config* conf)
{
    /* As in Mbed TLS, a client without a PSK offers no PSK suite */
    const int noPsk = conf->endpoint == MBEDTLS_SSL_IS_CLIENT &&
        !MbedStaticPsk(conf);
    byte suites[WOLFSSL_MAX_SUITE_SZ];
    int len;

    if (conf->ciphersuites == NULL) {
        return 0;
    }
    len = MbedSuiteBytes(conf->ciphersuites, noPsk, suites,
        (int)sizeof(suites));
    /* A client with only PSK suites may set its PSK after setup */
    if (len == 0) {
        len = MbedSuiteBytes(conf->ciphersuites, 0, suites,
            (int)sizeof(suites));
    }
    return MbedRet(wolfSSL_set_cipher_list_bytes(ssl, suites, len),
        MBEDTLS_ERR_SSL_BAD_INPUT_DATA);
}

/* Leaves out groups the build lacks and, without TLS 1.3, ML-KEM groups */
static int MbedSetGroups(WOLFSSL* ssl, const mbedtls_ssl_config* conf)
{
#ifdef HAVE_SUPPORTED_CURVES
    const int tls13 = conf->max_tls_version >= MBEDTLS_SSL_VERSION_TLS1_3;
    const uint16_t* id = conf->group_list;
    int groups[WOLFSSL_MAX_GROUP_COUNT];
    int count = 0;

    if (id == NULL) {
        return 0;
    }
    for (; *id != MBEDTLS_SSL_IANA_TLS_GROUP_NONE; id++) {
        if (TLSX_IsGroupSupported(*id, ssl->options.side) &&
                (tls13 || (!WOLFSSL_NAMED_GROUP_IS_PQC(*id) &&
                !WOLFSSL_NAMED_GROUP_IS_PQC_HYBRID(*id)))) {
            if (count == WOLFSSL_MAX_GROUP_COUNT) {
                return MBEDTLS_ERR_SSL_BAD_CONFIG;
            }
            groups[count++] = *id;
        }
    }
    if (count == 0) {
        return MBEDTLS_ERR_SSL_BAD_CONFIG;
    }
    return MbedRet(wolfSSL_set_groups(ssl, groups, count),
        MBEDTLS_ERR_SSL_BAD_CONFIG);
#else
    (void)ssl;
    return (conf->group_list == NULL) ? 0 :
        MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
#endif /* HAVE_SUPPORTED_CURVES */
}

/* A server uses the max fragment length its client asks for */
static int MbedSetMaxFrag(WOLFSSL* ssl, const mbedtls_ssl_config* conf)
{
    int ret = 0;

#if defined(MBEDTLS_SSL_MAX_FRAGMENT_LENGTH) && defined(MBEDTLS_SSL_CLI_C)
    if (conf->endpoint == MBEDTLS_SSL_IS_CLIENT &&
            conf->mfl_code != MBEDTLS_SSL_MAX_FRAG_LEN_NONE) {
        ret = MbedRet(wolfSSL_UseMaxFragment(ssl, conf->mfl_code),
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA);
    }
#endif /* MBEDTLS_SSL_MAX_FRAGMENT_LENGTH && MBEDTLS_SSL_CLI_C */
    (void)ssl;
    (void)conf;
    return ret;
}

/* Both parsed: a client may parse them after setup */
static int MbedOwnCertParsed(const mbedtls_ssl_config* conf)
{
    return conf->own_cert != NULL && conf->own_cert->raw.p != NULL &&
        conf->own_key->der != NULL;
}

/* Loading resets a server's cipher suites: call before MbedSetVersion() */
static int MbedSetOwnCert(WOLFSSL* ssl, const mbedtls_ssl_config* conf)
{
    const mbedtls_x509_crt* crt;
    unsigned char* chain;
    size_t len = 0;
    int ret;

    if (!MbedOwnCertParsed(conf)) {
        return (conf->endpoint == MBEDTLS_SSL_IS_SERVER &&
            !MbedServerPsk(conf)) ? MBEDTLS_ERR_SSL_BAD_CONFIG : 0;
    }

    for (crt = conf->own_cert; crt != NULL; crt = crt->next) {
        len += crt->raw.len;
    }
    chain = (unsigned char*)XMALLOC(len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (chain == NULL) {
        return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    }
    len = 0;
    for (crt = conf->own_cert; crt != NULL; crt = crt->next) {
        XMEMCPY(chain + len, crt->raw.p, crt->raw.len);
        len += crt->raw.len;
    }

    ret = MbedRet(wolfSSL_use_certificate_chain_buffer_format(ssl, chain,
        (long)len, WOLFSSL_FILETYPE_ASN1), MBEDTLS_ERR_SSL_BAD_INPUT_DATA);
    XFREE(chain, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (ret == 0) {
        ret = MbedRet(wolfSSL_use_PrivateKey_buffer(ssl, conf->own_key->der,
            (long)conf->own_key->der_len, WOLFSSL_FILETYPE_ASN1),
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA);
    }
    return ret;
}

/* A client asks for a TLS 1.2 ticket unless tickets are off. A server sends
 * them with the config's callbacks. */
static int MbedSetTickets(mbedtls_ssl_context* ssl)
{
    const mbedtls_ssl_config* conf = ssl->conf;
    int ret = 0;

    ssl->tickets_left = 0;
    ssl->ticket_queued = 0;
#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_CLI_C)
    if (conf->endpoint == MBEDTLS_SSL_IS_CLIENT &&
            conf->session_tickets != MBEDTLS_SSL_SESSION_TICKETS_DISABLED) {
        ret = MbedRet(wolfSSL_UseSessionTicket(ssl->ssl),
            MBEDTLS_ERR_SSL_ALLOC_FAILED);
    }
#endif /* MBEDTLS_SSL_SESSION_TICKETS && MBEDTLS_SSL_CLI_C */
#ifdef MBEDTLS_SSL_TICKET_C
    if (conf->endpoint == MBEDTLS_SSL_IS_SERVER) {
        ret = MbedServerTickets(ssl);
    }
#endif /* MBEDTLS_SSL_TICKET_C */
    (void)conf;
    return ret;
}

/* LEGACY_ALLOW_RENEGOTIATION lets a client connect without RFC 5746.
 * LEGACY_BREAK_HANDSHAKE needs wolfSSL to refuse a TLS 1.2 peer without it. */
static int MbedSetLegacy(WOLFSSL* ssl, const mbedtls_ssl_config* conf)
{
    int canRefuse = 0;

#if !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_SERVER_RENEGOTIATION_INFO) && \
    !defined(WOLFSSL_HARDEN_TLS_NO_SCR_CHECK)
    if (conf->endpoint == MBEDTLS_SSL_IS_CLIENT) {
        (void)wolfSSL_set_scr_check_enabled(ssl,
            conf->allow_legacy != MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION);
        canRefuse = 1;
    }
#endif /* !NO_WOLFSSL_CLIENT && !WOLFSSL_NO_TLS12 && SCR check */
#if defined(MBEDTLS_SSL_SRV_C) && defined(HAVE_SERVER_RENEGOTIATION_INFO)
    /* See MbedLegacyRefused() */
    canRefuse |= conf->endpoint == MBEDTLS_SSL_IS_SERVER;
#endif /* MBEDTLS_SSL_SRV_C && HAVE_SERVER_RENEGOTIATION_INFO */
#ifdef WOLFSSL_NO_TLS12
    canRefuse = 1;
#endif /* WOLFSSL_NO_TLS12 */
    (void)ssl;
    return (conf->allow_legacy == MBEDTLS_SSL_LEGACY_BREAK_HANDSHAKE &&
        !canRefuse) ? MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE : 0;
}

/* Renegotiation off: wolfSSL frees the handshake resources and refuses it */
static int MbedSetRenego(WOLFSSL* ssl, const mbedtls_ssl_config* conf)
{
    int ret = 0;

#ifdef MBEDTLS_SSL_RENEGOTIATION
    ret = MbedRet(wolfSSL_UseSecureRenegotiation(ssl),
        MBEDTLS_ERR_SSL_ALLOC_FAILED);
    if (ret == 0 &&
            conf->renegotiation == MBEDTLS_SSL_RENEGOTIATION_DISABLED) {
        ssl->secure_renegotiation->advertiseOnly = 1;
        ssl->options.mask |= WOLFSSL_OP_NO_RENEGOTIATION;
    }
#endif /* MBEDTLS_SSL_RENEGOTIATION */
    (void)ssl;
    (void)conf;
    return ret;
}

/* As in Mbed TLS, a client with tickets off when the handshake starts does
 * not send the session's TLS 1.2 ticket */
static void MbedDropTicket(mbedtls_ssl_context* ssl)
{
#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_CLI_C)
    if (ssl->session_set && ssl->conf->session_tickets ==
            MBEDTLS_SSL_SESSION_TICKETS_DISABLED &&
            !IsAtLeastTLSv1_3(ssl->ssl->session->version)) {
        (void)wolfSSL_set_SessionTicket(ssl->ssl, NULL, 0);
    }
#endif /* MBEDTLS_SSL_SESSION_TICKETS && MBEDTLS_SSL_CLI_C */
    (void)ssl;
}

/* Replaces the WOLFSSL with a new one from the config, with this context's
 * callbacks, host name and session. Leaves none on failure. */
static int MbedSslNew(mbedtls_ssl_context* ssl)
{
    WOLFSSL_SESSION* session = NULL;
    int ret = MbedConfErr(ssl->conf);

    if (ret == 0 && ssl->conf->ctx == NULL) {
        ret = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
#ifndef NO_SESSION_CACHE
    if (ret == 0 && ssl->session_set) {
        session = wolfSSL_get1_session(ssl->ssl);
    }
#endif
    wolfSSL_free(ssl->ssl);
    ssl->ssl = NULL;
    MbedPskLookupFree(ssl);
    MbedCacheDrop(ssl);
    ssl->state = MBEDTLS_SSL_HELLO_REQUEST;
    if (ret == 0) {
        ssl->ssl = wolfSSL_new(ssl->conf->ctx);
        if (ssl->ssl == NULL) {
            ret = MBEDTLS_ERR_SSL_ALLOC_FAILED;
        }
    }
    if (ret == 0) {
        ssl->authmode = ssl->conf->authmode;
        ssl->verify_flags = 0;
        MbedChainFree(ssl);
        ssl->verify_ret = 0;
        ssl->verify_late = 0;
        mbedtls_x509_crt_free(&ssl->peer_cert);
        ssl->io_err = 0;
        ssl->new_ticket = 0;
        ssl->session_cached = 0;
        ssl->ticket_ret = 0;
        wolfSSL_SSLSetIORecv(ssl->ssl, MbedRecvCb);
        wolfSSL_SSLSetIOSend(ssl->ssl, MbedSendCb);
        MbedSslBind(ssl);
#ifdef MBEDTLS_SSL_KEYING_MATERIAL_EXPORT
        /* The randoms and secrets wolfSSL exports keys from */
        wolfSSL_KeepArrays(ssl->ssl);
#endif /* MBEDTLS_SSL_KEYING_MATERIAL_EXPORT */
        ret = MbedSetOwnCert(ssl->ssl, ssl->conf);
    }
#ifdef MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED
    if (ret == 0) {
        MbedSetPsk(ssl->ssl, ssl->conf);
    }
#endif /* MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED */
    if (ret == 0) {
        ret = MbedSetVersion(ssl->ssl, ssl->conf);
    }
    if (ret == 0) {
        ret = MbedSetSuites(ssl->ssl, ssl->conf);
    }
    if (ret == 0) {
        ret = MbedSetGroups(ssl->ssl, ssl->conf);
    }
    if (ret == 0) {
        ret = MbedSetHostname(ssl->ssl, ssl->hostname);
    }
    if (ret == 0) {
        ret = MbedSetMaxFrag(ssl->ssl, ssl->conf);
    }
#ifdef MBEDTLS_SSL_ALPN
    if (ret == 0) {
        ret = MbedSetAlpn(ssl->ssl, ssl->conf);
    }
#endif /* MBEDTLS_SSL_ALPN */
    if (ret == 0) {
        ret = MbedSetTickets(ssl);
    }
    if (ret == 0) {
        ret = MbedSetLegacy(ssl->ssl, ssl->conf);
    }
    if (ret == 0) {
        ret = MbedSetRenego(ssl->ssl, ssl->conf);
    }
#ifndef NO_SESSION_CACHE
    if (ret == 0 && session != NULL) {
        /* One that expired since gets a full handshake, as in Mbed TLS */
        (void)wolfSSL_set_session(ssl->ssl, session);
    }
#endif
    wolfSSL_SESSION_free(session);
    if (ret == 0) {
        ssl->conf_changes = ssl->conf->changes;
        ssl->hostname_changed = 0;
    }
    else {
        wolfSSL_free(ssl->ssl);
        ssl->ssl = NULL;
    }
    return ret;
}

int mbedtls_ssl_setup(mbedtls_ssl_context* ssl, const mbedtls_ssl_config* conf)
{
    WOLFSSL_ENTER("mbedtls_ssl_setup");

    if (ssl == NULL || conf == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    ssl->conf = conf;
    return MbedSslNew(ssl);
}

const mbedtls_ssl_config* mbedtls_ssl_context_get_config(
    const mbedtls_ssl_context* ssl)
{
    WOLFSSL_ENTER("mbedtls_ssl_context_get_config");

    return (ssl != NULL) ? ssl->conf : NULL;
}

int mbedtls_ssl_session_reset(mbedtls_ssl_context* ssl)
{
    WOLFSSL_ENTER("mbedtls_ssl_session_reset");

    if (ssl == NULL || ssl->conf == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    /* As in Mbed TLS, the session set before is not used again */
    ssl->session_set = 0;
    MbedSetTimer(ssl, 0);
    return MbedSslNew(ssl);
}

void mbedtls_ssl_set_bio(mbedtls_ssl_context* ssl, void* p_bio,
    mbedtls_ssl_send_t* f_send, mbedtls_ssl_recv_t* f_recv,
    mbedtls_ssl_recv_timeout_t* f_recv_timeout)
{
    WOLFSSL_ENTER("mbedtls_ssl_set_bio");

    if (ssl != NULL) {
        ssl->p_bio = p_bio;
        ssl->f_send = f_send;
        ssl->f_recv = f_recv;
        ssl->f_recv_timeout = f_recv_timeout;
    }
}

/* Read timeout timers. As in Mbed TLS, cancels the timer running. */
void mbedtls_ssl_set_timer_cb(mbedtls_ssl_context* ssl, void* p_timer,
    mbedtls_ssl_set_timer_t* f_set_timer, mbedtls_ssl_get_timer_t* f_get_timer)
{
    WOLFSSL_ENTER("mbedtls_ssl_set_timer_cb");

    if (ssl != NULL) {
        ssl->p_timer = p_timer;
        ssl->f_set_timer = f_set_timer;
        ssl->f_get_timer = f_get_timer;
        MbedSetTimer(ssl, 0);
    }
}

void mbedtls_ssl_set_verify(mbedtls_ssl_context* ssl,
    int (*f_vrfy)(void*, mbedtls_x509_crt*, int, uint32_t*), void* p_vrfy)
{
    WOLFSSL_ENTER("mbedtls_ssl_set_verify");

    if (ssl != NULL) {
        ssl->f_vrfy = f_vrfy;
        ssl->p_vrfy = p_vrfy;
    }
}

/* Before mbedtls_ssl_setup too, as in Mbed TLS. NULL skips the name check. */
int mbedtls_ssl_set_hostname(mbedtls_ssl_context* ssl, const char* hostname)
{
    char* copy = NULL;
    size_t len;
    int ret = 0;

    WOLFSSL_ENTER("mbedtls_ssl_set_hostname");

    if (ssl == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    if (hostname != NULL) {
        len = XSTRLEN(hostname);
        if (len > MBEDTLS_SSL_MAX_HOST_NAME_LEN) {
            return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
        }
        if (!wolfPSA_CryptoReady()) {
            return PSA_ERROR_BAD_STATE;
        }
        copy = (char*)XMALLOC(len + 1, NULL, DYNAMIC_TYPE_DOMAIN);
        if (copy == NULL) {
            return MBEDTLS_ERR_SSL_ALLOC_FAILED;
        }
        XMEMCPY(copy, hostname, len + 1);
    }

    /* Once the handshake starts, the name applies from the next reset */
    if (ssl->ssl != NULL && ssl->state == MBEDTLS_SSL_HELLO_REQUEST) {
        ret = MbedSetHostname(ssl->ssl, hostname);
        /* wolfSSL cannot remove a name: MbedSslStart() makes a new WOLFSSL */
        if (ret != 0 || ssl->hostname != NULL) {
            ssl->hostname_changed = 1;
        }
    }
    if (ret == 0) {
        XFREE(ssl->hostname, NULL, DYNAMIC_TYPE_DOMAIN);
        ssl->hostname = copy;
        ssl->hostname_set = 1;
    }
    else {
        XFREE(copy, NULL, DYNAMIC_TYPE_DOMAIN);
    }
    return ret;
}

#ifdef MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED
/* As in Mbed TLS, in the server's PSK callback only */
int mbedtls_ssl_set_hs_psk(mbedtls_ssl_context* ssl,
    const unsigned char* psk, size_t psk_len)
{
    WOLFSSL_ENTER("mbedtls_ssl_set_hs_psk");

    if (ssl == NULL || !ssl->in_psk_cb || psk == NULL || psk_len == 0 ||
            psk_len > MBEDTLS_PSK_MAX_LEN) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    XMEMCPY(ssl->psk_lookup, psk, psk_len);
    ssl->hs_psk_len = psk_len;
    return 0;
}
#endif /* MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED */

/* A client's own certificate and key, parsed since its WOLFSSL was made */
static int MbedOwnCertAdded(const mbedtls_ssl_context* ssl)
{
    return MbedOwnCertParsed(ssl->conf) &&
        !MbedDerLoaded(ssl->ssl->buffers.certificate);
}

/* A renegotiation is a handshake: MBEDTLS_SSL_CLIENT_HELLO until it is over */
static void MbedRenegoState(mbedtls_ssl_context* ssl)
{
#ifdef MBEDTLS_SSL_RENEGOTIATION
    if (wolfSSL_SSL_renegotiate_pending(ssl->ssl)) {
        ssl->state = MBEDTLS_SSL_CLIENT_HELLO;
    }
    else if (wolfSSL_is_init_finished(ssl->ssl)) {
        ssl->state = MBEDTLS_SSL_HANDSHAKE_OVER;
    }
#endif /* MBEDTLS_SSL_RENEGOTIATION */
    (void)ssl;
}

/* As MbedSslErr(), but return WAITING_SERVER_HELLO_RENEGO when the server
 * refuses renegotiation, as in Mbed TLS */
static int MbedHsErr(mbedtls_ssl_context* ssl, int ret)
{
#ifdef MBEDTLS_SSL_RENEGOTIATION
    WOLFSSL* s = ssl->ssl;

    if (s->options.side == WOLFSSL_CLIENT_END &&
            wolfSSL_SSL_renegotiate_pending(s) &&
            s->options.serverState < SERVER_HELLO_COMPLETE &&
            s->alert_history.last_rx.level == alert_warning &&
            s->alert_history.last_rx.code == no_renegotiation &&
            wolfSSL_get_error(s, ret) == WOLFSSL_ERROR_WANT_READ) {
        return MBEDTLS_ERR_SSL_WAITING_SERVER_HELLO_RENEGO;
    }
#endif /* MBEDTLS_SSL_RENEGOTIATION */
    return MbedSslErr(ssl, ret);
}

/* wolfSSL resumes with the session's group only; Mbed TLS uses the list */
static void MbedResumeGroup(const mbedtls_ssl_context* ssl)
{
#if defined(MBEDTLS_SSL_CLI_C) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SUPPORTED_CURVES)
    WOLFSSL* s = ssl->ssl;

    if (ssl->conf->group_list != NULL &&
            s->options.side == WOLFSSL_CLIENT_END && s->options.resuming) {
        s->session->namedGroup = 0;
    }
#endif /* MBEDTLS_SSL_CLI_C && WOLFSSL_TLS13 && HAVE_SUPPORTED_CURVES */

    (void)ssl;
}

/* Mbed TLS reads the config during the handshake, so conf_* calls and a host
 * name set before it starts apply to it. A client without a PSK fails without
 * a host name before it sends anything. */
static int MbedSslStart(mbedtls_ssl_context* ssl)
{
    int ret = 0;

    if (ssl == NULL || ssl->conf == NULL || ssl->ssl == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    if (ssl->state == MBEDTLS_SSL_HELLO_REQUEST &&
            (ssl->conf_changes != ssl->conf->changes ||
            ssl->hostname_changed || MbedOwnCertAdded(ssl))) {
        ret = MbedSslNew(ssl);
    }
    /* A name set during the handshake applies from the next reset */
    if (ssl->state == MBEDTLS_SSL_HELLO_REQUEST) {
        ssl->hostname_at_start = ssl->hostname_set;
    }
    /* With a PSK, the server may send no certificate: see MbedVerifyCb() */
    if (ret == 0 && !MbedStaticPsk(ssl->conf) && MbedNoHostname(ssl)) {
        ret = MBEDTLS_ERR_SSL_CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME;
    }
#ifdef MBEDTLS_SSL_ALPN
    /* As in Mbed TLS. wolfSSL fails lists of near 64 KB with BUFFER_E. */
    if (ret == 0 && ssl->state == MBEDTLS_SSL_HELLO_REQUEST &&
            ssl->conf->endpoint == MBEDTLS_SSL_IS_CLIENT &&
            MbedAlpnLen(ssl->conf) > MBEDTLS_SSL_OUT_CONTENT_LEN) {
        ret = MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
    }
#endif /* MBEDTLS_SSL_ALPN */
    if (ret == 0) {
        /* wolfSSL's steps are not Mbed TLS's: one state until it is over */
        if (ssl->state == MBEDTLS_SSL_HELLO_REQUEST) {
            MbedDropTicket(ssl);
            MbedResumeGroup(ssl);
            ssl->state = MBEDTLS_SSL_CLIENT_HELLO;
        }
        MbedIoStart(ssl);
    }
    return ret;
}

/* As in Mbed TLS, a resumed session has only the peer's own certificate.
 * wolfSSL has finished, so ignore parse errors, which would replace the
 * handshake result. */
static void MbedPeerCertResumed(mbedtls_ssl_context* ssl)
{
#ifdef SESSION_CERTS
    WOLFSSL_X509_CHAIN* chain = wolfSSL_get_peer_chain(ssl->ssl);
    const byte* der = wolfSSL_get_chain_cert(chain, 0);

    if (ssl->peer_cert.raw.p == NULL && der != NULL &&
            wolfSSL_session_reused(ssl->ssl)) {
        (void)mbedtls_x509_crt_parse_der(&ssl->peer_cert, der,
            (size_t)wolfSSL_get_chain_length(chain, 0));
    }
#else
    (void)ssl;
#endif /* SESSION_CERTS */
}

/* wolfSSL's fatal alert is not all sent */
static int MbedAlertPending(const WOLFSSL* s)
{
    return s->alert_history.last_tx.level == alert_fatal &&
        s->buffers.outputBuffer.length > 0;
}

#if defined(MBEDTLS_SSL_TICKET_C) && defined(WOLFSSL_TLS13)
/* As in Mbed TLS, only one ticket after a resumption */
static int MbedSendTickets(mbedtls_ssl_context* ssl)
{
    int ret = WOLFSSL_SUCCESS;

    if (ssl->tickets_left > 1 && wolfSSL_session_reused(ssl->ssl)) {
        ssl->tickets_left = 1;
    }
    while (ret == WOLFSSL_SUCCESS && ssl->tickets_left > 0) {
        ret = wolfSSL_send_SessionTicket(ssl->ssl);
        MbedTicketHintDone(ssl);
        /* With WOLFSSL_TLS13_TICKET_CHECK_PSK_MODES, a client that cannot
         * use tickets */
        if (ret == WC_NO_ERR_TRACE(PSK_KEY_ERROR) ||
                ret == WC_NO_ERR_TRACE(MISSING_HANDSHAKE_DATA)) {
            ssl->tickets_left = 0;
            ret = WOLFSSL_SUCCESS;
        }
        else if (ret == WOLFSSL_SUCCESS) {
            ssl->tickets_left--;
        }
        else if (wolfSSL_get_error(ssl->ssl, ret) ==
                WOLFSSL_ERROR_WANT_WRITE) {
            ssl->tickets_left--;
            ssl->ticket_queued = 1;
        }
    }
    return ret;
}
#endif /* MBEDTLS_SSL_TICKET_C && WOLFSSL_TLS13 */

/* wolfSSL's TLS 1.3 server handshake has ended. It cannot run again. */
static int MbedAccepted13(const WOLFSSL* s)
{
    return s->options.side == WOLFSSL_SERVER_END &&
        IsAtLeastTLSv1_3(s->version) &&
        s->options.acceptState == TLS13_TICKET_SENT;
}

/* wolfSSL's handshake, then a TLS 1.3 server's tickets, as wolfSSL's would
 * drop those left after a blocked one */
static int MbedNegotiate(mbedtls_ssl_context* ssl)
{
    WOLFSSL* s = ssl->ssl;
    int ret = WOLFSSL_SUCCESS;

    if (MbedAccepted13(s)) {
        s->error = SendBuffered(s);
        if (s->error != 0) {
            ret = WOLFSSL_FATAL_ERROR;
        }
        else {
            ssl->ticket_queued = 0;
        }
    }
    else {
        ret = wolfSSL_negotiate(s);
        MbedTicketHintDone(ssl);
    }
#if defined(MBEDTLS_SSL_TICKET_C) && defined(WOLFSSL_TLS13)
    if (ret == WOLFSSL_SUCCESS && IsAtLeastTLSv1_3(s->version)) {
        ret = MbedSendTickets(ssl);
    }
#endif /* MBEDTLS_SSL_TICKET_C && WOLFSSL_TLS13 */
    return ret;
}

/* The handshake is over, with no TLS 1.3 ticket left to make or send */
static int MbedHsDone(mbedtls_ssl_context* ssl)
{
    if (!mbedtls_ssl_is_handshake_over(ssl)) {
        return 0;
    }
    if (ssl->ssl->buffers.outputBuffer.length == 0) {
        ssl->ticket_queued = 0;
    }
    return !MbedAccepted13(ssl->ssl) ||
        (ssl->tickets_left == 0 && !ssl->ticket_queued);
}

int mbedtls_ssl_handshake(mbedtls_ssl_context* ssl)
{
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_handshake");

    ret = MbedSslStart(ssl);
    if (ret != 0) {
        return ret;
    }
    /* As in Mbed TLS, done once over */
    if (MbedHsDone(ssl) && (MbedAccepted13(ssl->ssl) ||
            ssl->ssl->buffers.outputBuffer.length == 0)) {
        return 0;
    }
    /* After a fatal alert, wolfSSL fails without sending the rest */
    if (MbedAlertPending(ssl->ssl)) {
        (void)SendBuffered(ssl->ssl);
    }
    ret = MbedNegotiate(ssl);
    /* As mbedtls_ssl_is_handshake_over(), even if the last message waits */
    if (wolfSSL_is_init_finished(ssl->ssl)) {
        ssl->state = MBEDTLS_SSL_HANDSHAKE_OVER;
        MbedPeerCertResumed(ssl);
    }
    if (ret == WOLFSSL_SUCCESS) {
        return 0;
    }
    /* As in Mbed TLS, the BIO's error until the fatal alert is sent */
    if (MbedAlertPending(ssl->ssl) && ssl->io_err != 0) {
        return ssl->io_err;
    }
    return MbedHsErr(ssl, ret);
}

int mbedtls_ssl_is_handshake_over(mbedtls_ssl_context* ssl)
{
    WOLFSSL_ENTER("mbedtls_ssl_is_handshake_over");

    return ssl != NULL && ssl->ssl != NULL &&
        wolfSSL_is_init_finished(ssl->ssl);
}

/* All ones while no result is available, as in Mbed TLS */
uint32_t mbedtls_ssl_get_verify_result(const mbedtls_ssl_context* ssl)
{
    WOLFSSL_ENTER("mbedtls_ssl_get_verify_result");

    if (ssl == NULL || ssl->ssl == NULL) {
        return 0xFFFFFFFF;
    }
    if (ssl->verify_flags == 0 && !wolfSSL_is_init_finished(ssl->ssl)) {
        return 0xFFFFFFFF;
    }
    return MbedVerifyResult(ssl);
}

/* As in Mbed TLS, none until the handshake is over */
const mbedtls_x509_crt* mbedtls_ssl_get_peer_cert(
    const mbedtls_ssl_context* ssl)
{
    WOLFSSL_ENTER("mbedtls_ssl_get_peer_cert");

    if (ssl == NULL || ssl->ssl == NULL || ssl->peer_cert.raw.p == NULL ||
            !wolfSSL_is_init_finished(ssl->ssl)) {
        return NULL;
    }
    return &ssl->peer_cert;
}

const char* mbedtls_ssl_get_ciphersuite(const mbedtls_ssl_context* ssl)
{
    WOLFSSL_ENTER("mbedtls_ssl_get_ciphersuite");

    if (ssl == NULL || ssl->ssl == NULL) {
        return NULL;
    }
    return mbedtls_ssl_get_ciphersuite_name(
        mbedtls_ssl_get_ciphersuite_id_from_ssl(ssl));
}

int mbedtls_ssl_get_ciphersuite_id_from_ssl(const mbedtls_ssl_context* ssl)
{
    WOLFSSL_ENTER("mbedtls_ssl_get_ciphersuite_id_from_ssl");

    if (ssl == NULL || ssl->ssl == NULL) {
        return 0;
    }
    return wolfSSL_get_current_cipher_suite(ssl->ssl);
}

#ifdef MBEDTLS_SSL_ALPN
/* As in Mbed TLS, the name in the config's list */
const char* mbedtls_ssl_get_alpn_protocol(const mbedtls_ssl_context* ssl)
{
    const char* const* proto;
    char* name;
    word16 len;

    WOLFSSL_ENTER("mbedtls_ssl_get_alpn_protocol");

    if (ssl == NULL || ssl->ssl == NULL ||
            wolfSSL_ALPN_GetProtocol(ssl->ssl, &name, &len) !=
            WOLFSSL_SUCCESS) {
        return NULL;
    }
    for (proto = ssl->conf->alpn_list; proto != NULL && *proto != NULL;
            proto++) {
        if (XSTRLEN(*proto) == len && XMEMCMP(*proto, name, len) == 0) {
            return *proto;
        }
    }
    return NULL;
}
#endif /* MBEDTLS_SSL_ALPN */

const char* mbedtls_ssl_get_version(const mbedtls_ssl_context* ssl)
{
    WOLFSSL_ENTER("mbedtls_ssl_get_version");

    if (ssl == NULL || ssl->ssl == NULL) {
        return "unknown";
    }
    return wolfSSL_get_version(ssl->ssl);
}

/* wolfSSL_version() returns the same IETF values */
mbedtls_ssl_protocol_version mbedtls_ssl_get_version_number(
    const mbedtls_ssl_context* ssl)
{
    int version;

    WOLFSSL_ENTER("mbedtls_ssl_get_version_number");

    if (ssl == NULL || ssl->ssl == NULL) {
        return MBEDTLS_SSL_VERSION_UNKNOWN;
    }
    version = wolfSSL_version(ssl->ssl);
    if (version != MBEDTLS_SSL_VERSION_TLS1_2 &&
            version != MBEDTLS_SSL_VERSION_TLS1_3) {
        return MBEDTLS_SSL_VERSION_UNKNOWN;
    }
    return (mbedtls_ssl_protocol_version)version;
}

size_t mbedtls_ssl_get_bytes_avail(const mbedtls_ssl_context* ssl)
{
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_get_bytes_avail");

    if (ssl == NULL || ssl->ssl == NULL) {
        return 0;
    }
    ret = wolfSSL_pending(ssl->ssl);
    return (ret > 0) ? (size_t)ret : 0;
}

int mbedtls_ssl_check_pending(const mbedtls_ssl_context* ssl)
{
    WOLFSSL_ENTER("mbedtls_ssl_check_pending");

    return ssl != NULL && ssl->ssl != NULL && wolfSSL_has_pending(ssl->ssl);
}

int mbedtls_ssl_read(mbedtls_ssl_context* ssl, unsigned char* buf, size_t len)
{
    int buffered;
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_read");

    /* As in Mbed TLS, the handshake first, then the read timer */
    ret = MbedHsDone(ssl) ? MbedSslStart(ssl) : mbedtls_ssl_handshake(ssl);
    /* Data that arrives before the peer's reply to a renegotiation is read */
    if (ret != 0 && ret != MBEDTLS_ERR_SSL_WAITING_SERVER_HELLO_RENEGO) {
        return ret;
    }
    /* The timer runs only while waiting for a record */
    buffered = wolfSSL_pending(ssl->ssl) > 0;
    if (!buffered && ssl->f_get_timer != NULL &&
            ssl->f_get_timer(ssl->p_timer) == -1) {
        MbedSetTimer(ssl, ssl->conf->read_timeout);
    }
    ssl->reading = 1;
    ret = wolfSSL_read(ssl->ssl, buf, MbedIoLen(len, INT_MAX));
    /* The same, for a renegotiation that this read started */
    if (ret < 0 && wolfSSL_get_error(ssl->ssl, ret) ==
            WC_NO_ERR_TRACE(APP_DATA_READY)) {
        ret = wolfSSL_read(ssl->ssl, buf, MbedIoLen(len, INT_MAX));
    }
    ssl->reading = 0;
    MbedTicketHintDone(ssl);
    MbedRenegoState(ssl);
    if (!buffered && (ret > 0 || ssl->new_ticket ||
            wolfSSL_pending(ssl->ssl) > 0)) {
        MbedSetTimer(ssl, 0);
    }
    if (ret > 0) {
        return ret;
    }
    /* As in Mbed TLS, return a new ticket before the data that follows it */
    if (ssl->new_ticket) {
        ssl->new_ticket = 0;
        return MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET;
    }
    ret = MbedSslErr(ssl, ret);
    /* As in Mbed TLS, EOF without close_notify reads 0 */
    return (ret == MBEDTLS_ERR_SSL_CONN_EOF) ? 0 : ret;
}

/* As in Mbed TLS, the handshake first, then one record of the size it set */
int mbedtls_ssl_write(mbedtls_ssl_context* ssl,
    const unsigned char* buf, size_t len)
{
    int max;
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_write");

    ret = MbedHsDone(ssl) ? 0 : mbedtls_ssl_handshake(ssl);
    if (ret != 0) {
        return ret;
    }
    max = mbedtls_ssl_get_max_out_record_payload(ssl);
    if (len > (size_t)max &&
            ssl->conf->transport == MBEDTLS_SSL_TRANSPORT_DATAGRAM) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    MbedIoStart(ssl);
    ret = wolfSSL_write(ssl->ssl, buf, MbedIoLen(len, max));
    MbedTicketHintDone(ssl);
    return (ret > 0) ? ret : MbedSslErr(ssl, ret);
}

/* The configured max fragment length, or the negotiated one if smaller */
int mbedtls_ssl_get_max_out_record_payload(const mbedtls_ssl_context* ssl)
{
    int max = MAX_RECORD_SIZE;
    int negotiated;

    WOLFSSL_ENTER("mbedtls_ssl_get_max_out_record_payload");

    if (ssl == NULL || ssl->conf == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
#ifdef MBEDTLS_SSL_MAX_FRAGMENT_LENGTH
    max = mbedMflLens[ssl->conf->mfl_code];
#endif /* MBEDTLS_SSL_MAX_FRAGMENT_LENGTH */
    /* An error until the handshake is done */
    negotiated = wolfSSL_GetMaxOutputSize(ssl->ssl);
    return (negotiated > 0 && negotiated < max) ? negotiated : max;
}

/* The header, and once encrypted, the IV, MAC and padding or the tag */
int mbedtls_ssl_get_record_expansion(const mbedtls_ssl_context* ssl)
{
    WOLFSSL* s;
    int hdrSz;

    WOLFSSL_ENTER("mbedtls_ssl_get_record_expansion");

    if (ssl == NULL || ssl->ssl == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    s = ssl->ssl;
    hdrSz = s->options.dtls ? DTLS_RECORD_HEADER_SZ : RECORD_HEADER_SZ;
    if (!IsEncryptionOn(s, 1)) {
        return hdrSz;
    }
    if (IsAtLeastTLSv1_3(s->version)) {
        /* The inner content type and the tag */
        return hdrSz + 1 + s->specs.aead_mac_size;
    }
    return hdrSz + cipherExtraData(s);
}

/* A wolfSSL send function's error, kept in ssl->error as wolfSSL does */
static int MbedSendErr(mbedtls_ssl_context* ssl, int ret)
{
    if (ret != 0) {
        ssl->ssl->error = ret;
        ret = MbedSslCallErr(ssl, WOLFSSL_FATAL_ERROR);
    }
    return ret;
}

/* As in Mbed TLS, the next write after a flush is new data */
static int MbedFlushed(WOLFSSL* s, int ret)
{
    if (ret == 0) {
        s->buffers.prevSent = 0;
        s->buffers.plainSz = 0;
    }
    return ret;
}

/* Sends what is queued */
static int MbedSendQueued(mbedtls_ssl_context* ssl)
{
    return MbedSendErr(ssl, MbedFlushed(ssl->ssl, SendBuffered(ssl->ssl)));
}

/* wolfSSL's handshake has a message to send, mirroring ssl_in_handshake().
 * The last msg can be queued after mbedtls_ssl_is_handshake_over(). */
static int MbedHsSending(const mbedtls_ssl_context* ssl)
{
    const WOLFSSL* s = ssl->ssl;

    if (s->options.fatalAlert || ssl->state == MBEDTLS_SSL_HELLO_REQUEST) {
        return 0;
    }
    if (ssl->state == MBEDTLS_SSL_CLIENT_HELLO) {
        return 1;
    }
    if (s->options.side == WOLFSSL_CLIENT_END) {
        return !IsAtLeastTLSv1_3(s->version) &&
            s->options.connectState < SECOND_REPLY_DONE;
    }
    if (IsAtLeastTLSv1_3(s->version)) {
        return s->options.acceptState < TLS13_TICKET_SENT;
    }
    return s->options.acceptState < ACCEPT_THIRD_REPLY_DONE;
}

/* While wolfSSL's handshake has a message to send, flush by continuing it,
 * so that wolfSSL sees the message as sent */
int mbedtls_ssl_flush_output(mbedtls_ssl_context* ssl)
{
    WOLFSSL* s;
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_flush_output");

    if (ssl == NULL || ssl->f_send == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    s = ssl->ssl;
    if (s == NULL || s->buffers.outputBuffer.length == 0) {
        return 0;
    }
    MbedSslBind(ssl);
    if (!MbedHsSending(ssl)) {
        return MbedSendQueued(ssl);
    }
    ssl->flushing = 1;
    ret = mbedtls_ssl_handshake(ssl);
    ssl->flushing = 0;
    /* Sent, and waiting for the peer */
    return MbedFlushed(s, (ret == MBEDTLS_ERR_SSL_WANT_READ) ? 0 : ret);
}

/* As in Mbed TLS, after WANT_WRITE the next call sends only what is left,
 * even during the handshake */
int mbedtls_ssl_send_alert_message(mbedtls_ssl_context* ssl,
    unsigned char level, unsigned char message)
{
    WOLFSSL_ENTER("mbedtls_ssl_send_alert_message");

    if (ssl == NULL || ssl->ssl == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    MbedSslBind(ssl);
    if (ssl->ssl->buffers.outputBuffer.length > 0) {
        return MbedSendQueued(ssl);
    }
    return MbedSendErr(ssl, SendAlert(ssl->ssl, level, message));
}

/* Mbed TLS sends close_notify without waiting for the peer's reply */
int mbedtls_ssl_close_notify(mbedtls_ssl_context* ssl)
{
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_close_notify");

    if (ssl == NULL || ssl->ssl == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    MbedIoStart(ssl);
    ret = wolfSSL_shutdown(ssl->ssl);
    if (ret == WOLFSSL_SUCCESS ||
            ret == WC_NO_ERR_TRACE(WOLFSSL_SHUTDOWN_NOT_DONE)) {
        return 0;
    }
    return MbedSslErr(ssl, ret);
}

#ifdef MBEDTLS_SSL_RENEGOTIATION
/* TLS 1.2, a peer with RFC 5746, and renegotiation on at the handshake */
static int MbedRenegoAvailable(WOLFSSL* s)
{
    return !IsAtLeastTLSv1_3(s->version) &&
        wolfSSL_SSL_get_secure_renegotiation_support(s) &&
        !s->secure_renegotiation->advertiseOnly;
}

/* As in Mbed TLS: a client renegotiates, a server sends a HelloRequest */
int mbedtls_ssl_renegotiate(mbedtls_ssl_context* ssl)
{
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_renegotiate");

    if (ssl == NULL || ssl->conf == NULL || ssl->ssl == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    if (ssl->conf->endpoint == MBEDTLS_SSL_IS_CLIENT &&
            wolfSSL_SSL_renegotiate_pending(ssl->ssl)) {
        return mbedtls_ssl_handshake(ssl);
    }
    if (!mbedtls_ssl_is_handshake_over(ssl)) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    if (!MbedRenegoAvailable(ssl->ssl)) {
        return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    }
#ifdef MBEDTLS_SSL_SRV_C
    if (ssl->conf->endpoint == MBEDTLS_SSL_IS_SERVER) {
        /* As after WANT_WRITE, sends only what is left */
        if (ssl->ssl->buffers.outputBuffer.length > 0) {
            return MbedSendQueued(ssl);
        }
        return MbedSendErr(ssl, SendHelloRequest(ssl->ssl));
    }
#endif /* MBEDTLS_SSL_SRV_C */
    ret = MbedSslStart(ssl);
    /* After sending what is queued, wolfSSL would skip the ClientHello */
    if (ret == 0 && ssl->ssl->buffers.outputBuffer.length > 0) {
        ret = MbedSendQueued(ssl);
    }
    if (ret != 0) {
        return ret;
    }
    ret = wolfSSL_Rehandshake(ssl->ssl);
    MbedRenegoState(ssl);
    /* Its checks before the handshake return wolfSSL's own codes */
    return (ret == WOLFSSL_FATAL_ERROR) ? MbedHsErr(ssl, ret) :
        MbedRet(ret, MBEDTLS_ERR_SSL_INTERNAL_ERROR);
}
#endif /* MBEDTLS_SSL_RENEGOTIATION */

#ifdef MBEDTLS_SSL_KEYING_MATERIAL_EXPORT
/* wolfSSL checks the rest: handshake done, label and context lengths */
int mbedtls_ssl_export_keying_material(mbedtls_ssl_context* ssl,
    uint8_t* out, const size_t key_len, const char* label,
    const size_t label_len, const unsigned char* context,
    const size_t context_len, const int use_context)
{
    WOLFSSL_ENTER("mbedtls_ssl_export_keying_material");

    if (ssl == NULL || key_len > MBEDTLS_SSL_EXPORT_MAX_KEY_LEN) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    return MbedRet(wolfSSL_export_keying_material(ssl->ssl, out, key_len,
        label, label_len, context, context_len, use_context),
        MBEDTLS_ERR_SSL_BAD_INPUT_DATA);
}
#endif /* MBEDTLS_SSL_KEYING_MATERIAL_EXPORT */

void mbedtls_ssl_session_init(mbedtls_ssl_session* session)
{
    WOLFSSL_ENTER("mbedtls_ssl_session_init");

    if (session != NULL) {
        XMEMSET(session, 0, sizeof(*session));
    }
}

void mbedtls_ssl_session_free(mbedtls_ssl_session* session)
{
    WOLFSSL_ENTER("mbedtls_ssl_session_free");

    if (session != NULL) {
        wolfSSL_SESSION_free(session->session);
        /* The ticket state contains the session's secrets */
        if (session->ticket_state != NULL) {
            ForceZero(session->ticket_state, (word32)session->ticket_state_len);
            XFREE(session->ticket_state, NULL, DYNAMIC_TYPE_SESSION_TICK);
        }
        XMEMSET(session, 0, sizeof(*session));
    }
}

#ifndef NO_SESSION_CACHE
/* As in Mbed TLS, get and set copy the session: wolfSSL shares it with the
 * connection, which changes it */
int mbedtls_ssl_get_session(const mbedtls_ssl_context* ssl,
    mbedtls_ssl_session* session)
{
    WOLFSSL_SESSION* live;

    WOLFSSL_ENTER("mbedtls_ssl_get_session");

    if (ssl == NULL || ssl->ssl == NULL || session == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    mbedtls_ssl_session_free(session);
    live = wolfSSL_get1_session(ssl->ssl);
    if (live == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    session->session = wolfSSL_SESSION_dup(live);
    wolfSSL_SESSION_free(live);
    session->verify_result = mbedtls_ssl_get_verify_result(ssl);
    return (session->session != NULL) ? 0 : MBEDTLS_ERR_SSL_ALLOC_FAILED;
}

int mbedtls_ssl_set_session(mbedtls_ssl_context* ssl,
    const mbedtls_ssl_session* session)
{
    WOLFSSL_SESSION* copy;
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_set_session");

    if (ssl == NULL || ssl->ssl == NULL || session == NULL ||
            session->session == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    copy = wolfSSL_SESSION_dup(session->session);
    if (copy == NULL) {
        return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    }
    ret = MbedRet(wolfSSL_set_session(ssl->ssl, copy),
        MBEDTLS_ERR_SSL_BAD_INPUT_DATA);
    wolfSSL_SESSION_free(copy);
    if (ret == 0) {
        ssl->session_set = 1;
        ssl->session_verify = session->verify_result;
    }
    return ret;
}
#else
/* wolfSSL gets and sets sessions only with its session cache */
int mbedtls_ssl_get_session(const mbedtls_ssl_context* ssl,
    mbedtls_ssl_session* session)
{
    WOLFSSL_ENTER("mbedtls_ssl_get_session");

    (void)ssl;
    (void)session;
    return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
}

int mbedtls_ssl_set_session(mbedtls_ssl_context* ssl,
    const mbedtls_ssl_session* session)
{
    WOLFSSL_ENTER("mbedtls_ssl_set_session");

    (void)ssl;
    (void)session;
    return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
}
#endif /* !NO_SESSION_CACHE */

#if defined(HAVE_EXT_CACHE) && !defined(NO_SESSION_CACHE)
/* Saved session: 8-byte header, verify result, wolfSSL_i2d_SSL_SESSION().
 * A server's for a ticket has, after the verify result, the creation time,
 * the size of wolfSSL's InternalTicket, then the length and bytes of one. */
#define MBED_SESSION_HDR_SZ   8
#define MBED_SESSION_DATA_IDX (MBED_SESSION_HDR_SZ + OPAQUE32_LEN)
#define MBED_TICKET_SIZE_IDX  (MBED_SESSION_DATA_IDX + 2 * OPAQUE32_LEN)
#define MBED_TICKET_LEN_IDX   (MBED_TICKET_SIZE_IDX + OPAQUE16_LEN)
#define MBED_TICKET_STATE_IDX (MBED_TICKET_LEN_IDX + OPAQUE16_LEN)
/* Version of the layout around wolfSSL's data, by kind of session */
#define MBED_SESSION_FORMAT        1
#define MBED_SESSION_FORMAT_TICKET 2

/* The layout's version, wolfSSL's version, the wolfSSL options that change
 * the data's format, and the sizes of its hash fields */
static void MbedSessionHeader(byte* hdr, byte format)
{
    word16 opts = 0;

#ifdef SESSION_CERTS
    opts |= 0x0001;
#endif /* SESSION_CERTS */
#ifdef NO_RESUME_SUITE_CHECK
    opts |= 0x0002;
#endif /* NO_RESUME_SUITE_CHECK */
#ifdef NO_CLIENT_CACHE
    opts |= 0x0004;
#endif /* NO_CLIENT_CACHE */
#ifdef WOLFSSL_SESSION_ID_CTX
    opts |= 0x0008;
#endif /* WOLFSSL_SESSION_ID_CTX */
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
    opts |= 0x0010;
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */
#ifdef WOLFSSL_TLS13
    opts |= 0x0020;
#endif /* WOLFSSL_TLS13 */
#ifdef NO_PSK
    opts |= 0x0040;
#endif /* NO_PSK */
#ifdef WOLFSSL_32BIT_MILLI_TIME
    opts |= 0x0080;
#endif /* WOLFSSL_32BIT_MILLI_TIME */
#ifdef WOLFSSL_EARLY_DATA
    opts |= 0x0100;
#endif /* WOLFSSL_EARLY_DATA */
#ifdef HAVE_SESSION_TICKET
    opts |= 0x0200;
#endif /* HAVE_SESSION_TICKET */
#ifdef HAVE_ALPN
    opts |= 0x0400;
#endif /* HAVE_ALPN */
#ifdef NO_WOLFSSL_SERVER
    opts |= 0x0800;
#endif /* NO_WOLFSSL_SERVER */
#ifdef HAVE_SECURE_RENEGOTIATION
    opts |= 0x1000;
#endif /* HAVE_SECURE_RENEGOTIATION */
    /* Only in wolfSSL's ticket state */
    if (format == MBED_SESSION_FORMAT_TICKET) {
    #ifdef WOLFSSL_TICKET_HAVE_ID
        opts |= 0x2000;
    #endif /* WOLFSSL_TICKET_HAVE_ID */
    #ifdef OPENSSL_EXTRA
        opts |= 0x4000;
    #endif /* OPENSSL_EXTRA */
    #if defined(OPENSSL_ALL) && defined(KEEP_PEER_CERT) && \
        !defined(NO_CERT_IN_TICKET)
        opts |= 0x8000;
    #endif /* OPENSSL_ALL && KEEP_PEER_CERT && !NO_CERT_IN_TICKET */
    }

    hdr[0] = format;
    hdr[1] = (byte)(LIBWOLFSSL_VERSION_HEX >> 24);
    hdr[2] = (byte)(LIBWOLFSSL_VERSION_HEX >> 12);
    hdr[3] = (byte)LIBWOLFSSL_VERSION_HEX;
    c16toa(opts, hdr + 4);
    hdr[6] = (byte)KEYID_SIZE;
    hdr[7] = (byte)TICKET_BINDING_HASH_SZ;
}

#ifdef MBEDTLS_SSL_TICKET_C
static int MbedTicketStateSave(const mbedtls_ssl_session* session,
    unsigned char* buf, size_t buf_len, size_t* olen)
{
    const uint64_t created = (uint64_t)session->ticket_creation_time;

    *olen = MBED_TICKET_STATE_IDX + session->ticket_state_len;
    if (buf == NULL || buf_len < *olen) {
        return MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
    }
    MbedSessionHeader(buf, MBED_SESSION_FORMAT_TICKET);
    c32toa(session->verify_result, buf + MBED_SESSION_HDR_SZ);
    c32toa((word32)(created >> 32), buf + MBED_SESSION_DATA_IDX);
    c32toa((word32)created, buf + MBED_SESSION_DATA_IDX + OPAQUE32_LEN);
    c16toa((word16)sizeof(InternalTicket), buf + MBED_TICKET_SIZE_IDX);
    c16toa((word16)session->ticket_state_len, buf + MBED_TICKET_LEN_IDX);
    XMEMCPY(buf + MBED_TICKET_STATE_IDX, session->ticket_state,
        session->ticket_state_len);
    return 0;
}

/* The rest after the header and verify result */
static int MbedTicketStateLoad(mbedtls_ssl_session* session,
    const unsigned char* buf, size_t len)
{
    word32 hi;
    word32 lo;
    word16 size;
    word16 stateLen;

    if (len < MBED_TICKET_STATE_IDX) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    ato16(buf + MBED_TICKET_SIZE_IDX, &size);
    if (size != sizeof(InternalTicket)) {
        return MBEDTLS_ERR_SSL_VERSION_MISMATCH;
    }
    ato16(buf + MBED_TICKET_LEN_IDX, &stateLen);
    if (stateLen < WOLFSSL_INTERNAL_TICKET_LEN ||
            len != MBED_TICKET_STATE_IDX + (size_t)stateLen) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    session->ticket_state = (unsigned char*)XMALLOC(stateLen, NULL,
        DYNAMIC_TYPE_SESSION_TICK);
    if (session->ticket_state == NULL) {
        return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    }
    XMEMCPY(session->ticket_state, buf + MBED_TICKET_STATE_IDX, stateLen);
    session->ticket_state_len = stateLen;
    ato32(buf + MBED_SESSION_DATA_IDX, &hi);
    ato32(buf + MBED_SESSION_DATA_IDX + OPAQUE32_LEN, &lo);
    session->ticket_creation_time = (int64_t)(((uint64_t)hi << 32) | lo);
    return 0;
}
#endif /* MBEDTLS_SSL_TICKET_C */

static int MbedSessionSave(const mbedtls_ssl_session* session,
    unsigned char* buf, size_t buf_len, size_t* olen)
{
    unsigned char* p;
    int sz;

#ifdef MBEDTLS_SSL_TICKET_C
    if (session->ticket_state != NULL) {
        return MbedTicketStateSave(session, buf, buf_len, olen);
    }
#endif /* MBEDTLS_SSL_TICKET_C */
    /* Set up by a TLS 1.2 handshake or a TLS 1.3 ticket */
    if (!wolfSSL_SessionIsSetup(session->session)) {
        return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    }
    sz = wolfSSL_i2d_SSL_SESSION(session->session, NULL);
    if (sz <= 0) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    *olen = MBED_SESSION_DATA_IDX + (size_t)sz;
    if (buf == NULL || buf_len < *olen) {
        return MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
    }
    MbedSessionHeader(buf, MBED_SESSION_FORMAT);
    c32toa(session->verify_result, buf + MBED_SESSION_HDR_SZ);
    p = buf + MBED_SESSION_DATA_IDX;
    return (wolfSSL_i2d_SSL_SESSION(session->session, &p) == sz) ? 0 :
        MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

static int MbedSessionLoad(mbedtls_ssl_session* session,
    const unsigned char* buf, size_t len)
{
    byte hdr[MBED_SESSION_HDR_SZ];
    byte format = MBED_SESSION_FORMAT;
    const unsigned char* p;
    word32 verify;

#ifdef MBEDTLS_SSL_TICKET_C
    if (len > 0 && buf[0] == MBED_SESSION_FORMAT_TICKET) {
        format = MBED_SESSION_FORMAT_TICKET;
    }
#endif /* MBEDTLS_SSL_TICKET_C */
    MbedSessionHeader(hdr, format);
    if (len < sizeof(hdr)) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    if (XMEMCMP(buf, hdr, sizeof(hdr)) != 0) {
        return MBEDTLS_ERR_SSL_VERSION_MISMATCH;
    }
    if (len < MBED_SESSION_DATA_IDX) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    ato32(buf + MBED_SESSION_HDR_SZ, &verify);
    session->verify_result = verify;
#ifdef MBEDTLS_SSL_TICKET_C
    if (format == MBED_SESSION_FORMAT_TICKET) {
        return MbedTicketStateLoad(session, buf, len);
    }
#endif /* MBEDTLS_SSL_TICKET_C */
    p = buf + MBED_SESSION_DATA_IDX;
    session->session = wolfSSL_d2i_SSL_SESSION(NULL, &p,
        MbedIoLen(len - MBED_SESSION_DATA_IDX, INT_MAX));
    /* As in Mbed TLS, nothing may follow the session */
    return (session->session != NULL && p == buf + len) ? 0 :
        MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
}
#else
/* wolfSSL's save and load need HAVE_EXT_CACHE and its session cache */
static int MbedSessionSave(const mbedtls_ssl_session* session,
    unsigned char* buf, size_t buf_len, size_t* olen)
{
    (void)session;
    (void)buf;
    (void)buf_len;
    *olen = 0;
    return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
}

static int MbedSessionLoad(mbedtls_ssl_session* session,
    const unsigned char* buf, size_t len)
{
    (void)session;
    (void)buf;
    (void)len;
    return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
}
#endif /* HAVE_EXT_CACHE && !NO_SESSION_CACHE */

int mbedtls_ssl_session_save(const mbedtls_ssl_session* session,
    unsigned char* buf, size_t buf_len, size_t* olen)
{
    WOLFSSL_ENTER("mbedtls_ssl_session_save");

    if (session == NULL || olen == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    /* As in Mbed TLS, an empty session has nothing to save */
    if (session->session == NULL && session->ticket_state == NULL) {
        return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    }
    return MbedSessionSave(session, buf, buf_len, olen);
}

/* As in Mbed TLS, a failed load leaves the session empty */
int mbedtls_ssl_session_load(mbedtls_ssl_session* session,
    const unsigned char* buf, size_t len)
{
    int ret;

    WOLFSSL_ENTER("mbedtls_ssl_session_load");

    if (session == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    mbedtls_ssl_session_free(session);
    if (buf == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    if (!wolfPSA_CryptoReady()) {
        return PSA_ERROR_BAD_STATE;
    }
    ret = MbedSessionLoad(session, buf, len);
    if (ret != 0) {
        mbedtls_ssl_session_free(session);
    }
    return ret;
}

#endif /* MBEDTLS_SSL_TLS_C */

#endif /* WOLFSSL_PSA_ENGINE && WOLFPSA_MBEDTLS_COMPAT */
