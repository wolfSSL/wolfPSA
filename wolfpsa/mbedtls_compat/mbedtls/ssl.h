/* ssl.h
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

#ifndef MBEDTLS_SSL_H
#define MBEDTLS_SSL_H

#include "mbedtls/build_info.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/ssl_ciphersuites.h"
#include "mbedtls/x509_crt.h"
/* From wolfPSA, as Mbed TLS takes it from TF-PSA-Crypto */
#include "psa/crypto.h"
/* Mbed TLS includes it through ssl_cache.h, on by default there */
#include "mbedtls/threading.h"
#if defined(MBEDTLS_HAVE_TIME)
    #include "mbedtls/platform_time.h"
#endif /* MBEDTLS_HAVE_TIME */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
    extern "C" {
#endif /* __cplusplus */

#define MBEDTLS_SSL_IS_CLIENT             0
#define MBEDTLS_SSL_IS_SERVER             1
#define MBEDTLS_SSL_TRANSPORT_STREAM      0
#define MBEDTLS_SSL_TRANSPORT_DATAGRAM    1
#define MBEDTLS_SSL_PRESET_DEFAULT        0
#define MBEDTLS_SSL_VERIFY_NONE           0
#define MBEDTLS_SSL_VERIFY_OPTIONAL       1
#define MBEDTLS_SSL_VERIFY_REQUIRED       2
#define MBEDTLS_SSL_MAX_HOST_NAME_LEN     255
#define MBEDTLS_SSL_MAX_ALPN_NAME_LEN     255
#define MBEDTLS_SSL_MAX_ALPN_LIST_LEN     65535
#define MBEDTLS_SSL_MAX_FRAG_LEN_NONE     0
#define MBEDTLS_SSL_MAX_FRAG_LEN_512      1
#define MBEDTLS_SSL_MAX_FRAG_LEN_1024     2
#define MBEDTLS_SSL_MAX_FRAG_LEN_2048     3
#define MBEDTLS_SSL_MAX_FRAG_LEN_4096     4
#define MBEDTLS_SSL_MAX_FRAG_LEN_INVALID  5
#define MBEDTLS_SSL_RENEGOTIATION_DISABLED     0
#define MBEDTLS_SSL_RENEGOTIATION_ENABLED      1
#define MBEDTLS_SSL_RENEGOTIATION_NOT_ENFORCED -1
#define MBEDTLS_SSL_RENEGO_MAX_RECORDS_DEFAULT 16
#define MBEDTLS_SSL_LEGACY_NO_RENEGOTIATION    0
#define MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION 1
#define MBEDTLS_SSL_LEGACY_BREAK_HANDSHAKE     2
#define MBEDTLS_SSL_EARLY_DATA_DISABLED   0
#define MBEDTLS_SSL_EARLY_DATA_ENABLED    1
/* For mbedtls_ssl_conf_session_tickets(), enabled by default */
#define MBEDTLS_SSL_SESSION_TICKETS_DISABLED 0
#define MBEDTLS_SSL_SESSION_TICKETS_ENABLED  1
#ifdef WOLFPSA_MBEDTLS_3
/* Disabled by default, as in Mbed TLS 3.6. Mbed TLS 4.x always signals. */
#define MBEDTLS_SSL_TLS1_3_SIGNAL_NEW_SESSION_TICKETS_DISABLED 0
#define MBEDTLS_SSL_TLS1_3_SIGNAL_NEW_SESSION_TICKETS_ENABLED  1
#endif /* WOLFPSA_MBEDTLS_3 */

/* The most data in a record. The library takes no other value. */
#ifndef MBEDTLS_SSL_IN_CONTENT_LEN
#define MBEDTLS_SSL_IN_CONTENT_LEN        16384
#endif /* !MBEDTLS_SSL_IN_CONTENT_LEN */
#ifndef MBEDTLS_SSL_OUT_CONTENT_LEN
#define MBEDTLS_SSL_OUT_CONTENT_LEN       16384
#endif /* !MBEDTLS_SSL_OUT_CONTENT_LEN */
/* Tickets a TLS 1.3 server sends, as in Mbed TLS */
#ifndef MBEDTLS_SSL_TLS1_3_DEFAULT_NEW_SESSION_TICKETS
#define MBEDTLS_SSL_TLS1_3_DEFAULT_NEW_SESSION_TICKETS 1
#endif /* !MBEDTLS_SSL_TLS1_3_DEFAULT_NEW_SESSION_TICKETS */
#if MBEDTLS_SSL_IN_CONTENT_LEN != 16384 || MBEDTLS_SSL_OUT_CONTENT_LEN != 16384
    #error "wolfPSA: MBEDTLS_SSL_IN/OUT_CONTENT_LEN must be 16384"
#endif /* MBEDTLS_SSL_IN/OUT_CONTENT_LEN != 16384 */

/* The longest PSK, as in Mbed TLS: 48 bytes for TLS 1.3 tickets with
 * TLS1-3-AES-256-GCM-SHA384 */
#ifndef MBEDTLS_PSK_MAX_LEN
#if defined(MBEDTLS_SSL_PROTO_TLS1_3) && \
        defined(MBEDTLS_SSL_SESSION_TICKETS) && \
        defined(PSA_WANT_KEY_TYPE_AES) && defined(PSA_WANT_ALG_GCM) && \
        defined(PSA_WANT_ALG_SHA_384)
#define MBEDTLS_PSK_MAX_LEN               48
#else
#define MBEDTLS_PSK_MAX_LEN               32
#endif /* TLS 1.3 tickets and TLS1-3-AES-256-GCM-SHA384 */
#endif /* !MBEDTLS_PSK_MAX_LEN */

#define MBEDTLS_SSL_TLS1_2_MASTER_SECRET_LEN 48
#define MBEDTLS_SSL_SESSION_SECRET_LEN MBEDTLS_SSL_TLS1_2_MASTER_SECRET_LEN

#define MBEDTLS_SSL_MSG_CHANGE_CIPHER_SPEC  20
#define MBEDTLS_SSL_MSG_ALERT               21
#define MBEDTLS_SSL_MSG_HANDSHAKE           22
#define MBEDTLS_SSL_MSG_APPLICATION_DATA    23
#define MBEDTLS_SSL_MSG_CID                 25
#define MBEDTLS_SSL_ALERT_LEVEL_WARNING     1
#define MBEDTLS_SSL_ALERT_LEVEL_FATAL       2

#define MBEDTLS_SSL_ALERT_MSG_CLOSE_NOTIFY             0
#define MBEDTLS_SSL_ALERT_MSG_UNEXPECTED_MESSAGE      10
#define MBEDTLS_SSL_ALERT_MSG_BAD_RECORD_MAC          20
#define MBEDTLS_SSL_ALERT_MSG_DECRYPTION_FAILED       21
#define MBEDTLS_SSL_ALERT_MSG_RECORD_OVERFLOW         22
#define MBEDTLS_SSL_ALERT_MSG_DECOMPRESSION_FAILURE   30
#define MBEDTLS_SSL_ALERT_MSG_HANDSHAKE_FAILURE       40
#define MBEDTLS_SSL_ALERT_MSG_NO_CERT                 41
#define MBEDTLS_SSL_ALERT_MSG_BAD_CERT                42
#define MBEDTLS_SSL_ALERT_MSG_UNSUPPORTED_CERT        43
#define MBEDTLS_SSL_ALERT_MSG_CERT_REVOKED            44
#define MBEDTLS_SSL_ALERT_MSG_CERT_EXPIRED            45
#define MBEDTLS_SSL_ALERT_MSG_CERT_UNKNOWN            46
#define MBEDTLS_SSL_ALERT_MSG_ILLEGAL_PARAMETER       47
#define MBEDTLS_SSL_ALERT_MSG_UNKNOWN_CA              48
#define MBEDTLS_SSL_ALERT_MSG_ACCESS_DENIED           49
#define MBEDTLS_SSL_ALERT_MSG_DECODE_ERROR            50
#define MBEDTLS_SSL_ALERT_MSG_DECRYPT_ERROR           51
#define MBEDTLS_SSL_ALERT_MSG_EXPORT_RESTRICTION      60
#define MBEDTLS_SSL_ALERT_MSG_PROTOCOL_VERSION        70
#define MBEDTLS_SSL_ALERT_MSG_INSUFFICIENT_SECURITY   71
#define MBEDTLS_SSL_ALERT_MSG_INTERNAL_ERROR          80
/* Spelled as in Mbed TLS */
#define MBEDTLS_SSL_ALERT_MSG_INAPROPRIATE_FALLBACK   86
#define MBEDTLS_SSL_ALERT_MSG_USER_CANCELED           90
#define MBEDTLS_SSL_ALERT_MSG_NO_RENEGOTIATION       100
#define MBEDTLS_SSL_ALERT_MSG_MISSING_EXTENSION      109
#define MBEDTLS_SSL_ALERT_MSG_UNSUPPORTED_EXT        110
#define MBEDTLS_SSL_ALERT_MSG_UNRECOGNIZED_NAME      112
#define MBEDTLS_SSL_ALERT_MSG_UNKNOWN_PSK_IDENTITY   115
#define MBEDTLS_SSL_ALERT_MSG_CERT_REQUIRED          116
#define MBEDTLS_SSL_ALERT_MSG_NO_APPLICATION_PROTOCOL 120

#define MBEDTLS_SSL_HS_HELLO_REQUEST          0
#define MBEDTLS_SSL_HS_CLIENT_HELLO           1
#define MBEDTLS_SSL_HS_SERVER_HELLO           2
#define MBEDTLS_SSL_HS_HELLO_VERIFY_REQUEST   3
#define MBEDTLS_SSL_HS_NEW_SESSION_TICKET     4
#define MBEDTLS_SSL_HS_END_OF_EARLY_DATA      5
#define MBEDTLS_SSL_HS_ENCRYPTED_EXTENSIONS   8
#define MBEDTLS_SSL_HS_CERTIFICATE           11
#define MBEDTLS_SSL_HS_SERVER_KEY_EXCHANGE   12
#define MBEDTLS_SSL_HS_CERTIFICATE_REQUEST   13
#define MBEDTLS_SSL_HS_SERVER_HELLO_DONE     14
#define MBEDTLS_SSL_HS_CERTIFICATE_VERIFY    15
#define MBEDTLS_SSL_HS_CLIENT_KEY_EXCHANGE   16
#define MBEDTLS_SSL_HS_FINISHED              20
#define MBEDTLS_SSL_HS_MESSAGE_HASH         254

/* IANA TLS NamedGroup values */
#define MBEDTLS_SSL_IANA_TLS_GROUP_NONE       0
#define MBEDTLS_SSL_IANA_TLS_GROUP_SECP256K1  0x0016
#define MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1  0x0017
#define MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1  0x0018
#define MBEDTLS_SSL_IANA_TLS_GROUP_SECP521R1  0x0019
#define MBEDTLS_SSL_IANA_TLS_GROUP_BP256R1    0x001A
#define MBEDTLS_SSL_IANA_TLS_GROUP_BP384R1    0x001B
#define MBEDTLS_SSL_IANA_TLS_GROUP_BP512R1    0x001C
#define MBEDTLS_SSL_IANA_TLS_GROUP_X25519     0x001D
#define MBEDTLS_SSL_IANA_TLS_GROUP_X448       0x001E
#define MBEDTLS_SSL_IANA_TLS_GROUP_FFDHE2048  0x0100
#define MBEDTLS_SSL_IANA_TLS_GROUP_FFDHE3072  0x0101
#define MBEDTLS_SSL_IANA_TLS_GROUP_FFDHE4096  0x0102
#define MBEDTLS_SSL_IANA_TLS_GROUP_FFDHE6144  0x0103
#define MBEDTLS_SSL_IANA_TLS_GROUP_FFDHE8192  0x0104

#define MBEDTLS_ERR_SSL_CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME -0x5D80
#define MBEDTLS_ERR_SSL_BAD_CONFIG           -0x5E80
#define MBEDTLS_ERR_SSL_VERSION_MISMATCH     -0x5F00
#define MBEDTLS_ERR_SSL_UNEXPECTED_CID       -0x6000
#define MBEDTLS_ERR_SSL_EARLY_MESSAGE        -0x6480
#define MBEDTLS_ERR_SSL_ASYNC_IN_PROGRESS    -0x6500
#define MBEDTLS_ERR_SSL_CONTINUE_PROCESSING  -0x6580
#define MBEDTLS_ERR_SSL_ILLEGAL_PARAMETER    -0x6600
#define MBEDTLS_ERR_SSL_NON_FATAL            -0x6680
#define MBEDTLS_ERR_SSL_UNEXPECTED_RECORD    -0x6700
#define MBEDTLS_ERR_SSL_CLIENT_RECONNECT     -0x6780
#define MBEDTLS_ERR_SSL_TIMEOUT              -0x6800
#define MBEDTLS_ERR_SSL_WANT_WRITE           -0x6880
#define MBEDTLS_ERR_SSL_WANT_READ            -0x6900
#define MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED -0x6A80
#define MBEDTLS_ERR_SSL_WAITING_SERVER_HELLO_RENEGO -0x6B00
#define MBEDTLS_ERR_SSL_COUNTER_WRAPPING     -0x6B80
#define MBEDTLS_ERR_SSL_INTERNAL_ERROR       -0x6C00
#define MBEDTLS_ERR_SSL_UNKNOWN_IDENTITY     -0x6C80
#define MBEDTLS_ERR_SSL_PK_TYPE_MISMATCH     -0x6D00
#define MBEDTLS_ERR_SSL_SESSION_TICKET_EXPIRED -0x6D80
#define MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE    -0x6E00
#define MBEDTLS_ERR_SSL_BAD_PROTOCOL_VERSION -0x6E80
#define MBEDTLS_ERR_SSL_HW_ACCEL_FALLTHROUGH -0x6F80
#define MBEDTLS_ERR_SSL_CRYPTO_IN_PROGRESS   -0x7000
#define MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE  -0x7080
#define MBEDTLS_ERR_SSL_INVALID_MAC          -0x7180
#define MBEDTLS_ERR_SSL_INVALID_RECORD       -0x7200
#define MBEDTLS_ERR_SSL_CONN_EOF             -0x7280
#define MBEDTLS_ERR_SSL_DECODE_ERROR         -0x7300
#define MBEDTLS_ERR_SSL_NO_RNG               -0x7400
#define MBEDTLS_ERR_SSL_NO_CLIENT_CERTIFICATE -0x7480
#define MBEDTLS_ERR_SSL_UNSUPPORTED_EXTENSION -0x7500
#define MBEDTLS_ERR_SSL_NO_APPLICATION_PROTOCOL -0x7580
#define MBEDTLS_ERR_SSL_PRIVATE_KEY_REQUIRED -0x7600
#define MBEDTLS_ERR_SSL_CA_CHAIN_REQUIRED    -0x7680
#define MBEDTLS_ERR_SSL_UNEXPECTED_MESSAGE   -0x7700
#define MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE  -0x7780
#define MBEDTLS_ERR_SSL_UNRECOGNIZED_NAME    -0x7800
#define MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY    -0x7880
#define MBEDTLS_ERR_SSL_BAD_CERTIFICATE      -0x7A00
#define MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET -0x7B00
#define MBEDTLS_ERR_SSL_CANNOT_READ_EARLY_DATA -0x7B80
#define MBEDTLS_ERR_SSL_RECEIVED_EARLY_DATA  -0x7C00
#define MBEDTLS_ERR_SSL_CANNOT_WRITE_EARLY_DATA -0x7C80
#define MBEDTLS_ERR_SSL_CACHE_ENTRY_NOT_FOUND -0x7E80
#define MBEDTLS_ERR_SSL_HW_ACCEL_FAILED      -0x7F80
#define MBEDTLS_ERR_SSL_BAD_INPUT_DATA       PSA_ERROR_INVALID_ARGUMENT
#define MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL     PSA_ERROR_BUFFER_TOO_SMALL
#define MBEDTLS_ERR_SSL_ALLOC_FAILED         PSA_ERROR_INSUFFICIENT_MEMORY

typedef enum {
    MBEDTLS_SSL_VERSION_UNKNOWN,
    MBEDTLS_SSL_VERSION_TLS1_2 = 0x0303,
    MBEDTLS_SSL_VERSION_TLS1_3 = 0x0304
} mbedtls_ssl_protocol_version;

/* Handshake states, in Mbed TLS's order */
typedef enum {
    MBEDTLS_SSL_HELLO_REQUEST,
    MBEDTLS_SSL_CLIENT_HELLO,
    MBEDTLS_SSL_SERVER_HELLO,
    MBEDTLS_SSL_SERVER_CERTIFICATE,
    MBEDTLS_SSL_SERVER_KEY_EXCHANGE,
    MBEDTLS_SSL_CERTIFICATE_REQUEST,
    MBEDTLS_SSL_SERVER_HELLO_DONE,
    MBEDTLS_SSL_CLIENT_CERTIFICATE,
    MBEDTLS_SSL_CLIENT_KEY_EXCHANGE,
    MBEDTLS_SSL_CERTIFICATE_VERIFY,
    MBEDTLS_SSL_CLIENT_CHANGE_CIPHER_SPEC,
    MBEDTLS_SSL_CLIENT_FINISHED,
    MBEDTLS_SSL_SERVER_CHANGE_CIPHER_SPEC,
    MBEDTLS_SSL_SERVER_FINISHED,
    MBEDTLS_SSL_FLUSH_BUFFERS,
    MBEDTLS_SSL_HANDSHAKE_WRAPUP,
    MBEDTLS_SSL_NEW_SESSION_TICKET,
    MBEDTLS_SSL_SERVER_HELLO_VERIFY_REQUEST_SENT,
    MBEDTLS_SSL_HELLO_RETRY_REQUEST,
    MBEDTLS_SSL_ENCRYPTED_EXTENSIONS,
    MBEDTLS_SSL_END_OF_EARLY_DATA,
    MBEDTLS_SSL_CLIENT_CERTIFICATE_VERIFY,
    MBEDTLS_SSL_CLIENT_CCS_AFTER_SERVER_FINISHED,
    MBEDTLS_SSL_CLIENT_CCS_BEFORE_2ND_CLIENT_HELLO,
    MBEDTLS_SSL_SERVER_CCS_AFTER_SERVER_HELLO,
    MBEDTLS_SSL_CLIENT_CCS_AFTER_CLIENT_HELLO,
    MBEDTLS_SSL_SERVER_CCS_AFTER_HELLO_RETRY_REQUEST,
    MBEDTLS_SSL_HANDSHAKE_OVER,
    MBEDTLS_SSL_TLS1_3_NEW_SESSION_TICKET,
    MBEDTLS_SSL_TLS1_3_NEW_SESSION_TICKET_FLUSH
} mbedtls_ssl_states;

/* wolfSSL objects, opaque to the application */
struct WOLFSSL_CTX;
struct WOLFSSL;
struct WOLFSSL_SESSION;
struct mbedtls_ssl_context;

typedef int mbedtls_ssl_send_t(void* ctx, const unsigned char* buf,
    size_t len);
typedef int mbedtls_ssl_recv_t(void* ctx, unsigned char* buf, size_t len);
typedef int mbedtls_ssl_recv_timeout_t(void* ctx, unsigned char* buf,
    size_t len, uint32_t timeout);
typedef void mbedtls_ssl_set_timer_t(void* ctx, uint32_t int_ms,
    uint32_t fin_ms);
typedef int mbedtls_ssl_get_timer_t(void* ctx);

typedef union {
    uintptr_t n;
    void* p;
} mbedtls_ssl_user_data_t;

struct mbedtls_ssl_session;

/* A server's session cache, by session ID */
typedef int mbedtls_ssl_cache_get_t(void* data,
    unsigned char const* session_id, size_t session_id_len,
    struct mbedtls_ssl_session* session);
typedef int mbedtls_ssl_cache_set_t(void* data,
    unsigned char const* session_id, size_t session_id_len,
    const struct mbedtls_ssl_session* session);

/* A server's session tickets */
typedef int mbedtls_ssl_ticket_write_t(void* p_ticket,
    const struct mbedtls_ssl_session* session, unsigned char* start,
    const unsigned char* end, size_t* tlen, uint32_t* lifetime);
typedef int mbedtls_ssl_ticket_parse_t(void* p_ticket,
    struct mbedtls_ssl_session* session, unsigned char* buf, size_t len);

typedef struct mbedtls_ssl_config {
    struct WOLFSSL_CTX* ctx;
    int err[3]; /* by kind of conf call, returned at setup and reset */
    unsigned int changes; /* counts conf calls, see MbedSslStart() */
    int authmode;
    int endpoint;
    int transport;
    mbedtls_ssl_protocol_version min_tls_version;
    mbedtls_ssl_protocol_version max_tls_version;
    unsigned char mfl_code; /* MBEDTLS_SSL_MAX_FRAG_LEN_* */
    const int* ciphersuites; /* the application's, NULL for the default */
    const uint16_t* group_list; /* the application's, NULL for the default */
    const char* const* alpn_list; /* the application's, NULL for none */
    mbedtls_x509_crt* ca_chain; /* the application's */
    unsigned char* ca_loaded; /* per CA of ca_chain, whether wolfSSL has it */
    int ca_count; /* of ca_loaded */
    mbedtls_x509_crl* ca_crl; /* the application's, read at each handshake */
    mbedtls_x509_crt* own_cert; /* the application's, loaded per connection */
    mbedtls_pk_context* own_key;
    const mbedtls_x509_crt_profile* cert_profile; /* NULL for the default */
    int (*f_vrfy)(void*, mbedtls_x509_crt*, int, uint32_t*);
    void* p_vrfy;
    mbedtls_ssl_cache_get_t* f_get_cache; /* server's, NULL for none */
    mbedtls_ssl_cache_set_t* f_set_cache;
    void* p_cache;
    mbedtls_ssl_ticket_write_t* f_ticket_write; /* server's, NULL for none */
    mbedtls_ssl_ticket_parse_t* f_ticket_parse;
    void* p_ticket;
    uint16_t new_session_tickets; /* sent after a TLS 1.3 handshake */
    uint32_t read_timeout; /* ms, passed to f_recv_timeout */
    int session_tickets; /* MBEDTLS_SSL_SESSION_TICKETS_*, TLS 1.2 client */
    int signal_tickets; /* mbedtls_ssl_read() reports new TLS 1.3 tickets */
    unsigned char* psk; /* copied by mbedtls_ssl_conf_psk() */
    size_t psk_len;
    unsigned char* psk_identity; /* after the PSK, in its allocation */
    size_t psk_identity_len;
    /* A server's PSK lookup, which may call mbedtls_ssl_set_hs_psk() */
    int (*f_psk)(void*, struct mbedtls_ssl_context*, const unsigned char*,
        size_t);
    void* p_psk;
    int renegotiation; /* enable flag, MBEDTLS_SSL_RENEGOTIATION_* */
    int allow_legacy; /* MBEDTLS_SSL_LEGACY_*, for peers without RFC 5746 */
    mbedtls_ssl_user_data_t user_data;
} mbedtls_ssl_config;

typedef struct mbedtls_ssl_session {
    struct WOLFSSL_SESSION* session;
    uint32_t verify_result; /* of the handshake the session is from */
    /* A server's, for a ticket: wolfSSL's ticket state, in place of session */
    unsigned char* ticket_state;
    size_t ticket_state_len;
    int64_t ticket_creation_time; /* ms, as mbedtls_ms_time() */
} mbedtls_ssl_session;

typedef struct mbedtls_ssl_context {
    const mbedtls_ssl_config* conf;
    struct WOLFSSL* ssl;
    unsigned int conf_changes; /* conf->changes when ssl was made */
    /* HELLO_REQUEST, CLIENT_HELLO in each handshake, then HANDSHAKE_OVER */
    int MBEDTLS_PRIVATE(state);
    char* hostname; /* applied again by mbedtls_ssl_session_reset() */
    int hostname_set; /* mbedtls_ssl_set_hostname() succeeded */
    int hostname_changed; /* ssl needs a new WOLFSSL for the host name */
    int hostname_at_start; /* hostname_set when the handshake started */
    int session_set; /* mbedtls_ssl_set_session() was called */
    int session_cached; /* a server's session is from the cache or a ticket */
    struct WOLFSSL_SESSION* cache_session; /* to cache once all is sent */
    uint32_t session_verify; /* verify_result of the session set or cached */
    int ticket_ret; /* the server's ticket write error, in TLS 1.3 */
    int tickets_left; /* for a TLS 1.3 server to make */
    int ticket_queued; /* a blocked one, while wolfSSL has output queued */
    int ticket_hint_locked; /* until wolfSSL has read the lifetime hint */
    void* p_bio;
    mbedtls_ssl_send_t* f_send;
    mbedtls_ssl_recv_t* f_recv;
    mbedtls_ssl_recv_timeout_t* f_recv_timeout;
    void* p_timer;
    mbedtls_ssl_set_timer_t* f_set_timer;
    mbedtls_ssl_get_timer_t* f_get_timer;
    int io_err; /* the last BIO call's error, 0 after data */
    int authmode;
    uint32_t verify_flags; /* MBEDTLS_X509_BADCERT_* from the handshake */
    /* Used in place of the config's when set */
    int (*f_vrfy)(void*, mbedtls_x509_crt*, int, uint32_t*);
    void* p_vrfy;
    int verify_ret; /* the verify callback's error */
    int verify_late; /* only the checks after the chain's failed */
    mbedtls_x509_crt peer_cert; /* the peer's chain, empty without one */
    uint32_t* chain_flags; /* of each certificate, while the chain is checked */
    int chain_len;
    int new_ticket; /* a TLS 1.3 ticket arrived, not yet returned from read */
    int reading; /* in mbedtls_ssl_read(), which a new ticket ends */
    int flushing; /* in mbedtls_ssl_flush_output(), which receives nothing */
    /* A server's PSK lookup, kept for the handshake: the PSK, then the
     * identity. wolfSSL asks again for each TLS 1.3 cipher suite. */
    unsigned char* psk_lookup;
    size_t psk_lookup_len; /* of the identity */
    size_t hs_psk_len; /* set by mbedtls_ssl_set_hs_psk(), 0 for none */
    int psk_rejected; /* the lookup rejected the identity */
    int in_psk_cb; /* in f_psk, where mbedtls_ssl_set_hs_psk() applies */
    mbedtls_ssl_user_data_t user_data;
} mbedtls_ssl_context;

void mbedtls_ssl_config_init(mbedtls_ssl_config* conf);
void mbedtls_ssl_config_free(mbedtls_ssl_config* conf);
int mbedtls_ssl_config_defaults(mbedtls_ssl_config* conf,
    int endpoint, int transport, int preset);
void mbedtls_ssl_conf_endpoint(mbedtls_ssl_config* conf, int endpoint);
void mbedtls_ssl_conf_transport(mbedtls_ssl_config* conf, int transport);
int mbedtls_ssl_conf_get_endpoint(const mbedtls_ssl_config* conf);
void mbedtls_ssl_conf_authmode(mbedtls_ssl_config* conf, int authmode);
void mbedtls_ssl_conf_ca_chain(mbedtls_ssl_config* conf,
    mbedtls_x509_crt* ca_chain, mbedtls_x509_crl* ca_crl);
int mbedtls_ssl_conf_own_cert(mbedtls_ssl_config* conf,
    mbedtls_x509_crt* own_cert, mbedtls_pk_context* pk_key);
void mbedtls_ssl_conf_dbg(mbedtls_ssl_config* conf,
    void (*f_dbg)(void*, int, const char*, int, const char*), void* p_dbg);
void mbedtls_ssl_conf_min_tls_version(mbedtls_ssl_config* conf,
    mbedtls_ssl_protocol_version tls_version);
void mbedtls_ssl_conf_max_tls_version(mbedtls_ssl_config* conf,
    mbedtls_ssl_protocol_version tls_version);
#if defined(WOLFPSA_MBEDTLS_3) && !defined(MBEDTLS_DEPRECATED_REMOVED)
#define MBEDTLS_SSL_MAJOR_VERSION_3  3
#define MBEDTLS_SSL_MINOR_VERSION_3  3 /* TLS 1.2 */
#define MBEDTLS_SSL_MINOR_VERSION_4  4 /* TLS 1.3 */

void MBEDTLS_DEPRECATED mbedtls_ssl_conf_min_version(mbedtls_ssl_config* conf,
    int major, int minor);
void MBEDTLS_DEPRECATED mbedtls_ssl_conf_max_version(mbedtls_ssl_config* conf,
    int major, int minor);
#endif /* WOLFPSA_MBEDTLS_3 && !MBEDTLS_DEPRECATED_REMOVED */
#ifdef WOLFPSA_MBEDTLS_3
void mbedtls_ssl_conf_rng(mbedtls_ssl_config* conf, mbedtls_f_rng_t* f_rng,
    void* p_rng);
#endif /* WOLFPSA_MBEDTLS_3 */
#ifdef MBEDTLS_SSL_MAX_FRAGMENT_LENGTH
int mbedtls_ssl_conf_max_frag_len(mbedtls_ssl_config* conf,
    unsigned char mfl_code);
#endif /* MBEDTLS_SSL_MAX_FRAGMENT_LENGTH */
#ifdef MBEDTLS_SSL_ALPN
int mbedtls_ssl_conf_alpn_protocols(mbedtls_ssl_config* conf,
    const char* const* protos);
const char* mbedtls_ssl_get_alpn_protocol(const mbedtls_ssl_context* ssl);
#ifdef WOLFPSA_MBEDTLS_3
/* 3.6's list has no const on its pointers */
static inline int wolfPSA_MbedConfAlpn(mbedtls_ssl_config* conf,
    const char** protos)
{
    return mbedtls_ssl_conf_alpn_protocols(conf, protos);
}
#define mbedtls_ssl_conf_alpn_protocols wolfPSA_MbedConfAlpn
#endif /* WOLFPSA_MBEDTLS_3 */
#endif /* MBEDTLS_SSL_ALPN */
void mbedtls_ssl_conf_ciphersuites(mbedtls_ssl_config* conf,
    const int* ciphersuites);
/* IANA group IDs or wolfSSL's ML-KEM groups, ended by _NONE. Not copied. */
void mbedtls_ssl_conf_groups(mbedtls_ssl_config* conf,
    const uint16_t* groups);
void mbedtls_ssl_conf_cert_profile(mbedtls_ssl_config* conf,
    const mbedtls_x509_crt_profile* profile);
void mbedtls_ssl_conf_verify(mbedtls_ssl_config* conf,
    int (*f_vrfy)(void*, mbedtls_x509_crt*, int, uint32_t*), void* p_vrfy);
void mbedtls_ssl_conf_read_timeout(mbedtls_ssl_config* conf, uint32_t timeout);
#ifdef MBEDTLS_SSL_RENEGOTIATION
void mbedtls_ssl_conf_renegotiation(mbedtls_ssl_config* conf,
    int renegotiation);
/* Placeholders to allow compilation. They do nothing. */
void mbedtls_ssl_conf_renegotiation_enforced(mbedtls_ssl_config* conf,
    int max_records);
void mbedtls_ssl_conf_renegotiation_period(mbedtls_ssl_config* conf,
    const unsigned char period[8]);
#endif /* MBEDTLS_SSL_RENEGOTIATION */
void mbedtls_ssl_conf_legacy_renegotiation(mbedtls_ssl_config* conf,
    int allow_legacy);
#ifdef MBEDTLS_SSL_SRV_C
void mbedtls_ssl_conf_session_cache(mbedtls_ssl_config* conf, void* p_cache,
    mbedtls_ssl_cache_get_t* f_get_cache, mbedtls_ssl_cache_set_t* f_set_cache);
#endif /* MBEDTLS_SSL_SRV_C */
#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_CLI_C)
void mbedtls_ssl_conf_session_tickets(mbedtls_ssl_config* conf,
    int use_tickets);
#if defined(WOLFPSA_MBEDTLS_3) && defined(MBEDTLS_SSL_PROTO_TLS1_3)
void mbedtls_ssl_conf_tls13_enable_signal_new_session_tickets(
    mbedtls_ssl_config* conf, int signal_new_session_tickets);

/* As in Mbed TLS 3.6, TLS 1.3 tickets are not signaled by default */
static inline int wolfPSA_MbedSslConfigDefaults3(mbedtls_ssl_config* conf,
    int endpoint, int transport, int preset)
{
    int ret = mbedtls_ssl_config_defaults(conf, endpoint, transport, preset);

    if (ret == 0) {
        mbedtls_ssl_conf_tls13_enable_signal_new_session_tickets(conf,
            MBEDTLS_SSL_TLS1_3_SIGNAL_NEW_SESSION_TICKETS_DISABLED);
    }
    return ret;
}
#define mbedtls_ssl_config_defaults wolfPSA_MbedSslConfigDefaults3
#endif /* WOLFPSA_MBEDTLS_3 && MBEDTLS_SSL_PROTO_TLS1_3 */
#endif /* MBEDTLS_SSL_SESSION_TICKETS && MBEDTLS_SSL_CLI_C */

#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_SRV_C)
void mbedtls_ssl_conf_session_tickets_cb(mbedtls_ssl_config* conf,
    mbedtls_ssl_ticket_write_t* f_ticket_write,
    mbedtls_ssl_ticket_parse_t* f_ticket_parse, void* p_ticket);
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
void mbedtls_ssl_conf_new_session_tickets(mbedtls_ssl_config* conf,
    uint16_t num_tickets);
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
#ifdef MBEDTLS_HAVE_TIME
/* Of a server's session, as the ticket callbacks get it */
static inline int mbedtls_ssl_session_get_ticket_creation_time(
    mbedtls_ssl_session* session, mbedtls_ms_time_t* ticket_creation_time)
{
    if (session == NULL || ticket_creation_time == NULL ||
            session->ticket_state == NULL) {
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    *ticket_creation_time = session->ticket_creation_time;
    return 0;
}
#endif /* MBEDTLS_HAVE_TIME */
#endif /* MBEDTLS_SSL_SESSION_TICKETS && MBEDTLS_SSL_SRV_C */

static inline void mbedtls_ssl_conf_set_user_data_p(mbedtls_ssl_config* conf,
    void* p)
{
    conf->user_data.p = p;
}

static inline void mbedtls_ssl_conf_set_user_data_n(mbedtls_ssl_config* conf,
    uintptr_t n)
{
    conf->user_data.n = n;
}

static inline void* mbedtls_ssl_conf_get_user_data_p(mbedtls_ssl_config* conf)
{
    return conf->user_data.p;
}

static inline uintptr_t mbedtls_ssl_conf_get_user_data_n(
    mbedtls_ssl_config* conf)
{
    return conf->user_data.n;
}

const int* mbedtls_ssl_list_ciphersuites(void);
const char* mbedtls_ssl_get_ciphersuite_name(const int ciphersuite_id);
int mbedtls_ssl_get_ciphersuite_id(const char* ciphersuite_name);

void mbedtls_ssl_init(mbedtls_ssl_context* ssl);
void mbedtls_ssl_free(mbedtls_ssl_context* ssl);
int mbedtls_ssl_setup(mbedtls_ssl_context* ssl, const mbedtls_ssl_config* conf);
const mbedtls_ssl_config* mbedtls_ssl_context_get_config(
    const mbedtls_ssl_context* ssl);
int mbedtls_ssl_session_reset(mbedtls_ssl_context* ssl);
void mbedtls_ssl_set_bio(mbedtls_ssl_context* ssl, void* p_bio,
    mbedtls_ssl_send_t* f_send, mbedtls_ssl_recv_t* f_recv,
    mbedtls_ssl_recv_timeout_t* f_recv_timeout);
void mbedtls_ssl_set_timer_cb(mbedtls_ssl_context* ssl, void* p_timer,
    mbedtls_ssl_set_timer_t* f_set_timer, mbedtls_ssl_get_timer_t* f_get_timer);
void mbedtls_ssl_set_verify(mbedtls_ssl_context* ssl,
    int (*f_vrfy)(void*, mbedtls_x509_crt*, int, uint32_t*), void* p_vrfy);
int mbedtls_ssl_set_hostname(mbedtls_ssl_context* ssl, const char* hostname);
#ifdef MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED
int mbedtls_ssl_conf_psk(mbedtls_ssl_config* conf,
    const unsigned char* psk, size_t psk_len,
    const unsigned char* psk_identity, size_t psk_identity_len);
int mbedtls_ssl_set_hs_psk(mbedtls_ssl_context* ssl,
    const unsigned char* psk, size_t psk_len);
#ifdef MBEDTLS_SSL_SRV_C
void mbedtls_ssl_conf_psk_cb(mbedtls_ssl_config* conf,
    int (*f_psk)(void*, mbedtls_ssl_context*, const unsigned char*, size_t),
    void* p_psk);
#endif /* MBEDTLS_SSL_SRV_C */
#endif /* MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED */
int mbedtls_ssl_handshake(mbedtls_ssl_context* ssl);
int mbedtls_ssl_is_handshake_over(mbedtls_ssl_context* ssl);
uint32_t mbedtls_ssl_get_verify_result(const mbedtls_ssl_context* ssl);
const mbedtls_x509_crt* mbedtls_ssl_get_peer_cert(
    const mbedtls_ssl_context* ssl);
const char* mbedtls_ssl_get_ciphersuite(const mbedtls_ssl_context* ssl);
int mbedtls_ssl_get_ciphersuite_id_from_ssl(const mbedtls_ssl_context* ssl);
const char* mbedtls_ssl_get_version(const mbedtls_ssl_context* ssl);
mbedtls_ssl_protocol_version mbedtls_ssl_get_version_number(
    const mbedtls_ssl_context* ssl);
size_t mbedtls_ssl_get_bytes_avail(const mbedtls_ssl_context* ssl);
int mbedtls_ssl_check_pending(const mbedtls_ssl_context* ssl);
int mbedtls_ssl_read(mbedtls_ssl_context* ssl, unsigned char* buf, size_t len);
int mbedtls_ssl_write(mbedtls_ssl_context* ssl,
    const unsigned char* buf, size_t len);
int mbedtls_ssl_get_max_out_record_payload(const mbedtls_ssl_context* ssl);
int mbedtls_ssl_get_record_expansion(const mbedtls_ssl_context* ssl);
int mbedtls_ssl_send_alert_message(mbedtls_ssl_context* ssl,
    unsigned char level, unsigned char message);
int mbedtls_ssl_close_notify(mbedtls_ssl_context* ssl);
#ifdef MBEDTLS_SSL_RENEGOTIATION
int mbedtls_ssl_renegotiate(mbedtls_ssl_context* ssl);
#endif /* MBEDTLS_SSL_RENEGOTIATION */

#ifdef MBEDTLS_SSL_KEYING_MATERIAL_EXPORT
#define MBEDTLS_SSL_EXPORT_MAX_KEY_LEN 8160

int mbedtls_ssl_export_keying_material(mbedtls_ssl_context* ssl,
    uint8_t* out, const size_t key_len, const char* label,
    const size_t label_len, const unsigned char* context,
    const size_t context_len, const int use_context);
#endif /* MBEDTLS_SSL_KEYING_MATERIAL_EXPORT */

static inline void mbedtls_ssl_set_user_data_p(mbedtls_ssl_context* ssl,
    void* p)
{
    ssl->user_data.p = p;
}

static inline void mbedtls_ssl_set_user_data_n(mbedtls_ssl_context* ssl,
    uintptr_t n)
{
    ssl->user_data.n = n;
}

static inline void* mbedtls_ssl_get_user_data_p(mbedtls_ssl_context* ssl)
{
    return ssl->user_data.p;
}

static inline uintptr_t mbedtls_ssl_get_user_data_n(mbedtls_ssl_context* ssl)
{
    return ssl->user_data.n;
}

void mbedtls_ssl_session_init(mbedtls_ssl_session* session);
void mbedtls_ssl_session_free(mbedtls_ssl_session* session);
int mbedtls_ssl_get_session(const mbedtls_ssl_context* ssl,
    mbedtls_ssl_session* session);
int mbedtls_ssl_set_session(mbedtls_ssl_context* ssl,
    const mbedtls_ssl_session* session);
int mbedtls_ssl_session_save(const mbedtls_ssl_session* session,
    unsigned char* buf, size_t buf_len, size_t* olen);
int mbedtls_ssl_session_load(mbedtls_ssl_session* session,
    const unsigned char* buf, size_t len);

#ifdef __cplusplus
    } /* extern "C" */
#endif /* __cplusplus */

#endif /* MBEDTLS_SSL_H */
