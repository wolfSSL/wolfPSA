/* ssl_test.c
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

/* Return codes and verify results through the Mbed TLS 4.x API, with a
 * client and a server in one process, connected by memory buffers. Run from
 * framework/data_files in an Mbed TLS checkout. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <stdint.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <poll.h>
#ifdef MBEDTLS_THREADING_C
    #include <pthread.h>
#endif /* MBEDTLS_THREADING_C */

#include <psa/crypto.h>
#include <mbedtls/ssl.h>
#include <mbedtls/debug.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/timing.h>
#ifdef MBEDTLS_SSL_CACHE_C
    #include <mbedtls/ssl_cache.h>
#endif /* MBEDTLS_SSL_CACHE_C */
#ifdef MBEDTLS_SSL_TICKET_C
    #include <mbedtls/ssl_ticket.h>
#endif /* MBEDTLS_SSL_TICKET_C */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>
#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/rsa.h>

/* Not in Mbed TLS's public headers: applications declare them */
int mbedtls_ssl_ciphersuite_uses_psk(const mbedtls_ssl_ciphersuite_t* info);
int mbedtls_ssl_flush_output(mbedtls_ssl_context* ssl);

#define CA_FILE   "test-ca2.crt"
/* A CRL of CA_FILE's CA, which revokes REVOKED_FILE */
#define CRL_FILE  "crl-ec-sha256.pem"
#define REVOKED_FILE "server6.crt"
#define REVOKED_KEY_FILE "server6.key"
/* A CA_FILE that is not valid until 2029, then CA_FILE */
#define FUTURE_CA_FILE "test-ca2_cat-future-present.crt"
#define CERT_FILE "server5.crt"
#define KEY_FILE  "server5.key"
/* server5.crt with server authentication as its only extended key usage */
#define EKU_SRV_FILE "server5.eku-srv.crt"
/* And with client authentication as its only one */
#define EKU_CLI_FILE "server5.eku-cli.crt"
/* With a P-384 key, unlike server5.crt */
#define P384_CERT_FILE "ecdsa_secp384r1.crt"
#define P384_KEY_FILE  "ecdsa_secp384r1.key"
/* localhost, two intermediate CAs, then test-ca.crt */
#define CHAIN_FILE "server10_int3_int-ca2.crt"
#define LEAF_FILE  "server10.crt"
#define LEAF_KEY_FILE "server10.key"
#define ROOT_FILE  "test-ca.crt"
/* An expired CRL of ROOT_FILE's CA */
#define ROOT_CRL_FILE "crl_expired.pem"
/* A current one, which revokes serial numbers 1 and 3 */
#define ROOT_CURRENT_CRL_FILE "crl.pem"
/* localhost, then intermediate CA 3 with a bad signature */
#define BAD_SIG_FILE "server10_int3-bs.pem"
/* The issuer of CA 3, the last intermediate CA of CHAIN_FILE */
#define INT_CA2_FILE "test-int-ca2.crt"
#define INT_CA3_FILE "test-int-ca3.crt"
/* Self-signed, with CA 3's name and another key */
#define FORGED_CA3_FILE "server5-ss-forgeca.crt"
/* ROOT_FILE's key, and a CA with its name and another key */
#define ROOT_KEY_FILE "test-ca_unenc.key"
#define ALT_ROOT_FILE "test-ca-alt.crt"
#define ALT_ROOT_KEY_FILE "test-ca-alt.key"
/* Issued by ROOT_FILE's CA, without an authority key identifier */
#define NO_AKID_FILE "server1.noauthid.crt"
#define NO_AKID_KEY_FILE "server1.key"
/* CHAIN_FILE with a CA that issued none of them before its last one */
#define SPURIOUS_FILE "server10_int3_spurious_int-ca2.crt"
/* Self-signed with server5.key, IP address SANs 97.98.99.100 and
 * 6162:6364:2E65:7861:6D70:6C65:2E63:6F6D, the bytes of abcd.example.com */
#define IP_SAN_FILE "server5-tricky-ip-san.crt.der"
/* Self-signed with server-key.pem, DNS name SAN "garbage". Mbed TLS's test
 * files have no single-label name but localhost. */
#define SINGLE_LABEL_FILE WOLFSSL_CERTS_DIR "/test/server-garbage.pem"
#define SINGLE_LABEL_KEY_FILE WOLFSSL_CERTS_DIR "/server-key.pem"
/* RSA-1024 CA, and the RSA-1024 certificate it issued, DNS name SAN
 * example.com */
#define RSA1024_CA_FILE WOLFSSL_CERTS_DIR "/1024/ca-cert.pem"
#define RSA1024_FILE WOLFSSL_CERTS_DIR "/1024/server-cert.pem"
#define RSA1024_KEY_FILE WOLFSSL_CERTS_DIR "/1024/server-key.pem"
#define RSA1024_HOST "example.com"
#if defined(RSA_MAX_SIZE) && RSA_MAX_SIZE >= 4096
    #define TEST_RSA_4096
#endif /* RSA_MAX_SIZE >= 4096 */
/* Self-signed RSA-4096 CA, DNS name SAN example.com */
#define RSA4096_FILE WOLFSSL_CERTS_DIR "/4096/client-cert.pem"
#define RSA4096_KEY_FILE WOLFSSL_CERTS_DIR "/4096/client-key.pem"
#define RSA4096_HOST "example.com"
/* wolfSSL's server certificate, intermediate CAs 2 and 1, its key and their
 * root. CRLs of the root, the second revoking CA 1, and of CAs 1 and 2. */
#define WOLF_CHAIN_FILE WOLFSSL_CERTS_DIR "/intermediate/server-chain.pem"
#define WOLF_CHAIN_KEY_FILE WOLFSSL_CERTS_DIR "/server-key.pem"
#define WOLF_ROOT_FILE WOLFSSL_CERTS_DIR "/ca-cert.pem"
#define WOLF_ROOT_CRL_FILE WOLFSSL_CERTS_DIR "/crl/crl.pem"
#define WOLF_INT_REVOKED_CRL_FILE \
    WOLFSSL_CERTS_DIR "/crl/extra-crls/ca-int-cert-revoked.pem"
#define WOLF_INT_CRL_FILE WOLFSSL_CERTS_DIR "/crl/ca-int.pem"
#define WOLF_INT2_CRL_FILE WOLFSSL_CERTS_DIR "/crl/ca-int2.pem"
/* wolfSSL's RSASSA-PSS CA, its CRL, a P-256 certificate it issued and one
 * with an RSASSA-PSS key that the CRL revokes */
#define RSAPSS_CA_FILE WOLFSSL_CERTS_DIR "/rsapss/ca-rsapss.pem"
#define RSAPSS_CRL_FILE WOLFSSL_CERTS_DIR "/crl/crl_rsapss.pem"
#define RSAPSS_LEAF_FILE WOLFSSL_CERTS_DIR "/rsapss/ecc-leaf-rsapss.pem"
#define RSAPSS_LEAF_KEY_FILE WOLFSSL_CERTS_DIR "/ecc-key.pem"
#define RSAPSS_REVOKED_FILE WOLFSSL_CERTS_DIR "/rsapss/server-rsapss.pem"
#define RSAPSS_REVOKED_KEY_FILE \
    WOLFSSL_CERTS_DIR "/rsapss/server-rsapss-priv.pem"
/* A root, the CA:FALSE certificate it issued, and one signed by that */
#define NOT_CA_DIR WOLFSSL_CERTS_DIR "/intermediate/ca_false_intermediate"
#define NOT_CA_ROOT_FILE NOT_CA_DIR "/test_ca.pem"
#define NOT_CA_FILE NOT_CA_DIR "/test_int_not_cacert.pem"
#define NOT_CA_LEAF_FILE NOT_CA_DIR "/test_sign_bynoca_srv.pem"
#define NOT_CA_LEAF_KEY_FILE NOT_CA_DIR "/server.key"
/* Same name and key, without basic constraints or key usage */
#define NO_CA_BIT_FILE WOLFSSL_CERTS_DIR "/test/server-goodcn.pem"
#define NO_CA_BIT_LEAF_FILE WOLFSSL_CERTS_DIR "/test/server-localhost.pem"
/* RSA-4096 intermediate CA, and the P-256 localhost certificate it issued */
#define RSA4096_CA_FILE "test-int-ca.crt"
#define RSA4096_LEAF_FILE "server7.crt"
#define RSA4096_LEAF_KEY_FILE "server7.key"
/* ML-DSA is TLS 1.3 only, and the server key's seed needs ASN template */
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    !defined(WOLFSSL_NO_ML_DSA_44) && !defined(WOLFSSL_NO_ML_DSA_65) && \
    defined(MBEDTLS_SSL_PROTO_TLS1_3) && defined(WOLFSSL_ASN_TEMPLATE)
    #define TEST_MLDSA
#endif /* ML-DSA-44 and 65 with ASN.1, TLS 1.3 and the template parser */
/* Self-signed, with the seed and the expanded key */
#define MLDSA_FILE WOLFSSL_CERTS_DIR "/mldsa/mldsa65-cert.pem"
#define MLDSA_KEY_FILE WOLFSSL_CERTS_DIR "/mldsa/mldsa65-key.pem"
#define MLDSA_HOST "ML-DSA-65"
/* Self-signed, with the expanded key only */
#define MLDSA44_FILE WOLFSSL_CERTS_DIR "/mldsa/mldsa44-cert.der"
#define MLDSA44_KEY_FILE WOLFSSL_CERTS_DIR "/mldsa/mldsa44-key.der"
/* The CN of server5.crt and server10.crt */
#define HOST_NAME "localhost"
/* Handshake steps for each side */
#define MAX_STEPS 20
/* Verify callback calls recorded */
#define MAX_CALLS 8
/* A verify callback's own return code */
#define VERIFY_CB_ERR -0x1234
/* Allocations before the CA's verify callback that VerifyNoMemory fails */
#define NO_MEMORY_TRIES 32
/* TLS_AES_128_GCM_SHA256, which wolfSSL does not pick by default */
#define SUITE_ID 0x1301
#define SUITE_NAME "TLS1-3-AES-128-GCM-SHA256"
/* TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256, not offered */
#define PSK_SUITE_ID 0xC037
/* The most data in one TLS record */
#define RECORD_SZ MBEDTLS_SSL_OUT_CONTENT_LEN
/* Threads that look up the cipher suites at once */
#define SUITE_THREADS 8
/* The version, config, field size and format bytes at the start of a saved
 * session */
#define SESSION_HDR_SZ 8
/* A wait that times out, and one for data already sent, in ms */
#define SHORT_WAIT_MS 10
#define LONG_WAIT_MS 1000
/* A record header and the start of its data */
#define PARTIAL_RECORD_SZ 8
/* The start of a HelloRetryRequest's random, RFC 8446 4.1.3 */
#define HRR_RANDOM "\xCF\x21\xAD\x74\xE5\x9A\x61\x11"
/* wolfSSL has X25519MLKEM768 */
#if defined(MBEDTLS_SSL_PROTO_TLS1_3) && defined(WOLFSSL_HAVE_MLKEM) && \
    defined(WOLFSSL_PQC_HYBRIDS) && !defined(WOLFSSL_NO_ML_KEM_768) && \
    defined(HAVE_CURVE25519)
    #define TEST_HYBRID_GROUP
#endif /* TLS 1.3, ML-KEM hybrids and X25519 */
/* And it is wolfSSL's first key share */
#if defined(TEST_HYBRID_GROUP) && !defined(WOLFSSL_KEY_SHARE_DEFAULT_GROUP)
    #define TEST_HYBRID_KEY_SHARE
#endif /* TEST_HYBRID_GROUP && !WOLFSSL_KEY_SHARE_DEFAULT_GROUP */
/* A wait, and a signal during it, in ms */
#define SIGNAL_WAIT_MS 300
#define SIGNAL_AT_MS 200

/* Data in one direction. closed is set by the writer. */
typedef struct {
    unsigned char buf[32768];
    size_t len;
    int closed;
} Pipe;

typedef struct {
    mbedtls_ssl_config conf;
    mbedtls_ssl_context ssl;
    Pipe* rx;
    Pipe* tx;
    /* Returned by each send or receive when set */
    int sendErr;
    int recvErr;
    /* When not -1, the bytes sends take before WANT_WRITE */
    int sendRoom;
    uint32_t timeout; /* the last one PipeRecvTimeout got */
    mbedtls_net_context* net; /* when set, polled before handshake steps */
#ifdef MBEDTLS_SSL_CACHE_C
    mbedtls_ssl_cache_context cache; /* a server's, as in Mbed TLS's tests */
#endif /* MBEDTLS_SSL_CACHE_C */
#ifdef MBEDTLS_SSL_TICKET_C
    mbedtls_ssl_ticket_context tickets; /* a server's */
#endif /* MBEDTLS_SSL_TICKET_C */
} Peer;

/* The CAs and CRLs a peer trusts, and the certificates and key a server
 * sends */
typedef struct {
    mbedtls_x509_crt* ca;
    mbedtls_x509_crt* own;
    mbedtls_pk_context* key;
    mbedtls_x509_crl* crl;
} Certs;

/* What a verify callback saw and what it does. want is the certificate
 * list expected at each depth. */
typedef struct {
    const mbedtls_x509_crt* want[MAX_CALLS];
    int depth[MAX_CALLS];
    uint32_t flags[MAX_CALLS];
    int calls;
    int same; /* each certificate and the list after it was as expected */
    uint32_t clear;
    const mbedtls_x509_crt* pin; /* when set, clear only for this list */
    uint32_t set; /* at depth 0 */
    int ret;
    int ret2; /* the client's result in a second handshake */
    uint32_t flags2; /* and its verify result */
} Verify;

static mbedtls_x509_crt ca;
static mbedtls_x509_crl crl;
static mbedtls_x509_crt cert;
static mbedtls_pk_context key;
static mbedtls_x509_crt root;
static mbedtls_x509_crt chain;
/* CHAIN_FILE with CA 3's signature broken */
static mbedtls_x509_crt badSig;
static mbedtls_x509_crt leaf;
static mbedtls_pk_context leafKey;
static mbedtls_x509_crt ekuSrv;
static mbedtls_x509_crt ipSan;
static mbedtls_x509_crt singleLabel;
static mbedtls_pk_context singleLabelKey;
static mbedtls_x509_crt revoked;
static mbedtls_pk_context revokedKey;
static const Certs defaultCerts = { &ca, &cert, &key };
/* The client checks crl, which revokes the server's certificate */
static const Certs revokedCerts = { &ca, &revoked, &revokedKey, &crl };
static const Certs ipSanCerts = { &ipSan, &ipSan, &key };
static const Certs singleLabelCerts = { &singleLabel, &singleLabel,
    &singleLabelKey };
/* The client trusts the root of the chain the server sends */
static const Certs chainCerts = { &root, &chain, &leafKey };
/* The client does not trust it */
static const Certs untrustedCerts = { &ca, &chain, &leafKey };
/* The client trusts the root of the chain with a bad CA 3 */
static const Certs badSigCerts = { &root, &badSig, &leafKey };
static Pipe toClient;
static Pipe toServer;
static Peer cli;
static Peer srv;
/* A second client and server, with pipes of their own */
static Pipe toClient2;
static Pipe toServer2;
static Peer cli2;
static Peer srv2;

static int PipeSend(void* ctx, const unsigned char* buf, size_t len)
{
    Peer* peer = (Peer*)ctx;
    Pipe* p = peer->tx;

    if (peer->sendErr != 0) {
        return peer->sendErr;
    }
    if (peer->sendRoom != -1 && len > (size_t)peer->sendRoom) {
        len = (size_t)peer->sendRoom;
    }
    if (len > sizeof(p->buf) - p->len) {
        len = sizeof(p->buf) - p->len;
    }
    if (len == 0) {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    memcpy(p->buf + p->len, buf, len);
    p->len += len;
    if (peer->sendRoom != -1) {
        peer->sendRoom -= (int)len;
    }
    return (int)len;
}

static int PipeRecv(void* ctx, unsigned char* buf, size_t len)
{
    Pipe* p = ((Peer*)ctx)->rx;

    if (((Peer*)ctx)->recvErr != 0) {
        return ((Peer*)ctx)->recvErr;
    }
    if (p->len == 0) {
        return p->closed ? 0 : MBEDTLS_ERR_SSL_WANT_READ;
    }
    if (len > p->len) {
        len = p->len;
    }
    memcpy(buf, p->buf, len);
    memmove(p->buf, p->buf + len, p->len - len);
    p->len -= len;
    return (int)len;
}

/* PipeRecv, with MBEDTLS_ERR_SSL_TIMEOUT when there is no data */
static int PipeRecvTimeout(void* ctx, unsigned char* buf, size_t len,
    uint32_t timeout)
{
    int ret = PipeRecv(ctx, buf, len);

    ((Peer*)ctx)->timeout = timeout;
    return (ret == MBEDTLS_ERR_SSL_WANT_READ) ? MBEDTLS_ERR_SSL_TIMEOUT : ret;
}

static void PeerInit(Peer* p, int endpoint)
{
    const int second = (p == &cli2 || p == &srv2);
    Pipe* toCli = second ? &toClient2 : &toClient;
    Pipe* toSrv = second ? &toServer2 : &toServer;

    mbedtls_ssl_config_init(&p->conf);
    mbedtls_ssl_init(&p->ssl);
    p->rx = (endpoint == MBEDTLS_SSL_IS_CLIENT) ? toCli : toSrv;
    p->tx = (endpoint == MBEDTLS_SSL_IS_CLIENT) ? toSrv : toCli;
    p->sendErr = 0;
    p->recvErr = 0;
    p->sendRoom = -1;
    p->net = NULL;
    memset(p->tx, 0, sizeof(*p->tx));
    mbedtls_ssl_set_bio(&p->ssl, p, PipeSend, PipeRecv, NULL);
#ifdef MBEDTLS_SSL_CACHE_C
    mbedtls_ssl_cache_init(&p->cache);
#endif /* MBEDTLS_SSL_CACHE_C */
#ifdef MBEDTLS_SSL_TICKET_C
    mbedtls_ssl_ticket_init(&p->tickets);
#endif /* MBEDTLS_SSL_TICKET_C */
}

/* A client sets host, NULL included, unless setHost is 0 */
static int PeerNewCerts(Peer* p, int endpoint, int authmode,
    const Certs* certs, int setHost, const char* host)
{
    int ret;

    PeerInit(p, endpoint);
    ret = mbedtls_ssl_config_defaults(&p->conf, endpoint,
        MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret == 0) {
        mbedtls_ssl_conf_authmode(&p->conf, authmode);
        mbedtls_ssl_conf_ca_chain(&p->conf, certs->ca, certs->crl);
        if (endpoint == MBEDTLS_SSL_IS_SERVER) {
            ret = mbedtls_ssl_conf_own_cert(&p->conf, certs->own, certs->key);
#ifdef MBEDTLS_SSL_CACHE_C
            mbedtls_ssl_conf_session_cache(&p->conf, &p->cache,
                mbedtls_ssl_cache_get, mbedtls_ssl_cache_set);
#endif /* MBEDTLS_SSL_CACHE_C */
        }
    }
    if (ret == 0) {
        ret = mbedtls_ssl_setup(&p->ssl, &p->conf);
    }
    if (ret == 0 && setHost) {
        ret = mbedtls_ssl_set_hostname(&p->ssl, host);
    }
    return ret;
}

static int PeerNew(Peer* p, int endpoint, int authmode, int setHost,
    const char* host)
{
    return PeerNewCerts(p, endpoint, authmode, &defaultCerts, setHost, host);
}

static void PeerFree(Peer* p)
{
    mbedtls_ssl_free(&p->ssl);
    mbedtls_ssl_config_free(&p->conf);
#ifdef MBEDTLS_SSL_CACHE_C
    mbedtls_ssl_cache_free(&p->cache);
#endif /* MBEDTLS_SSL_CACHE_C */
#ifdef MBEDTLS_SSL_TICKET_C
    mbedtls_ssl_ticket_free(&p->tickets);
#endif /* MBEDTLS_SSL_TICKET_C */
}

/* The call is made again after these */
static int Waiting(int ret)
{
    return ret == MBEDTLS_ERR_SSL_WANT_READ ||
        ret == MBEDTLS_ERR_SSL_WANT_WRITE || ret == MBEDTLS_ERR_SSL_TIMEOUT;
}

/* The handshake state, a private field that applications read */
static int StateIs(const Peer* p, int state)
{
    return p->ssl.MBEDTLS_PRIVATE(state) == state;
}

/* A handshake step, after data reaches p's socket, if it has one */
static int HandshakeStep(Peer* p)
{
    if (p->net != NULL) {
        (void)mbedtls_net_poll(p->net, MBEDTLS_NET_POLL_READ, LONG_WAIT_MS);
    }
    return mbedtls_ssl_handshake(&p->ssl);
}

/* The result of client. *srvRet gets server's. */
static int HandshakeOf(Peer* client, Peer* server, int* srvRet)
{
    int c = MBEDTLS_ERR_SSL_WANT_READ;
    int s = MBEDTLS_ERR_SSL_WANT_READ;
    int i;

    for (i = 0; i < MAX_STEPS && (Waiting(c) || Waiting(s)); i++) {
        if (Waiting(c)) {
            c = HandshakeStep(client);
        }
        if (Waiting(s)) {
            s = HandshakeStep(server);
        }
    }
    *srvRet = s;
    return c;
}

static int Handshake(int* srvRet)
{
    return HandshakeOf(&cli, &srv, srvRet);
}

/* A handshake run by a client write and a server read of its data */
static int HandshakeIo(void)
{
    unsigned char buf[16];
    int c = MBEDTLS_ERR_SSL_WANT_READ;
    int s = MBEDTLS_ERR_SSL_WANT_READ;
    int i;

    for (i = 0; i < MAX_STEPS && (Waiting(c) || Waiting(s)); i++) {
        if (Waiting(c)) {
            c = mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"hello", 5);
        }
        if (Waiting(s)) {
            s = mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf));
        }
    }
    return c == 5 && s == 5 && memcmp(buf, "hello", 5) == 0;
}

/* Connects a client with VERIFY_REQUIRED and HOST_NAME */
static int Connect(int srvAuthmode)
{
    int s;

    if (PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED, 1,
            HOST_NAME) != 0 ||
            PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, srvAuthmode, 0, NULL) != 0) {
        return -1;
    }
    return (Handshake(&s) == 0 && s == 0) ? 0 : -1;
}

static int NoClientCertRequired(void)
{
    int s = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_REQUIRED, 0,
            NULL) == 0;

    if (ok) {
        (void)Handshake(&s);
        ok = s == MBEDTLS_ERR_SSL_NO_CLIENT_CERTIFICATE;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* setHost 0 leaves the host name unset. flags is the client's verify
 * result. */
static int ClientHost(const Certs* certs, int setHost, const char* first,
    const char* host, int want, uint32_t flags)
{
    int s;
    int ok = PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_VERIFY_REQUIRED, certs, setHost, first) == 0 &&
        PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
            certs, 0, NULL) == 0;

    if (ok && setHost) {
        ok = mbedtls_ssl_set_hostname(&cli.ssl, host) == 0;
    }
    if (ok) {
        ok = Handshake(&s) == want &&
            mbedtls_ssl_get_verify_result(&cli.ssl) == flags;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int HostNotSet(void)
{
    return ClientHost(&defaultCerts, 0, NULL, NULL,
        MBEDTLS_ERR_SSL_CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME,
        0xFFFFFFFF);
}

static int HostCleared(void)
{
    return ClientHost(&defaultCerts, 1, "wrong.example.org", NULL, 0, 0);
}

static int HostReplaced(void)
{
    return ClientHost(&defaultCerts, 1, "wrong.example.org", HOST_NAME, 0, 0);
}

/* An IP address replaced by a DNS name, then the other way */
static int HostKindReplaced(void)
{
    return ClientHost(&defaultCerts, 1, "127.0.0.1", HOST_NAME, 0, 0) &&
        ClientHost(&ipSanCerts, 1, "wrong.example.org", "97.98.99.100", 0, 0);
}

static int HostWrong(void)
{
    return ClientHost(&defaultCerts, 1, HOST_NAME, "wrong.example.org",
        MBEDTLS_ERR_X509_CERT_VERIFY_FAILED, MBEDTLS_X509_BADCERT_CN_MISMATCH);
}

/* A name wolfSSL refuses leaves the client without one */
static int HostRefused(void)
{
    int s;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            0, NULL) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        mbedtls_ssl_set_hostname(&cli.ssl, "my_host") ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_set_hostname(&cli.ssl, "sip:voip.example.com") ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        Handshake(&s) ==
            MBEDTLS_ERR_SSL_CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The offset of s in p, -1 when it has none */
static int PipeFind(const Pipe* p, const void* s, size_t len)
{
    size_t i;

    for (i = 0; i + len <= p->len; i++) {
        if (memcmp(p->buf + i, s, len) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int PipeHas(const Pipe* p, const char* s)
{
    return PipeFind(p, s, strlen(s)) >= 0;
}

/* Sets byte at of the first s in p to b. 0 when p has no s. */
static int PipeSet(Pipe* p, const void* s, size_t len, size_t at,
    unsigned char b)
{
    const int i = PipeFind(p, s, len);

    if (i >= 0) {
        p->buf[(size_t)i + at] = b;
    }
    return i >= 0;
}

/* p has a fatal alert with code and nothing else. Not the record version,
 * bytes 1 and 2. */
static int PipeIsAlert(const Pipe* p, unsigned char code)
{
    static const unsigned char head[] = {
        MBEDTLS_SSL_MSG_ALERT, 0, 0, 0, 2, MBEDTLS_SSL_ALERT_LEVEL_FATAL
    };

    return p->len == sizeof(head) + 1 && p->buf[0] == head[0] &&
        memcmp(p->buf + 3, head + 3, sizeof(head) - 3) == 0 &&
        p->buf[sizeof(head)] == code;
}

/* RFC 6066 has no IP addresses in server_name */
static int ServerNameSent(void)
{
    static const struct {
        const char* host;
        int sent;
    } hosts[] = {
        { HOST_NAME, 1 },
        { "97.98.99.100", 0 },
        { "6162:6364:2e65:7861:6d70:6c65:2e63:6f6d", 0 }
    };
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(hosts) / sizeof(hosts[0]); i++) {
        ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
                1, hosts[i].host) == 0 &&
            mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
            PipeHas(&toServer, hosts[i].host) == hosts[i].sent;
        PeerFree(&cli);
    }
    return ok;
}

/* The connection is kept, and the name applies from the next session reset */
static int HostAfterHandshake(void)
{
    unsigned char buf[16];
    int s;
    int ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0 &&
        mbedtls_ssl_set_hostname(&cli.ssl, "wrong.example.org") == 0 &&
        mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"hello", 5) == 5 &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) == 5 &&
        mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
        mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
        Handshake(&s) == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A client that verifies with the CAs of certs, and a server that sends the
 * certificates of certs. flags is the client's verify result. */
static int ClientVerify(const Certs* certs, const char* host, int want,
    uint32_t flags)
{
    int s;
    int ok = PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_VERIFY_REQUIRED, certs, 1, host) == 0 &&
        PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
            certs, 0, NULL) == 0 &&
        Handshake(&s) == want &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == flags;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int VerifyChain(void)
{
    return ClientVerify(&chainCerts, HOST_NAME, 0, 0);
}

/* The whole chain is checked, then the handshake fails */
static int VerifyUntrusted(void)
{
    return ClientVerify(&untrustedCerts, HOST_NAME,
        MBEDTLS_ERR_X509_CERT_VERIFY_FAILED, MBEDTLS_X509_BADCERT_NOT_TRUSTED);
}

/* The client trusts a CA below the top, as with a cross-signed root */
static int VerifyToIntermediate(void)
{
    const mbedtls_x509_crt* crt;
    mbedtls_x509_crt mid;
    const Certs certs = { &mid, &chain, &leafKey };
    int ok = 1;

    for (crt = chain.next; ok && crt != NULL; crt = crt->next) {
        mbedtls_x509_crt_init(&mid);
        ok = mbedtls_x509_crt_parse_der(&mid, crt->raw.p, crt->raw.len) ==
                0 &&
            ClientVerify(&certs, HOST_NAME, 0, 0);
        mbedtls_x509_crt_free(&mid);
    }
    return ok;
}

/* IP address host names, matched against the IP address SANs */
static int IpSan(void)
{
    static const char* const hosts[] = {
        "97.98.99.100",
        "6162:6364:2e65:7861:6d70:6c65:2e63:6f6d",
        "6162:6364:2E65:7861:6D70:6C65:2E63:6F6D"
    };
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(hosts) / sizeof(hosts[0]); i++) {
        ok = ClientVerify(&ipSanCerts, hosts[i], 0, 0);
    }
    return ok;
}

static int IpSanWrong(void)
{
    static const char* const hosts[] = {
        "97.98.99.101",
        "::1",
        /* An IP address SAN is not a DNS name */
        "abcd.example.com"
    };
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(hosts) / sizeof(hosts[0]); i++) {
        ok = ClientVerify(&ipSanCerts, hosts[i],
            MBEDTLS_ERR_X509_CERT_VERIFY_FAILED,
            MBEDTLS_X509_BADCERT_CN_MISMATCH);
    }
    return ok;
}

static int SingleLabel(void)
{
    static const struct {
        const char* host;
        int want;
        uint32_t flags;
    } hosts[] = {
        { "garbage", 0, 0 },
        { "GARBAGE", 0, 0 },
        /* Mbed TLS compares the trailing dot too */
        { "garbage.", 0, 0 },
        { "router", MBEDTLS_ERR_X509_CERT_VERIFY_FAILED,
            MBEDTLS_X509_BADCERT_CN_MISMATCH }
    };
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(hosts) / sizeof(hosts[0]); i++) {
        ok = ClientVerify(&singleLabelCerts, hosts[i].host, hosts[i].want,
            hosts[i].flags);
    }
    return ok;
}

/* ClientVerify with the CA, certificate and key in these files, the CRLs in
 * crlFile unless NULL, and the server's certificate followed by the one in
 * aboveFile unless NULL */
static int ClientVerifyCrlFiles(const char* caFile, const char* crlFile,
    const char* ownFile, const char* aboveFile, const char* keyFile,
    const char* host, int want, uint32_t flags)
{
    mbedtls_x509_crt cas;
    mbedtls_x509_crl crls;
    mbedtls_x509_crt own;
    mbedtls_pk_context ownKey;
    const Certs certs = { &cas, &own, &ownKey, &crls };
    int ok;

    mbedtls_x509_crt_init(&cas);
    mbedtls_x509_crl_init(&crls);
    mbedtls_x509_crt_init(&own);
    mbedtls_pk_init(&ownKey);
    ok = mbedtls_x509_crt_parse_file(&cas, caFile) == 0 &&
        (crlFile == NULL || mbedtls_x509_crl_parse_file(&crls, crlFile) == 0) &&
        mbedtls_x509_crt_parse_file(&own, ownFile) == 0 &&
        (aboveFile == NULL ||
            mbedtls_x509_crt_parse_file(&own, aboveFile) == 0) &&
        mbedtls_pk_parse_keyfile(&ownKey, keyFile, NULL) == 0 &&
        ClientVerify(&certs, host, want, flags);
    mbedtls_pk_free(&ownKey);
    mbedtls_x509_crt_free(&own);
    mbedtls_x509_crl_free(&crls);
    mbedtls_x509_crt_free(&cas);
    return ok;
}

/* ClientVerify with the CA, certificate and key in these files */
static int ClientVerifyFiles(const char* caFile, const char* ownFile,
    const char* keyFile, const char* host, int want, uint32_t flags)
{
    return ClientVerifyCrlFiles(caFile, NULL, ownFile, NULL, keyFile, host,
        want, flags);
}

#ifdef TEST_RSA_4096
/* The server's certificate is the CA, so the key signs the handshake too */
static int Rsa4096Key(void)
{
    return ClientVerifyFiles(RSA4096_FILE, RSA4096_FILE, RSA4096_KEY_FILE,
        RSA4096_HOST, 0, 0);
}

static int Rsa4096Ca(void)
{
    return ClientVerifyFiles(RSA4096_CA_FILE, RSA4096_LEAF_FILE,
        RSA4096_LEAF_KEY_FILE, HOST_NAME, 0, 0);
}
#endif /* TEST_RSA_4096 */

#ifdef TEST_MLDSA
/* Mutual ML-DSA authentication, flag from the client's profile */
static int MlDsaProfile(const mbedtls_x509_crt_profile* profile,
    uint32_t flag)
{
    mbedtls_x509_crt srvCrt;
    mbedtls_pk_context srvKey;
    mbedtls_x509_crt cliCrt;
    mbedtls_pk_context cliKey;
    const Certs cliCerts = { &srvCrt, NULL, NULL };
    const Certs srvCerts = { &cliCrt, &srvCrt, &srvKey };
    const mbedtls_x509_crt* peer;
    int s = 0;
    int ok;

    mbedtls_x509_crt_init(&srvCrt);
    mbedtls_pk_init(&srvKey);
    mbedtls_x509_crt_init(&cliCrt);
    mbedtls_pk_init(&cliKey);
    ok = mbedtls_x509_crt_parse_file(&srvCrt, MLDSA_FILE) == 0 &&
        mbedtls_pk_parse_keyfile(&srvKey, MLDSA_KEY_FILE, NULL) == 0 &&
        mbedtls_x509_crt_parse_file(&cliCrt, MLDSA44_FILE) == 0 &&
        mbedtls_pk_parse_keyfile(&cliKey, MLDSA44_KEY_FILE, NULL) == 0 &&
        PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_VERIFY_REQUIRED, &cliCerts, 1, MLDSA_HOST) == 0 &&
        mbedtls_ssl_conf_own_cert(&cli.conf, &cliCrt, &cliKey) == 0 &&
        mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
        PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER,
            MBEDTLS_SSL_VERIFY_REQUIRED, &srvCerts, 0, NULL) == 0;
    if (ok) {
        mbedtls_ssl_conf_cert_profile(&cli.conf, profile);
        ok = Handshake(&s) ==
            ((flag == 0) ? 0 : MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) &&
            mbedtls_ssl_get_verify_result(&cli.ssl) == flag;
    }
    if (ok && flag == 0) {
        peer = mbedtls_ssl_get_peer_cert(&cli.ssl);
        ok = s == 0 && peer != NULL &&
            mbedtls_pk_get_bitlen(&peer->pk) == 192;
        peer = mbedtls_ssl_get_peer_cert(&srv.ssl);
        ok = ok && peer != NULL && mbedtls_pk_get_bitlen(&peer->pk) == 128;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_pk_free(&cliKey);
    mbedtls_x509_crt_free(&cliCrt);
    mbedtls_pk_free(&srvKey);
    mbedtls_x509_crt_free(&srvCrt);
    return ok;
}

/* The default profile allows ML-DSA keys, suiteb does not */
static int MlDsa(void)
{
    return MlDsaProfile(&mbedtls_x509_crt_profile_default, 0) &&
        MlDsaProfile(&mbedtls_x509_crt_profile_suiteb,
            MBEDTLS_X509_BADCERT_BAD_PK);
}
#endif /* TEST_MLDSA */

/* The server's extended key usage only: the server reports the flag */
static int ClientCertUsage(void)
{
    int s = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        mbedtls_ssl_conf_own_cert(&cli.conf, &ekuSrv, &key) == 0 &&
        mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_REQUIRED, 0,
            NULL) == 0;

    if (ok) {
        (void)Handshake(&s);
        ok = s == MBEDTLS_ERR_SSL_BAD_CERTIFICATE &&
            mbedtls_ssl_get_verify_result(&srv.ssl) ==
                MBEDTLS_X509_BADCERT_EXT_KEY_USAGE;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A client that does not verify accepts an untrusted server */
static int VerifyNone(void)
{
    int s = 0;
    int ok = PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_VERIFY_NONE, &untrustedCerts, 0, NULL) == 0 &&
        PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
            &untrustedCerts, 0, NULL) == 0 &&
        Handshake(&s) == 0 && s == 0 &&
        mbedtls_ssl_get_verify_result(&cli.ssl) ==
            MBEDTLS_X509_BADCERT_SKIP_VERIFY &&
        mbedtls_ssl_get_verify_result(&srv.ssl) ==
            MBEDTLS_X509_BADCERT_SKIP_VERIFY;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* As in Mbed TLS, the CAs set before mbedtls_ssl_config_defaults are kept */
static int CaChainBeforeDefaults(void)
{
    int s = 0;
    int ok;

    PeerInit(&cli, MBEDTLS_SSL_IS_CLIENT);
    mbedtls_ssl_conf_ca_chain(&cli.conf, &ca, NULL);
    ok = mbedtls_ssl_config_defaults(&cli.conf, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
        mbedtls_ssl_setup(&cli.ssl, &cli.conf) == 0 &&
        mbedtls_ssl_set_hostname(&cli.ssl, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        Handshake(&s) == 0 && s == 0 &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == 0;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int NoClientCertOptional(void)
{
    int ok = Connect(MBEDTLS_SSL_VERIFY_OPTIONAL) == 0 &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == 0 &&
        mbedtls_ssl_get_verify_result(&srv.ssl) ==
            MBEDTLS_X509_BADCERT_MISSING;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Replaces the Certificate record of a TLS 1.2 server's flight in p with an
 * empty one */
static int EmptyCertRecord(Pipe* p)
{
    static const unsigned char empty[] = {
        0x16, 0x03, 0x03, 0x00, 0x07, 0x0b, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00
    };
    size_t i;
    size_t len;

    for (i = 0; i + 6 <= p->len; i += len) {
        len = 5 + ((size_t)p->buf[i + 3] << 8 | p->buf[i + 4]);
        if (i + len > p->len) {
            break;
        }
        if (p->buf[i] == 0x16 && p->buf[i + 5] == 0x0b) {
            memmove(p->buf + i + sizeof(empty), p->buf + i + len,
                p->len - i - len);
            memcpy(p->buf + i, empty, sizeof(empty));
            p->len -= len - sizeof(empty);
            return 1;
        }
    }
    return 0;
}

/* Unlike a server, a client with VERIFY_OPTIONAL fails on no certificate */
static int NoServerCertOptional(void)
{
    int s = 0;
    int c;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_OPTIONAL,
            1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    if (ok) {
        mbedtls_ssl_conf_max_tls_version(&cli.conf, MBEDTLS_SSL_VERSION_TLS1_2);
        ok = mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
            mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
            EmptyCertRecord(&toClient);
    }
    if (ok) {
        c = Handshake(&s);
        ok = c != 0 && !Waiting(c);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Compares crt and the certificates after it with want */
static int SameList(const mbedtls_x509_crt* crt, const mbedtls_x509_crt* want)
{
    for (; crt != NULL && want != NULL; crt = crt->next, want = want->next) {
        if (crt->raw.len != want->raw.len ||
                memcmp(crt->raw.p, want->raw.p, crt->raw.len) != 0) {
            return 0;
        }
    }
    return crt == NULL && want == NULL;
}

static int VerifyCb(void* ctx, mbedtls_x509_crt* crt, int depth,
    uint32_t* flags)
{
    Verify* v = (Verify*)ctx;

    if (v->calls < MAX_CALLS) {
        v->depth[v->calls] = depth;
        v->flags[v->calls] = *flags;
    }
    if (depth >= 0 && depth < MAX_CALLS && v->want[depth] != NULL) {
        v->same &= SameList(crt, v->want[depth]);
    }
    v->calls++;
    if (v->pin == NULL || SameList(crt, v->pin)) {
        *flags &= ~v->clear;
    }
    if (depth == 0) {
        *flags |= v->set;
    }
    return v->ret;
}

static void VerifyInit(Verify* v)
{
    memset(v, 0, sizeof(*v));
    v->same = 1;
}

/* The callback ran n times, from depth n - 1 down to 0 */
static int TopDown(const Verify* v, int n)
{
    int i;

    for (i = 0; i < n && i < MAX_CALLS; i++) {
        if (v->depth[i] != n - 1 - i) {
            return 0;
        }
    }
    return v->calls == n;
}

/* Client trusts certs->ca and verifies with VerifyCb(v); server sends
 * certs->own */
static int VerifyPeers(int authmode, const Certs* certs, const char* host,
    Verify* v)
{
    int ok = PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT, authmode, certs, 1,
            host) == 0 &&
        PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
            certs, 0, NULL) == 0;

    if (ok) {
        mbedtls_ssl_conf_verify(&cli.conf, VerifyCb, v);
    }
    return ok;
}

/* From the root in the client's CA list down to the server's certificate,
 * each with the certificates the server sent after it */
static int VerifyTopDown(void)
{
    Verify v;
    int s;
    int ok;

    VerifyInit(&v);
    v.want[0] = &chain;
    v.want[1] = chain.next;
    v.want[2] = chain.next->next;
    v.want[3] = &root;
    ok = VerifyPeers(MBEDTLS_SSL_VERIFY_REQUIRED, &chainCerts, HOST_NAME,
            &v) &&
        Handshake(&s) == 0 && s == 0 && TopDown(&v, 4) && v.same &&
        (v.flags[0] | v.flags[1] | v.flags[2] | v.flags[3]) == 0 &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Mbed TLS's chain with a CA that issued none of the others: the callback
 * gets the server's certificate, CA 3, CA 2 and the root */
static int VerifySpurious(void)
{
    mbedtls_x509_crt own;
    const Certs certs = { &root, &own, &leafKey };
    Verify v;
    int s;
    int ok;

    mbedtls_x509_crt_init(&own);
    VerifyInit(&v);
    ok = mbedtls_x509_crt_parse_file(&own, SPURIOUS_FILE) == 0;
    if (ok) {
        v.want[0] = &own;
        v.want[1] = own.next;
        v.want[2] = own.next->next->next;
        v.want[3] = &root;
        ok = VerifyPeers(MBEDTLS_SSL_VERIFY_REQUIRED, &certs, HOST_NAME,
                &v) &&
            Handshake(&s) == 0 && s == 0 && TopDown(&v, 4) && v.same &&
            (v.flags[0] | v.flags[1] | v.flags[2] | v.flags[3]) == 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_x509_crt_free(&own);
    return ok;
}

/* An untrusted chain's NOT_TRUSTED, on the peer's certificate, cleared. The
 * CAs have no flag, as wolfSSL checks no signature above the peer's. */
static int VerifyClearChain(mbedtls_x509_crt* own)
{
    const Certs certs = { &ca, own, &leafKey };
    Verify v;
    int s;
    int ok;

    VerifyInit(&v);
    v.clear = MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    v.want[0] = own;
    v.want[1] = own->next;
    v.want[2] = own->next->next;
    ok = VerifyPeers(MBEDTLS_SSL_VERIFY_REQUIRED, &certs, HOST_NAME, &v) &&
        Handshake(&s) == 0 && s == 0 && TopDown(&v, 3) && v.same &&
        (v.flags[0] | v.flags[1]) == 0 &&
        v.flags[2] == MBEDTLS_X509_BADCERT_NOT_TRUSTED &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int VerifyClear(void)
{
    return VerifyClearChain(&chain);
}

static int VerifyClearBadSig(void)
{
    return VerifyClearChain(&badSig);
}

/* NOT_TRUSTED cleared only on the top of an untrusted chain, as to pin a
 * root, leaves the peer's certificate untrusted */
static int VerifyPinTop(void)
{
    Verify v;
    int s;
    int ok;

    VerifyInit(&v);
    v.clear = MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    v.pin = chain.next->next;
    ok = VerifyPeers(MBEDTLS_SSL_VERIFY_REQUIRED, &untrustedCerts, HOST_NAME,
            &v) &&
        Handshake(&s) == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED &&
        TopDown(&v, 3) && v.flags[0] == 0 &&
        v.flags[2] == MBEDTLS_X509_BADCERT_NOT_TRUSTED &&
        mbedtls_ssl_get_verify_result(&cli.ssl) ==
            MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The flags of an untrusted self-signed certificate, cleared */
static int VerifyClearSelfSigned(void)
{
    const Certs certs = { &ca, &ipSan, &key };
    Verify v;
    int s;
    int ok;

    VerifyInit(&v);
    v.clear = MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    v.want[0] = &ipSan;
    ok = VerifyPeers(MBEDTLS_SSL_VERIFY_REQUIRED, &certs, "97.98.99.100",
            &v) &&
        Handshake(&s) == 0 && s == 0 && TopDown(&v, 1) && v.same &&
        v.flags[0] == MBEDTLS_X509_BADCERT_NOT_TRUSTED &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A name mismatch only, cleared, as for curl --no-verifyhost */
static int VerifyClearHost(void)
{
    Verify v;
    int s;
    int ok;

    VerifyInit(&v);
    v.clear = MBEDTLS_X509_BADCERT_CN_MISMATCH;
    v.want[0] = &cert;
    v.want[1] = &ca;
    ok = VerifyPeers(MBEDTLS_SSL_VERIFY_REQUIRED, &defaultCerts,
            "wrong.example.org", &v) &&
        Handshake(&s) == 0 && s == 0 && TopDown(&v, 2) && v.same &&
        v.flags[0] == 0 && v.flags[1] == MBEDTLS_X509_BADCERT_CN_MISMATCH &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The CA list has a CA that is not valid yet, then the same CA that is. The
 * callback gets the second, the one wolfSSL loaded. */
static int VerifyCaLoaded(void)
{
    mbedtls_x509_crt cas;
    const Certs certs = { &cas, &cert, &key };
    Verify v;
    int s;
    int ok;

    VerifyInit(&v);
    v.want[0] = &cert;
    v.want[1] = &ca;
    mbedtls_x509_crt_init(&cas);
    ok = mbedtls_x509_crt_parse_file(&cas, FUTURE_CA_FILE) == 0 &&
        VerifyPeers(MBEDTLS_SSL_VERIFY_REQUIRED, &certs, HOST_NAME, &v) &&
        Handshake(&s) == 0 && s == 0 && TopDown(&v, 2) && v.same &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_x509_crt_free(&cas);
    return ok;
}

static wolfSSL_Malloc_cb realMalloc;
/* Allocations since the count was reset, and the one that fails, 0 for
 * none */
static int allocs;
static int failAt;

static void* FailMalloc(size_t size)
{
    if (++allocs == failAt) {
        return NULL;
    }
    /* wolfSSL uses malloc() when no allocator is set */
    return (realMalloc != NULL) ? realMalloc(size) : malloc(size);
}

/* Sets ctx[depth], of the peer's certificate and the CA, to the allocations
 * before its call */
static int AllocsCb(void* ctx, mbedtls_x509_crt* crt, int depth,
    uint32_t* flags)
{
    (void)crt;
    (void)flags;
    if (depth == 0 || depth == 1) {
        ((int*)ctx)[depth] = allocs;
    }
    return 0;
}

/* The layer's wolfSSL verify callback, and the allocations before and after
 * its last call for the peer's certificate */
static VerifyCallback layerVerifyCb;
static int peerFirst;
static int peerLast;

static int PeerAllocsCb(int preverify, WOLFSSL_X509_STORE_CTX* store)
{
    const int first = allocs;
    const int ret = layerVerifyCb(preverify, store);

    if (store->error_depth == 0) {
        peerFirst = first;
        peerLast = allocs;
    }
    return ret;
}

/* Fails each of the last allocations before the CA's verify callback. The
 * handshake fails, or passes after the callback for the CA. */
static int VerifyNoMemory(void)
{
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    int caAllocs = 0;
    int at[2];
    int ret;
    int s;
    int i;
    int ok = 1;

    (void)wolfSSL_GetAllocators(&realMalloc, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailMalloc, ff, rf);
    for (i = 0; ok && i <= NO_MEMORY_TRIES && i <= caAllocs; i++) {
        at[1] = -1;
        ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
                1, HOST_NAME) == 0 &&
            PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
                NULL) == 0;
        if (ok) {
            mbedtls_ssl_conf_verify(&cli.conf, AllocsCb, at);
            allocs = 0;
            failAt = (i == 0) ? 0 : caAllocs + 1 - i;
            ret = Handshake(&s);
            failAt = 0;
            ok = (i == 0) ? (ret == 0 && at[1] > 0) : (ret != 0 || at[1] >= 0);
        }
        if (i == 0) {
            caAllocs = at[1];
        }
        PeerFree(&cli);
        PeerFree(&srv);
    }
    (void)wolfSSL_SetAllocators(realMalloc, ff, rf);
    return ok;
}

/* The extended key usage of a client certificate is checked after the
 * server's callback, which does not see it */
static int VerifyUsage(void)
{
    Verify v;
    int s = 0;
    int ok;

    VerifyInit(&v);
    v.clear = 0xFFFFFFFF;
    ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED, 1,
            HOST_NAME) == 0 &&
        mbedtls_ssl_conf_own_cert(&cli.conf, &ekuSrv, &key) == 0 &&
        mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_REQUIRED, 0,
            NULL) == 0;
    if (ok) {
        mbedtls_ssl_conf_verify(&srv.conf, VerifyCb, &v);
        (void)Handshake(&s);
        ok = s == MBEDTLS_ERR_SSL_BAD_CERTIFICATE && TopDown(&v, 2) &&
            (v.flags[0] | v.flags[1]) == 0 &&
            mbedtls_ssl_get_verify_result(&srv.ssl) ==
                MBEDTLS_X509_BADCERT_EXT_KEY_USAGE;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A flag set on a good chain fails the handshake */
static int VerifySet(void)
{
    Verify v;
    int s;
    int ok;

    VerifyInit(&v);
    v.set = MBEDTLS_X509_BADCERT_OTHER;
    ok = VerifyPeers(MBEDTLS_SSL_VERIFY_REQUIRED, &chainCerts, HOST_NAME,
            &v) &&
        Handshake(&s) == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED &&
        TopDown(&v, 4) &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == MBEDTLS_X509_BADCERT_OTHER;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A callback that fails stops the handshake, also with VERIFY_OPTIONAL */
static int VerifyFails(int cbRet, int want)
{
    Verify v;
    int s;
    int ok;

    VerifyInit(&v);
    v.ret = cbRet;
    ok = VerifyPeers(MBEDTLS_SSL_VERIFY_OPTIONAL, &chainCerts, HOST_NAME,
            &v) &&
        Handshake(&s) == want && v.calls == 1 &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == 0xFFFFFFFF;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int VerifyError(void)
{
    return VerifyFails(VERIFY_CB_ERR, VERIFY_CB_ERR);
}

static int VerifyErrorVerifyFailed(void)
{
    return VerifyFails(MBEDTLS_ERR_X509_CERT_VERIFY_FAILED,
        MBEDTLS_ERR_X509_FATAL_ERROR);
}

/* The callback set on the context is used in place of the config's */
static int VerifyContext(void)
{
    Verify vConf;
    Verify v;
    int s;
    int ok;

    VerifyInit(&vConf);
    VerifyInit(&v);
    ok = VerifyPeers(MBEDTLS_SSL_VERIFY_REQUIRED, &chainCerts, HOST_NAME,
        &vConf);
    if (ok) {
        mbedtls_ssl_set_verify(&cli.ssl, VerifyCb, &v);
        ok = Handshake(&s) == 0 && vConf.calls == 0 && TopDown(&v, 4);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A handshake with certs, then one on the same config with a server that
 * sends only the chain's leaf, which is not trusted */
static int VerifyNoCaCache(const Certs* certs, int authmode, uint32_t clear,
    int want)
{
    const Certs leafCerts = { &ca, &leaf, &leafKey };
    Verify v;
    int s;
    int ok;

    VerifyInit(&v);
    v.clear = clear;
    ok = VerifyPeers(authmode, certs, HOST_NAME, &v) &&
        Handshake(&s) == want;
    PeerFree(&srv);
    if (ok) {
        VerifyInit(&v);
        memset(cli.tx, 0, sizeof(*cli.tx));
        ok = mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
            PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
                &leafCerts, 0, NULL) == 0;
    }
    if (ok) {
        (void)Handshake(&s);
        ok = (mbedtls_ssl_get_verify_result(&cli.ssl) &
            MBEDTLS_X509_BADCERT_NOT_TRUSTED) != 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* CA 3 with its bad signature, accepted or rejected */
static int NoCaCacheOptional(void)
{
    return VerifyNoCaCache(&badSigCerts, MBEDTLS_SSL_VERIFY_OPTIONAL, 0, 0);
}

static int NoCaCacheCleared(void)
{
    return VerifyNoCaCache(&badSigCerts, MBEDTLS_SSL_VERIFY_REQUIRED,
        MBEDTLS_X509_BADCERT_NOT_TRUSTED, 0);
}

static int NoCaCacheRejected(void)
{
    return VerifyNoCaCache(&badSigCerts, MBEDTLS_SSL_VERIFY_REQUIRED, 0,
        MBEDTLS_ERR_X509_CERT_VERIFY_FAILED);
}

/* The chain, rejected for the root's expired CRL. wolfSSL keeps its CAs,
 * but as in Mbed TLS they do not make the leaf trusted. */
static int NoCaCacheCrl(void)
{
    mbedtls_x509_crl expired;
    const Certs certs = { &root, &chain, &leafKey, &expired };
    int ok;

    mbedtls_x509_crl_init(&expired);
    ok = mbedtls_x509_crl_parse_file(&expired, ROOT_CRL_FILE) == 0 &&
        VerifyNoCaCache(&certs, MBEDTLS_SSL_VERIFY_REQUIRED, 0,
            MBEDTLS_ERR_X509_CERT_VERIFY_FAILED);
    mbedtls_x509_crl_free(&expired);
    return ok;
}

/* Clears every flag. The first call runs a handshake of cli2, on the config
 * of cli, with srv2, which sends only the chain's leaf. */
static int VerifySecondCb(void* ctx, mbedtls_x509_crt* crt, int depth,
    uint32_t* flags)
{
    const Certs leafCerts = { &ca, &leaf, &leafKey };
    Verify* v = (Verify*)ctx;
    int s;

    (void)crt;
    (void)depth;
    *flags = 0;
    if (v->calls++ > 0) {
        return 0;
    }
    PeerInit(&cli2, MBEDTLS_SSL_IS_CLIENT);
    if (mbedtls_ssl_setup(&cli2.ssl, &cli.conf) == 0 &&
            mbedtls_ssl_set_hostname(&cli2.ssl, HOST_NAME) == 0 &&
            PeerNewCerts(&srv2, MBEDTLS_SSL_IS_SERVER,
                MBEDTLS_SSL_VERIFY_NONE, &leafCerts, 0, NULL) == 0) {
        v->ret2 = HandshakeOf(&cli2, &srv2, &s);
        v->flags2 = mbedtls_ssl_get_verify_result(&cli2.ssl);
    }
    PeerFree(&cli2);
    PeerFree(&srv2);
    return 0;
}

/* While the verify callback of a handshake runs, after wolfSSL accepted CA 3
 * with its bad signature, a handshake on the same config does not trust it */
static int NoCaCacheDuringVerify(void)
{
    Verify v;
    int s;
    int ok = PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_VERIFY_REQUIRED, &badSigCerts, 1, HOST_NAME) == 0 &&
        PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
            &badSigCerts, 0, NULL) == 0;

    VerifyInit(&v);
    if (ok) {
        mbedtls_ssl_set_verify(&cli.ssl, VerifySecondCb, &v);
        ok = Handshake(&s) == 0 && s == 0 && v.calls == 4 &&
            v.ret2 == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED &&
            v.flags2 == MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The server's chain with each authmode, none after a failed handshake */
static int PeerCertClient(void)
{
    static const struct {
        int authmode;
        const Certs* certs;
        int want;
        const mbedtls_x509_crt* peer;
    } modes[] = {
        { MBEDTLS_SSL_VERIFY_NONE, &untrustedCerts, 0, &chain },
        { MBEDTLS_SSL_VERIFY_OPTIONAL, &untrustedCerts, 0, &chain },
        { MBEDTLS_SSL_VERIFY_REQUIRED, &chainCerts, 0, &chain },
        { MBEDTLS_SSL_VERIFY_REQUIRED, &untrustedCerts,
            MBEDTLS_ERR_X509_CERT_VERIFY_FAILED, NULL }
    };
    size_t i;
    int s;
    int ok = 1;

    for (i = 0; ok && i < sizeof(modes) / sizeof(modes[0]); i++) {
        ok = PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT, modes[i].authmode,
                modes[i].certs, 1, HOST_NAME) == 0 &&
            PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
                modes[i].certs, 0, NULL) == 0 &&
            Handshake(&s) == modes[i].want &&
            SameList(mbedtls_ssl_get_peer_cert(&cli.ssl), modes[i].peer) &&
            mbedtls_ssl_get_peer_cert(&srv.ssl) == NULL;
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

/* As in Mbed TLS, VERIFY_NONE does not check key usage */
static int VerifyNoneUsage(void)
{
    mbedtls_x509_crt ekuCli;
    const Certs certs = { &ca, &ekuCli, &key };
    int s = 0;
    int ok;

    mbedtls_x509_crt_init(&ekuCli);
    ok = mbedtls_x509_crt_parse_file(&ekuCli, EKU_CLI_FILE) == 0 &&
        PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_NONE,
            &certs, 0, NULL) == 0 &&
        PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
            &certs, 0, NULL) == 0 &&
        Handshake(&s) == 0 && s == 0 &&
        mbedtls_ssl_get_verify_result(&cli.ssl) ==
            MBEDTLS_X509_BADCERT_SKIP_VERIFY &&
        SameList(mbedtls_ssl_get_peer_cert(&cli.ssl), &ekuCli);
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_x509_crt_free(&ekuCli);
    return ok;
}

/* The client's certificate, if the server asks, dropped by a reset */
static int PeerCertServer(void)
{
    static const struct {
        int authmode;
        int sendCert;
        const mbedtls_x509_crt* peer;
    } modes[] = {
        { MBEDTLS_SSL_VERIFY_REQUIRED, 1, &cert },
        { MBEDTLS_SSL_VERIFY_OPTIONAL, 0, NULL },
        { MBEDTLS_SSL_VERIFY_OPTIONAL, 1, &cert },
        { MBEDTLS_SSL_VERIFY_NONE, 1, NULL }
    };
    size_t i;
    int s;
    int ok = PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
        NULL) == 0;

    for (i = 0; ok && i < sizeof(modes) / sizeof(modes[0]); i++) {
        memset(srv.tx, 0, sizeof(*srv.tx));
        mbedtls_ssl_conf_authmode(&srv.conf, modes[i].authmode);
        ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
                1, HOST_NAME) == 0 &&
            (!modes[i].sendCert ||
                mbedtls_ssl_conf_own_cert(&cli.conf, &cert, &key) == 0) &&
            mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
            Handshake(&s) == 0 && s == 0 &&
            SameList(mbedtls_ssl_get_peer_cert(&srv.ssl), modes[i].peer) &&
            SameList(mbedtls_ssl_get_peer_cert(&cli.ssl), &cert);
        PeerFree(&cli);
    }
    PeerFree(&srv);
    return ok;
}

/* None until the handshake is over, as when the client waits for Finished */
static int PeerCertHandshakeOver(void)
{
    int s = 0;
    int ok = mbedtls_ssl_get_peer_cert(NULL) == NULL;

    PeerInit(&cli, MBEDTLS_SSL_IS_CLIENT);
    ok = ok && mbedtls_ssl_get_peer_cert(&cli.ssl) == NULL;
    PeerFree(&cli);
    ok = ok && PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_VERIFY_REQUIRED, &chainCerts, 1, HOST_NAME) == 0 &&
        PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
            &chainCerts, 0, NULL) == 0;
    if (ok) {
        mbedtls_ssl_conf_max_tls_version(&cli.conf, MBEDTLS_SSL_VERSION_TLS1_2);
        ok = mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
            mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
            mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
            mbedtls_ssl_get_peer_cert(&cli.ssl) == NULL &&
            Handshake(&s) == 0 && s == 0 &&
            SameList(mbedtls_ssl_get_peer_cert(&cli.ssl), &chain);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* With VERIFY_NONE, the client keeps the server's chain. Each allocation
 * failing then fails the handshake and leaves no peer certificate. */
static int PeerCertNoMemory(void)
{
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    int first = 0;
    int last = 0;
    int ret;
    int s;
    int i;
    int ok = 1;

    (void)wolfSSL_GetAllocators(&realMalloc, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailMalloc, ff, rf);
    for (i = 0; ok && i <= last - first; i++) {
        ok = PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT,
                MBEDTLS_SSL_VERIFY_NONE, &untrustedCerts, 0, NULL) == 0 &&
            PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER,
                MBEDTLS_SSL_VERIFY_NONE, &untrustedCerts, 0, NULL) == 0;
        if (ok) {
            layerVerifyCb = cli.ssl.ssl->verifyCallback;
            wolfSSL_set_verify(cli.ssl.ssl, WOLFSSL_VERIFY_NONE,
                PeerAllocsCb);
            allocs = 0;
            failAt = (i == 0) ? 0 : first + i;
            ret = Handshake(&s);
            failAt = 0;
            ok = (i == 0) ? (ret == 0 && peerLast > peerFirst &&
                    SameList(mbedtls_ssl_get_peer_cert(&cli.ssl), &chain)) :
                (ret == MBEDTLS_ERR_X509_ALLOC_FAILED &&
                    mbedtls_ssl_get_peer_cert(&cli.ssl) == NULL);
        }
        if (i == 0) {
            first = peerFirst;
            last = peerLast;
        }
        PeerFree(&cli);
        PeerFree(&srv);
    }
    (void)wolfSSL_SetAllocators(realMalloc, ff, rf);
    return ok;
}

static int ReadWrite(void)
{
    unsigned char buf[16];
    int ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0 &&
        mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"hello", 5) == 5 &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) == 5 &&
        memcmp(buf, "hello", 5) == 0;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Moves a context, and clears its old place */
static void MoveContext(mbedtls_ssl_context* to, mbedtls_ssl_context* from)
{
    *to = *from;
    mbedtls_ssl_init(from);
}

/* A context moved after the handshake before each of a flush, a write and
 * read, and an alert */
static int ContextMoved(void)
{
    static const unsigned char hello[] = "hello";
    mbedtls_ssl_context a;
    mbedtls_ssl_context b;
    unsigned char buf[16];
    int ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0;

    if (ok) {
        cli.sendErr = MBEDTLS_ERR_SSL_WANT_WRITE;
        ok = mbedtls_ssl_write(&cli.ssl, hello, 5) ==
            MBEDTLS_ERR_SSL_WANT_WRITE;
        cli.sendErr = 0;
        MoveContext(&a, &cli.ssl);
        ok = ok && mbedtls_ssl_flush_output(&a) == 0 &&
            mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) == 5;
        MoveContext(&b, &a);
        ok = ok && mbedtls_ssl_write(&b, hello, 5) == 5 &&
            mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) == 5 &&
            mbedtls_ssl_write(&srv.ssl, hello, 5) == 5 &&
            mbedtls_ssl_read(&b, buf, sizeof(buf)) == 5 &&
            memcmp(buf, hello, 5) == 0;
        MoveContext(&a, &b);
        ok = ok && mbedtls_ssl_send_alert_message(&a,
                MBEDTLS_SSL_ALERT_LEVEL_WARNING,
                MBEDTLS_SSL_ALERT_MSG_CLOSE_NOTIFY) == 0 &&
            mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
                MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
        MoveContext(&cli.ssl, &a);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The rest of a record read in part is pending, a record not read yet is not */
static int CheckPending(void)
{
    unsigned char buf[16];
    int ok = !mbedtls_ssl_check_pending(NULL) &&
        Connect(MBEDTLS_SSL_VERIFY_NONE) == 0 &&
        mbedtls_ssl_write(&srv.ssl, (const unsigned char*)"hello", 5) == 5 &&
        !mbedtls_ssl_check_pending(&cli.ssl) &&
        mbedtls_ssl_read(&cli.ssl, buf, 2) == 2 &&
        mbedtls_ssl_check_pending(&cli.ssl) &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) == 3 &&
        !mbedtls_ssl_check_pending(&cli.ssl);

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int WriteZero(void)
{
    int ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0 &&
        mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"", 0) == 0;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The transport ends without close_notify */
static int ReadEof(void)
{
    unsigned char buf[16];
    int ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0;

    if (ok) {
        toClient.closed = 1;
        ok = mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) == 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int ReadCloseNotify(void)
{
    unsigned char buf[16];
    int ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0 &&
        mbedtls_ssl_close_notify(&srv.ssl) == 0 &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* As in Mbed TLS, after WANT_WRITE the next call sends the alert once */
static int SendAlertPlain(void)
{
    int ok = mbedtls_ssl_send_alert_message(NULL,
            MBEDTLS_SSL_ALERT_LEVEL_FATAL,
            MBEDTLS_SSL_ALERT_MSG_HANDSHAKE_FAILURE) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    if (ok) {
        cli.sendErr = MBEDTLS_ERR_SSL_WANT_WRITE;
        ok = mbedtls_ssl_send_alert_message(&cli.ssl,
            MBEDTLS_SSL_ALERT_LEVEL_FATAL,
            MBEDTLS_SSL_ALERT_MSG_HANDSHAKE_FAILURE) ==
            MBEDTLS_ERR_SSL_WANT_WRITE && toServer.len == 0;
        cli.sendErr = 0;
    }
    ok = ok && mbedtls_ssl_send_alert_message(&cli.ssl,
            MBEDTLS_SSL_ALERT_LEVEL_FATAL,
            MBEDTLS_SSL_ALERT_MSG_HANDSHAKE_FAILURE) == 0 &&
        PipeIsAlert(&toServer, MBEDTLS_SSL_ALERT_MSG_HANDSHAKE_FAILURE);
    PeerFree(&cli);
    return ok;
}

/* The client's send or receive fails with err in its first handshake call. It
 * sends before it receives. */
static int BioErrorHandshake(int send, int err)
{
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    if (ok) {
        *(send ? &cli.sendErr : &cli.recvErr) = err;
        ok = mbedtls_ssl_handshake(&cli.ssl) == err;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The BIO's error is returned by the call it fails */
static int BioErrors(void)
{
    static const struct {
        int send;
        int err;
    } errs[] = {
        { 0, MBEDTLS_ERR_SSL_TIMEOUT },
        { 0, MBEDTLS_ERR_NET_CONN_RESET },
        { 0, MBEDTLS_ERR_NET_RECV_FAILED },
        { 1, MBEDTLS_ERR_NET_CONN_RESET },
        { 1, MBEDTLS_ERR_NET_SEND_FAILED }
    };
    unsigned char buf[16];
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(errs) / sizeof(errs[0]); i++) {
        ok = BioErrorHandshake(errs[i].send, errs[i].err);
    }
    if (ok) {
        ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0;
        cli.sendErr = MBEDTLS_ERR_NET_SEND_FAILED;
        srv.recvErr = MBEDTLS_ERR_SSL_TIMEOUT;
        ok = ok && mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"hello",
                5) == MBEDTLS_ERR_NET_SEND_FAILED &&
            mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
                MBEDTLS_ERR_SSL_TIMEOUT;
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

/* A read goes on after a timeout, between records and inside one */
static int ReadTimeout(void)
{
    unsigned char buf[16];
    unsigned char rest[64];
    size_t restLen = 0;
    int ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0;

    if (ok) {
        mbedtls_ssl_set_bio(&srv.ssl, &srv, PipeSend, NULL, PipeRecvTimeout);
        ok = mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
                MBEDTLS_ERR_SSL_TIMEOUT && srv.timeout == 0 &&
            mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"hello",
                5) == 5 &&
            toServer.len > PARTIAL_RECORD_SZ &&
            toServer.len - PARTIAL_RECORD_SZ <= sizeof(rest);
    }
    if (ok) {
        restLen = toServer.len - PARTIAL_RECORD_SZ;
        memcpy(rest, toServer.buf + PARTIAL_RECORD_SZ, restLen);
        toServer.len = PARTIAL_RECORD_SZ;
        mbedtls_ssl_conf_read_timeout(&srv.conf, SHORT_WAIT_MS);
        ok = mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
                MBEDTLS_ERR_SSL_TIMEOUT && srv.timeout == SHORT_WAIT_MS;
        memcpy(toServer.buf + toServer.len, rest, restLen);
        toServer.len += restLen;
        ok = ok && mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) == 5 &&
            memcmp(buf, "hello", 5) == 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A read's BIO error is returned again only when it ended the connection */
static int BioErrorKept(void)
{
    static const struct {
        int err;
        int next; /* the next read's result, with no BIO error */
    } errs[] = {
        { MBEDTLS_ERR_SSL_TIMEOUT, MBEDTLS_ERR_SSL_WANT_READ },
        { MBEDTLS_ERR_NET_RECV_FAILED, MBEDTLS_ERR_NET_RECV_FAILED },
        { MBEDTLS_ERR_NET_CONN_RESET, MBEDTLS_ERR_NET_CONN_RESET }
    };
    unsigned char buf[16];
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(errs) / sizeof(errs[0]); i++) {
        ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0;
        srv.recvErr = errs[i].err;
        ok = ok && mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
            errs[i].err;
        srv.recvErr = 0;
        ok = ok && mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
            errs[i].next;
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

/* A write and a close_notify that the BIO asks to retry are sent once */
static int SendRetry(void)
{
    unsigned char buf[16];
    int ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0;

    cli.sendErr = MBEDTLS_ERR_SSL_WANT_WRITE;
    ok = ok && mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"hello",
        5) == MBEDTLS_ERR_SSL_WANT_WRITE;
    cli.sendErr = 0;
    ok = ok && mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"hello",
        5) == 5;
    cli.sendErr = MBEDTLS_ERR_SSL_WANT_WRITE;
    ok = ok && mbedtls_ssl_close_notify(&cli.ssl) ==
        MBEDTLS_ERR_SSL_WANT_WRITE;
    cli.sendErr = 0;
    ok = ok && mbedtls_ssl_close_notify(&cli.ssl) == 0 &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) == 5 &&
        memcmp(buf, "hello", 5) == 0 &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* As in Mbed TLS, a record flushed after WANT_WRITE is sent, and the next
 * write is new data */
static int FlushOutput(void)
{
    unsigned char buf[16];
    int ok = mbedtls_ssl_flush_output(NULL) == MBEDTLS_ERR_SSL_BAD_INPUT_DATA;

    mbedtls_ssl_init(&cli.ssl);
    ok = ok && mbedtls_ssl_flush_output(&cli.ssl) ==
        MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    mbedtls_ssl_free(&cli.ssl);
    ok = ok && Connect(MBEDTLS_SSL_VERIFY_NONE) == 0 &&
        mbedtls_ssl_flush_output(&cli.ssl) == 0;
    cli.sendErr = MBEDTLS_ERR_SSL_WANT_WRITE;
    ok = ok && mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"hello",
            5) == MBEDTLS_ERR_SSL_WANT_WRITE &&
        mbedtls_ssl_flush_output(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_WRITE &&
        toServer.len == 0;
    cli.sendErr = 0;
    ok = ok && mbedtls_ssl_flush_output(&cli.ssl) == 0 &&
        mbedtls_ssl_flush_output(&cli.ssl) == 0 &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) == 5 &&
        memcmp(buf, "hello", 5) == 0 &&
        mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"world", 5) == 5 &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) == 5 &&
        memcmp(buf, "world", 5) == 0 &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_WANT_READ;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The client's hello, blocked, then flushed with the send returning sendErr.
 * As in Mbed TLS, the flush returns the send's error and receives nothing. */
static int FlushHello(int sendErr)
{
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    cli.sendErr = MBEDTLS_ERR_SSL_WANT_WRITE;
    ok = ok && mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_WRITE &&
        toServer.len == 0;
    cli.sendErr = sendErr;
    cli.recvErr = MBEDTLS_ERR_NET_RECV_FAILED;
    ok = ok && mbedtls_ssl_flush_output(&cli.ssl) == sendErr &&
        (toServer.len > 0) == (sendErr == 0);
    cli.sendErr = 0;
    cli.recvErr = 0;
    return ok;
}

/* A message flushed during the handshake is sent once */
static int FlushHandshake(void)
{
    int s = 0;
    int ok = FlushHello(0) && Handshake(&s) == 0 && s == 0;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int FlushHandshakeTimeout(void)
{
    int ok = FlushHello(MBEDTLS_ERR_SSL_TIMEOUT);

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* An alert flushed before the handshake does not start it */
static int FlushAlert(void)
{
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    cli.sendErr = MBEDTLS_ERR_SSL_WANT_WRITE;
    ok = ok && mbedtls_ssl_send_alert_message(&cli.ssl,
            MBEDTLS_SSL_ALERT_LEVEL_FATAL,
            MBEDTLS_SSL_ALERT_MSG_HANDSHAKE_FAILURE) ==
        MBEDTLS_ERR_SSL_WANT_WRITE;
    cli.sendErr = 0;
    ok = ok && mbedtls_ssl_flush_output(&cli.ssl) == 0 &&
        toServer.len > 0 && toServer.buf[0] == MBEDTLS_SSL_MSG_ALERT &&
        StateIs(&cli, MBEDTLS_SSL_HELLO_REQUEST);
    PeerFree(&cli);
    return ok;
}

/* As in Mbed TLS, an alert after a write's WANT_WRITE sends the write's
 * record, not the alert, and the next write is new data */
static int SendAlertAfterWrite(void)
{
    unsigned char buf[16];
    int ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0;

    cli.sendErr = MBEDTLS_ERR_SSL_WANT_WRITE;
    ok = ok && mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"hello",
        5) == MBEDTLS_ERR_SSL_WANT_WRITE;
    cli.sendErr = 0;
    ok = ok && mbedtls_ssl_send_alert_message(&cli.ssl,
            MBEDTLS_SSL_ALERT_LEVEL_WARNING,
            MBEDTLS_SSL_ALERT_MSG_CLOSE_NOTIFY) == 0 &&
        mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"world", 5) == 5 &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) == 5 &&
        memcmp(buf, "hello", 5) == 0 &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) == 5 &&
        memcmp(buf, "world", 5) == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A length that does not fit in an int. As in Mbed TLS, a write sends at
 * most one record, so each write and read uses only RECORD_SZ bytes of buf.
 * A sanitizer report here means a write sent more than one record. */
static int LargeLength(void)
{
    static const size_t lens[] = {
        (size_t)INT_MAX + 1,
    #if SIZE_MAX > UINT_MAX
        (size_t)UINT_MAX + 1,
        (size_t)UINT_MAX + 6
    #endif /* SIZE_MAX > UINT_MAX */
    };
    static unsigned char buf[RECORD_SZ];
    size_t i;
    int ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0;

    for (i = 0; ok && i < sizeof(lens) / sizeof(lens[0]); i++) {
        ok = mbedtls_ssl_write(&cli.ssl, buf, lens[i]) == RECORD_SZ &&
            mbedtls_ssl_read(&srv.ssl, buf, lens[i]) == RECORD_SZ;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A server, and a client that offers only version and does not verify */
static int PeersVersion(mbedtls_ssl_protocol_version version)
{
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    if (ok) {
        mbedtls_ssl_conf_min_tls_version(&cli.conf, version);
        mbedtls_ssl_conf_max_tls_version(&cli.conf, version);
    }
    return ok;
}

#ifdef MBEDTLS_SSL_PROTO_TLS1_2
/* p's handshake is over with its TLS 1.2 Finished queued */
static int FinishedQueued(Peer* p)
{
    int ok;

    /* Room for the ChangeCipherSpec only */
    p->sendRoom = 6;
    ok = mbedtls_ssl_handshake(&p->ssl) == MBEDTLS_ERR_SSL_WANT_WRITE &&
        StateIs(p, MBEDTLS_SSL_HANDSHAKE_OVER);
    p->sendRoom = -1;
    return ok;
}

/* The client's TLS 1.2 Finished sent, the server's last flight next */
static int ServerFlightNext(void)
{
    return mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ;
}

/* p's handshake is over with its TLS 1.2 Finished queued, which peer waits
 * for. A flush sends the Finished once. */
static int FlushFinished(Peer* p, Peer* peer)
{
    unsigned char buf[16];

    return FinishedQueued(p) && mbedtls_ssl_flush_output(&p->ssl) == 0 &&
        mbedtls_ssl_handshake(&peer->ssl) == 0 &&
        mbedtls_ssl_read(&p->ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_WANT_READ &&
        p->tx->len == 0 &&
        mbedtls_ssl_write(&p->ssl, (const unsigned char*)"hello", 5) == 5 &&
        mbedtls_ssl_read(&peer->ssl, buf, sizeof(buf)) == 5 &&
        memcmp(buf, "hello", 5) == 0;
}

static int FlushFinishedServer(void)
{
    int ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_2) && ServerFlightNext() &&
        FlushFinished(&srv, &cli);

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */

/* The server's fatal alert, in TLS 1.3 after the client's handshake */
static int PeerAlert(mbedtls_ssl_protocol_version version)
{
    unsigned char buf[1];
    int s = 0;
    int c;
    int ok = PeersVersion(version);

    if (ok) {
        mbedtls_ssl_conf_authmode(&srv.conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        c = Handshake(&s);
        if (version == MBEDTLS_SSL_VERSION_TLS1_3) {
            ok = c == 0;
            c = mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf));
        }
        ok = ok && s == MBEDTLS_ERR_SSL_NO_CLIENT_CERTIFICATE &&
            c == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

#ifdef MBEDTLS_SSL_PROTO_TLS1_2
static int PeerAlertTls12(void)
{
    return PeerAlert(MBEDTLS_SSL_VERSION_TLS1_2);
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
static int PeerAlertTls13(void)
{
    return PeerAlert(MBEDTLS_SSL_VERSION_TLS1_3);
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */

static int SniReject(WOLFSSL* ssl, int* ad, void* arg)
{
    (void)ssl;
    (void)ad;
    (void)arg;
    return fatal_return;
}

/* A native server name callback's alert is the server's own, not a peer's */
static int OwnAlert(void)
{
    int s = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    if (ok) {
        wolfSSL_CTX_set_servername_callback(srv.conf.ctx, SniReject);
        ok = Handshake(&s) == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE &&
            s == MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int Connected(void)
{
    int s;

    return Handshake(&s) == 0 && s == 0;
}

#if defined(MBEDTLS_SSL_ALPN) || \
    (defined(MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED) && \
    defined(MBEDTLS_SSL_SRV_C))
/* The client's result after the server's fatal alert */
static int ClientAlerted(int ret, unsigned char code)
{
    WOLFSSL_ALERT_HISTORY alerts;

    return ret == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE &&
        wolfSSL_get_alert_history(cli.ssl.ssl, &alerts) == WOLFSSL_SUCCESS &&
        alerts.last_rx.level == MBEDTLS_SSL_ALERT_LEVEL_FATAL &&
        alerts.last_rx.code == code;
}
#endif /* MBEDTLS_SSL_ALPN ||
        * (MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED && MBEDTLS_SSL_SRV_C) */

/* The most a record adds with each suite: the 5-byte header, then */
static const struct {
    int suite;
    mbedtls_ssl_protocol_version version;
    int expansion;
} expansions[] = {
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    /* the content type and the tag */
    { MBEDTLS_TLS1_3_AES_128_GCM_SHA256, MBEDTLS_SSL_VERSION_TLS1_3,
        5 + 1 + 16 },
    { MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256, MBEDTLS_SSL_VERSION_TLS1_3,
        5 + 1 + 16 },
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
#ifdef MBEDTLS_SSL_PROTO_TLS1_2
    /* the explicit IV and the tag */
    { MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        MBEDTLS_SSL_VERSION_TLS1_2, 5 + 8 + 16 },
    /* the tag */
    { MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        MBEDTLS_SSL_VERSION_TLS1_2, 5 + 16 },
    /* the IV, a block of padding and the MAC */
    { MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        MBEDTLS_SSL_VERSION_TLS1_2, 5 + 16 + 16 + 32 },
    { MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        MBEDTLS_SSL_VERSION_TLS1_2, 5 + 16 + 16 + 20 },
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */
};

/* Lengths up to three blocks, as CBC padding depends on the length */
static int RecordExpansionSuite(size_t i)
{
    static const unsigned char data[48];
    const int suites[] = { expansions[i].suite, 0 };
    const int want = expansions[i].expansion;
    size_t before;
    size_t len;
    size_t most = 0;
    int ok = PeersVersion(expansions[i].version);

    if (ok) {
        mbedtls_ssl_conf_ciphersuites(&cli.conf, suites);
        ok = mbedtls_ssl_get_record_expansion(&cli.ssl) == 5 && Connected() &&
            mbedtls_ssl_get_ciphersuite_id_from_ssl(&cli.ssl) == suites[0] &&
            mbedtls_ssl_get_record_expansion(&cli.ssl) == want &&
            mbedtls_ssl_get_record_expansion(&srv.ssl) == want;
    }
    for (len = 1; ok && len <= sizeof(data); len++) {
        before = toServer.len;
        ok = mbedtls_ssl_write(&cli.ssl, data, len) == (int)len;
        if (ok && toServer.len - before - len > most) {
            most = toServer.len - before - len;
        }
    }
    if (!ok || most != (size_t)want) {
        printf("FAIL: %s: most added %zu, expected %d\n",
            mbedtls_ssl_get_ciphersuite_name(suites[0]), most, want);
        ok = 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int RecordExpansion(void)
{
    size_t i;
    int ok = mbedtls_ssl_get_record_expansion(NULL) ==
        MBEDTLS_ERR_SSL_BAD_INPUT_DATA;

    /* Suites wolfSSL is built without are skipped */
    for (i = 0; ok && i < sizeof(expansions) / sizeof(expansions[0]); i++) {
        ok = mbedtls_ssl_ciphersuite_from_id(expansions[i].suite) == NULL ||
            RecordExpansionSuite(i);
    }
    return ok;
}

/* close_notify sent in part, then the rest after WANT_WRITE, as one record */
static int SendAlertRetry(mbedtls_ssl_protocol_version version)
{
    unsigned char buf[16];
    size_t before = 0;
    int ok = PeersVersion(version) && Connected();

    if (ok) {
        before = toServer.len;
        cli.sendRoom = 3;
        ok = mbedtls_ssl_send_alert_message(&cli.ssl,
            MBEDTLS_SSL_ALERT_LEVEL_WARNING,
            MBEDTLS_SSL_ALERT_MSG_CLOSE_NOTIFY) ==
            MBEDTLS_ERR_SSL_WANT_WRITE && toServer.len == before + 3;
        cli.sendRoom = -1;
    }
    ok = ok && mbedtls_ssl_send_alert_message(&cli.ssl,
            MBEDTLS_SSL_ALERT_LEVEL_WARNING,
            MBEDTLS_SSL_ALERT_MSG_CLOSE_NOTIFY) == 0 &&
        toServer.len - before ==
            2 + (size_t)mbedtls_ssl_get_record_expansion(&cli.ssl) &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY &&
        toServer.len == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* close_notify, and a fatal alert, after which wolfSSL sends nothing more */
static int SendAlertPeer(void)
{
    unsigned char buf[16];
    int ok = 1;
    int ret;

#ifdef MBEDTLS_SSL_PROTO_TLS1_2
    ok = SendAlertRetry(MBEDTLS_SSL_VERSION_TLS1_2);
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    ok = ok && SendAlertRetry(MBEDTLS_SSL_VERSION_TLS1_3);
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
    ok = ok && Connect(MBEDTLS_SSL_VERIFY_NONE) == 0 &&
        mbedtls_ssl_send_alert_message(&srv.ssl,
            MBEDTLS_SSL_ALERT_LEVEL_FATAL,
            MBEDTLS_SSL_ALERT_MSG_ACCESS_DENIED) == 0;
    if (ok) {
        ret = mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf));
        ok = ret < 0 && !Waiting(ret) &&
            mbedtls_ssl_write(&srv.ssl, (const unsigned char*)"x", 1) ==
                MBEDTLS_ERR_SSL_CONN_EOF;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* WANT_WRITE, not the verify error, from an alert after a failed verify */
static int SendAlertVerifyFailed(void)
{
    size_t before = 0;
    int s;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, "wrong.example.org") == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        Handshake(&s) == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;

    if (ok) {
        before = toServer.len;
        cli.sendErr = MBEDTLS_ERR_SSL_WANT_WRITE;
        ok = mbedtls_ssl_send_alert_message(&cli.ssl,
            MBEDTLS_SSL_ALERT_LEVEL_FATAL, MBEDTLS_SSL_ALERT_MSG_BAD_CERT) ==
            MBEDTLS_ERR_SSL_WANT_WRITE && toServer.len == before;
        cli.sendErr = 0;
    }
    ok = ok && mbedtls_ssl_send_alert_message(&cli.ssl,
            MBEDTLS_SSL_ALERT_LEVEL_FATAL, MBEDTLS_SSL_ALERT_MSG_BAD_CERT) ==
            0 && toServer.len > before;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The handshake sends the rest of the application's fatal alert, then ends */
static int SendAlertHandshake(void)
{
    size_t before = 0;
    int ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_3) &&
        mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ;

    if (ok) {
        before = toServer.len;
        cli.sendRoom = 3;
        ok = mbedtls_ssl_send_alert_message(&cli.ssl,
            MBEDTLS_SSL_ALERT_LEVEL_FATAL,
            MBEDTLS_SSL_ALERT_MSG_HANDSHAKE_FAILURE) ==
            MBEDTLS_ERR_SSL_WANT_WRITE;
        cli.sendRoom = -1;
    }
    ok = ok && mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_CONN_EOF &&
        toServer.len == before + 7 &&
        mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_CONN_EOF;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The size of p's first record, header included */
static size_t RecordSize(const Pipe* p)
{
    return (p->len >= 5) ? 5 + ((size_t)p->buf[3] << 8 | p->buf[4]) : 0;
}

/* As in Mbed TLS, an alert after a handshake message's WANT_WRITE sends only
 * that message, not the rest of the flight. The next call sends the alert,
 * and the client's handshake fails. */
static int SendAlertFlight(void)
{
    int c = 0;
    int ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_3) &&
        mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ;

    srv.sendErr = MBEDTLS_ERR_SSL_WANT_WRITE;
    ok = ok && mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_WRITE &&
        toClient.len == 0;
    srv.sendErr = 0;
    ok = ok && mbedtls_ssl_send_alert_message(&srv.ssl,
            MBEDTLS_SSL_ALERT_LEVEL_FATAL,
            MBEDTLS_SSL_ALERT_MSG_HANDSHAKE_FAILURE) == 0 &&
        toClient.buf[0] == MBEDTLS_SSL_MSG_HANDSHAKE &&
        toClient.len == RecordSize(&toClient) &&
        mbedtls_ssl_send_alert_message(&srv.ssl,
            MBEDTLS_SSL_ALERT_LEVEL_FATAL,
            MBEDTLS_SSL_ALERT_MSG_HANDSHAKE_FAILURE) == 0 &&
        toClient.len > RecordSize(&toClient);
    if (ok) {
        c = mbedtls_ssl_handshake(&cli.ssl);
        ok = c != 0 && !Waiting(c);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Takes none of the data, with no error */
static int SendNothing(void* ctx, const unsigned char* buf, size_t len)
{
    (void)ctx;
    (void)buf;
    (void)len;
    return 0;
}

/* p's handshake alert: WANT_WRITE only while the BIO returns it, then want */
static int HandshakeAlertBlocked(Peer* p, Peer* peer, int sendErr, int want)
{
    size_t before = p->tx->len;
    int ok;

    p->sendRoom = 3;
    ok = mbedtls_ssl_handshake(&p->ssl) == MBEDTLS_ERR_SSL_WANT_WRITE &&
        p->tx->len == before + 3 &&
        mbedtls_ssl_handshake(&p->ssl) == MBEDTLS_ERR_SSL_WANT_WRITE &&
        mbedtls_ssl_handshake(&peer->ssl) == MBEDTLS_ERR_SSL_WANT_READ;
    p->sendRoom = -1;
    mbedtls_ssl_set_bio(&p->ssl, p, SendNothing, PipeRecv, NULL);
    ok = ok && mbedtls_ssl_handshake(&p->ssl) == want;
    mbedtls_ssl_set_bio(&p->ssl, p, PipeSend, PipeRecv, NULL);
    p->sendErr = sendErr;
    return ok &&
        mbedtls_ssl_handshake(&p->ssl) == ((sendErr != 0) ? sendErr : want);
}

/* The client's alert after a failed verify, with its BIO blocked */
static int VerifyAlertBlocked(void)
{
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, "wrong.example.org") == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        HandshakeAlertBlocked(&cli, &srv, 0,
            MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) &&
        mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

#ifdef MBEDTLS_SSL_MAX_FRAGMENT_LENGTH
/* Each end's code, and the most data per record each then sends */
static const struct {
    unsigned char cliCode;
    unsigned char srvCode;
    int cliMax;
    int srvMax;
} maxFrags[] = {
    { MBEDTLS_SSL_MAX_FRAG_LEN_NONE, MBEDTLS_SSL_MAX_FRAG_LEN_NONE,
        RECORD_SZ, RECORD_SZ },
    /* The server takes the length its client asks for */
    { MBEDTLS_SSL_MAX_FRAG_LEN_512, MBEDTLS_SSL_MAX_FRAG_LEN_NONE, 512, 512 },
    /* and limits what it sends to its own */
    { MBEDTLS_SSL_MAX_FRAG_LEN_NONE, MBEDTLS_SSL_MAX_FRAG_LEN_1024,
        RECORD_SZ, 1024 },
    { MBEDTLS_SSL_MAX_FRAG_LEN_2048, MBEDTLS_SSL_MAX_FRAG_LEN_4096,
        2048, 2048 },
    { MBEDTLS_SSL_MAX_FRAG_LEN_4096, MBEDTLS_SSL_MAX_FRAG_LEN_512, 4096, 512 }
};

/* One record each way. Each write sends one record of at most the max. */
static int SendMax(Peer* from, Peer* to, int max)
{
    static unsigned char buf[RECORD_SZ + 1];

    return mbedtls_ssl_get_max_out_record_payload(&from->ssl) == max &&
        mbedtls_ssl_write(&from->ssl, buf, sizeof(buf)) == max &&
        mbedtls_ssl_read(&to->ssl, buf, sizeof(buf)) == max &&
        mbedtls_ssl_get_bytes_avail(&to->ssl) == 0;
}

static int MaxFragLenVersion(mbedtls_ssl_protocol_version version)
{
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(maxFrags) / sizeof(maxFrags[0]); i++) {
        ok = PeersVersion(version) &&
            mbedtls_ssl_conf_max_frag_len(&cli.conf, maxFrags[i].cliCode) ==
                0 &&
            mbedtls_ssl_conf_max_frag_len(&srv.conf, maxFrags[i].srvCode) ==
                0 &&
            Connected() &&
            SendMax(&cli, &srv, maxFrags[i].cliMax) &&
            SendMax(&srv, &cli, maxFrags[i].srvMax);
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

static int MaxFragLenTls12(void)
{
    return MaxFragLenVersion(MBEDTLS_SSL_VERSION_TLS1_2);
}

static int MaxFragLenTls13(void)
{
    return MaxFragLenVersion(MBEDTLS_SSL_VERSION_TLS1_3);
}

/* The server's first write completes the handshake, then uses its result */
static int MaxFragLenWriteFirst(void)
{
    static unsigned char buf[RECORD_SZ + 1];
    int c = MBEDTLS_ERR_SSL_WANT_READ;
    int w = MBEDTLS_ERR_SSL_WANT_READ;
    int i;
    int ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_2) &&
        mbedtls_ssl_conf_max_frag_len(&cli.conf,
            MBEDTLS_SSL_MAX_FRAG_LEN_512) == 0;

    for (i = 0; ok && i < MAX_STEPS && Waiting(w); i++) {
        if (Waiting(c)) {
            c = mbedtls_ssl_handshake(&cli.ssl);
        }
        w = mbedtls_ssl_write(&srv.ssl, buf, sizeof(buf));
    }
    ok = ok && w == 512 && mbedtls_ssl_handshake(&cli.ssl) == 0 &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) == 512 &&
        mbedtls_ssl_get_bytes_avail(&cli.ssl) == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int MaxFragLenInvalid(void)
{
    int ok;

    PeerInit(&cli, MBEDTLS_SSL_IS_CLIENT);
    ok = mbedtls_ssl_conf_max_frag_len(NULL, MBEDTLS_SSL_MAX_FRAG_LEN_512) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_max_frag_len(&cli.conf,
            MBEDTLS_SSL_MAX_FRAG_LEN_INVALID) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_get_max_out_record_payload(NULL) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    PeerFree(&cli);
    return ok;
}
#endif /* MBEDTLS_SSL_MAX_FRAGMENT_LENGTH */

#ifdef MBEDTLS_SSL_KEYING_MATERIAL_EXPORT
#define EXPORT_SZ 24

/* An export by each end, which must match */
static int ExportBoth(unsigned char* key, size_t keyLen, const char* label,
    const unsigned char* context, size_t contextLen, int useContext)
{
    static unsigned char srvKey[MBEDTLS_SSL_EXPORT_MAX_KEY_LEN];
    size_t labelLen = strlen(label);

    return mbedtls_ssl_export_keying_material(&cli.ssl, key, keyLen, label,
            labelLen, context, contextLen, useContext) == 0 &&
        mbedtls_ssl_export_keying_material(&srv.ssl, srvKey, keyLen, label,
            labelLen, context, contextLen, useContext) == 0 &&
        memcmp(key, srvKey, keyLen) == 0;
}

/* TLS 1.2 tells no context from an empty one, TLS 1.3 does not */
static int ExportVersion(mbedtls_ssl_protocol_version version)
{
    static const unsigned char context[] = "context";
    static unsigned char large[MBEDTLS_SSL_EXPORT_MAX_KEY_LEN];
    unsigned char key[EXPORT_SZ];
    unsigned char other[EXPORT_SZ];
    unsigned char noContext[EXPORT_SZ];
    int ok = PeersVersion(version) &&
        mbedtls_ssl_export_keying_material(&cli.ssl, key, sizeof(key),
            "label", 5, NULL, 0, 0) == MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        Connected() &&
        ExportBoth(key, sizeof(key), "label", context, sizeof(context), 1) &&
        ExportBoth(other, sizeof(other), "label2", context, sizeof(context),
            1) &&
        memcmp(key, other, sizeof(key)) != 0 &&
        ExportBoth(other, sizeof(other), "label", context, 1, 1) &&
        memcmp(key, other, sizeof(key)) != 0 &&
        ExportBoth(other, sizeof(other), "label", NULL, 0, 1) &&
        ExportBoth(noContext, sizeof(noContext), "label", context,
            sizeof(context), 0) &&
        (memcmp(other, noContext, sizeof(other)) == 0) ==
            (version == MBEDTLS_SSL_VERSION_TLS1_3) &&
        ExportBoth(large, sizeof(large), "label", NULL, 0, 0) &&
        mbedtls_ssl_export_keying_material(&cli.ssl, large,
            sizeof(large) + 1, "label", 5, NULL, 0, 0) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int ExportTls12(void)
{
    return ExportVersion(MBEDTLS_SSL_VERSION_TLS1_2);
}

static int ExportTls13(void)
{
    return ExportVersion(MBEDTLS_SSL_VERSION_TLS1_3);
}

/* Mbed TLS's limits: TLS 1.2 context and TLS 1.3 label lengths */
static int ExportLimits(void)
{
    static unsigned char input[65536];
    unsigned char key[EXPORT_SZ];
    int ok = mbedtls_ssl_export_keying_material(NULL, key, sizeof(key),
            "label", 5, NULL, 0, 0) == MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        PeersVersion(MBEDTLS_SSL_VERSION_TLS1_2) && Connected() &&
        mbedtls_ssl_export_keying_material(&cli.ssl, key, sizeof(key),
            "label", 5, input, sizeof(input), 1) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA;

    PeerFree(&cli);
    PeerFree(&srv);
    ok = ok && PeersVersion(MBEDTLS_SSL_VERSION_TLS1_3) && Connected() &&
        mbedtls_ssl_export_keying_material(&cli.ssl, key, sizeof(key),
            (const char*)input, 250, NULL, 0, 0) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* MBEDTLS_SSL_KEYING_MATERIAL_EXPORT */

#ifdef MBEDTLS_SSL_ALPN
static const char* const alpnH2[] = { "h2", "http/1.1", NULL };
static const char* const alpnHttp[] = { "http/1.1", "h2", NULL };
static const char* const alpnMqtt[] = { "x-amzn-mqtt-ca", NULL };

/* Each end's list, the protocol both get, or the server's error */
static const struct {
    const char* const* cli;
    const char* const* srv;
    const char* want;
    int srvRet;
} alpns[] = {
    { alpnH2, alpnH2, "h2", 0 },
    { alpnHttp, alpnH2, "http/1.1", 0 },
    { alpnH2, alpnHttp, "h2", 0 },
    { alpnH2, NULL, NULL, 0 },
    { NULL, alpnH2, NULL, 0 },
    { alpnMqtt, alpnH2, NULL, MBEDTLS_ERR_SSL_NO_APPLICATION_PROTOCOL }
};

/* As in Mbed TLS, the protocol is a pointer into the end's own list */
static int AlpnIs(const mbedtls_ssl_context* ssl, const char* want)
{
    const char* const* list = mbedtls_ssl_context_get_config(ssl)->alpn_list;
    const char* got = mbedtls_ssl_get_alpn_protocol(ssl);

    for (; got != NULL && list != NULL && *list != NULL; list++) {
        if (got == *list) {
            return want != NULL && strcmp(got, want) == 0;
        }
    }
    return got == NULL && want == NULL;
}

static int AlpnConf(Peer* p, const char* const* protos)
{
    return protos == NULL ||
        mbedtls_ssl_conf_alpn_protocols(&p->conf, protos) == 0;
}

/* The client's result after the server's no_application_protocol alert */
static int AlpnAlert(int ret)
{
    return ClientAlerted(ret, MBEDTLS_SSL_ALERT_MSG_NO_APPLICATION_PROTOCOL);
}

/* The server's BIO blocks during the alert, then sends it or fails */
static int AlpnAlertBlocked(mbedtls_ssl_protocol_version version,
    int sendErr)
{
    int ok = PeersVersion(version) && AlpnConf(&cli, alpnMqtt) &&
        AlpnConf(&srv, alpnH2) &&
        mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        HandshakeAlertBlocked(&srv, &cli, sendErr,
            MBEDTLS_ERR_SSL_NO_APPLICATION_PROTOCOL) &&
        (sendErr != 0 || AlpnAlert(mbedtls_ssl_handshake(&cli.ssl)));

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int AlpnVersion(mbedtls_ssl_protocol_version version)
{
    size_t i;
    int c = 0;
    int s = 0;
    int ok = 1;

    for (i = 0; ok && i < sizeof(alpns) / sizeof(alpns[0]); i++) {
        ok = PeersVersion(version) && AlpnConf(&cli, alpns[i].cli) &&
            AlpnConf(&srv, alpns[i].srv);
        if (ok) {
            c = Handshake(&s);
            ok = s == alpns[i].srvRet &&
                ((s == 0) ? c == 0 : AlpnAlert(c)) &&
                AlpnIs(&cli.ssl, alpns[i].want) &&
                AlpnIs(&srv.ssl, alpns[i].want);
        }
        if (!ok) {
            printf("FAIL: ALPN case %zu: client %d, server %d\n", i, c, s);
        }
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok && AlpnAlertBlocked(version, 0) &&
        AlpnAlertBlocked(version, MBEDTLS_ERR_NET_SEND_FAILED);
}

#ifdef MBEDTLS_SSL_PROTO_TLS1_2
static int AlpnTls12(void)
{
    return AlpnVersion(MBEDTLS_SSL_VERSION_TLS1_2);
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */

/* A handshake on new connection objects, which have no protocol before it */
static int AlpnHandshake(const char* want)
{
    int s;

    memset(&toClient, 0, sizeof(toClient));
    memset(&toServer, 0, sizeof(toServer));
    return mbedtls_ssl_get_alpn_protocol(&cli.ssl) == NULL &&
        mbedtls_ssl_get_alpn_protocol(&srv.ssl) == NULL &&
        Handshake(&s) == 0 && s == 0 && AlpnIs(&cli.ssl, want) &&
        AlpnIs(&srv.ssl, want);
}

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
static int AlpnTls13(void)
{
    return AlpnVersion(MBEDTLS_SSL_VERSION_TLS1_3);
}

#if defined(PSA_WANT_ECC_SECP_R1_256) && defined(PSA_WANT_ECC_SECP_R1_384)
/* The server picks again from the ClientHello after a HelloRetryRequest */
static int AlpnRetry(void)
{
    int cliGroups[] = { WOLFSSL_ECC_SECP256R1, WOLFSSL_ECC_SECP384R1 };
    int srvGroups[] = { WOLFSSL_ECC_SECP384R1 };
    int s;
    int ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_3) &&
        wolfSSL_CTX_set_groups(cli.conf.ctx, cliGroups, 2) ==
            WOLFSSL_SUCCESS &&
        wolfSSL_CTX_set_groups(srv.conf.ctx, srvGroups, 1) ==
            WOLFSSL_SUCCESS &&
        mbedtls_ssl_conf_alpn_protocols(&cli.conf, alpnHttp) == 0 &&
        mbedtls_ssl_conf_alpn_protocols(&srv.conf, alpnH2) == 0 &&
        mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        PipeHas(&toClient, HRR_RANDOM) &&
        Handshake(&s) == 0 && s == 0 && AlpnIs(&cli.ssl, "http/1.1") &&
        AlpnIs(&srv.ssl, "http/1.1");

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* PSA_WANT_ECC_SECP_R1_256 && PSA_WANT_ECC_SECP_R1_384 */
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */

/* Each new connection has the list: setup, reset, new host name */
static int AlpnNewConnection(void)
{
    int ok;

    PeerInit(&cli, MBEDTLS_SSL_IS_CLIENT);
    ok = PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        mbedtls_ssl_conf_alpn_protocols(&srv.conf, alpnH2) == 0 &&
        mbedtls_ssl_config_defaults(&cli.conf, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
        mbedtls_ssl_conf_alpn_protocols(&cli.conf, alpnHttp) == 0;
    if (ok) {
        mbedtls_ssl_conf_ca_chain(&cli.conf, &ca, NULL);
        ok = mbedtls_ssl_setup(&cli.ssl, &cli.conf) == 0 &&
            mbedtls_ssl_set_hostname(&cli.ssl, HOST_NAME) == 0 &&
            AlpnHandshake("http/1.1") &&
            mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
            mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
            AlpnHandshake("http/1.1") &&
            mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
            mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
            mbedtls_ssl_set_hostname(&cli.ssl, HOST_NAME) == 0 &&
            AlpnHandshake("http/1.1");
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* 65535 bytes of extensions, less the ALPN extension's headers */
#define ALPN_LIST_MAX (MBEDTLS_SSL_MAX_ALPN_LIST_LEN - 6)

/* Name and list limits. A failed call keeps the list set before. */
static int AlpnInput(void)
{
    /* 256 bytes: name + 1 is the longest name */
    static char name[MBEDTLS_SSL_MAX_ALPN_NAME_LEN + 2];
    static const char* const tooLong[] = { name, NULL };
    static const char* const longest[] = { name + 1, NULL };
    static const char* const empty[] = { "h2", "", NULL };
    static const char* const comma[] = { "h2,http/1.1", NULL };
    /* As many longest names as fit, then one that fills the rest */
    static const char* most[ALPN_LIST_MAX /
        (MBEDTLS_SSL_MAX_ALPN_NAME_LEN + 1) + 2];
    static const char* many[WOLFSSL_MAX_ALPN_NUMBER + 2];
    const size_t n = sizeof(most) / sizeof(most[0]) - 2;
    const char* rest = name + sizeof(name) -
        (ALPN_LIST_MAX - n * (MBEDTLS_SSL_MAX_ALPN_NAME_LEN + 1));
    size_t i;
    int ok;

    memset(name, 'a', sizeof(name) - 1);
    for (i = 0; i < n; i++) {
        most[i] = name + 1;
    }
    most[n] = rest;
    for (i = 0; i < sizeof(many) / sizeof(many[0]) - 1; i++) {
        many[i] = "a";
    }
    ok = mbedtls_ssl_conf_alpn_protocols(NULL, alpnH2) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_get_alpn_protocol(NULL) == NULL &&
        PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        mbedtls_ssl_conf_alpn_protocols(&cli.conf, most) == 0 &&
        mbedtls_ssl_conf_alpn_protocols(&cli.conf, longest) == 0 &&
        mbedtls_ssl_conf_alpn_protocols(&srv.conf, longest) == 0;
    most[n] = rest - 1;
    ok = ok &&
        mbedtls_ssl_conf_alpn_protocols(&cli.conf, empty) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_alpn_protocols(&cli.conf, tooLong) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_alpn_protocols(&cli.conf, most) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_alpn_protocols(&cli.conf, comma) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_alpn_protocols(&cli.conf, many) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        AlpnHandshake(name + 1) &&
        mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
        mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
        mbedtls_ssl_conf_alpn_protocols(&cli.conf, NULL) == 0 &&
        AlpnHandshake(NULL);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A new client context from cli.conf. *n gets the setup's allocations. */
static int AlpnSetup(int* n)
{
    int ret;

    mbedtls_ssl_free(&cli.ssl);
    mbedtls_ssl_init(&cli.ssl);
    mbedtls_ssl_set_bio(&cli.ssl, &cli, PipeSend, PipeRecv, NULL);
    allocs = 0;
    ret = mbedtls_ssl_setup(&cli.ssl, &cli.conf);
    *n = allocs;
    return ret;
}

/* Each allocation the list adds to setup fails in turn */
static int AlpnNoMemory(void)
{
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    int before = 0;
    int n = 0;
    int tried = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        mbedtls_ssl_conf_alpn_protocols(&srv.conf, alpnH2) == 0;

    (void)wolfSSL_GetAllocators(&realMalloc, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailMalloc, ff, rf);
    ok = ok && AlpnSetup(&before) == 0 &&
        mbedtls_ssl_conf_alpn_protocols(&cli.conf, alpnHttp) == 0 &&
        AlpnSetup(&n) == 0 && n > before;
    for (failAt = before + 1; ok && failAt <= n; failAt++) {
        ok = AlpnSetup(&tried) == MBEDTLS_ERR_SSL_ALLOC_FAILED;
    }
    failAt = 0;
    (void)wolfSSL_SetAllocators(realMalloc, ff, rf);
    ok = ok && AlpnSetup(&tried) == 0 && AlpnHandshake("http/1.1");
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A list of names of bytes in all, with a length byte for each */
static const char* const* AlpnNames(size_t bytes)
{
    static char name[MBEDTLS_SSL_MAX_ALPN_NAME_LEN + 1];
    static const char* names[ALPN_LIST_MAX /
        (MBEDTLS_SSL_MAX_ALPN_NAME_LEN + 1) + 3];
    size_t n = 0;
    size_t len;

    memset(name, 'a', sizeof(name) - 1);
    while (bytes > 0 && n < sizeof(names) / sizeof(names[0]) - 1) {
        len = bytes - 1;
        /* One byte more than the longest name takes two names */
        if (len == MBEDTLS_SSL_MAX_ALPN_NAME_LEN + 1) {
            len -= 2;
        }
        else if (len > MBEDTLS_SSL_MAX_ALPN_NAME_LEN) {
            len = MBEDTLS_SSL_MAX_ALPN_NAME_LEN;
        }
        names[n++] = name + sizeof(name) - 1 - len;
        bytes -= len + 1;
    }
    names[n] = NULL;
    return names;
}

/* The client's first handshake call, with names of bytes in all. *len gets
 * the length of the record it sent. */
static int AlpnHello(mbedtls_ssl_protocol_version version, size_t bytes,
    size_t* len)
{
    int ret = -1;

    memset(&toClient, 0, sizeof(toClient));
    memset(&toServer, 0, sizeof(toServer));
    if (PeersVersion(version) && AlpnConf(&cli, AlpnNames(bytes))) {
        ret = mbedtls_ssl_handshake(&cli.ssl);
    }
    *len = (toServer.len >= 5) ?
        ((size_t)toServer.buf[3] << 8 | toServer.buf[4]) : 0;
    return ret;
}

/* As in Mbed TLS, a ClientHello longer than a record fails before any of it
 * is sent. The longest list makes one of more than 64 KB. */
static int AlpnHelloLong(mbedtls_ssl_protocol_version version)
{
    size_t base = 0;
    size_t len = 0;
    size_t fill;
    int s = 0;
    int ok = AlpnHello(version, 2, &base) == MBEDTLS_ERR_SSL_WANT_READ &&
        base > 0 && base < MBEDTLS_SSL_OUT_CONTENT_LEN;

    PeerFree(&cli);
    PeerFree(&srv);
    /* The names that fill the record */
    fill = 2 + MBEDTLS_SSL_OUT_CONTENT_LEN - base;
    ok = ok && AlpnHello(version, fill, &len) == MBEDTLS_ERR_SSL_WANT_READ &&
        len == MBEDTLS_SSL_OUT_CONTENT_LEN && toServer.len == 5 + len &&
        Handshake(&s) == 0 && s == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    ok = ok && AlpnHello(version, fill + 1, &len) ==
            MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL && toServer.len == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    ok = ok && AlpnHello(version, ALPN_LIST_MAX, &len) ==
            MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL && toServer.len == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

#ifdef MBEDTLS_SSL_PROTO_TLS1_2
static int AlpnHelloTls12(void)
{
    return AlpnHelloLong(MBEDTLS_SSL_VERSION_TLS1_2);
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
static int AlpnHelloTls13(void)
{
    return AlpnHelloLong(MBEDTLS_SSL_VERSION_TLS1_3);
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
#endif /* MBEDTLS_SSL_ALPN */

#ifdef MBEDTLS_SSL_RENEGOTIATION
/* Counts the handshakes that verified the server's certificate */
static int CountVerify(void* ctx, mbedtls_x509_crt* crt, int depth,
    uint32_t* flags)
{
    (void)crt;
    (void)flags;
    if (depth == 0) {
        (*(int*)ctx)++;
    }
    return 0;
}

/* TLS 1.2 peers connected, renegotiation left at the default where off.
 * *verified counts the client's handshakes. */
static int RenegoPeers(int cliReneg, int srvReneg, const int* suites,
    int* verified)
{
    int s = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    *verified = 0;
    if (ok) {
        mbedtls_ssl_conf_max_tls_version(&cli.conf,
            MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_ciphersuites(&cli.conf, suites);
        mbedtls_ssl_conf_verify(&cli.conf, CountVerify, verified);
        if (cliReneg == MBEDTLS_SSL_RENEGOTIATION_ENABLED) {
            mbedtls_ssl_conf_renegotiation(&cli.conf, cliReneg);
        }
        if (srvReneg == MBEDTLS_SSL_RENEGOTIATION_ENABLED) {
            mbedtls_ssl_conf_renegotiation(&srv.conf, srvReneg);
        }
        ok = Handshake(&s) == 0 && s == 0 && *verified == 1;
    }
    return ok;
}

/* Renegotiation on at both ends */
static int RenegoPeersOn(int* verified)
{
    return RenegoPeers(MBEDTLS_SSL_RENEGOTIATION_ENABLED,
        MBEDTLS_SSL_RENEGOTIATION_ENABLED, NULL, verified);
}

/* One message each way, the reads going on with a renegotiation */
static int Exchange(void)
{
    unsigned char c[8];
    unsigned char s[8];
    int cRet = MBEDTLS_ERR_SSL_WANT_READ;
    int sRet = MBEDTLS_ERR_SSL_WANT_READ;
    int i;

    if (mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"ping", 4) != 4 ||
            mbedtls_ssl_write(&srv.ssl, (const unsigned char*)"pong",
                4) != 4) {
        return 0;
    }
    for (i = 0; i < MAX_STEPS && (Waiting(cRet) || Waiting(sRet)); i++) {
        if (Waiting(cRet)) {
            cRet = mbedtls_ssl_read(&cli.ssl, c, sizeof(c));
        }
        if (Waiting(sRet)) {
            sRet = mbedtls_ssl_read(&srv.ssl, s, sizeof(s));
        }
    }
    return cRet == 4 && memcmp(c, "pong", 4) == 0 && sRet == 4 &&
        memcmp(s, "ping", 4) == 0;
}

/* Reads on both ends until neither has a handshake to finish */
static int Settle(void)
{
    unsigned char buf[8];
    int i;

    for (i = 0; i < MAX_STEPS && (!mbedtls_ssl_is_handshake_over(&cli.ssl) ||
            !mbedtls_ssl_is_handshake_over(&srv.ssl)); i++) {
        (void)mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf));
        (void)mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf));
    }
    return mbedtls_ssl_is_handshake_over(&cli.ssl) &&
        mbedtls_ssl_is_handshake_over(&srv.ssl);
}

/* p's renegotiation, with its peer reading, until it is not waiting */
static int RenegoRun(Peer* p, Peer* peer)
{
    unsigned char buf[8];
    int ret = mbedtls_ssl_renegotiate(&p->ssl);
    int i;

    for (i = 0; i < MAX_STEPS && Waiting(ret); i++) {
        (void)mbedtls_ssl_read(&peer->ssl, buf, sizeof(buf));
        ret = mbedtls_ssl_renegotiate(&p->ssl);
    }
    return ret;
}

/* A call after WANT_READ goes on with the client's renegotiation */
static int RenegoClient(void)
{
    int verified;
    int ok = RenegoPeersOn(&verified) &&
        mbedtls_ssl_renegotiate(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        !mbedtls_ssl_is_handshake_over(&cli.ssl) &&
        StateIs(&cli, MBEDTLS_SSL_CLIENT_HELLO) &&
        RenegoRun(&cli, &srv) == 0 && verified == 2 &&
        StateIs(&cli, MBEDTLS_SSL_HANDSHAKE_OVER) &&
        StateIs(&srv, MBEDTLS_SSL_HANDSHAKE_OVER) && Exchange();

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The rest of a write is sent first, then the ClientHello */
static int RenegoClientQueued(void)
{
    int verified;
    int ok = RenegoPeersOn(&verified);

    cli.sendRoom = 3;
    ok = ok && mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"ping",
        4) == MBEDTLS_ERR_SSL_WANT_WRITE;
    cli.sendRoom = -1;
    ok = ok && RenegoRun(&cli, &srv) == 0 && verified == 2 && Exchange();
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Data before the server's reply: WAITING_SERVER_HELLO_RENEGO, then read */
static int RenegoClientData(void)
{
    unsigned char buf[8];
    int verified;
    int ok = RenegoPeersOn(&verified) &&
        mbedtls_ssl_renegotiate(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_write(&srv.ssl, (const unsigned char*)"pong", 4) == 4 &&
        mbedtls_ssl_renegotiate(&cli.ssl) ==
            MBEDTLS_ERR_SSL_WAITING_SERVER_HELLO_RENEGO &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) == 4 &&
        memcmp(buf, "pong", 4) == 0 &&
        RenegoRun(&cli, &srv) == 0 && verified == 2 && Exchange();

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* HelloRequest, its rest after WANT_WRITE, then the reads renegotiate */
static int RenegoServer(void)
{
    int verified;
    int ok = RenegoPeersOn(&verified);

    srv.sendRoom = 3;
    ok = ok && mbedtls_ssl_renegotiate(&srv.ssl) ==
            MBEDTLS_ERR_SSL_WANT_WRITE &&
        toClient.len == 3;
    srv.sendRoom = -1;
    ok = ok && mbedtls_ssl_renegotiate(&srv.ssl) == 0 &&
        toClient.len == RecordSize(&toClient) &&
        mbedtls_ssl_is_handshake_over(&srv.ssl) &&
        Exchange() && Settle() && verified == 2 && Exchange();
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* By default the client refuses with a warning alert and goes on. The
 * server goes on too: the enforced and period settings do nothing. */
static int RenegoRefused(void)
{
    static const unsigned char period[8] = { 0, 0, 0, 0, 0, 0, 0, 1 };
    int verified;
    int ok = RenegoPeers(MBEDTLS_SSL_RENEGOTIATION_DISABLED,
        MBEDTLS_SSL_RENEGOTIATION_ENABLED, NULL, &verified);

    mbedtls_ssl_conf_renegotiation_enforced(&srv.conf, 0);
    mbedtls_ssl_conf_renegotiation_period(&srv.conf, period);
    ok = ok && mbedtls_ssl_renegotiate(&srv.ssl) == 0 && Exchange() &&
        Exchange() && verified == 1 && mbedtls_ssl_is_handshake_over(&cli.ssl);

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The server refuses: its config applies from the next handshake. As in
 * Mbed TLS, the client waits for the ServerHello and reads. */
static int RenegoRefusedServer(void)
{
    unsigned char buf[8];
    int verified;
    int ok = RenegoPeers(MBEDTLS_SSL_RENEGOTIATION_ENABLED,
        MBEDTLS_SSL_RENEGOTIATION_DISABLED, NULL, &verified);

    if (ok) {
        mbedtls_ssl_conf_renegotiation(&srv.conf,
            MBEDTLS_SSL_RENEGOTIATION_ENABLED);
        ok = mbedtls_ssl_renegotiate(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
            mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
                MBEDTLS_ERR_SSL_WANT_READ &&
            mbedtls_ssl_is_handshake_over(&srv.ssl) &&
            mbedtls_ssl_renegotiate(&cli.ssl) ==
                MBEDTLS_ERR_SSL_WAITING_SERVER_HELLO_RENEGO &&
            mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"ping", 4) ==
                MBEDTLS_ERR_SSL_WAITING_SERVER_HELLO_RENEGO &&
            mbedtls_ssl_write(&srv.ssl, (const unsigned char*)"pong",
                4) == 4 &&
            mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) == 4 &&
            memcmp(buf, "pong", 4) == 0 && verified == 1;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Off by default: wolfSSL frees the handshake resources, keys included */
static int RenegoOff(void)
{
    int verified;
    int ok = RenegoPeers(MBEDTLS_SSL_RENEGOTIATION_DISABLED,
            MBEDTLS_SSL_RENEGOTIATION_DISABLED, NULL, &verified) &&
        mbedtls_ssl_renegotiate(&cli.ssl) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE &&
        mbedtls_ssl_renegotiate(&srv.ssl) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE &&
        cli.ssl.ssl->hsHashes == NULL && srv.ssl.ssl->hsHashes == NULL &&
        Exchange();

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A CBC IV can start like a long plaintext ClientHello: it is still sent */
static int RenegoCbc(void)
{
    static const int suites[] = {
        MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, 0
    };
    char hello[] = {
        MBEDTLS_SSL_MSG_HANDSHAKE, 3, 3, 0, 4,
        MBEDTLS_SSL_HS_CLIENT_HELLO, 1, 0, 0
    };
    WOLFSSL* s = NULL;
    int verified;
    int ok;

    if (mbedtls_ssl_ciphersuite_from_id(suites[0]) == NULL) {
        return 1;
    }
    ok = RenegoPeers(MBEDTLS_SSL_RENEGOTIATION_ENABLED,
            MBEDTLS_SSL_RENEGOTIATION_ENABLED, suites, &verified) &&
        mbedtls_ssl_get_ciphersuite_id_from_ssl(&cli.ssl) == suites[0] &&
        RenegoRun(&cli, &srv) == 0 && verified == 2 && Exchange() &&
        mbedtls_ssl_renegotiate(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ;
    if (ok) {
        s = cli.ssl.ssl;
        ok = s->CBIOSend(s, hello, (int)sizeof(hello),
            s->IOCB_WriteCtx) == (int)sizeof(hello);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int RenegoNotOver(void)
{
    int ok = mbedtls_ssl_renegotiate(NULL) == MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        PeersVersion(MBEDTLS_SSL_VERSION_TLS1_2) &&
        mbedtls_ssl_renegotiate(&cli.ssl) == MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_renegotiate(&srv.ssl) == MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        Connected();

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
/* TLS 1.3 has no renegotiation. Nothing is sent and the connection goes on. */
static int RenegoTls13(void)
{
    int ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_3);

    mbedtls_ssl_conf_renegotiation(&cli.conf,
        MBEDTLS_SSL_RENEGOTIATION_ENABLED);
    mbedtls_ssl_conf_renegotiation(&srv.conf,
        MBEDTLS_SSL_RENEGOTIATION_ENABLED);
    ok = ok && Connected() &&
        mbedtls_ssl_renegotiate(&cli.ssl) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE &&
        mbedtls_ssl_renegotiate(&srv.ssl) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE &&
        Exchange();

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */

/* p's certificate changes: its peer fails the renegotiation */
static int CertChanged(Peer* p)
{
    unsigned char buf[8];
    int c = MBEDTLS_ERR_SSL_WANT_READ;
    int s = 0;
    int i;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_OPTIONAL, 0,
            NULL) == 0;

    if (ok) {
        mbedtls_ssl_conf_max_tls_version(&cli.conf,
            MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_renegotiation(&cli.conf,
            MBEDTLS_SSL_RENEGOTIATION_ENABLED);
        mbedtls_ssl_conf_renegotiation(&srv.conf,
            MBEDTLS_SSL_RENEGOTIATION_ENABLED);
        /* ipSan has the key of cert */
        ok = mbedtls_ssl_conf_own_cert(&cli.conf, &cert, &key) == 0 &&
            Handshake(&s) == 0 && s == 0 &&
            wolfSSL_use_certificate_buffer(p->ssl.ssl, ipSan.raw.p,
                (long)ipSan.raw.len, WOLFSSL_FILETYPE_ASN1) ==
                WOLFSSL_SUCCESS;
    }
    s = MBEDTLS_ERR_SSL_WANT_READ;
    for (i = 0; ok && i < MAX_STEPS && Waiting(c) && Waiting(s); i++) {
        c = mbedtls_ssl_renegotiate(&cli.ssl);
        s = mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf));
    }
    ok = ok && ((p == &srv) ? c : s) == MBEDTLS_ERR_SSL_BAD_CERTIFICATE;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int RenegoServerCertChanged(void)
{
    return CertChanged(&srv);
}

/* Mbed TLS's server does not check */
static int RenegoClientCertChanged(void)
{
    return CertChanged(&cli);
}

/* wolfSSL refuses a TLS 1.2 server without RFC 5746 */
#ifndef WOLFSSL_HARDEN_TLS_NO_SCR_CHECK
/* The layer's callback for a server that parsed the ClientHello */
static CertSetupCallback layerCertCb;

/* As a server without RFC 5746: no renegotiation_info in its ServerHello */
static int LegacyServerCb(WOLFSSL* ssl, void* arg)
{
    TLSX* ext;

    for (ext = ssl->extensions; ext != NULL; ext = ext->next) {
        if (ext->type == TLSX_RENEGOTIATION_INFO) {
            ext->resp = 0;
        }
    }
    return layerCertCb(ssl, arg);
}

/* As a server whose client has no RFC 5746 */
static int LegacyClientCb(WOLFSSL* ssl, void* arg)
{
    if (ssl->secure_renegotiation != NULL) {
        ssl->secure_renegotiation->enabled = 0;
    }
    return layerCertCb(ssl, arg);
}

/* The setting of end, whose peer has no RFC 5746, and the results */
static const struct {
    int end;
    int legacy;
    int cliRet;
    int srvRet;
} legacyCases[] = {
    /* Unlike Mbed TLS, as in wolfSSL: the client refuses the server */
    { MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_LEGACY_NO_RENEGOTIATION,
        MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE,
        MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE },
    { MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION, 0, 0 },
    { MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_LEGACY_BREAK_HANDSHAKE,
        MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE,
        MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE },
    { MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_LEGACY_NO_RENEGOTIATION, 0, 0 },
    { MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION, 0, 0 },
    { MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_LEGACY_BREAK_HANDSHAKE,
        MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE,
        MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE }
};

/* The peer without RFC 5746 renegotiates: refused, or for a server an error */
static int LegacyPeerRenego(int isClient)
{
    unsigned char buf[8];

    if (isClient) {
        return mbedtls_ssl_renegotiate(&srv.ssl) == 0 && Exchange() &&
            cli.ssl.ssl->alert_history.last_tx.level ==
                MBEDTLS_SSL_ALERT_LEVEL_WARNING &&
            cli.ssl.ssl->alert_history.last_tx.code ==
                MBEDTLS_SSL_ALERT_MSG_NO_RENEGOTIATION;
    }
    return mbedtls_ssl_renegotiate(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_INTERNAL_ERROR &&
        srv.ssl.ssl->alert_history.last_tx.code == -1;
}

/* A connection that is made renegotiates neither way */
static int LegacyCase(size_t i)
{
    const int isClient = legacyCases[i].end == MBEDTLS_SSL_IS_CLIENT;
    Peer* p = isClient ? &cli : &srv;
    int c = -1;
    int s = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    if (ok) {
        mbedtls_ssl_conf_max_tls_version(&cli.conf,
            MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_legacy_renegotiation(&p->conf, legacyCases[i].legacy);
        mbedtls_ssl_conf_renegotiation(&cli.conf,
            MBEDTLS_SSL_RENEGOTIATION_ENABLED);
        mbedtls_ssl_conf_renegotiation(&srv.conf,
            MBEDTLS_SSL_RENEGOTIATION_ENABLED);
        layerCertCb = srv.conf.ctx->certSetupCb;
        wolfSSL_CTX_set_cert_cb(srv.conf.ctx,
            isClient ? LegacyServerCb : LegacyClientCb, NULL);
        c = Handshake(&s);
        ok = c == legacyCases[i].cliRet && s == legacyCases[i].srvRet;
    }
    if (ok && c == 0) {
        ok = mbedtls_ssl_renegotiate(&p->ssl) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE && Exchange() &&
            LegacyPeerRenego(isClient);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The layer's own callback takes peers with RFC 5746, in TLS 1.2 and 1.3 */
static int LegacyBreakCompliant(void)
{
    static const mbedtls_ssl_protocol_version versions[] = {
        MBEDTLS_SSL_VERSION_TLS1_2,
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
        MBEDTLS_SSL_VERSION_TLS1_3
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
    };
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(versions) / sizeof(versions[0]); i++) {
        ok = PeersVersion(versions[i]);
        if (ok) {
            mbedtls_ssl_conf_legacy_renegotiation(&cli.conf,
                MBEDTLS_SSL_LEGACY_BREAK_HANDSHAKE);
            mbedtls_ssl_conf_legacy_renegotiation(&srv.conf,
                MBEDTLS_SSL_LEGACY_BREAK_HANDSHAKE);
            ok = Connected() &&
                mbedtls_ssl_get_version_number(&srv.ssl) == versions[i];
        }
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

static int Legacy(void)
{
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(legacyCases) / sizeof(legacyCases[0]); i++) {
        ok = LegacyCase(i);
    }
    return ok;
}
#else
/* Without that check, a client's LEGACY_BREAK_HANDSHAKE is refused */
static int LegacyBreakUnchecked(void)
{
    int ok;

    PeerInit(&cli, MBEDTLS_SSL_IS_CLIENT);
    ok = mbedtls_ssl_config_defaults(&cli.conf, MBEDTLS_SSL_IS_CLIENT,
        MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0;
    mbedtls_ssl_conf_legacy_renegotiation(&cli.conf,
        MBEDTLS_SSL_LEGACY_BREAK_HANDSHAKE);
    ok = ok && mbedtls_ssl_setup(&cli.ssl, &cli.conf) ==
        MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    PeerFree(&cli);
    return ok;
}
#endif /* !WOLFSSL_HARDEN_TLS_NO_SCR_CHECK */
#endif /* MBEDTLS_SSL_RENEGOTIATION */

/* The tests below change the config between mbedtls_ssl_setup and the
 * handshake, which Mbed TLS reads the config in */

static int ClientCertAfterSetup(void)
{
    int s = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_REQUIRED, 0,
            NULL) == 0 &&
        mbedtls_ssl_conf_own_cert(&cli.conf, &cert, &key) == 0;

    if (ok) {
        ok = Handshake(&s) == 0 && s == 0 &&
            mbedtls_ssl_get_verify_result(&srv.ssl) == 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The client trusts either certificate */
static int ServerCertReplaced(void)
{
    mbedtls_x509_crt cas;
    Certs both = { &cas, NULL, NULL };
    int s = 0;
    int ok;

    mbedtls_x509_crt_init(&cas);
    ok = mbedtls_x509_crt_parse_file(&cas, CA_FILE) == 0 &&
        mbedtls_x509_crt_parse_file(&cas, ROOT_FILE) == 0 &&
        PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            &both, 1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        mbedtls_ssl_conf_own_cert(&srv.conf, &chain, &leafKey) == 0;

    if (ok) {
        ok = Handshake(&s) == 0 && s == 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_x509_crt_free(&cas);
    return ok;
}

static int SuitesAfterSetup(void)
{
    static const int suites[] = { SUITE_ID, 0 };
    int s = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    if (ok) {
        mbedtls_ssl_conf_ciphersuites(&cli.conf, suites);
        ok = Handshake(&s) == 0 && s == 0 &&
            mbedtls_ssl_get_ciphersuite_id_from_ssl(&cli.ssl) == SUITE_ID &&
            strcmp(mbedtls_ssl_get_ciphersuite(&cli.ssl), SUITE_NAME) == 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int AuthmodeAfterSetup(void)
{
    int s = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    if (ok) {
        mbedtls_ssl_conf_authmode(&srv.conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        (void)Handshake(&s);
        ok = s == MBEDTLS_ERR_SSL_NO_CLIENT_CERTIFICATE;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* An application's profile, by value. The chain has no key it checks. */
static int OwnCertProfile(void)
{
    mbedtls_x509_crt_profile profile = mbedtls_x509_crt_profile_none;
    int s = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    /* Allows none of the test certificates in Mbed TLS */
    profile.allowed_mds = MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA224);
    if (ok) {
        mbedtls_ssl_conf_cert_profile(&cli.conf, &profile);
        ok = Handshake(&s) == 0 && s == 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* VerifyPeers with VERIFY_REQUIRED and the client's profile */
static int VerifyPeersProfile(const mbedtls_x509_crt_profile* profile,
    const Certs* certs, const char* host, Verify* v)
{
    int ok = VerifyPeers(MBEDTLS_SSL_VERIFY_REQUIRED, certs, host, v);

    if (ok) {
        mbedtls_ssl_conf_cert_profile(&cli.conf, profile);
    }
    return ok;
}

/* As Mbed TLS, flag is on the certificate the RSA key signed: the root is
 * RSA-2048, so only CA 2 has it */
static int ChainProfileFlag(const mbedtls_x509_crt_profile* profile,
    uint32_t flag)
{
    Verify v;
    int s;
    int ok;

    VerifyInit(&v);
    ok = VerifyPeersProfile(profile, &chainCerts, HOST_NAME, &v) &&
        Handshake(&s) == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED &&
        TopDown(&v, 4) && v.flags[1] == flag &&
        (v.flags[0] | v.flags[2] | v.flags[3]) == 0 &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == flag;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int CertProfileChain(void)
{
    mbedtls_x509_crt_profile profile = mbedtls_x509_crt_profile_default;

    profile.rsa_min_bitlen = 2049;
    return ChainProfileFlag(&profile, MBEDTLS_X509_BADCERT_BAD_KEY) &&
        ChainProfileFlag(&mbedtls_x509_crt_profile_suiteb,
            MBEDTLS_X509_BADCERT_BAD_PK);
}

/* The peer's own RSA-2048 key, self-signed and in the CA list */
static int OwnKeyProfileFlag(const mbedtls_x509_crt_profile* profile,
    uint32_t flag)
{
    Verify v;
    int s;
    int ok;

    VerifyInit(&v);
    ok = VerifyPeersProfile(profile, &singleLabelCerts, "garbage", &v) &&
        Handshake(&s) ==
            ((flag == 0) ? 0 : MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) &&
        v.calls == 1 && v.flags[0] == flag &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == flag;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int CertProfileOwnKey(void)
{
    mbedtls_x509_crt_profile profile = mbedtls_x509_crt_profile_default;
    int ok = OwnKeyProfileFlag(&profile, 0);

    profile.rsa_min_bitlen = 2049;
    return ok && OwnKeyProfileFlag(&profile, MBEDTLS_X509_BADCERT_BAD_KEY) &&
        OwnKeyProfileFlag(&mbedtls_x509_crt_profile_suiteb,
            MBEDTLS_X509_BADCERT_BAD_PK);
}

/* Without a profile set, the default's 2048 bits apply */
static int CertProfileDefault(void)
{
    return ClientVerifyFiles(RSA1024_CA_FILE, RSA1024_FILE, RSA1024_KEY_FILE,
        RSA1024_HOST, MBEDTLS_ERR_X509_CERT_VERIFY_FAILED,
        MBEDTLS_X509_BADCERT_BAD_KEY);
}

/* Ranges other than TLS 1.2, TLS 1.3 or both */
static const mbedtls_ssl_protocol_version badRanges[][2] = {
    { MBEDTLS_SSL_VERSION_TLS1_3, MBEDTLS_SSL_VERSION_TLS1_2 },
    { MBEDTLS_SSL_VERSION_UNKNOWN, MBEDTLS_SSL_VERSION_TLS1_2 },
    { MBEDTLS_SSL_VERSION_UNKNOWN, MBEDTLS_SSL_VERSION_TLS1_3 }
};

static int VersionsAtSetup(void)
{
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(badRanges) / sizeof(badRanges[0]); i++) {
        PeerInit(&cli, MBEDTLS_SSL_IS_CLIENT);
        ok = mbedtls_ssl_config_defaults(&cli.conf, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0;
        if (ok) {
            mbedtls_ssl_conf_min_tls_version(&cli.conf, badRanges[i][0]);
            mbedtls_ssl_conf_max_tls_version(&cli.conf, badRanges[i][1]);
            ok = mbedtls_ssl_setup(&cli.ssl, &cli.conf) ==
                MBEDTLS_ERR_SSL_BAD_CONFIG;
        }
        PeerFree(&cli);
    }
    return ok;
}

static int VersionsAfterSetup(void)
{
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(badRanges) / sizeof(badRanges[0]); i++) {
        ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0;
        if (ok) {
            mbedtls_ssl_conf_min_tls_version(&cli.conf, badRanges[i][0]);
            mbedtls_ssl_conf_max_tls_version(&cli.conf, badRanges[i][1]);
            /* No connection is left to use */
            ok = mbedtls_ssl_handshake(&cli.ssl) ==
                    MBEDTLS_ERR_SSL_BAD_CONFIG &&
                mbedtls_ssl_close_notify(&cli.ssl) ==
                    MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
        }
        PeerFree(&cli);
    }
    return ok;
}

#define V12 MBEDTLS_SSL_VERSION_TLS1_2
#define V13 MBEDTLS_SSL_VERSION_TLS1_3
/* The version negotiated by the client and server ranges, UNKNOWN for none */
static int VersionRanges(void)
{
    static const struct {
        mbedtls_ssl_protocol_version cli[2];
        mbedtls_ssl_protocol_version srv[2];
        mbedtls_ssl_protocol_version want;
    } ranges[] = {
        { { V12, V13 }, { V12, V13 }, V13 },
        { { V12, V13 }, { V12, V12 }, V12 },
        { { V12, V12 }, { V12, V13 }, V12 },
        { { V13, V13 }, { V12, V13 }, V13 },
        { { V12, V13 }, { V13, V13 }, V13 },
        { { V13, V13 }, { V12, V12 }, MBEDTLS_SSL_VERSION_UNKNOWN },
        { { V12, V12 }, { V13, V13 }, MBEDTLS_SSL_VERSION_UNKNOWN }
    };
    size_t i;
    int s;
    int c;
    int ok = 1;

    for (i = 0; ok && i < sizeof(ranges) / sizeof(ranges[0]); i++) {
        ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
                1, HOST_NAME) == 0 &&
            PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
                NULL) == 0;
        if (ok) {
            mbedtls_ssl_conf_min_tls_version(&cli.conf, ranges[i].cli[0]);
            mbedtls_ssl_conf_max_tls_version(&cli.conf, ranges[i].cli[1]);
            mbedtls_ssl_conf_min_tls_version(&srv.conf, ranges[i].srv[0]);
            mbedtls_ssl_conf_max_tls_version(&srv.conf, ranges[i].srv[1]);
            c = Handshake(&s);
            ok = (ranges[i].want == MBEDTLS_SSL_VERSION_UNKNOWN) ?
                c != 0 : c == 0 && s == 0 &&
                mbedtls_ssl_get_version_number(&cli.ssl) == ranges[i].want;
        }
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}
#undef V12
#undef V13

static int GroupIs(const Peer* p, const char* want)
{
    const char* name = wolfSSL_get_curve_name(p->ssl.ssl);

    return name != NULL && strcmp(name, want) == 0;
}

#if defined(PSA_WANT_ECC_SECP_R1_256) && defined(PSA_WANT_ECC_SECP_R1_384)
#define P256 MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1
#define P384 MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1
#define GROUPS_END MBEDTLS_SSL_IANA_TLS_GROUP_NONE
static const uint16_t groupsNone[] = { GROUPS_END };
static const uint16_t groupsP256[] = { P256, GROUPS_END };
static const uint16_t groupsP384[] = { P384, GROUPS_END };
static const uint16_t groups384Then256[] = { P384, P256, GROUPS_END };
/* With groups no build has: wolfPSA builds no FFDHE */
static const uint16_t groupsUnknown[] = {
    MBEDTLS_SSL_IANA_TLS_GROUP_FFDHE2048, 0xFFFF, P384, GROUPS_END
};
#ifdef HAVE_CURVE25519
static const uint16_t groupsX25519[] = {
    MBEDTLS_SSL_IANA_TLS_GROUP_X25519, GROUPS_END
};
static const uint16_t groupsX25519P384[] = {
    MBEDTLS_SSL_IANA_TLS_GROUP_X25519, P384, GROUPS_END
};
#endif /* HAVE_CURVE25519 */
#ifdef HAVE_CURVE448
static const uint16_t groupsX448[] = {
    MBEDTLS_SSL_IANA_TLS_GROUP_X448, GROUPS_END
};
static const uint16_t groupsX448P384[] = {
    MBEDTLS_SSL_IANA_TLS_GROUP_X448, P384, GROUPS_END
};
#endif /* HAVE_CURVE448 */
/* TLS 1.3: the client's default key share is not P-384 */
#ifdef WOLFSSL_KEY_SHARE_DEFAULT_GROUP
    #define DEFAULT_SHARE_NOT_P384 \
        (WOLFSSL_KEY_SHARE_DEFAULT_GROUP != WOLFSSL_ECC_SECP384R1)
#else
    #define DEFAULT_SHARE_NOT_P384 1
#endif /* WOLFSSL_KEY_SHARE_DEFAULT_GROUP */

/* The group each pair of lists gives, NULL for none in common */
static const struct {
    const uint16_t* cli;
    const uint16_t* srv;
    const char* group;
    int retry; /* TLS 1.3: the client's first key share is not it */
} groupCases[] = {
    { groupsP384, NULL, "SECP384R1", 0 },
    { NULL, groupsP384, "SECP384R1", DEFAULT_SHARE_NOT_P384 },
    { groupsP256, groupsP384, NULL, 0 },
    { groups384Then256, groupsP384, "SECP384R1", 0 },
    { groups384Then256, groupsP256, "SECP256R1", 1 },
    { groupsUnknown, NULL, "SECP384R1", 0 },
    { groupsP384, groupsUnknown, "SECP384R1", 0 },
#ifdef HAVE_CURVE25519
    { groupsX25519P384, groupsX25519, "X25519", 0 },
#endif /* HAVE_CURVE25519 */
#ifdef HAVE_CURVE448
    { groupsX448P384, groupsX448, "X448", 0 },
#endif /* HAVE_CURVE448 */
};

/* PeersVersion(), with a server certificate on P-384. The TLS 1.2 clients
 * here that connect offer it, and some wolfSSL versions refuse one on a curve
 * the client did not offer. */
static int GroupPeers(mbedtls_ssl_protocol_version version,
    mbedtls_x509_crt* crt, mbedtls_pk_context* key)
{
    return PeersVersion(version) &&
        mbedtls_x509_crt_parse_file(crt, P384_CERT_FILE) == 0 &&
        mbedtls_pk_parse_keyfile(key, P384_KEY_FILE, NULL) == 0 &&
        mbedtls_ssl_conf_own_cert(&srv.conf, crt, key) == 0;
}

static int GroupCase(size_t i, mbedtls_ssl_protocol_version version)
{
    const char* const group = groupCases[i].group;
    mbedtls_x509_crt crt;
    mbedtls_pk_context key;
    int c = -1;
    int s = -1;
    int ok;

    mbedtls_x509_crt_init(&crt);
    mbedtls_pk_init(&key);
    ok = GroupPeers(version, &crt, &key);
    if (ok) {
        /* After setup, so they apply at the handshake */
        mbedtls_ssl_conf_groups(&cli.conf, groupCases[i].cli);
        mbedtls_ssl_conf_groups(&srv.conf, groupCases[i].srv);
        c = mbedtls_ssl_handshake(&cli.ssl);
        s = mbedtls_ssl_handshake(&srv.ssl);
    }
    ok = ok && c == MBEDTLS_ERR_SSL_WANT_READ;
    if (ok && version == MBEDTLS_SSL_VERSION_TLS1_3 && group != NULL) {
        ok = PipeHas(&toClient, HRR_RANDOM) == groupCases[i].retry;
    }
    if (ok && group != NULL) {
        ok = Handshake(&s) == 0 && s == 0 && GroupIs(&cli, group) &&
            GroupIs(&srv, group);
    }
    /* wolfSSL sends no alert for it in TLS 1.2 */
    else if (ok) {
        ok = s == MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE &&
            (version == MBEDTLS_SSL_VERSION_TLS1_2 ||
            mbedtls_ssl_handshake(&cli.ssl) ==
                MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE);
    }
    if (!ok) {
        printf("group case %u, version %x: client %d, server %d\n",
            (unsigned)i, (unsigned)version, c, s);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_pk_free(&key);
    mbedtls_x509_crt_free(&crt);
    return ok;
}

static int Groups(mbedtls_ssl_protocol_version version)
{
    size_t i;
    int ok = 1;

    for (i = 0; i < sizeof(groupCases) / sizeof(groupCases[0]); i++) {
        ok &= GroupCase(i, version);
    }
    return ok;
}

#ifdef MBEDTLS_SSL_PROTO_TLS1_2
static int GroupsTls12(void)
{
    return Groups(MBEDTLS_SSL_VERSION_TLS1_2);
}

/* P-256 from a changed ClientHello, or with unknown, a group no build has */
static int GroupRefused(int unknown)
{
    /* supported_groups with P-384 only */
    static const unsigned char offer[] = {
        0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, (unsigned char)P384
    };
    /* named_curve P-384 and the length of its point */
    static const unsigned char params[] = {
        0x03, 0x00, (unsigned char)P384, 0x61
    };
    mbedtls_x509_crt crt;
    mbedtls_pk_context key;
    int ok;

    mbedtls_x509_crt_init(&crt);
    mbedtls_pk_init(&key);
    ok = GroupPeers(MBEDTLS_SSL_VERSION_TLS1_2, &crt, &key);
    if (ok) {
        mbedtls_ssl_conf_groups(&cli.conf, groupsP384);
        ok = mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ;
    }
    if (ok && !unknown) {
        ok = PipeSet(&toServer, offer, sizeof(offer), sizeof(offer) - 1,
            (unsigned char)P256);
    }
    ok = ok && mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ;
    /* sect163k1, which wolfSSL does not have */
    if (ok && unknown) {
        ok = PipeSet(&toClient, params, sizeof(params), 2, 0x01);
    }
    /* Nothing more sent, or wolfSSL's own alert */
    ok = ok && mbedtls_ssl_handshake(&cli.ssl) ==
            MBEDTLS_ERR_SSL_ILLEGAL_PARAMETER &&
        (toServer.len == 0 || PipeIsAlert(&toServer,
            MBEDTLS_SSL_ALERT_MSG_ILLEGAL_PARAMETER));
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_pk_free(&key);
    mbedtls_x509_crt_free(&crt);
    return ok;
}

static int GroupNotOffered(void)
{
    return GroupRefused(0);
}

static int GroupUnknown(void)
{
    return GroupRefused(1);
}

/* p checks its peer's P-256 certificate; set is the callback's flag */
static const struct {
    Peer* p;
    mbedtls_ssl_protocol_version version;
    int authmode;
    const uint16_t* groups;
    uint32_t set;
    int ret;
    uint32_t flags;
} certCurveCases[] = {
    { &cli, MBEDTLS_SSL_VERSION_TLS1_2, MBEDTLS_SSL_VERIFY_REQUIRED,
        groupsP384, 0, MBEDTLS_ERR_SSL_BAD_CERTIFICATE,
        MBEDTLS_X509_BADCERT_BAD_KEY },
    { &srv, MBEDTLS_SSL_VERSION_TLS1_2, MBEDTLS_SSL_VERIFY_REQUIRED,
        groupsP384, 0, MBEDTLS_ERR_SSL_BAD_CERTIFICATE,
        MBEDTLS_X509_BADCERT_BAD_KEY },
    { &cli, MBEDTLS_SSL_VERSION_TLS1_2, MBEDTLS_SSL_VERIFY_OPTIONAL,
        groupsP384, 0, 0, MBEDTLS_X509_BADCERT_BAD_KEY },
    { &cli, MBEDTLS_SSL_VERSION_TLS1_2, MBEDTLS_SSL_VERIFY_REQUIRED,
        groupsP384, MBEDTLS_X509_BADCERT_OTHER,
        MBEDTLS_ERR_X509_CERT_VERIFY_FAILED,
        MBEDTLS_X509_BADCERT_OTHER | MBEDTLS_X509_BADCERT_BAD_KEY },
    { &cli, MBEDTLS_SSL_VERSION_TLS1_2, MBEDTLS_SSL_VERIFY_REQUIRED,
        groups384Then256, 0, 0, 0 },
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    { &cli, MBEDTLS_SSL_VERSION_TLS1_3, MBEDTLS_SSL_VERIFY_REQUIRED,
        groupsP384, 0, 0, 0 },
    { &srv, MBEDTLS_SSL_VERSION_TLS1_3, MBEDTLS_SSL_VERIFY_REQUIRED,
        groupsP384, 0, 0, 0 },
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
};

static int CertCurveCase(size_t i)
{
    Peer* const p = certCurveCases[i].p;
    const int authmode = certCurveCases[i].authmode;
    Verify v;
    int c = -1;
    int s = -1;
    int ok;

    VerifyInit(&v);
    v.set = certCurveCases[i].set;
    ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT,
            (p == &cli) ? authmode : MBEDTLS_SSL_VERIFY_NONE, 1,
            HOST_NAME) == 0 &&
        mbedtls_ssl_conf_own_cert(&cli.conf, &cert, &key) == 0 &&
        mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER,
            (p == &srv) ? authmode : MBEDTLS_SSL_VERIFY_NONE, 0, NULL) == 0;
    if (ok) {
        mbedtls_ssl_conf_min_tls_version(&cli.conf, certCurveCases[i].version);
        mbedtls_ssl_conf_max_tls_version(&cli.conf, certCurveCases[i].version);
        mbedtls_ssl_conf_groups(&p->conf, certCurveCases[i].groups);
        mbedtls_ssl_conf_verify(&p->conf, VerifyCb, &v);
        c = Handshake(&s);
        /* As Mbed TLS: checked after the callback, which does not see it */
        ok = ((p == &cli) ? c : s) == certCurveCases[i].ret &&
            TopDown(&v, 2) && (v.flags[0] | v.flags[1]) == 0 &&
            mbedtls_ssl_get_verify_result(&p->ssl) == certCurveCases[i].flags;
    }
    if (!ok) {
        printf("cert curve case %u: client %d, server %d\n", (unsigned)i, c,
            s);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* As Mbed TLS: in TLS 1.2 the peer's EC key must be on a listed curve */
static int GroupsCertCurve(void)
{
    size_t i;
    int ok = 1;

    for (i = 0; i < sizeof(certCurveCases) / sizeof(certCurveCases[0]); i++) {
        ok &= CertCurveCase(i);
    }
    return ok;
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
static int GroupsTls13(void)
{
    return Groups(MBEDTLS_SSL_VERSION_TLS1_3);
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */

/* No group the build has, or too many, fails; NULL is the default again */
static int GroupsNone(void)
{
    static const uint16_t unknown[] = {
        MBEDTLS_SSL_IANA_TLS_GROUP_FFDHE2048, GROUPS_END
    };
    uint16_t many[WOLFSSL_MAX_GROUP_COUNT + 2];
    int i;
    int s;
    int ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0;

    /* Repeats: the build has fewer groups than the limit */
    for (i = 0; i < WOLFSSL_MAX_GROUP_COUNT; i++) {
        many[i] = P256;
    }
    many[WOLFSSL_MAX_GROUP_COUNT] = GROUPS_END;
    if (ok) {
        mbedtls_ssl_conf_groups(&cli.conf, groupsNone);
        ok = mbedtls_ssl_session_reset(&cli.ssl) == MBEDTLS_ERR_SSL_BAD_CONFIG;
    }
    if (ok) {
        mbedtls_ssl_conf_groups(&cli.conf, unknown);
        ok = mbedtls_ssl_session_reset(&cli.ssl) == MBEDTLS_ERR_SSL_BAD_CONFIG;
    }
    if (ok) {
        mbedtls_ssl_conf_groups(&cli.conf, many);
        ok = mbedtls_ssl_session_reset(&cli.ssl) == 0;
    }
    if (ok) {
        many[WOLFSSL_MAX_GROUP_COUNT] = P384;
        many[WOLFSSL_MAX_GROUP_COUNT + 1] = GROUPS_END;
        mbedtls_ssl_conf_groups(&cli.conf, many);
        ok = mbedtls_ssl_session_reset(&cli.ssl) == MBEDTLS_ERR_SSL_BAD_CONFIG;
    }
    if (ok) {
        mbedtls_ssl_conf_groups(&cli.conf, NULL);
        memset(&toClient, 0, sizeof(toClient));
        memset(&toServer, 0, sizeof(toServer));
        ok = mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
            mbedtls_ssl_session_reset(&srv.ssl) == 0 && Handshake(&s) == 0 &&
            s == 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A list set alone after setup applies; config_defaults clears it */
static int GroupsAfterSetup(void)
{
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    if (ok) {
        mbedtls_ssl_conf_groups(&cli.conf, groupsNone);
        ok = mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_BAD_CONFIG;
    }
    if (ok) {
        ok = mbedtls_ssl_config_defaults(&cli.conf, MBEDTLS_SSL_IS_CLIENT,
                MBEDTLS_SSL_TRANSPORT_STREAM,
                MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
            mbedtls_ssl_session_reset(&cli.ssl) == 0;
    }
    PeerFree(&cli);
    return ok;
}
#endif /* PSA_WANT_ECC_SECP_R1_256 && PSA_WANT_ECC_SECP_R1_384 */

#ifdef TEST_HYBRID_GROUP
/* A list with a hybrid only, which TLS 1.2 leaves out */
static int HybridGroups(void)
{
    static const uint16_t hybrid[] = {
        WOLFSSL_X25519MLKEM768, MBEDTLS_SSL_IANA_TLS_GROUP_NONE
    };
    int s;
    int ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_3);

    if (ok) {
        mbedtls_ssl_conf_groups(&cli.conf, hybrid);
        mbedtls_ssl_conf_groups(&srv.conf, hybrid);
        ok = Handshake(&s) == 0 && s == 0 &&
            GroupIs(&cli, "X25519MLKEM768") && GroupIs(&srv, "X25519MLKEM768");
    }
#ifdef MBEDTLS_SSL_PROTO_TLS1_2
    if (ok) {
        mbedtls_ssl_conf_min_tls_version(&cli.conf, MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_max_tls_version(&cli.conf, MBEDTLS_SSL_VERSION_TLS1_2);
        ok = mbedtls_ssl_session_reset(&cli.ssl) == MBEDTLS_ERR_SSL_BAD_CONFIG;
    }
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* TEST_HYBRID_GROUP */

#ifdef TEST_HYBRID_KEY_SHARE
/* The client's first key share is a hybrid, which the server takes */
static int HybridKeyShare(void)
{
    int s;
    int ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_3) &&
        mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        !PipeHas(&toClient, HRR_RANDOM) &&
        Handshake(&s) == 0 && s == 0 &&
        GroupIs(&cli, "X25519MLKEM768") && GroupIs(&srv, "X25519MLKEM768");

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* TEST_HYBRID_KEY_SHARE */

/* VERIFY_NONE needs no host name */
static int AuthmodeNoneAfterSetup(void)
{
    int s = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            0, NULL) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    if (ok) {
        mbedtls_ssl_conf_authmode(&cli.conf, MBEDTLS_SSL_VERIFY_NONE);
        ok = Handshake(&s) == 0 && s == 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

#ifndef NO_SESSION_CACHE
#ifdef HAVE_EXT_CACHE
/* Each allocation of a load fails in turn, leaving the session empty.
 * wolfSSL's decoder does not say why, so its failures are BAD_INPUT_DATA. */
static int LoadNoMemory(const unsigned char* buf, size_t len)
{
    mbedtls_ssl_session session;
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    size_t olen = 0;
    int ret = -1;
    int ok = 1;

    mbedtls_ssl_session_init(&session);
    (void)wolfSSL_GetAllocators(&realMalloc, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailMalloc, ff, rf);
    for (failAt = 1; ok && ret != 0 && failAt <= NO_MEMORY_TRIES; failAt++) {
        allocs = 0;
        ret = mbedtls_ssl_session_load(&session, buf, len);
        ok = ret == 0 || ((ret == MBEDTLS_ERR_SSL_BAD_INPUT_DATA ||
                ret == MBEDTLS_ERR_SSL_ALLOC_FAILED) &&
            mbedtls_ssl_session_save(&session, NULL, 0, &olen) ==
                MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE);
    }
    failAt = 0;
    (void)wolfSSL_SetAllocators(realMalloc, ff, rf);
    mbedtls_ssl_session_free(&session);
    return ok && ret == 0;
}

/* Saves and reloads the session. Bad sizes and headers must fail. */
static int SessionReload(mbedtls_ssl_session* session)
{
    mbedtls_ssl_session other;
    unsigned char* buf = NULL;
    unsigned char* part;
    size_t len = 0;
    size_t olen = 0;
    size_t i;
    int ok = mbedtls_ssl_session_save(session, NULL, 0, &len) ==
        MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL && len > SESSION_HDR_SZ;

    mbedtls_ssl_session_init(&other);
    /* Each buffer has its exact size, for ASan */
    for (i = 1; ok && i < len; i++) {
        part = (unsigned char*)malloc(i);
        ok = part != NULL &&
            mbedtls_ssl_session_save(session, part, i, &olen) ==
                MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL && olen == len;
        free(part);
    }
    if (ok) {
        buf = (unsigned char*)calloc(1, len + 1);
        ok = buf != NULL &&
            mbedtls_ssl_session_save(session, buf, len, &olen) == 0 &&
            olen == len &&
            mbedtls_ssl_session_load(&other, buf, len + 1) ==
                MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    for (i = 0; ok && i < len; i++) {
        part = (unsigned char*)malloc((i > 0) ? i : 1);
        if (part != NULL) {
            memcpy(part, buf, i);
        }
        ok = part != NULL && mbedtls_ssl_session_load(&other, part, i) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
        free(part);
    }
    for (i = 0; ok && i < SESSION_HDR_SZ * 8; i++) {
        buf[i / 8] ^= (unsigned char)(1 << (i % 8));
        ok = mbedtls_ssl_session_load(&other, buf, len) ==
            MBEDTLS_ERR_SSL_VERSION_MISMATCH;
        buf[i / 8] ^= (unsigned char)(1 << (i % 8));
    }
    /* A failed load empties a loaded session, so it has nothing to save */
    if (ok) {
        ok = mbedtls_ssl_session_load(&other, buf, len) == 0 &&
            mbedtls_ssl_session_load(&other, NULL, len) ==
                MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
            mbedtls_ssl_session_save(&other, NULL, 0, &olen) ==
                MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    }
    if (ok) {
        mbedtls_ssl_session_free(session);
        ok = mbedtls_ssl_session_load(session, buf, len) == 0;
    }
    /* Saved again, the same data */
    if (ok) {
        part = (unsigned char*)malloc(len);
        ok = part != NULL &&
            mbedtls_ssl_session_save(session, part, len, &olen) == 0 &&
            olen == len && memcmp(part, buf, len) == 0;
        free(part);
    }
    ok = ok && LoadNoMemory(buf, len);
    mbedtls_ssl_session_free(&other);
    free(buf);
    return ok;
}
#else
/* wolfSSL saves and loads sessions only with HAVE_EXT_CACHE */
static int SessionReload(mbedtls_ssl_session* session)
{
    mbedtls_ssl_session other;
    const unsigned char buf[SESSION_HDR_SZ] = { 0 };
    size_t olen = 0;
    int ok;

    mbedtls_ssl_session_init(&other);
    ok = mbedtls_ssl_session_save(session, NULL, 0, &olen) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE &&
        mbedtls_ssl_session_load(&other, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    mbedtls_ssl_session_free(&other);
    return ok;
}
#endif /* HAVE_EXT_CACHE */

/* As in Mbed TLS, a resumed session's leaf alone, kept with SESSION_CERTS */
static const mbedtls_x509_crt* ResumedPeer(const mbedtls_x509_crt* crt)
{
#ifdef SESSION_CERTS
    return crt;
#else
    (void)crt;
    return NULL;
#endif /* SESSION_CERTS */
}

/* A TLS 1.2 handshake, then one with its session, set before conf_* calls as
 * curl does. The client verifies with authmode and the CAs of certs, then
 * trusts only root, which changes the result of a full handshake. A resumed
 * session keeps the first result, calls no verify callback and is exported
 * into the same session. With saved, the session is saved and loaded first.
 * want, flags and peer are the client's. */
static int Resume(int authmode, const Certs* certs, int srvAuthmode,
    int saved, int want, uint32_t flags, const mbedtls_x509_crt* peer)
{
    mbedtls_ssl_session session;
    Verify v;
    int s = 0;
    int ok;

    mbedtls_ssl_session_init(&session);
    VerifyInit(&v);
    ok = PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT, authmode, certs, 1,
            HOST_NAME) == 0 &&
        PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
            certs, 0, NULL) == 0;
    if (ok) {
        mbedtls_ssl_conf_max_tls_version(&cli.conf, MBEDTLS_SSL_VERSION_TLS1_2);
        ok = mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
            mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
            Handshake(&s) == 0 && s == 0 &&
            mbedtls_ssl_get_session(&cli.ssl, &session) == 0 &&
            (!saved || SessionReload(&session));
    }
    if (ok) {
        memset(&toClient, 0, sizeof(toClient));
        memset(&toServer, 0, sizeof(toServer));
        ok = mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
            mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
            mbedtls_ssl_set_session(&cli.ssl, &session) == 0;
    }
    if (ok) {
        mbedtls_ssl_set_verify(&cli.ssl, VerifyCb, &v);
        mbedtls_ssl_conf_ca_chain(&cli.conf, &root, NULL);
        mbedtls_ssl_conf_authmode(&srv.conf, srvAuthmode);
        ok = Handshake(&s) == want &&
            (want != 0 || (s == 0 && v.calls == 0 &&
                mbedtls_ssl_get_session(&cli.ssl, &session) == 0)) &&
            mbedtls_ssl_get_verify_result(&cli.ssl) == flags &&
            SameList(mbedtls_ssl_get_peer_cert(&cli.ssl), peer);
    }
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int ResumeRequired(void)
{
    return Resume(MBEDTLS_SSL_VERIFY_REQUIRED, &defaultCerts,
        MBEDTLS_SSL_VERIFY_NONE, 0, 0, 0, ResumedPeer(&cert));
}

static int ResumeOptional(void)
{
    return Resume(MBEDTLS_SSL_VERIFY_OPTIONAL, &untrustedCerts,
        MBEDTLS_SSL_VERIFY_NONE, 0, 0, MBEDTLS_X509_BADCERT_NOT_TRUSTED,
        ResumedPeer(&leaf));
}

/* The session has no client certificate, so a full handshake */
static int ResumeServerRequired(void)
{
    return Resume(MBEDTLS_SSL_VERIFY_REQUIRED, &defaultCerts,
        MBEDTLS_SSL_VERIFY_REQUIRED, 0, MBEDTLS_ERR_X509_CERT_VERIFY_FAILED,
        MBEDTLS_X509_BADCERT_NOT_TRUSTED, NULL);
}

/* The saved session contains the first handshake's verify result */
static int ResumeSaved(void)
{
    return Resume(MBEDTLS_SSL_VERIFY_OPTIONAL, &untrustedCerts,
        MBEDTLS_SSL_VERIFY_NONE, 1, 0, MBEDTLS_X509_BADCERT_NOT_TRUSTED,
        ResumedPeer(&leaf));
}

/* Writes a DER header with a two-byte length */
static unsigned char* DerHeader(unsigned char* p, unsigned char tag,
    size_t len)
{
    p[0] = tag;
    p[1] = ASN_LONG_LENGTH | 2;
    p[2] = (unsigned char)(len >> 8);
    p[3] = (unsigned char)len;
    return p + 4;
}

/* Adds cert to crt, its signature padded to len bytes, which breaks it */
static int PaddedCert(mbedtls_x509_crt* crt, size_t len)
{
    /* The TBS, then the signature algorithm, which has a short length */
    const size_t signedLen = cert.tbs.len + 2 + cert.tbs.p[cert.tbs.len + 1];
    unsigned char* der = (unsigned char*)calloc(1, len);
    int ret = MBEDTLS_ERR_X509_ALLOC_FAILED;

    if (der != NULL) {
        memcpy(DerHeader(der, ASN_SEQUENCE | ASN_CONSTRUCTED, len - 4),
            cert.tbs.p, signedLen);
        /* Zeros after it: no unused bits, then the signature */
        (void)DerHeader(der + 4 + signedLen, ASN_BIT_STRING,
            len - 8 - signedLen);
        ret = mbedtls_x509_crt_parse_der(crt, der, len);
        free(der);
    }
    return ret;
}

/* wolfSSL leaves a leaf of MAX_X509_SIZE bytes out of the session, and the
 * issuer after it does not take its place. The client does not verify. */
static int ResumeLargeLeaf(void)
{
    static const struct {
        size_t len;
        int kept;
    } sizes[] = {
        { MAX_X509_SIZE - 1, 1 },
        { MAX_X509_SIZE, 0 }
    };
    mbedtls_x509_crt big;
    mbedtls_x509_crt bigChain;
    const Certs certs = { &ca, &bigChain, &key };
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        mbedtls_x509_crt_init(&big);
        mbedtls_x509_crt_init(&bigChain);
        ok = PaddedCert(&big, sizes[i].len) == 0 &&
            PaddedCert(&bigChain, sizes[i].len) == 0 &&
            mbedtls_x509_crt_parse_der(&bigChain, ca.raw.p, ca.raw.len) == 0 &&
            Resume(MBEDTLS_SSL_VERIFY_NONE, &certs, MBEDTLS_SSL_VERIFY_NONE, 0,
                0, MBEDTLS_X509_BADCERT_SKIP_VERIFY,
                sizes[i].kept ? ResumedPeer(&big) : NULL);
        mbedtls_x509_crt_free(&big);
        mbedtls_x509_crt_free(&bigChain);
    }
    return ok;
}

/* A resumed server's verify result: the first handshake's, from the cache */
static uint32_t ResumedFlags(uint32_t flags)
{
#ifdef MBEDTLS_SSL_CACHE_C
    return flags;
#else
    (void)flags;
    return MBEDTLS_X509_BADCERT_MISSING;
#endif /* MBEDTLS_SSL_CACHE_C */
}

/* The server resumes with the client's certificate, which gets flags with
 * authmode and srvCa. With io, a write and a read run the resumed handshake. */
static int ResumeServerPeerOf(int io, mbedtls_x509_crt* srvCa, int authmode,
    uint32_t flags)
{
    mbedtls_ssl_session session;
    int s = 0;
    int ok;

    mbedtls_ssl_session_init(&session);
    ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED, 1,
            HOST_NAME) == 0 &&
        mbedtls_ssl_conf_own_cert(&cli.conf, &cert, &key) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, authmode, 0, NULL) == 0;
    if (ok) {
        mbedtls_ssl_conf_ca_chain(&srv.conf, srvCa, NULL);
        mbedtls_ssl_conf_max_tls_version(&cli.conf, MBEDTLS_SSL_VERSION_TLS1_2);
        ok = Handshake(&s) == 0 && s == 0 &&
            mbedtls_ssl_get_verify_result(&srv.ssl) == flags &&
            mbedtls_ssl_get_session(&cli.ssl, &session) == 0;
    }
    if (ok) {
        memset(&toClient, 0, sizeof(toClient));
        memset(&toServer, 0, sizeof(toServer));
        ok = mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
            mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
            mbedtls_ssl_set_session(&cli.ssl, &session) == 0 &&
            (io ? HandshakeIo() : (Handshake(&s) == 0 && s == 0)) &&
            wolfSSL_session_reused(srv.ssl.ssl) &&
            mbedtls_ssl_get_verify_result(&srv.ssl) == ResumedFlags(flags) &&
            SameList(mbedtls_ssl_get_peer_cert(&srv.ssl), ResumedPeer(&cert)) &&
            SameList(mbedtls_ssl_get_peer_cert(&cli.ssl), ResumedPeer(&cert));
    }
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int ResumeServerPeer(void)
{
    return ResumeServerPeerOf(0, &ca, MBEDTLS_SSL_VERIFY_REQUIRED, 0);
}

static int ResumeServerPeerIo(void)
{
    return ResumeServerPeerOf(1, &ca, MBEDTLS_SSL_VERIFY_REQUIRED, 0);
}

static int ResumeServerUntrusted(void)
{
    return ResumeServerPeerOf(0, &root, MBEDTLS_SSL_VERIFY_OPTIONAL,
        MBEDTLS_X509_BADCERT_NOT_TRUSTED);
}

#ifdef SESSION_CERTS
/* Keeping the server's certificate is the last thing a resumed client does.
 * wolfSSL has finished then, so each allocation failing leaves no
 * certificate and the handshake passes. */
static int ResumeNoMemory(void)
{
    mbedtls_ssl_session session;
    mbedtls_x509_crt copy;
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    int leafAllocs;
    int last = 0;
    int s = 0;
    int i;
    int ok;

    mbedtls_ssl_session_init(&session);
    mbedtls_x509_crt_init(&copy);
    (void)wolfSSL_GetAllocators(&realMalloc, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailMalloc, ff, rf);
    allocs = 0;
    ok = mbedtls_x509_crt_parse_der(&copy, cert.raw.p, cert.raw.len) == 0;
    leafAllocs = allocs;
    ok = ok && PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_VERIFY_REQUIRED, 1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;
    if (ok) {
        mbedtls_ssl_conf_max_tls_version(&cli.conf, MBEDTLS_SSL_VERSION_TLS1_2);
        ok = Handshake(&s) == 0 && s == 0 &&
            mbedtls_ssl_get_session(&cli.ssl, &session) == 0;
    }
    /* Resumed, the client is done once it has the server's Finished */
    for (i = 0; ok && i <= leafAllocs; i++) {
        memset(&toClient, 0, sizeof(toClient));
        memset(&toServer, 0, sizeof(toServer));
        ok = mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
            mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
            mbedtls_ssl_set_session(&cli.ssl, &session) == 0 &&
            mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
            mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ;
        if (ok) {
            allocs = 0;
            failAt = (i == 0) ? 0 : last - leafAllocs + i;
            ok = mbedtls_ssl_handshake(&cli.ssl) == 0;
            failAt = 0;
            ok = ok && SameList(mbedtls_ssl_get_peer_cert(&cli.ssl),
                (i == 0) ? &cert : NULL);
        }
        if (i == 0) {
            last = allocs;
        }
    }
    (void)wolfSSL_SetAllocators(realMalloc, ff, rf);
    mbedtls_x509_crt_free(&copy);
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* SESSION_CERTS */

#ifdef HAVE_EXT_CACHE
/* As in Mbed TLS, the session is a copy, so the handshake does not set up
 * one taken before it. Mbed TLS has none to take then. */
static int SessionCopied(void)
{
    mbedtls_ssl_session session;
    size_t olen = 0;
    int ret = -1;
    int s = 0;
    int ok;

    mbedtls_ssl_session_init(&session);
    ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;
    if (ok) {
        mbedtls_ssl_conf_max_tls_version(&cli.conf, MBEDTLS_SSL_VERSION_TLS1_2);
        ok = mbedtls_ssl_session_reset(&cli.ssl) == 0;
    }
    if (ok) {
        ret = mbedtls_ssl_get_session(&cli.ssl, &session);
        ok = Handshake(&s) == 0 && s == 0 && (ret != 0 ||
            mbedtls_ssl_session_save(&session, NULL, 0, &olen) ==
                MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE);
    }
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* HAVE_EXT_CACHE */

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
/* As in Mbed TLS, a TLS 1.3 session without a ticket is not saved. As in
 * Mbed TLS without ticket callbacks, the server sends no ticket. */
static int SaveTls13(void)
{
    mbedtls_ssl_session session;
    unsigned char buf[1];
    size_t olen = 0;
    int ok;

    mbedtls_ssl_session_init(&session);
    ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_3) && Connected() &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_get_session(&cli.ssl, &session) == 0 &&
        mbedtls_ssl_session_save(&session, NULL, 0, &olen) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
#else
/* Handshakes work without sessions, which get, set, save and load refuse */
static int SessionUnavailable(void)
{
    const unsigned char buf[SESSION_HDR_SZ] = { 0 };
    mbedtls_ssl_session session;
    size_t olen = 1;
    int ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_2) && Connected() &&
        mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
        mbedtls_ssl_session_reset(&srv.ssl) == 0 && Connected();

    mbedtls_ssl_session_init(&session);
    ok = ok && mbedtls_ssl_get_session(&cli.ssl, &session) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE && session.session == NULL;
    /* Past the checks for an empty session */
    session.session = wolfSSL_SESSION_new();
    ok = ok && session.session != NULL &&
        mbedtls_ssl_set_session(&cli.ssl, &session) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE &&
        mbedtls_ssl_session_save(&session, NULL, 0, &olen) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE && olen == 0 &&
        mbedtls_ssl_session_load(&session, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* !NO_SESSION_CACHE */

#ifdef MBEDTLS_SSL_CACHE_C
/* Resets both peers for a new handshake with session */
static int Restart(const mbedtls_ssl_session* session)
{
    memset(&toClient, 0, sizeof(toClient));
    memset(&toServer, 0, sizeof(toServer));
    return mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
        mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
        mbedtls_ssl_set_session(&cli.ssl, session) == 0;
}

/* A new handshake with session: 1 when resumed, 0 when not, -1 on error */
static int Reconnect(const mbedtls_ssl_session* session)
{
    if (!Restart(session) || !Connected()) {
        return -1;
    }
    return wolfSSL_session_reused(cli.ssl.ssl);
}

#ifdef MBEDTLS_SSL_RENEGOTIATION
/* The server's certificate is checked against the resumed session's */
static int RenegoResumed(void)
{
    mbedtls_ssl_session session;
    int verified;
    int ok;

    mbedtls_ssl_session_init(&session);
    ok = RenegoPeersOn(&verified) &&
        mbedtls_ssl_get_session(&cli.ssl, &session) == 0 &&
        Reconnect(&session) == 1 && verified == 1 &&
        RenegoRun(&cli, &srv) == 0 && verified == 2 && Exchange();
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* MBEDTLS_SSL_RENEGOTIATION */

/* The server's cache callbacks, around the stock ones on the server's cache */
typedef struct {
    mbedtls_ssl_cache_context* cache;
    int gets;
    int sets;
    int found; /* the last get had the session ID of the last set */
    unsigned char id[32];
    size_t idLen;
    word32 age; /* seconds taken off the start of a session got */
    int expire; /* the entries expire before a get */
} CacheCalls;

static int CacheCount(const mbedtls_ssl_cache_context* cache)
{
    const mbedtls_ssl_cache_entry* e;
    int n = 0;

    for (e = cache->MBEDTLS_PRIVATE(chain); e != NULL;
            e = e->MBEDTLS_PRIVATE(next)) {
        n++;
    }
    return n;
}

#ifdef MBEDTLS_HAVE_TIME
/* Makes each entry older than the cache's timeout */
static void CacheExpire(mbedtls_ssl_cache_context* cache)
{
    mbedtls_ssl_cache_entry* e;

    for (e = cache->MBEDTLS_PRIVATE(chain); e != NULL;
            e = e->MBEDTLS_PRIVATE(next)) {
        e->MBEDTLS_PRIVATE(timestamp) -= cache->MBEDTLS_PRIVATE(timeout) + 1;
    }
}
#endif /* MBEDTLS_HAVE_TIME */

static int CacheGet(void* data, unsigned char const* id, size_t len,
    mbedtls_ssl_session* session)
{
    CacheCalls* c = (CacheCalls*)data;
    int ret;

    c->gets++;
    c->found = len == c->idLen && memcmp(id, c->id, len) == 0;
#ifdef MBEDTLS_HAVE_TIME
    if (c->expire) {
        CacheExpire(c->cache);
    }
#endif /* MBEDTLS_HAVE_TIME */
    ret = mbedtls_ssl_cache_get(c->cache, id, len, session);
    if (ret == 0) {
        session->session->bornOn -= c->age;
    }
    return ret;
}

static int CacheSet(void* data, unsigned char const* id, size_t len,
    const mbedtls_ssl_session* session)
{
    CacheCalls* c = (CacheCalls*)data;

    c->sets++;
    c->idLen = (len <= sizeof(c->id)) ? len : 0;
    memcpy(c->id, id, c->idLen);
    return mbedtls_ssl_cache_set(c->cache, id, len, session);
}

/* Peers of version, the server with c's callbacks, or no cache without c */
static int CachePeers(CacheCalls* c, mbedtls_ssl_protocol_version version)
{
    int ok = PeersVersion(version);

    if (ok) {
        if (c != NULL) {
            c->cache = &srv.cache;
        }
        mbedtls_ssl_conf_session_cache(&srv.conf, c,
            (c != NULL) ? CacheGet : NULL, (c != NULL) ? CacheSet : NULL);
    }
    return ok;
}

/* TLS 1.2, then the session again: 1 when resumed, 0 when not, -1 on error */
static int CacheResume(CacheCalls* c)
{
    mbedtls_ssl_session session;
    int ret = -1;

    mbedtls_ssl_session_init(&session);
    if (CachePeers(c, MBEDTLS_SSL_VERSION_TLS1_2) && Connected() &&
            mbedtls_ssl_get_session(&cli.ssl, &session) == 0) {
        ret = Reconnect(&session);
    }
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ret;
}

/* As in Mbed TLS, set after a full handshake, got by the next one by ID */
static int CacheResumed(void)
{
    CacheCalls c;

    memset(&c, 0, sizeof(c));
    return CacheResume(&c) == 1 && c.sets == 1 && c.gets == 1 && c.found &&
        c.idLen == 32;
}

/* Each session that a client got resumes, not only the last one */
static int CacheSeveral(void)
{
    mbedtls_ssl_session sessions[3];
    const size_t count = sizeof(sessions) / sizeof(sessions[0]);
    size_t i;
    int ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_2);

    for (i = 0; i < count; i++) {
        mbedtls_ssl_session_init(&sessions[i]);
        ok = ok && mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
            mbedtls_ssl_session_reset(&srv.ssl) == 0 && Connected() &&
            !wolfSSL_session_reused(cli.ssl.ssl) &&
            mbedtls_ssl_get_session(&cli.ssl, &sessions[i]) == 0;
    }
    for (i = 0; i < count; i++) {
        ok = ok && Reconnect(&sessions[i]) == 1;
        mbedtls_ssl_session_free(&sessions[i]);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* As in Mbed TLS, a server without a cache does not resume */
static int CacheNone(void)
{
    return CacheResume(NULL) == 0;
}

/* The cache keeps sessions longer than wolfSSL's session timeout */
static int CacheOld(void)
{
    CacheCalls c;

    memset(&c, 0, sizeof(c));
    c.age = WOLFSSL_SESSION_TIMEOUT + 1;
    return CacheResume(&c) == 1;
}

#ifdef MBEDTLS_HAVE_TIME
/* An expired session is not got, so a full handshake sets a new one */
static int CacheExpired(void)
{
    CacheCalls c;

    memset(&c, 0, sizeof(c));
    c.expire = 1;
    return CacheResume(&c) == 0 && c.gets == 1 && c.sets == 2;
}
#endif /* MBEDTLS_HAVE_TIME */

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
/* As in Mbed TLS, TLS 1.3 sessions are not cached */
static int CacheTls13(void)
{
    CacheCalls c;
    int ok;

    memset(&c, 0, sizeof(c));
    ok = CachePeers(&c, MBEDTLS_SSL_VERSION_TLS1_3) && Connected() &&
        c.sets == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */

/* As in Mbed TLS, not resumed with a suite p's config no longer has */
static int CacheSuiteChanged(Peer* p)
{
    static const int before[] = {
        MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, 0
    };
    static const int after[] = {
        MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 0
    };
    mbedtls_ssl_session session;
    CacheCalls c;
    int ok;

    memset(&c, 0, sizeof(c));
    mbedtls_ssl_session_init(&session);
    ok = CachePeers(&c, MBEDTLS_SSL_VERSION_TLS1_2);
    if (ok) {
        mbedtls_ssl_conf_ciphersuites(&p->conf, before);
        ok = Connected() && mbedtls_ssl_get_session(&cli.ssl, &session) == 0;
    }
    if (ok) {
        mbedtls_ssl_conf_ciphersuites(&p->conf, after);
        /* The client may drop a session for a suite it no longer offers */
        ok = Reconnect(&session) == 0 &&
            ((c.gets == 1 && c.found) || (p == &cli && c.gets == 0)) &&
            mbedtls_ssl_get_ciphersuite_id_from_ssl(&srv.ssl) == after[0];
    }
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int CacheSuiteRemoved(void)
{
    return CacheSuiteChanged(&srv);
}

static int CacheSuiteNotOffered(void)
{
    return CacheSuiteChanged(&cli);
}

/* A fatal alert removes the session from the stock cache */
static int CacheFatalAlert(void)
{
    mbedtls_ssl_session session;
    int ok;

    mbedtls_ssl_session_init(&session);
    ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_2);
    if (ok) {
        mbedtls_ssl_conf_session_cache(&srv.conf, &srv.cache,
            mbedtls_ssl_cache_get, mbedtls_ssl_cache_set);
        ok = Connected() && mbedtls_ssl_get_session(&cli.ssl, &session) == 0 &&
            CacheCount(&srv.cache) == 1 &&
            mbedtls_ssl_send_alert_message(&srv.ssl,
                MBEDTLS_SSL_ALERT_LEVEL_FATAL,
                MBEDTLS_SSL_ALERT_MSG_INTERNAL_ERROR) == 0 &&
            CacheCount(&srv.cache) == 0 && Reconnect(&session) == 0 &&
            CacheCount(&srv.cache) == 1;
    }
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

#ifdef MBEDTLS_SSL_PROTO_TLS1_2
/* As in Mbed TLS, set once the server's last flight is all sent */
static int CacheSetWhenSent(void)
{
    CacheCalls c;
    int ok;

    memset(&c, 0, sizeof(c));
    ok = CachePeers(&c, MBEDTLS_SSL_VERSION_TLS1_2) && ServerFlightNext() &&
        FinishedQueued(&srv) && c.sets == 0 &&
        mbedtls_ssl_handshake(&srv.ssl) == 0 && c.sets == 1 &&
        mbedtls_ssl_handshake(&cli.ssl) == 0 && CacheCount(&srv.cache) == 1;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Not set when the last flight fails to send, though a send works later */
static int CacheSendFailed(void)
{
    CacheCalls c;
    int ok;

    memset(&c, 0, sizeof(c));
    ok = CachePeers(&c, MBEDTLS_SSL_VERSION_TLS1_2) && ServerFlightNext() &&
        FinishedQueued(&srv);
    if (ok) {
        srv.sendErr = MBEDTLS_ERR_NET_SEND_FAILED;
        ok = mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_NET_SEND_FAILED;
        srv.sendErr = 0;
        (void)mbedtls_ssl_flush_output(&srv.ssl);
        ok = ok && c.sets == 0 && CacheCount(&srv.cache) == 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

#if defined(PSA_WANT_ECC_SECP_R1_256) && defined(PSA_WANT_ECC_SECP_R1_384)
/* A resumed client's alert for a changed Finished, with groups */
static int GroupsResumedTls12(void)
{
    mbedtls_ssl_session session;
    mbedtls_x509_crt crt;
    mbedtls_pk_context key;
    int ok;

    mbedtls_ssl_session_init(&session);
    mbedtls_x509_crt_init(&crt);
    mbedtls_pk_init(&key);
    ok = GroupPeers(MBEDTLS_SSL_VERSION_TLS1_2, &crt, &key);
    if (ok) {
        mbedtls_ssl_conf_groups(&cli.conf, groupsP384);
        ok = Connected() && mbedtls_ssl_get_session(&cli.ssl, &session) == 0 &&
            Reconnect(&session) == 1 && Restart(&session) &&
            mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
            mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ;
    }
    /* The end of the Finished's tag */
    if (ok) {
        toClient.buf[toClient.len - 1] ^= 1;
        (void)mbedtls_ssl_handshake(&cli.ssl);
        ok = toServer.len > 0 && toServer.buf[0] == MBEDTLS_SSL_MSG_ALERT;
    }
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_pk_free(&key);
    mbedtls_x509_crt_free(&crt);
    return ok;
}
#endif /* PSA_WANT_ECC_SECP_R1_256 && PSA_WANT_ECC_SECP_R1_384 */
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */

static int CacheSetId(mbedtls_ssl_cache_context* cache, unsigned char n,
    const mbedtls_ssl_session* session)
{
    unsigned char id[32];

    memset(id, n, sizeof(id));
    return mbedtls_ssl_cache_set(cache, id, sizeof(id), session);
}

static int CacheGetId(mbedtls_ssl_cache_context* cache, unsigned char n)
{
    mbedtls_ssl_session got;
    unsigned char id[32];
    int ret;

    memset(id, n, sizeof(id));
    mbedtls_ssl_session_init(&got);
    ret = mbedtls_ssl_cache_get(cache, id, sizeof(id), &got);
    mbedtls_ssl_session_free(&got);
    return ret;
}

/* A client's TLS 1.2 session, from a handshake */
static int CacheSession(mbedtls_ssl_session* session)
{
    int ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_2) && Connected() &&
        mbedtls_ssl_get_session(&cli.ssl, session) == 0;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Set again replaces its entry, when full the oldest. Bad input refused. */
static int CacheEntries(void)
{
    mbedtls_ssl_cache_context cache;
    mbedtls_ssl_session session;
    mbedtls_ssl_session empty;
    unsigned char id[33];
    int ok;

    mbedtls_ssl_cache_init(&cache);
    mbedtls_ssl_session_init(&session);
    mbedtls_ssl_session_init(&empty);
    memset(id, 1, sizeof(id));
    mbedtls_ssl_cache_set_max_entries(&cache, 2);
    ok = CacheSession(&session) &&
        CacheSetId(&cache, 1, &session) == 0 &&
        CacheSetId(&cache, 2, &session) == 0 &&
        CacheSetId(&cache, 1, &session) == 0 && CacheCount(&cache) == 2 &&
        CacheSetId(&cache, 3, &session) == 0 && CacheCount(&cache) == 2 &&
        CacheGetId(&cache, 2) == MBEDTLS_ERR_SSL_CACHE_ENTRY_NOT_FOUND &&
        CacheGetId(&cache, 1) == 0 && CacheGetId(&cache, 3) == 0 &&
        mbedtls_ssl_cache_remove(&cache, id, 32) == 0 &&
        mbedtls_ssl_cache_remove(&cache, id, 32) == 0 &&
        CacheGetId(&cache, 1) == MBEDTLS_ERR_SSL_CACHE_ENTRY_NOT_FOUND &&
        mbedtls_ssl_cache_set(&cache, id, sizeof(id), &session) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        CacheSetId(&cache, 4, &empty) == MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE &&
        CacheCount(&cache) == 1;
    /* As in Mbed TLS, a negative maximum is 0, which still replaces */
    if (ok) {
        mbedtls_ssl_cache_set_max_entries(&cache, -1);
        ok = CacheSetId(&cache, 4, &session) == 0 && CacheCount(&cache) == 1 &&
            CacheGetId(&cache, 4) == 0;
    }
    /* Freed and made again, with no room */
    if (ok) {
        mbedtls_ssl_cache_free(&cache);
        mbedtls_ssl_cache_init(&cache);
        mbedtls_ssl_cache_set_max_entries(&cache, 0);
        ok = CacheSetId(&cache, 1, &session) ==
            MBEDTLS_ERR_SSL_INTERNAL_ERROR && CacheCount(&cache) == 0;
    }
    mbedtls_ssl_session_free(&session);
    mbedtls_ssl_cache_free(&cache);
    return ok;
}

/* Each allocation of a set fails in turn, keeping the cache as it was */
static int CacheNoMemory(void)
{
    mbedtls_ssl_cache_context cache;
    mbedtls_ssl_session session;
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    int ret = -1;
    int i;
    int ok;

    mbedtls_ssl_cache_init(&cache);
    mbedtls_ssl_session_init(&session);
    ok = CacheSession(&session) && CacheSetId(&cache, 1, &session) == 0;
    (void)wolfSSL_GetAllocators(&realMalloc, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailMalloc, ff, rf);
    for (i = 1; ok && ret != 0 && i <= NO_MEMORY_TRIES; i++) {
        allocs = 0;
        failAt = i;
        ret = CacheSetId(&cache, 2, &session);
        failAt = 0;
        ok = (ret == 0 || ret == MBEDTLS_ERR_SSL_ALLOC_FAILED) &&
            CacheGetId(&cache, 1) == 0 &&
            CacheCount(&cache) == ((ret == 0) ? 2 : 1);
    }
    (void)wolfSSL_SetAllocators(realMalloc, ff, rf);
    /* The session's data and the entry */
    ok = ok && ret == 0 && i == 4 && CacheGetId(&cache, 2) == 0;
    mbedtls_ssl_session_free(&session);
    mbedtls_ssl_cache_free(&cache);
    return ok;
}

#ifdef MBEDTLS_HAVE_TIME
/* Expired entries are not got, and each get or set frees them all.
 * 0 never expires. */
static int CacheTimeout(void)
{
    mbedtls_ssl_cache_context cache;
    mbedtls_ssl_session session;
    int ok;

    mbedtls_ssl_cache_init(&cache);
    mbedtls_ssl_session_init(&session);
    ok = mbedtls_ssl_cache_get_timeout(&cache) ==
            MBEDTLS_SSL_CACHE_DEFAULT_TIMEOUT &&
        CacheSession(&session) &&
        CacheSetId(&cache, 1, &session) == 0 &&
        CacheSetId(&cache, 2, &session) == 0;
    if (ok) {
        CacheExpire(&cache);
        ok = CacheGetId(&cache, 1) == MBEDTLS_ERR_SSL_CACHE_ENTRY_NOT_FOUND &&
            CacheCount(&cache) == 0 &&
            CacheSetId(&cache, 3, &session) == 0 &&
            CacheSetId(&cache, 4, &session) == 0;
    }
    if (ok) {
        CacheExpire(&cache);
        ok = CacheSetId(&cache, 5, &session) == 0 && CacheCount(&cache) == 1 &&
            CacheGetId(&cache, 5) == 0;
    }
    if (ok) {
        mbedtls_ssl_cache_set_timeout(&cache, -1);
        CacheExpire(&cache);
        ok = mbedtls_ssl_cache_get_timeout(&cache) == 0 &&
            CacheSetId(&cache, 6, &session) == 0 && CacheCount(&cache) == 2 &&
            CacheGetId(&cache, 5) == 0 && CacheGetId(&cache, 6) == 0;
    }
    mbedtls_ssl_session_free(&session);
    mbedtls_ssl_cache_free(&cache);
    return ok;
}
#endif /* MBEDTLS_HAVE_TIME */

#ifdef MBEDTLS_THREADING_C
#define CACHE_THREADS 8
#define CACHE_ROUNDS  50

typedef struct {
    mbedtls_ssl_cache_context* cache;
    const mbedtls_ssl_session* session;
    unsigned char n;
    int ok;
} CacheThreadArg;

/* Sets and gets its own ID, which the others may push out */
static void* CacheThread(void* arg)
{
    CacheThreadArg* a = (CacheThreadArg*)arg;
    int ret;
    int i;

    for (i = 0; a->ok && i < CACHE_ROUNDS; i++) {
        ret = CacheGetId(a->cache, a->n);
        a->ok = CacheSetId(a->cache, a->n, a->session) == 0 &&
            (ret == 0 || ret == MBEDTLS_ERR_SSL_CACHE_ENTRY_NOT_FOUND);
    }
    return NULL;
}

/* Threads that share a cache smaller than their number */
static int CacheThreads(void)
{
    mbedtls_ssl_cache_context cache;
    mbedtls_ssl_session session;
    pthread_t threads[CACHE_THREADS];
    CacheThreadArg args[CACHE_THREADS];
    int started = 0;
    int i;
    int ok;

    mbedtls_ssl_cache_init(&cache);
    mbedtls_ssl_cache_set_max_entries(&cache, CACHE_THREADS / 2);
    mbedtls_ssl_session_init(&session);
    ok = CacheSession(&session);
    for (; ok && started < CACHE_THREADS; started++) {
        args[started].cache = &cache;
        args[started].session = &session;
        args[started].n = (unsigned char)started;
        args[started].ok = 1;
        if (pthread_create(&threads[started], NULL, CacheThread,
                &args[started]) != 0) {
            ok = 0;
            break;
        }
    }
    for (i = 0; i < started; i++) {
        (void)pthread_join(threads[i], NULL);
        ok = ok && args[i].ok;
    }
    ok = ok && CacheCount(&cache) == CACHE_THREADS / 2;
    mbedtls_ssl_session_free(&session);
    mbedtls_ssl_cache_free(&cache);
    return ok;
}
#endif /* MBEDTLS_THREADING_C */
#endif /* MBEDTLS_SSL_CACHE_C */

#ifdef MBEDTLS_SSL_TICKET_C
/* Seconds, of the server's tickets */
#define TICKET_LIFETIME 3600

/* p sends the stock tickets of its ticket context, which last lifetime
 * seconds, and resumes only with them */
static int ServerTicketsFor(Peer* p, uint32_t lifetime)
{
    int ret = mbedtls_ssl_ticket_setup(&p->tickets, PSA_ALG_GCM,
        PSA_KEY_TYPE_AES, 256, lifetime);

    if (ret == 0) {
        mbedtls_ssl_conf_session_tickets_cb(&p->conf,
            mbedtls_ssl_ticket_write, mbedtls_ssl_ticket_parse, &p->tickets);
        mbedtls_ssl_conf_session_cache(&p->conf, NULL, NULL, NULL);
        ret = mbedtls_ssl_session_reset(&p->ssl);
    }
    return ret;
}

static int ServerTickets(void)
{
    return ServerTicketsFor(&srv, TICKET_LIFETIME);
}

#ifdef MBEDTLS_SSL_PROTO_TLS1_2
/* Turns client tickets on or off, only when that changes them */
static void ClientTickets(int from, int to)
{
    if (to != from) {
        mbedtls_ssl_conf_session_tickets(&cli.conf, to ?
            MBEDTLS_SSL_SESSION_TICKETS_ENABLED :
            MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
    }
}

/* The client asks for a ticket and sends it only while tickets are on, for
 * the first handshake and then for the one that resumes. Tickets may change
 * after the session is set. */
static int Tls12Ticket(int first, int set, int second)
{
    mbedtls_ssl_session session;
    int ok;

    mbedtls_ssl_session_init(&session);
    ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_2) && ServerTickets() == 0;
    if (ok) {
        ClientTickets(1, first);
    }
    ok = ok && Connected() &&
        mbedtls_ssl_get_session(&cli.ssl, &session) == 0;
    if (ok) {
        ClientTickets(first, set);
    }
    ok = ok && Restart(&session);
    if (ok) {
        ClientTickets(set, second);
    }
    ok = ok && Connected() &&
        wolfSSL_session_reused(cli.ssl.ssl) == (first && second);
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int Tls12TicketDefault(void)
{
    return Tls12Ticket(1, 1, 1);
}

static int Tls12TicketOff(void)
{
    return Tls12Ticket(0, 0, 0);
}

static int Tls12TicketOffAfter(void)
{
    return Tls12Ticket(1, 0, 0);
}

static int Tls12TicketOnAfter(void)
{
    return Tls12Ticket(0, 1, 1);
}

static int Tls12TicketOnAfterSet(void)
{
    return Tls12Ticket(1, 0, 1);
}

/* A resumed client sends the last Finished */
static int FlushFinishedResumed(void)
{
    mbedtls_ssl_session session;
    int ok;

    mbedtls_ssl_session_init(&session);
    ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_2) && ServerTickets() == 0 &&
        Connected() && mbedtls_ssl_get_session(&cli.ssl, &session) == 0 &&
        Restart(&session) &&
        mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        FlushFinished(&cli, &srv) && wolfSSL_session_reused(cli.ssl.ssl);
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
/* As in Mbed TLS 4.x, a read returns each ticket before the data after it,
 * and the session then contains the ticket. The read skips a ticket with no
 * lifetime, and with signal off, as by default in Mbed TLS 3.6, every ticket.
 * mbedtls3_test checks the 3.6 default. mbedtls_ssl_conf_session_tickets()
 * is for TLS 1.2 only. */
static int Tls13Ticket(int signal, int lifetime, int tickets)
{
    static const unsigned char data[] = "data";
    unsigned char buf[sizeof(data)];
    mbedtls_ssl_session session;
    int signaled = signal && lifetime > 0;
    int ok;

    mbedtls_ssl_session_init(&session);
    ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_3) &&
        ServerTicketsFor(&srv, (uint32_t)lifetime) == 0;
    if (ok && !signal) {
        cli.conf.signal_tickets = 0;
    }
    if (ok && !tickets) {
        mbedtls_ssl_conf_session_tickets(&cli.conf,
            MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
    }
    ok = ok && Connected() &&
        mbedtls_ssl_write(&srv.ssl, data, sizeof(data)) == (int)sizeof(data);
    if (ok && signaled) {
        ok = mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) ==
                MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET &&
            mbedtls_ssl_get_session(&cli.ssl, &session) == 0;
    }
    ok = ok && mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) ==
            (int)sizeof(data) &&
        memcmp(buf, data, sizeof(data)) == 0 &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_WANT_READ;
    if (ok && signaled) {
        ok = SessionReload(&session) && Reconnect(&session) == 1 &&
            mbedtls_ssl_get_verify_result(&cli.ssl) ==
                MBEDTLS_X509_BADCERT_SKIP_VERIFY &&
            SameList(mbedtls_ssl_get_peer_cert(&cli.ssl), ResumedPeer(&cert));
    }
    /* wolfSSL rejects a session whose ticket has no lifetime */
    if (ok && lifetime == 0) {
        ok = mbedtls_ssl_get_session(&cli.ssl, &session) == 0 &&
            mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
            mbedtls_ssl_set_session(&cli.ssl, &session) ==
                MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int Tls13TicketSignaled(void)
{
    return Tls13Ticket(1, TICKET_LIFETIME, 1);
}

static int Tls13TicketNotSignaled(void)
{
    return Tls13Ticket(0, TICKET_LIFETIME, 1);
}

static int Tls13TicketNoLifetime(void)
{
    return Tls13Ticket(1, 0, 1);
}

/* A server's handshake is over with its ticket queued, as
 * mbedtls_ssl_is_handshake_over() says. A flush sends the ticket once. */
static int Tls13TicketFlush(void)
{
    unsigned char buf[16];
    int ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_3) && ServerTickets() == 0 &&
        mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_handshake(&cli.ssl) == 0;

    srv.sendErr = MBEDTLS_ERR_SSL_WANT_WRITE;
    ok = ok && mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_WRITE &&
        mbedtls_ssl_is_handshake_over(&srv.ssl) &&
        StateIs(&srv, MBEDTLS_SSL_HANDSHAKE_OVER);
    srv.sendErr = 0;
    ok = ok && mbedtls_ssl_flush_output(&srv.ssl) == 0 &&
        toClient.len > 0 && toClient.len == RecordSize(&toClient) &&
        mbedtls_ssl_handshake(&srv.ssl) == 0 &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_WANT_READ &&
        toClient.len == RecordSize(&toClient) &&
        mbedtls_ssl_write(&srv.ssl, (const unsigned char*)"hello", 5) == 5 &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) == 5 &&
        memcmp(buf, "hello", 5) == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A write sends the server's queued ticket, and its own record is flushed.
 * The ticket is sent once, and the next write is new data. */
static int Tls13TicketWriteFlush(void)
{
    unsigned char buf[16];
    int ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_3) && ServerTickets() == 0 &&
        mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_handshake(&cli.ssl) == 0;

    srv.sendErr = MBEDTLS_ERR_SSL_WANT_WRITE;
    ok = ok && mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_WRITE;
    srv.sendErr = 0;
    if (ok) {
        srv.sendRoom = (int)srv.ssl.ssl->buffers.outputBuffer.length;
    }
    ok = ok && mbedtls_ssl_write(&srv.ssl, (const unsigned char*)"hello",
            5) == MBEDTLS_ERR_SSL_WANT_WRITE;
    srv.sendRoom = -1;
    ok = ok && mbedtls_ssl_handshake(&srv.ssl) == 0 &&
        mbedtls_ssl_flush_output(&srv.ssl) == 0 &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_write(&srv.ssl, (const unsigned char*)"world", 5) == 5 &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) == 5 &&
        memcmp(buf, "hello", 5) == 0 &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) == 5 &&
        memcmp(buf, "world", 5) == 0 &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_WANT_READ;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int Tls13TicketTls12Off(void)
{
    return Tls13Ticket(1, TICKET_LIFETIME, 0);
}

#if defined(PSA_WANT_ECC_SECP_R1_256) && defined(PSA_WANT_ECC_SECP_R1_384)
/* As in Mbed TLS, a resumed key share is of the list's first group */
static int GroupsResumedWith(const uint16_t* groups)
{
    unsigned char buf[16];
    mbedtls_ssl_session session;
    int ok;

    mbedtls_ssl_session_init(&session);
    ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_3) && ServerTickets() == 0;
    if (ok) {
        mbedtls_ssl_conf_groups(&cli.conf, groupsP256);
        ok = Connected() && GroupIs(&cli, "SECP256R1") &&
            mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) ==
                MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET &&
            mbedtls_ssl_get_session(&cli.ssl, &session) == 0;
    }
    if (ok) {
        mbedtls_ssl_conf_groups(&cli.conf, groups);
        mbedtls_ssl_conf_groups(&srv.conf, groupsP384);
        ok = Restart(&session) &&
            mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
            mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
            !PipeHas(&toClient, HRR_RANDOM) && Connected() &&
            wolfSSL_session_reused(cli.ssl.ssl) &&
            GroupIs(&cli, "SECP384R1") && GroupIs(&srv, "SECP384R1");
    }
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int GroupsResumed(void)
{
    return GroupsResumedWith(groupsP384) &&
        GroupsResumedWith(groups384Then256);
}
#endif /* PSA_WANT_ECC_SECP_R1_256 && PSA_WANT_ECC_SECP_R1_384 */

#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */

/* The TLS versions the server's ticket tests run with */
static const mbedtls_ssl_protocol_version ticketVersions[] = {
#ifdef MBEDTLS_SSL_PROTO_TLS1_2
    MBEDTLS_SSL_VERSION_TLS1_2,
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    MBEDTLS_SSL_VERSION_TLS1_3
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
};
#define TICKET_VERSIONS (sizeof(ticketVersions) / sizeof(ticketVersions[0]))
/* A ticket callback's own error */
#define TICKET_CB_ERR -0x1235

/* How the test's ticket callbacks write tickets */
enum {
    TICKET_STOCK, /* the stock callbacks, as ESP-IDF and hostapd wrap them */
    TICKET_PLAIN, /* the saved session, as Mbed TLS's test callbacks */
    TICKET_FULL,  /* the saved session, then filled to the end of the room */
    TICKET_FAIL,  /* none: the write sets the lifetime, then fails */
    TICKET_OVER   /* none, with a length past the end of the room */
};

/* How the test's parse callback changes the session it loads */
enum {
    PARSED_AS_IS,
    PARSED_STATE_SHORT, /* wolfSSL's ticket state cut to one byte */
    PARSED_STATE_LONG,  /* the state longer than the ticket */
    PARSED_VERIFY_EACH  /* each parse with its own verify result */
};

typedef struct {
    mbedtls_ssl_ticket_context* ctx;
    int mode;
    int parsed; /* PARSED_* */
    int writes;
    int parses;
    int parseRet; /* the last parse's */
    int allocs; /* before the last write */
    int block; /* the write whose ticket the server cannot send, 0 for none */
    size_t room; /* the last write's */
    size_t saved; /* the session's length in a TICKET_FULL ticket */
    mbedtls_ssl_session session; /* a copy of the last write's */
} TicketCalls;

/* No public copy: a save and a load */
static int SessionCopy(mbedtls_ssl_session* dst,
    const mbedtls_ssl_session* src)
{
    unsigned char* buf = NULL;
    size_t len = 0;
    int ok = mbedtls_ssl_session_save(src, NULL, 0, &len) ==
        MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;

    if (ok) {
        buf = (unsigned char*)malloc(len);
        ok = buf != NULL &&
            mbedtls_ssl_session_save(src, buf, len, &len) == 0 &&
            mbedtls_ssl_session_load(dst, buf, len) == 0;
    }
    free(buf);
    return ok;
}

static int TicketWrite(void* p_ticket, const mbedtls_ssl_session* session,
    unsigned char* start, const unsigned char* end, size_t* tlen,
    uint32_t* lifetime)
{
    TicketCalls* t = (TicketCalls*)p_ticket;

    t->allocs = allocs;
    t->writes++;
    t->room = (size_t)(end - start);
    if (t->writes == t->block) {
        srv.sendErr = MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    if (!SessionCopy(&t->session, session)) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    if (t->mode == TICKET_FAIL) {
        *lifetime = TICKET_LIFETIME;
        return TICKET_CB_ERR;
    }
    if (t->mode == TICKET_OVER) {
        *lifetime = TICKET_LIFETIME;
        *tlen = t->room + 1;
        return 0;
    }
    if (t->mode == TICKET_PLAIN) {
        *lifetime = TICKET_LIFETIME;
        return mbedtls_ssl_session_save(session, start, t->room, tlen);
    }
    if (t->mode == TICKET_FULL) {
        *lifetime = TICKET_LIFETIME;
        *tlen = t->room;
        memset(start, 0x5A, t->room);
        return mbedtls_ssl_session_save(session, start, t->room, &t->saved);
    }
    return mbedtls_ssl_ticket_write(t->ctx, session, start, end, tlen,
        lifetime);
}

/* The session a parse loaded, changed as t->parsed says */
static int TicketParsed(const TicketCalls* t, mbedtls_ssl_session* session)
{
    /* At the end of a saved session: the state's length, then the state */
    const size_t more = 256;
    unsigned char buf[1024];
    size_t state = session->ticket_state_len;
    size_t len = 0;
    int ret = 0;

    if (t->parsed == PARSED_STATE_SHORT) {
        session->ticket_state_len = 1;
    }
    else if (t->parsed == PARSED_VERIFY_EACH) {
        session->verify_result = (uint32_t)t->parses;
    }
    else if (t->parsed == PARSED_STATE_LONG) {
        ret = mbedtls_ssl_session_save(session, buf, sizeof(buf) - more,
            &len);
        if (ret == 0) {
            memset(buf + len, 0, more);
            buf[len - state - 2] = (unsigned char)((state + more) >> 8);
            buf[len - state - 1] = (unsigned char)(state + more);
            ret = mbedtls_ssl_session_load(session, buf, len + more);
        }
    }
    return ret;
}

static int TicketParse(void* p_ticket, mbedtls_ssl_session* session,
    unsigned char* buf, size_t len)
{
    TicketCalls* t = (TicketCalls*)p_ticket;

    t->parses++;
    if (t->mode == TICKET_STOCK) {
        t->parseRet = mbedtls_ssl_ticket_parse(t->ctx, session, buf, len);
    }
    else if (t->mode == TICKET_FULL && (len != t->room ||
            buf[t->saved] != 0x5A || buf[len - 1] != 0x5A)) {
        t->parseRet = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    }
    else {
        t->parseRet = mbedtls_ssl_session_load(session, buf,
            (t->mode == TICKET_FULL) ? t->saved : len);
    }
    if (t->parseRet == 0) {
        t->parseRet = TicketParsed(t, session);
    }
    return t->parseRet;
}

static void TicketCallsInit(TicketCalls* t, int mode)
{
    memset(t, 0, sizeof(*t));
    t->mode = mode;
    mbedtls_ssl_session_init(&t->session);
}

/* Peers of version, the server with t's callbacks on its ticket context */
static int TicketPeers(TicketCalls* t, mbedtls_ssl_protocol_version version)
{
    int ok = PeersVersion(version) && ServerTickets() == 0;

    if (ok) {
        t->ctx = &srv.tickets;
        mbedtls_ssl_conf_session_tickets_cb(&srv.conf, TicketWrite,
            TicketParse, t);
    }
    return ok;
}

/* After a handshake, the client's session with the server's ticket, which
 * a TLS 1.3 client reads first */
static int TicketSession(mbedtls_ssl_session* session)
{
    unsigned char buf[1];

    if (mbedtls_ssl_get_version_number(&cli.ssl) ==
            MBEDTLS_SSL_VERSION_TLS1_3 &&
            mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) !=
                MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
        return 0;
    }
    return mbedtls_ssl_get_session(&cli.ssl, session) == 0 &&
        session->session->ticketLen > 0;
}

/* As in Mbed TLS, the client resumes with the server's ticket, which has the
 * lifetime of the ticket context */
static int TicketResumed(void)
{
    mbedtls_ssl_session session;
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < TICKET_VERSIONS; i++) {
        mbedtls_ssl_session_init(&session);
        ok = PeersVersion(ticketVersions[i]) && ServerTickets() == 0 &&
            Connected() && TicketSession(&session) &&
            wolfSSL_SESSION_get_ticket_lifetime_hint(session.session) ==
                TICKET_LIFETIME &&
            Reconnect(&session) == 1 && wolfSSL_session_reused(srv.ssl.ssl) &&
            mbedtls_ssl_get_verify_result(&srv.ssl) ==
                MBEDTLS_X509_BADCERT_SKIP_VERIFY;
        mbedtls_ssl_session_free(&session);
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

/* As in Mbed TLS, TLS 1.3 tickets need the write callback, TLS 1.2 both */
static int TicketsNone(void)
{
    static mbedtls_ssl_ticket_write_t* const writes[] = {
        NULL, TicketWrite, NULL
    };
    static mbedtls_ssl_ticket_parse_t* const parses[] = {
        NULL, NULL, TicketParse
    };
    mbedtls_ssl_session session;
    unsigned char buf[1];
    TicketCalls t;
    size_t i;
    size_t j;
    int sent;
    int ok = 1;

    for (i = 0; ok && i < TICKET_VERSIONS; i++) {
        for (j = 0; ok && j < sizeof(writes) / sizeof(writes[0]); j++) {
            TicketCallsInit(&t, TICKET_STOCK);
            mbedtls_ssl_session_init(&session);
            sent = writes[j] != NULL &&
                ticketVersions[i] == MBEDTLS_SSL_VERSION_TLS1_3;
            ok = TicketPeers(&t, ticketVersions[i]);
            if (ok) {
                mbedtls_ssl_conf_session_tickets_cb(&srv.conf, writes[j],
                    parses[j], &t);
                ok = Connected() &&
                    mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) ==
                        (sent ? MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET :
                            MBEDTLS_ERR_SSL_WANT_READ) &&
                    (cli.ssl.ssl->session->ticketLen > 0) == sent &&
                    t.writes == sent;
            }
            if (ok && sent) {
                ok = mbedtls_ssl_get_session(&cli.ssl, &session) == 0 &&
                    Reconnect(&session) == 0 && t.parses == 0;
            }
            mbedtls_ssl_session_free(&session);
            mbedtls_ssl_session_free(&t.session);
            PeerFree(&cli);
            PeerFree(&srv);
        }
    }
    return ok;
}

/* The application's callbacks get the server's session and room for the
 * stock ticket. Around the stock ones, or writing the saved session, also in
 * the largest ticket, the client resumes with them. */
static int TicketCallbacks(void)
{
    static const int modes[] = { TICKET_STOCK, TICKET_PLAIN, TICKET_FULL };
    mbedtls_ssl_session session;
    TicketCalls t;
    size_t len = 0;
    size_t i;
    size_t j;
    int ok = 1;

    for (i = 0; ok && i < TICKET_VERSIONS; i++) {
        for (j = 0; ok && j < sizeof(modes) / sizeof(modes[0]); j++) {
            TicketCallsInit(&t, modes[j]);
            mbedtls_ssl_session_init(&session);
            ok = TicketPeers(&t, ticketVersions[i]) && Connected() &&
                TicketSession(&session) && t.writes == 1 &&
                mbedtls_ssl_session_save(&t.session, NULL, 0, &len) ==
                    MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL &&
                /* The stock ticket's key name, IV, length and tag */
                t.room >= len + 34 &&
                Reconnect(&session) == 1 && t.parses == 1 &&
                t.parseRet == 0 && mbedtls_ssl_get_verify_result(&srv.ssl) ==
                    MBEDTLS_X509_BADCERT_SKIP_VERIFY;
            mbedtls_ssl_session_free(&session);
            mbedtls_ssl_session_free(&t.session);
            PeerFree(&cli);
            PeerFree(&srv);
        }
    }
    return ok;
}

/* As in Mbed TLS, a TLS 1.2 server whose ticket write fails goes on, and the
 * ticket it sends does not resume. A TLS 1.3 server fails with the
 * callback's error. */
static int TicketWriteFails(void)
{
    static const struct {
        int mode;
        int err;
    } fails[] = {
        { TICKET_FAIL, TICKET_CB_ERR },
        /* A length past the room fails the write too */
        { TICKET_OVER, MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL }
    };
    mbedtls_ssl_session session;
    TicketCalls t;
    size_t i;
    size_t j;
    int s = 0;
    int c;
    int ok = 1;

    for (i = 0; ok && i < TICKET_VERSIONS; i++) {
        for (j = 0; ok && j < sizeof(fails) / sizeof(fails[0]); j++) {
            TicketCallsInit(&t, fails[j].mode);
            mbedtls_ssl_session_init(&session);
            ok = TicketPeers(&t, ticketVersions[i]);
            if (ok) {
                c = Handshake(&s);
                if (ticketVersions[i] == MBEDTLS_SSL_VERSION_TLS1_3) {
                    ok = c == 0 && s == fails[j].err;
                }
                else {
                    /* As in Mbed TLS, with the lifetime the callback set */
                    ok = c == 0 && s == 0 && TicketSession(&session) &&
                        wolfSSL_SESSION_get_ticket_lifetime_hint(
                            session.session) == TICKET_LIFETIME &&
                        Reconnect(&session) == 0 && t.writes == 2 &&
                        t.parses == 0;
                }
            }
            mbedtls_ssl_session_free(&session);
            mbedtls_ssl_session_free(&t.session);
            PeerFree(&cli);
            PeerFree(&srv);
        }
    }
    return ok;
}

/* A failed allocation for the write fails the handshake with its error */
static int TicketWriteNoMemory(void)
{
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    TicketCalls t;
    size_t i;
    int at = 0;
    int run;
    int s = 0;
    int ok = 1;

    (void)wolfSSL_GetAllocators(&realMalloc, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailMalloc, ff, rf);
    for (i = 0; ok && i < TICKET_VERSIONS; i++) {
        /* The first run finds the allocation, the last before the write */
        for (run = 0; ok && run < 2; run++) {
            TicketCallsInit(&t, TICKET_STOCK);
            ok = TicketPeers(&t, ticketVersions[i]);
            if (ok) {
                allocs = 0;
                failAt = run ? at : 0;
                (void)Handshake(&s);
                failAt = 0;
                ok = run ? (s == MBEDTLS_ERR_SSL_ALLOC_FAILED &&
                        t.writes == 0) :
                    (s == 0 && t.writes == 1);
            }
            if (!run) {
                at = t.allocs;
            }
            mbedtls_ssl_session_free(&t.session);
            PeerFree(&cli);
            PeerFree(&srv);
        }
    }
    (void)wolfSSL_SetAllocators(realMalloc, ff, rf);
    return ok;
}

/* As in Mbed TLS, a TLS 1.3 server refuses a ticket lifetime over 7 days.
 * wolfSSL sends a TLS 1.2 hint of at most 7 days. */
static int TicketLongLifetime(void)
{
    const uint32_t week = 7 * 24 * 3600;
    mbedtls_ssl_session session;
    size_t i;
    int s = 0;
    int c;
    int ok = 1;

    for (i = 0; ok && i < TICKET_VERSIONS; i++) {
        mbedtls_ssl_session_init(&session);
        ok = PeersVersion(ticketVersions[i]) &&
            ServerTicketsFor(&srv, week + 1) == 0;
        if (ok) {
            c = Handshake(&s);
            if (ticketVersions[i] == MBEDTLS_SSL_VERSION_TLS1_3) {
                ok = c == 0 && s == MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
            }
            else {
                ok = c == 0 && s == 0 && TicketSession(&session) &&
                    wolfSSL_SESSION_get_ticket_lifetime_hint(
                        session.session) == week;
            }
        }
        mbedtls_ssl_session_free(&session);
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

#ifdef MBEDTLS_SSL_PROTO_TLS1_3
/* The server's call after a blocked ticket */
enum {
    TICKET_BY_HANDSHAKE,
    TICKET_BY_READ,
    TICKET_BY_WRITE,
    TICKET_BY_FLUSH
};

/* The client reads n tickets */
static int TicketsRead(int n)
{
    unsigned char buf[1];
    int ok = 1;

    for (; ok && n > 0; n--) {
        ok = mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET;
    }
    return ok;
}

/* The client is done, and the server's next call sends its tickets */
static int TicketsNext(void)
{
    return mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_handshake(&srv.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_ssl_handshake(&cli.ssl) == 0;
}

/* The server's call after a blocked ticket sends the rest */
static int TicketUnblocked(int by)
{
    unsigned char buf[1];

    srv.sendErr = 0;
    if (by == TICKET_BY_READ) {
        return mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_WANT_READ;
    }
    if (by == TICKET_BY_WRITE) {
        return mbedtls_ssl_write(&srv.ssl, (const unsigned char*)"hello",
            5) == 5;
    }
    return (by != TICKET_BY_FLUSH || mbedtls_ssl_flush_output(&srv.ssl) == 0) &&
        mbedtls_ssl_handshake(&srv.ssl) == 0;
}

/* The server sends count tickets. With block, that one is blocked first. */
static int TicketCountOf(uint16_t count, int block, int by)
{
    unsigned char buf[16];
    TicketCalls t;
    int ok;

    TicketCallsInit(&t, TICKET_STOCK);
    t.block = block;
    ok = TicketPeers(&t, MBEDTLS_SSL_VERSION_TLS1_3);
    if (ok) {
        mbedtls_ssl_conf_new_session_tickets(&srv.conf, count);
        ok = TicketsNext() && mbedtls_ssl_handshake(&srv.ssl) ==
            ((block > 0) ? MBEDTLS_ERR_SSL_WANT_WRITE : 0);
    }
    if (ok && block > 0) {
        ok = t.writes == block && mbedtls_ssl_is_handshake_over(&srv.ssl) &&
            TicketUnblocked(by);
    }
    ok = ok && t.writes == count && TicketsRead(count) &&
        (by != TICKET_BY_WRITE ||
            mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) == 5) &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) ==
            MBEDTLS_ERR_SSL_WANT_READ;
    mbedtls_ssl_session_free(&t.session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* As in Mbed TLS, a TLS 1.3 server sends the configured number of tickets,
 * none for 0 */
static int TicketCount(void)
{
    return TicketCountOf(0, 0, TICKET_BY_HANDSHAKE) &&
        TicketCountOf(1, 0, TICKET_BY_HANDSHAKE) &&
        TicketCountOf(3, 0, TICKET_BY_HANDSHAKE);
}

/* As in Mbed TLS, the call after a blocked ticket sends the rest */
static int TicketCountBlocked(void)
{
    static const int calls[] = {
        TICKET_BY_HANDSHAKE, TICKET_BY_READ, TICKET_BY_WRITE, TICKET_BY_FLUSH
    };
    size_t i;
    int block;
    int ok = 1;

    for (i = 0; ok && i < sizeof(calls) / sizeof(calls[0]); i++) {
        for (block = 1; ok && block <= 3; block++) {
            ok = TicketCountOf(3, block, calls[i]);
        }
    }
    return ok;
}

/* wolfSSL numbers a connection's tickets with one byte, so 256 at most */
static int TicketCountTooMany(void)
{
    TicketCalls t;
    int ok;

    TicketCallsInit(&t, TICKET_STOCK);
    ok = TicketPeers(&t, MBEDTLS_SSL_VERSION_TLS1_3);
    if (ok) {
        mbedtls_ssl_conf_new_session_tickets(&srv.conf, 257);
        ok = mbedtls_ssl_session_reset(&srv.ssl) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE && t.writes == 0;
    }
    mbedtls_ssl_session_free(&t.session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The last of the most tickets resumes, and its connection gets a new one */
static int TicketCountMost(void)
{
    mbedtls_ssl_session session;
    unsigned char buf[1];
    TicketCalls t;
    int tickets = 0;
    int c;
    int s = MBEDTLS_ERR_SSL_WANT_WRITE;
    int ok;

    TicketCallsInit(&t, TICKET_STOCK);
    mbedtls_ssl_session_init(&session);
    ok = TicketPeers(&t, MBEDTLS_SSL_VERSION_TLS1_3);
    if (ok) {
        mbedtls_ssl_conf_new_session_tickets(&srv.conf, 256);
        ok = TicketsNext();
    }
    /* They fill the pipe, which the client's reads empty */
    while (ok && s == MBEDTLS_ERR_SSL_WANT_WRITE) {
        s = mbedtls_ssl_handshake(&srv.ssl);
        while ((c = mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf))) ==
                MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            tickets++;
        }
        ok = c == MBEDTLS_ERR_SSL_WANT_READ;
    }
    ok = ok && s == 0 && tickets == 256 && t.writes == 256 &&
        mbedtls_ssl_get_session(&cli.ssl, &session) == 0 &&
        Reconnect(&session) == 1 && t.writes == 257 && TicketsRead(1);
    mbedtls_ssl_session_free(&session);
    mbedtls_ssl_session_free(&t.session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */

/* As in Mbed TLS, a ticket of the key that a rotation made inactive still
 * resumes. After a second rotation, its key is gone. */
static int TicketRotate(void)
{
    static const unsigned char names[2][4] = { "abc", "def" };
    unsigned char k[32];
    mbedtls_ssl_session session;
    size_t i;
    int ok = 1;

    memset(k, 7, sizeof(k));
    for (i = 0; ok && i < TICKET_VERSIONS; i++) {
        mbedtls_ssl_session_init(&session);
        ok = PeersVersion(ticketVersions[i]) && ServerTickets() == 0 &&
            Connected() && TicketSession(&session) &&
            mbedtls_ssl_ticket_rotate(&srv.tickets, names[0],
                sizeof(names[0]), k, sizeof(k), TICKET_LIFETIME) == 0 &&
            Reconnect(&session) == 1 &&
            mbedtls_ssl_ticket_rotate(&srv.tickets, names[1],
                sizeof(names[1]), k, sizeof(k), TICKET_LIFETIME) == 0 &&
            Reconnect(&session) == 0;
        mbedtls_ssl_session_free(&session);
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

/* As in mongoose, configs share a ticket context: a ticket from one server
 * resumes with another */
static int TicketShared(void)
{
    mbedtls_ssl_session session;
    size_t i;
    int s = 0;
    int ok = 1;

    for (i = 0; ok && i < TICKET_VERSIONS; i++) {
        mbedtls_ssl_session_init(&session);
        ok = PeersVersion(ticketVersions[i]) && ServerTickets() == 0 &&
            Connected() && TicketSession(&session) &&
            PeerNew(&cli2, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_NONE, 0,
                NULL) == 0 &&
            PeerNew(&srv2, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
                NULL) == 0;
        if (ok) {
            mbedtls_ssl_conf_min_tls_version(&cli2.conf, ticketVersions[i]);
            mbedtls_ssl_conf_max_tls_version(&cli2.conf, ticketVersions[i]);
            mbedtls_ssl_conf_session_cache(&srv2.conf, NULL, NULL, NULL);
            mbedtls_ssl_conf_session_tickets_cb(&srv2.conf,
                mbedtls_ssl_ticket_write, mbedtls_ssl_ticket_parse,
                &srv.tickets);
            ok = mbedtls_ssl_set_session(&cli2.ssl, &session) == 0 &&
                HandshakeOf(&cli2, &srv2, &s) == 0 && s == 0 &&
                wolfSSL_session_reused(srv2.ssl.ssl);
        }
        mbedtls_ssl_session_free(&session);
        PeerFree(&cli2);
        PeerFree(&srv2);
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

/* As in Mbed TLS, a session resumed from a ticket has the verify result of
 * the handshake it came from: here an untrusted client certificate */
static int TicketVerifyResult(void)
{
    mbedtls_ssl_session session;
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < TICKET_VERSIONS; i++) {
        mbedtls_ssl_session_init(&session);
        ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
                1, HOST_NAME) == 0 &&
            mbedtls_ssl_conf_own_cert(&cli.conf, &cert, &key) == 0 &&
            PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_OPTIONAL,
                0, NULL) == 0;
        if (ok) {
            mbedtls_ssl_conf_ca_chain(&srv.conf, &root, NULL);
            mbedtls_ssl_conf_max_tls_version(&cli.conf, ticketVersions[i]);
            ok = ServerTickets() == 0 && Connected() &&
                mbedtls_ssl_get_verify_result(&srv.ssl) ==
                    MBEDTLS_X509_BADCERT_NOT_TRUSTED &&
                TicketSession(&session) && Reconnect(&session) == 1 &&
                mbedtls_ssl_get_verify_result(&srv.ssl) ==
                    MBEDTLS_X509_BADCERT_NOT_TRUSTED;
        }
        mbedtls_ssl_session_free(&session);
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

/* The server's wolfSSL ticket callback on a copy of the client's ticket */
static int TicketDecrypt(const WOLFSSL_SESSION* session)
{
    unsigned char copy[SESSION_TICKET_LEN];
    ExternalTicket* et = (ExternalTicket*)copy;
    int encLen;
    int outLen;

    if (session->ticketLen > sizeof(copy) ||
            session->ticketLen < WOLFSSL_TICKET_FIXED_SZ) {
        return WOLFSSL_TICKET_RET_FATAL;
    }
    memcpy(copy, session->ticket, session->ticketLen);
    encLen = (et->enc_len[0] << 8) | et->enc_len[1];
    if (encLen + WOLFSSL_TICKET_FIXED_SZ > (int)session->ticketLen) {
        return WOLFSSL_TICKET_RET_FATAL;
    }
    outLen = encLen;
    return srv.ssl.ssl->ctx->ticketEncCb(srv.ssl.ssl, et->key_name, et->iv,
        et->enc_ticket + encLen, 0, et->enc_ticket, encLen, &outLen, NULL);
}

/* After the first ticket, one with another verify result is refused */
static int TicketVerifyFirst(void)
{
    static const int parsed[] = { PARSED_AS_IS, PARSED_VERIFY_EACH };
    mbedtls_ssl_session session;
    TicketCalls t;
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < sizeof(parsed) / sizeof(parsed[0]); i++) {
        TicketCallsInit(&t, TICKET_STOCK);
        t.parsed = parsed[i];
        mbedtls_ssl_session_init(&session);
        ok = TicketPeers(&t, ticketVersions[TICKET_VERSIONS - 1]) &&
            Connected() && TicketSession(&session) &&
            mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
            TicketDecrypt(session.session) == WOLFSSL_TICKET_RET_OK &&
            TicketDecrypt(session.session) ==
                ((parsed[i] == PARSED_AS_IS) ? WOLFSSL_TICKET_RET_OK :
                    WOLFSSL_TICKET_RET_REJECT) &&
            t.parses == 2;
        mbedtls_ssl_session_free(&session);
        mbedtls_ssl_session_free(&t.session);
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

/* A ticket with a wrong mark or length is refused before the parse */
static int TicketBadFields(void)
{
    /* The key name's mark, then the ticket's length */
    static const unsigned char bad[][3] = {
        { 0x02, 0x00, 0x40 }, { 0x01, 0x00, 0x00 }, { 0x01, 0xFF, 0xFF }
    };
    mbedtls_ssl_session session;
    unsigned char saved[sizeof(bad[0])];
    TicketCalls t;
    size_t i;
    size_t j;
    int ok = 1;

    for (i = 0; ok && i < TICKET_VERSIONS; i++) {
        TicketCallsInit(&t, TICKET_STOCK);
        mbedtls_ssl_session_init(&session);
        ok = TicketPeers(&t, ticketVersions[i]) && Connected() &&
            TicketSession(&session);
        if (ok) {
            memcpy(saved, session.session->ticket, sizeof(saved));
        }
        for (j = 0; ok && j < sizeof(bad) / sizeof(bad[0]); j++) {
            memcpy(session.session->ticket, bad[j], sizeof(bad[j]));
            ok = Reconnect(&session) == 0 && t.parses == 0;
        }
        if (ok) {
            memcpy(session.session->ticket, saved, sizeof(saved));
            ok = Reconnect(&session) == 1 && t.parses == 1;
        }
        mbedtls_ssl_session_free(&session);
        mbedtls_ssl_session_free(&t.session);
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

/* Parsed ticket state that wolfSSL cannot take gets a full handshake */
static int TicketParsedState(void)
{
    static const int parsed[] = { PARSED_STATE_SHORT, PARSED_STATE_LONG };
    mbedtls_ssl_session session;
    TicketCalls t;
    size_t i;
    size_t j;
    int ok = 1;

    for (i = 0; ok && i < TICKET_VERSIONS; i++) {
        for (j = 0; ok && j < sizeof(parsed) / sizeof(parsed[0]); j++) {
            TicketCallsInit(&t, TICKET_STOCK);
            t.parsed = parsed[j];
            mbedtls_ssl_session_init(&session);
            ok = TicketPeers(&t, ticketVersions[i]) && Connected() &&
                TicketSession(&session) && Reconnect(&session) == 0 &&
                t.parses == 1 && t.parseRet == 0;
            mbedtls_ssl_session_free(&session);
            mbedtls_ssl_session_free(&t.session);
            PeerFree(&cli);
            PeerFree(&srv);
        }
    }
    return ok;
}

#ifdef MBEDTLS_SSL_PROTO_TLS1_2
/* As in Mbed TLS, a TLS 1.2 ticket resumes after wolfSSL's timeout */
static int TicketTls12Timeout(void)
{
    mbedtls_ssl_session session;
    int ok;

    mbedtls_ssl_session_init(&session);
    ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_2) && ServerTickets() == 0 &&
        Connected() && TicketSession(&session);
    if (ok) {
        /* wolfSSL counts whole seconds: two are past a timeout of one */
        mbedtls_net_usleep(2000000);
        ok = Restart(&session) &&
            wolfSSL_set_timeout(srv.ssl.ssl, 1) == WOLFSSL_SUCCESS &&
            Connected() && wolfSSL_session_reused(cli.ssl.ssl);
    }
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */

/* The session the write callback gets is a server's: saved and loaded like a
 * client's, with its creation time, and refused by a client */
static int TicketServerSession(void)
{
    mbedtls_ssl_session session;
    TicketCalls t;
#ifdef MBEDTLS_HAVE_TIME
    const mbedtls_ms_time_t before = mbedtls_ms_time();
    mbedtls_ms_time_t created = 0;
#endif /* MBEDTLS_HAVE_TIME */
    size_t i;
    int ok = 1;

    for (i = 0; ok && i < TICKET_VERSIONS; i++) {
        TicketCallsInit(&t, TICKET_STOCK);
        mbedtls_ssl_session_init(&session);
        ok = TicketPeers(&t, ticketVersions[i]) && Connected() &&
            t.writes == 1 && SessionReload(&t.session) &&
            mbedtls_ssl_set_session(&cli.ssl, &t.session) ==
                MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
            TicketSession(&session);
#ifdef MBEDTLS_HAVE_TIME
        ok = ok && mbedtls_ssl_session_get_ticket_creation_time(&t.session,
                &created) == 0 &&
            created >= before && created <= mbedtls_ms_time() &&
            mbedtls_ssl_session_get_ticket_creation_time(&session,
                &created) == MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
#endif /* MBEDTLS_HAVE_TIME */
        mbedtls_ssl_session_free(&session);
        mbedtls_ssl_session_free(&t.session);
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

/* A server's session, from the write callback of a handshake */
static int TicketServerSessionOf(mbedtls_ssl_session* session)
{
    TicketCalls t;
    int ok;

    TicketCallsInit(&t, TICKET_STOCK);
    ok = TicketPeers(&t, ticketVersions[0]) && Connected() && t.writes == 1 &&
        SessionCopy(session, &t.session);
    mbedtls_ssl_session_free(&t.session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Each AEAD of the stock callbacks: a ticket parses to the session written,
 * and a changed one does not */
static int TicketAeads(void)
{
    static const struct {
        psa_algorithm_t alg;
        psa_key_type_t type;
        psa_key_bits_t bits;
    } aeads[] = {
#ifdef PSA_WANT_ALG_GCM
        { PSA_ALG_GCM, PSA_KEY_TYPE_AES, 128 },
        { PSA_ALG_GCM, PSA_KEY_TYPE_AES, 256 },
#endif /* PSA_WANT_ALG_GCM */
#ifdef PSA_WANT_ALG_CCM
        { PSA_ALG_CCM, PSA_KEY_TYPE_AES, 128 },
#endif /* PSA_WANT_ALG_CCM */
#ifdef PSA_WANT_ALG_CHACHA20_POLY1305
        { PSA_ALG_CHACHA20_POLY1305, PSA_KEY_TYPE_CHACHA20, 256 },
#endif /* PSA_WANT_ALG_CHACHA20_POLY1305 */
    };
    mbedtls_ssl_ticket_context ctx;
    mbedtls_ssl_session session;
    mbedtls_ssl_session got;
    unsigned char ticket[1024];
    unsigned char saved[1024];
    unsigned char buf[1024];
    size_t savedLen = 0;
    size_t tlen = 0;
    size_t len = 0;
    uint32_t lifetime = 0;
    size_t i;
    int ok;

    mbedtls_ssl_session_init(&session);
    mbedtls_ssl_session_init(&got);
    ok = TicketServerSessionOf(&session) &&
        mbedtls_ssl_session_save(&session, saved, sizeof(saved),
            &savedLen) == 0;
    for (i = 0; ok && i < sizeof(aeads) / sizeof(aeads[0]); i++) {
        mbedtls_ssl_ticket_init(&ctx);
        ok = mbedtls_ssl_ticket_setup(&ctx, aeads[i].alg, aeads[i].type,
                aeads[i].bits, 60) == 0 &&
            mbedtls_ssl_ticket_write(&ctx, &session, ticket,
                ticket + sizeof(ticket), &tlen, &lifetime) == 0 &&
            lifetime == 60 && tlen == savedLen + 34;
        /* Decrypted in place, so each parse has a copy */
        if (ok) {
            memcpy(buf, ticket, tlen);
            ok = mbedtls_ssl_ticket_parse(&ctx, &got, buf, tlen) == 0 &&
                mbedtls_ssl_session_save(&got, buf, sizeof(buf), &len) == 0 &&
                len == savedLen && memcmp(buf, saved, len) == 0;
        }
        if (ok) {
            memcpy(buf, ticket, tlen);
            buf[tlen - 1] ^= 1;
            ok = mbedtls_ssl_ticket_parse(&ctx, &got, buf, tlen) ==
                MBEDTLS_ERR_SSL_INVALID_MAC;
        }
        mbedtls_ssl_ticket_free(&ctx);
    }
    mbedtls_ssl_session_free(&got);
    mbedtls_ssl_session_free(&session);
    return ok;
}

/* As Mbed TLS checks the stock callbacks' arguments, sizes, key names and
 * lifetimes */
static int TicketStockChecks(void)
{
    static const unsigned char name[4] = "xyz";
    unsigned char k[32];
    mbedtls_ssl_ticket_context ctx;
    mbedtls_ssl_session session;
    mbedtls_ssl_session got;
    unsigned char ticket[1024];
    unsigned char buf[1024];
    unsigned char one[1] = { 0 };
    size_t tlen = 0;
    size_t len = 0;
    uint32_t lifetime = 0;
    int ok;

    memset(k, 3, sizeof(k));
    mbedtls_ssl_ticket_init(&ctx);
    mbedtls_ssl_session_init(&session);
    mbedtls_ssl_session_init(&got);
    ok = TicketServerSessionOf(&session) &&
        mbedtls_ssl_ticket_setup(&ctx, PSA_ALG_SHA_256, PSA_KEY_TYPE_AES, 128,
            60) == MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_ticket_setup(&ctx, PSA_ALG_GCM, PSA_KEY_TYPE_AES, 512,
            60) == MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_ticket_setup(&ctx, PSA_ALG_GCM, PSA_KEY_TYPE_AES, 128,
            60) == 0 &&
        mbedtls_ssl_ticket_write(&ctx, &session, ticket, ticket + 33, &tlen,
            &lifetime) == MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL &&
        mbedtls_ssl_ticket_write(&ctx, &session, ticket, ticket + 40, &tlen,
            &lifetime) == MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL &&
        mbedtls_ssl_ticket_write(&ctx, &session, ticket,
            ticket + sizeof(ticket), &tlen, &lifetime) == 0 &&
        mbedtls_ssl_ticket_parse(&ctx, &got, ticket, 33) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_ticket_parse(&ctx, &got, ticket, tlen - 1) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    /* Arrays shorter than the fields before the session, and none */
    ok = ok && mbedtls_ssl_ticket_write(&ctx, &session, one,
            one + sizeof(one), &len, &lifetime) ==
                MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL &&
        mbedtls_ssl_ticket_parse(&ctx, &got, one, sizeof(one)) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_ticket_write(&ctx, &session, NULL, NULL, &len,
            &lifetime) == MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_ticket_parse(&ctx, &got, NULL, 0) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    /* An unknown key name, as after two rotations, has expired */
    if (ok) {
        memcpy(buf, ticket, tlen);
        buf[0] ^= 1;
        ok = mbedtls_ssl_ticket_parse(&ctx, &got, buf, tlen) ==
            MBEDTLS_ERR_SSL_SESSION_TICKET_EXPIRED;
    }
    /* Mbed TLS 4.x's MBEDTLS_ERR_CIPHER_BAD_INPUT_DATA */
    ok = ok && mbedtls_ssl_ticket_rotate(&ctx, name, 3, k, sizeof(k), 60) ==
            PSA_ERROR_INVALID_ARGUMENT &&
        mbedtls_ssl_ticket_rotate(&ctx, name, sizeof(name), k, 15, 60) ==
            PSA_ERROR_INVALID_ARGUMENT &&
        mbedtls_ssl_ticket_rotate(&ctx, name, sizeof(name), k, 16, 30) == 0 &&
        mbedtls_ssl_ticket_write(&ctx, &session, ticket,
            ticket + sizeof(ticket), &tlen, &lifetime) == 0 &&
        lifetime == 30 && memcmp(ticket, name, sizeof(name)) == 0;
#ifdef MBEDTLS_HAVE_TIME
    /* Written longer ago than its key's lifetime, or in the future */
    if (ok) {
        session.ticket_creation_time = mbedtls_ms_time() - 31000;
        ok = mbedtls_ssl_ticket_write(&ctx, &session, ticket,
                ticket + sizeof(ticket), &tlen, &lifetime) == 0 &&
            mbedtls_ssl_ticket_parse(&ctx, &got, ticket, tlen) ==
                MBEDTLS_ERR_SSL_SESSION_TICKET_EXPIRED;
    }
    if (ok) {
        session.ticket_creation_time = mbedtls_ms_time() + 10000;
        ok = mbedtls_ssl_ticket_write(&ctx, &session, ticket,
                ticket + sizeof(ticket), &tlen, &lifetime) == 0 &&
            mbedtls_ssl_ticket_parse(&ctx, &got, ticket, tlen) ==
                MBEDTLS_ERR_SSL_SESSION_TICKET_EXPIRED;
    }
#endif /* MBEDTLS_HAVE_TIME */
    /* Freed twice, as after an init */
    mbedtls_ssl_ticket_free(&ctx);
    mbedtls_ssl_ticket_free(&ctx);
    mbedtls_ssl_session_free(&got);
    mbedtls_ssl_session_free(&session);
    return ok;
}

/* A server's saved session does not load with ticket state too short for
 * wolfSSL, or from a build whose state has another layout */
static int TicketStateChecks(void)
{
    mbedtls_ssl_session session;
    mbedtls_ssl_session got;
    unsigned char buf[1024];
    unsigned char bad[1024];
    size_t len = 0;
    size_t olen = 0;
    size_t state;
    size_t i;
    int ok;

    mbedtls_ssl_session_init(&session);
    mbedtls_ssl_session_init(&got);
    ok = TicketServerSessionOf(&session) &&
        mbedtls_ssl_session_save(&session, buf, sizeof(buf), &len) == 0;
    /* At the end, after the size of wolfSSL's state and its length */
    state = session.ticket_state_len;
    for (i = 0; ok && i < state; i++) {
        memcpy(bad, buf, len);
        bad[len - state - 2] = (unsigned char)(i >> 8);
        bad[len - state - 1] = (unsigned char)i;
        ok = mbedtls_ssl_session_load(&got, bad, len - state + i) ==
                MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
            mbedtls_ssl_session_save(&got, NULL, 0, &olen) ==
                MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;
    }
    if (ok) {
        buf[len - state - 3] ^= 32;
        ok = mbedtls_ssl_session_load(&got, buf, len) ==
            MBEDTLS_ERR_SSL_VERSION_MISMATCH;
    }
    mbedtls_ssl_session_free(&got);
    mbedtls_ssl_session_free(&session);
    return ok;
}

#ifdef MBEDTLS_HAVE_TIME
/* Each allocation of an automatic rotation fails in turn. The next write
 * rotates again. */
static int TicketRotateNoMemory(void)
{
    mbedtls_ssl_ticket_context ctx;
    mbedtls_ssl_session session;
    mbedtls_ssl_session got;
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    unsigned char ticket[1024];
    size_t tlen = 0;
    uint32_t lifetime = 0;
    int failed = 0;
    int active;
    int ret = -1;
    int i;
    int ok;

    mbedtls_ssl_session_init(&session);
    mbedtls_ssl_session_init(&got);
    ok = TicketServerSessionOf(&session);
    (void)wolfSSL_GetAllocators(&realMalloc, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailMalloc, ff, rf);
    for (i = 1; ok && ret != 0 && i <= NO_MEMORY_TRIES; i++) {
        mbedtls_ssl_ticket_init(&ctx);
        ok = mbedtls_ssl_ticket_setup(&ctx, PSA_ALG_GCM, PSA_KEY_TYPE_AES, 256,
            TICKET_LIFETIME) == 0;
        active = ctx.MBEDTLS_PRIVATE(active);
        ctx.MBEDTLS_PRIVATE(keys)[active].MBEDTLS_PRIVATE(generation_time) -=
            TICKET_LIFETIME + 1;
        allocs = 0;
        failAt = i;
        ret = mbedtls_ssl_ticket_write(&ctx, &session, ticket,
            ticket + sizeof(ticket), &tlen, &lifetime);
        failAt = 0;
        failed += ret != 0;
        ok = ok && mbedtls_ssl_ticket_write(&ctx, &session, ticket,
                ticket + sizeof(ticket), &tlen, &lifetime) == 0 &&
            ctx.MBEDTLS_PRIVATE(active) != active &&
            mbedtls_ssl_ticket_parse(&ctx, &got, ticket, tlen) == 0;
        mbedtls_ssl_ticket_free(&ctx);
    }
    (void)wolfSSL_SetAllocators(realMalloc, ff, rf);
    mbedtls_ssl_session_free(&got);
    mbedtls_ssl_session_free(&session);
    return ok && ret == 0 && failed > 0;
}
#endif /* MBEDTLS_HAVE_TIME */

#ifdef MBEDTLS_SSL_PROTO_TLS1_2
/* With a cache too, a TLS 1.2 client resumes with its ticket, and one with
 * tickets off from the cache */
static int TicketWithCache(void)
{
    mbedtls_ssl_session session;
    CacheCalls c;
    int tickets;
    int ok = 1;

    for (tickets = 1; ok && tickets >= 0; tickets--) {
        memset(&c, 0, sizeof(c));
        mbedtls_ssl_session_init(&session);
        ok = PeersVersion(MBEDTLS_SSL_VERSION_TLS1_2) && ServerTickets() == 0;
        if (ok) {
            c.cache = &srv.cache;
            mbedtls_ssl_conf_session_cache(&srv.conf, &c, CacheGet, CacheSet);
            ClientTickets(1, tickets);
            ok = Connected() &&
                mbedtls_ssl_get_session(&cli.ssl, &session) == 0 &&
                Reconnect(&session) == 1 && c.gets == (tickets ? 0 : 1);
        }
        mbedtls_ssl_session_free(&session);
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

/* wolfSSL sends a ticket in place of resuming a cached session when the
 * client asks for one. Mbed TLS resumes from the cache. */
static int TicketNotCached(void)
{
    mbedtls_ssl_session session;
    CacheCalls c;
    int ok;

    memset(&c, 0, sizeof(c));
    mbedtls_ssl_session_init(&session);
    ok = CachePeers(&c, MBEDTLS_SSL_VERSION_TLS1_2) && Connected() &&
        mbedtls_ssl_get_session(&cli.ssl, &session) == 0 &&
        session.session->ticketLen == 0 &&
        mbedtls_ssl_ticket_setup(&srv.tickets, PSA_ALG_GCM, PSA_KEY_TYPE_AES,
            256, TICKET_LIFETIME) == 0;
    if (ok) {
        mbedtls_ssl_conf_session_tickets_cb(&srv.conf,
            mbedtls_ssl_ticket_write, mbedtls_ssl_ticket_parse, &srv.tickets);
        ok = Reconnect(&session) == 0 &&
            cli.ssl.ssl->session->ticketLen > 0;
    }
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */

#ifdef MBEDTLS_THREADING_C
#define TICKET_THREADS 8
#define TICKET_ROUNDS  50
#define LIFETIME_ROUNDS 10

/* What a thread does with the context */
enum {
    TICKET_THREAD_USE, /* writes and parses a ticket */
    TICKET_THREAD_ROTATE,
    TICKET_THREAD_EXPIRE /* ends the keys' lifetime, so the next use rotates */
};

typedef struct {
    mbedtls_ssl_ticket_context* ctx;
    const mbedtls_ssl_session* session;
    int role;
    int ok;
} TicketThreadArg;

/* The keys' lifetime is over */
static int TicketExpireKeys(mbedtls_ssl_ticket_context* ctx)
{
    int ok = mbedtls_mutex_lock(&ctx->MBEDTLS_PRIVATE(mutex)) == 0;

#ifdef MBEDTLS_HAVE_TIME
    ctx->MBEDTLS_PRIVATE(keys)[0].MBEDTLS_PRIVATE(generation_time) = 0;
    ctx->MBEDTLS_PRIVATE(keys)[1].MBEDTLS_PRIVATE(generation_time) = 0;
#endif /* MBEDTLS_HAVE_TIME */
    return ok && mbedtls_mutex_unlock(&ctx->MBEDTLS_PRIVATE(mutex)) == 0;
}

static void* TicketThread(void* arg)
{
    TicketThreadArg* a = (TicketThreadArg*)arg;
    mbedtls_ssl_session got;
    unsigned char name[4] = "aaa";
    unsigned char k[32];
    unsigned char ticket[1024];
    size_t tlen = 0;
    uint32_t lifetime = 0;
    int ret;
    int i;

    memset(k, 5, sizeof(k));
    mbedtls_ssl_session_init(&got);
    for (i = 0; a->ok && i < TICKET_ROUNDS; i++) {
        if (a->role == TICKET_THREAD_EXPIRE) {
            a->ok = TicketExpireKeys(a->ctx);
            continue;
        }
        if (a->role == TICKET_THREAD_ROTATE) {
            name[0] = (unsigned char)i;
            a->ok = mbedtls_ssl_ticket_rotate(a->ctx, name, sizeof(name), k,
                sizeof(k), TICKET_LIFETIME) == 0;
            continue;
        }
        ret = mbedtls_ssl_ticket_write(a->ctx, a->session, ticket,
            ticket + sizeof(ticket), &tlen, &lifetime);
        if (ret == 0) {
            ret = mbedtls_ssl_ticket_parse(a->ctx, &got, ticket, tlen);
        }
        /* Two rotations since the write remove its key */
        a->ok = ret == 0 || ret == MBEDTLS_ERR_SSL_SESSION_TICKET_EXPIRED;
    }
    mbedtls_ssl_session_free(&got);
    return NULL;
}

/* Threads that share a ticket context. Two rotate its keys, while the end of
 * their lifetime rotates them too. The context then still works. */
static int TicketThreads(void)
{
    mbedtls_ssl_ticket_context ctx;
    mbedtls_ssl_session session;
    pthread_t threads[TICKET_THREADS];
    TicketThreadArg args[TICKET_THREADS];
    mbedtls_ssl_session got;
    unsigned char ticket[1024];
    size_t tlen = 0;
    uint32_t lifetime = 0;
    int started = 0;
    int i;
    int ok;

    mbedtls_ssl_ticket_init(&ctx);
    mbedtls_ssl_session_init(&got);
    mbedtls_ssl_session_init(&session);
    ok = TicketServerSessionOf(&session) &&
        mbedtls_ssl_ticket_setup(&ctx, PSA_ALG_GCM, PSA_KEY_TYPE_AES, 256,
            TICKET_LIFETIME) == 0;
    for (; ok && started < TICKET_THREADS; started++) {
        args[started].ctx = &ctx;
        args[started].session = &session;
        args[started].role = (started < 2) ? TICKET_THREAD_ROTATE :
            (started == 2) ? TICKET_THREAD_EXPIRE : TICKET_THREAD_USE;
        args[started].ok = 1;
        if (pthread_create(&threads[started], NULL, TicketThread,
                &args[started]) != 0) {
            ok = 0;
            break;
        }
    }
    for (i = 0; i < started; i++) {
        (void)pthread_join(threads[i], NULL);
        ok = ok && args[i].ok;
    }
    ok = ok && mbedtls_ssl_ticket_write(&ctx, &session, ticket,
            ticket + sizeof(ticket), &tlen, &lifetime) == 0 &&
        mbedtls_ssl_ticket_parse(&ctx, &got, ticket, tlen) == 0;
    mbedtls_ssl_session_free(&got);
    mbedtls_ssl_session_free(&session);
    mbedtls_ssl_ticket_free(&ctx);
    return ok;
}

static const unsigned char rotateName[4] = "new";

static void* TicketRotateThread(void* arg)
{
    TicketThreadArg* a = (TicketThreadArg*)arg;
    unsigned char k[32];

    memset(k, 9, sizeof(k));
    a->ok = mbedtls_ssl_ticket_rotate(a->ctx, rotateName, sizeof(rotateName),
        k, sizeof(k), TICKET_LIFETIME) == 0;
    return NULL;
}

/* A rotation that waits for another one to end makes its own key active */
static int TicketRotateWaits(void)
{
    mbedtls_ssl_ticket_context ctx;
    const mbedtls_ssl_ticket_key* active;
    TicketThreadArg arg;
    pthread_t thread;
    int started = 0;
    int ok;

    memset(&arg, 0, sizeof(arg));
    arg.ctx = &ctx;
    mbedtls_ssl_ticket_init(&ctx);
    ok = mbedtls_ssl_ticket_setup(&ctx, PSA_ALG_GCM, PSA_KEY_TYPE_AES, 256,
            TICKET_LIFETIME) == 0 &&
        mbedtls_mutex_lock(&ctx.MBEDTLS_PRIVATE(mutex)) == 0;
    if (ok) {
        started = pthread_create(&thread, NULL, TicketRotateThread, &arg) == 0;
        mbedtls_net_usleep(LONG_WAIT_MS * 100);
        /* What the other rotation changes */
        ctx.MBEDTLS_PRIVATE(active) ^= 1;
        (void)mbedtls_mutex_unlock(&ctx.MBEDTLS_PRIVATE(mutex));
    }
    if (started) {
        (void)pthread_join(thread, NULL);
    }
    active = &ctx.MBEDTLS_PRIVATE(keys)[ctx.MBEDTLS_PRIVATE(active)];
    ok = ok && arg.ok && memcmp(active->MBEDTLS_PRIVATE(name), rotateName,
        sizeof(rotateName)) == 0;
    mbedtls_ssl_ticket_free(&ctx);
    return ok;
}

/* A thread's connection, with its own pipes */
typedef struct {
    Peer cli;
    Peer srv;
    Pipe toCli;
    Pipe toSrv;
    uint32_t lifetime;
    int written; /* a ticket wolfSSL has not sent yet */
    int ok;
} LifetimeThreadArg;

static pthread_key_t lifetimeKey;

/* The stock ticket, with the thread's lifetime */
static int LifetimeWrite(void* p_ticket, const mbedtls_ssl_session* session,
    unsigned char* start, const unsigned char* end, size_t* tlen,
    uint32_t* lifetime)
{
    LifetimeThreadArg* a = (LifetimeThreadArg*)pthread_getspecific(
        lifetimeKey);
    int ret = mbedtls_ssl_ticket_write(p_ticket, session, start, end, tlen,
        lifetime);

    *lifetime = a->lifetime;
    a->written = 1;
    return ret;
}

/* Lets the other threads write tickets before wolfSSL sends this one */
static void* LifetimeMalloc(size_t size)
{
    LifetimeThreadArg* a = (LifetimeThreadArg*)pthread_getspecific(
        lifetimeKey);

    if (a != NULL && a->written) {
        a->written = 0;
        mbedtls_net_usleep(1000);
    }
    return (realMalloc != NULL) ? realMalloc(size) : malloc(size);
}

static int LifetimePeer(Peer* p, const mbedtls_ssl_config* conf, Pipe* rx,
    Pipe* tx)
{
    memset(tx, 0, sizeof(*tx));
    p->rx = rx;
    p->tx = tx;
    p->sendRoom = -1;
    mbedtls_ssl_init(&p->ssl);
    mbedtls_ssl_set_bio(&p->ssl, p, PipeSend, PipeRecv, NULL);
    return mbedtls_ssl_setup(&p->ssl, conf) == 0;
}

/* The client gets the lifetime of its own ticket */
static void* LifetimeThread(void* arg)
{
    LifetimeThreadArg* a = (LifetimeThreadArg*)arg;
    mbedtls_ssl_session session;
    unsigned char buf[1];
    int s = 0;
    int i;

    (void)pthread_setspecific(lifetimeKey, a);
    for (i = 0; a->ok && i < LIFETIME_ROUNDS; i++) {
        mbedtls_ssl_session_init(&session);
        a->ok = LifetimePeer(&a->cli, &cli.conf, &a->toCli, &a->toSrv) &&
            LifetimePeer(&a->srv, &srv.conf, &a->toSrv, &a->toCli) &&
            HandshakeOf(&a->cli, &a->srv, &s) == 0 && s == 0 &&
            (mbedtls_ssl_get_version_number(&a->cli.ssl) !=
                MBEDTLS_SSL_VERSION_TLS1_3 ||
                mbedtls_ssl_read(&a->cli.ssl, buf, sizeof(buf)) ==
                    MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) &&
            mbedtls_ssl_get_session(&a->cli.ssl, &session) == 0 &&
            wolfSSL_SESSION_get_ticket_lifetime_hint(session.session) ==
                a->lifetime;
        mbedtls_ssl_session_free(&session);
        mbedtls_ssl_free(&a->cli.ssl);
        mbedtls_ssl_free(&a->srv.ssl);
    }
    (void)pthread_setspecific(lifetimeKey, NULL);
    return NULL;
}

/* Connections of one config at once, each with its own ticket lifetime */
static int TicketLifetimeThreads(void)
{
    pthread_t threads[TICKET_THREADS];
    LifetimeThreadArg* args;
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    size_t v;
    int started;
    int i;
    int ok;

    if (pthread_key_create(&lifetimeKey, NULL) != 0) {
        return 0;
    }
    args = (LifetimeThreadArg*)calloc(TICKET_THREADS, sizeof(*args));
    ok = args != NULL;
    (void)wolfSSL_GetAllocators(&realMalloc, &ff, &rf);
    for (v = 0; ok && v < TICKET_VERSIONS; v++) {
        ok = PeersVersion(ticketVersions[v]) && ServerTickets() == 0;
        mbedtls_ssl_conf_session_tickets_cb(&srv.conf, LifetimeWrite,
            mbedtls_ssl_ticket_parse, &srv.tickets);
        (void)wolfSSL_SetAllocators(LifetimeMalloc, ff, rf);
        for (started = 0; ok && started < TICKET_THREADS; started++) {
            args[started].lifetime = TICKET_LIFETIME + (uint32_t)started;
            args[started].ok = 1;
            if (pthread_create(&threads[started], NULL, LifetimeThread,
                    &args[started]) != 0) {
                ok = 0;
                break;
            }
        }
        for (i = 0; i < started; i++) {
            (void)pthread_join(threads[i], NULL);
            ok = ok && args[i].ok;
        }
        (void)wolfSSL_SetAllocators(realMalloc, ff, rf);
        PeerFree(&cli);
        PeerFree(&srv);
    }
    free(args);
    (void)pthread_key_delete(lifetimeKey);
    return ok;
}
#endif /* MBEDTLS_THREADING_C */
#endif /* MBEDTLS_SSL_TICKET_C */

#if defined(MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED) && \
    defined(MBEDTLS_SSL_SRV_C)
#define PSK_ID "Client_identity"
#define PSK_KEY "0123456789abcdef"
#define OTHER_PSK_KEY "fedcba9876543210"
/* Longer than MBEDTLS_PSK_MAX_LEN, filled in by PskLookupVersion() */
static char longPskKey[MBEDTLS_PSK_MAX_LEN + 2];

/* The versions with a PSK key exchange */
#if defined(MBEDTLS_SSL_PROTO_TLS1_2) && \
    defined(MBEDTLS_KEY_EXCHANGE_SOME_PSK_ENABLED)
#define PSK_TLS1_2
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 && MBEDTLS_KEY_EXCHANGE_SOME_PSK_ENABLED */
#if defined(MBEDTLS_SSL_PROTO_TLS1_3) && \
    defined(MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_SOME_PSK_ENABLED)
#define PSK_TLS1_3
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 &&
        * MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_SOME_PSK_ENABLED */

#ifdef PSK_TLS1_2
/* As apps do, a TLS 1.2 client takes PSK suites only. Else a server with a
 * certificate can pick another suite. wolfSSL skips those it is built
 * without. */
static const int pskSuites[] = {
    MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_PSK_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_PSK_WITH_AES_128_CCM,
    MBEDTLS_TLS_PSK_WITH_AES_256_CCM,
    MBEDTLS_TLS_PSK_WITH_AES_128_CCM_8,
    MBEDTLS_TLS_PSK_WITH_AES_256_CCM_8,
    MBEDTLS_TLS_PSK_WITH_AES_128_CBC_SHA256,
    MBEDTLS_TLS_PSK_WITH_AES_256_CBC_SHA384,
    MBEDTLS_TLS_PSK_WITH_AES_128_CBC_SHA,
    MBEDTLS_TLS_PSK_WITH_AES_256_CBC_SHA,
    MBEDTLS_TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256,
    MBEDTLS_TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256, 0
};
#endif /* PSK_TLS1_2 */

/* What the server's PSK callback saw, and the PSK it sets */
typedef struct {
    int calls;
    const mbedtls_ssl_context* ssl;
    char identity[sizeof(PSK_ID)];
    const char* key; /* NULL to set none */
    int setRet; /* of mbedtls_ssl_set_hs_psk() */
    int ret;
} PskLookup;

static int PskLookupCb(void* ctx, mbedtls_ssl_context* ssl,
    const unsigned char* identity, size_t len)
{
    PskLookup* l = (PskLookup*)ctx;

    l->calls++;
    l->ssl = ssl;
    if (len < sizeof(l->identity)) {
        memcpy(l->identity, identity, len);
        l->identity[len] = '\0';
    }
    if (l->key != NULL) {
        l->setRet = mbedtls_ssl_set_hs_psk(ssl, (const unsigned char*)l->key,
            strlen(l->key));
    }
    return l->ret;
}

static int ConfPsk(Peer* p, const char* key)
{
    return mbedtls_ssl_conf_psk(&p->conf, (const unsigned char*)key,
        strlen(key), (const unsigned char*)PSK_ID, strlen(PSK_ID));
}

/* A client with VERIFY_REQUIRED and no host name, set up before its PSK */
static int PskClient(mbedtls_ssl_protocol_version version)
{
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_VERIFY_REQUIRED, 0, NULL) == 0 &&
        ConfPsk(&cli, PSK_KEY) == 0;

    if (ok) {
        mbedtls_ssl_conf_min_tls_version(&cli.conf, version);
        mbedtls_ssl_conf_max_tls_version(&cli.conf, version);
    #ifdef PSK_TLS1_2
        if (version == MBEDTLS_SSL_VERSION_TLS1_2) {
            mbedtls_ssl_conf_ciphersuites(&cli.conf, pskSuites);
        }
    #endif /* PSK_TLS1_2 */
    }
    return ok;
}

/* And a server with VERIFY_REQUIRED and its certificate, without a PSK */
static int PskPeers(mbedtls_ssl_protocol_version version)
{
    return PskClient(version) &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_REQUIRED, 0,
            NULL) == 0;
}

/* Data both ways. As in Mbed TLS, no certificate, and verify results of 0
 * with VERIFY_REQUIRED. */
static int PskConnected(void)
{
    unsigned char buf[8];

    return HandshakeIo() &&
        mbedtls_ssl_write(&srv.ssl, (const unsigned char*)"hi", 2) == 2 &&
        mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) == 2 &&
        mbedtls_ssl_get_peer_cert(&cli.ssl) == NULL &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == 0 &&
        mbedtls_ssl_get_verify_result(&srv.ssl) == 0;
}

#ifdef PSK_TLS1_2
static int PskTls12Suite(int suite)
{
    const int suites[] = { suite, 0 };
    int ok = PskPeers(MBEDTLS_SSL_VERSION_TLS1_2) &&
        ConfPsk(&srv, PSK_KEY) == 0;

    if (ok) {
        mbedtls_ssl_conf_ciphersuites(&cli.conf, suites);
        ok = PskConnected() &&
            mbedtls_ssl_get_ciphersuite_id_from_ssl(&cli.ssl) == suite;
    }
    if (!ok) {
        printf("FAIL: %s\n", mbedtls_ssl_get_ciphersuite_name(suite));
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Those listed, as in Mbed TLS */
static int PskTls12(void)
{
    const int* id;
    int ok = 1;

    for (id = pskSuites; ok && *id != 0; id++) {
        ok = mbedtls_ssl_ciphersuite_from_id(*id) == NULL ||
            (mbedtls_ssl_get_ciphersuite_id(
                mbedtls_ssl_get_ciphersuite_name(*id)) == *id &&
            PskTls12Suite(*id));
    }
    return ok;
}

/* As in Mbed TLS, the server alerts on an identity that is not its config's,
 * or that its callback l rejects */
static int PskUnknownOf(PskLookup* l)
{
    int s = 0;
    int c;
    int ok = PskPeers(MBEDTLS_SSL_VERSION_TLS1_2) &&
        mbedtls_ssl_conf_psk(&srv.conf, (const unsigned char*)PSK_KEY,
            strlen(PSK_KEY), (const unsigned char*)"other", 5) == 0;

    if (ok && l != NULL) {
        mbedtls_ssl_conf_psk_cb(&srv.conf, PskLookupCb, l);
    }
    if (ok) {
        c = Handshake(&s);
        ok = s == MBEDTLS_ERR_SSL_UNKNOWN_IDENTITY &&
            ClientAlerted(c, MBEDTLS_SSL_ALERT_MSG_UNKNOWN_PSK_IDENTITY);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int PskUnknownTls12(void)
{
    PskLookup l;

    memset(&l, 0, sizeof(l));
    l.ret = MBEDTLS_ERR_SSL_UNKNOWN_IDENTITY;
    return PskUnknownOf(NULL) && PskUnknownOf(&l) && l.calls == 1;
}

#ifndef NO_SESSION_CACHE
/* A session from a PSK handshake resumes, with its verify result */
static int PskResumeTls12(void)
{
    mbedtls_ssl_session session;
    int ok = PskPeers(MBEDTLS_SSL_VERSION_TLS1_2) &&
        ConfPsk(&srv, PSK_KEY) == 0 && PskConnected();

    mbedtls_ssl_session_init(&session);
    ok = ok && mbedtls_ssl_get_session(&cli.ssl, &session) == 0 &&
        mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
        mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
        mbedtls_ssl_set_session(&cli.ssl, &session) == 0;
    if (ok) {
        memset(&toClient, 0, sizeof(toClient));
        memset(&toServer, 0, sizeof(toServer));
        ok = PskConnected() && wolfSSL_session_reused(cli.ssl.ssl) &&
            wolfSSL_session_reused(srv.ssl.ssl);
    }
    mbedtls_ssl_session_free(&session);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* !NO_SESSION_CACHE */

/* A PSK suite, then a certificate one */
static const int mixedSuites[] = {
    MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 0
};

/* As in Mbed TLS, a client without a PSK leaves PSK suites out of its list,
 * so a server that prefers them picks the other */
static int PskSuiteNotOffered(void)
{
    int s = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_VERIFY_REQUIRED, 1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        ConfPsk(&srv, PSK_KEY) == 0;

    if (ok) {
        mbedtls_ssl_conf_max_tls_version(&cli.conf,
            MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_ciphersuites(&cli.conf, mixedSuites);
        mbedtls_ssl_conf_ciphersuites(&srv.conf, mixedSuites);
        ok = Handshake(&s) == 0 && s == 0 &&
            mbedtls_ssl_get_ciphersuite_id_from_ssl(&cli.ssl) ==
                mixedSuites[1];
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* As in Mbed TLS, a client with only PSK suites sets its PSK after setup,
 * and skips a suite the build does not have */
static int PskAfterSetup(void)
{
    int suites[1 + sizeof(pskSuites) / sizeof(pskSuites[0])];
    int ok;

    suites[0] = 0xC094; /* TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256 */
    memcpy(suites + 1, pskSuites, sizeof(pskSuites));
    PeerInit(&cli, MBEDTLS_SSL_IS_CLIENT);
    ok = mbedtls_ssl_config_defaults(&cli.conf, MBEDTLS_SSL_IS_CLIENT,
        MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0;
    if (ok) {
        mbedtls_ssl_conf_max_tls_version(&cli.conf,
            MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_ciphersuites(&cli.conf, suites);
        ok = mbedtls_ssl_setup(&cli.ssl, &cli.conf) == 0 &&
            ConfPsk(&cli, PSK_KEY) == 0 &&
            PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
                NULL) == 0 &&
            ConfPsk(&srv, PSK_KEY) == 0 && PskConnected();
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

#ifdef MBEDTLS_SSL_RENEGOTIATION
/* As in Mbed TLS, the server's callback looks up the PSK again */
static int PskRenego(void)
{
    PskLookup l;
    int ok = PskPeers(MBEDTLS_SSL_VERSION_TLS1_2);

    memset(&l, 0, sizeof(l));
    l.key = PSK_KEY;
    if (ok) {
        mbedtls_ssl_conf_psk_cb(&srv.conf, PskLookupCb, &l);
        mbedtls_ssl_conf_renegotiation(&cli.conf,
            MBEDTLS_SSL_RENEGOTIATION_ENABLED);
        mbedtls_ssl_conf_renegotiation(&srv.conf,
            MBEDTLS_SSL_RENEGOTIATION_ENABLED);
        ok = PskConnected() && l.calls == 1 &&
            RenegoRun(&cli, &srv) == 0 && l.calls == 2 && Exchange();
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* MBEDTLS_SSL_RENEGOTIATION */
#endif /* PSK_TLS1_2 */

#ifdef PSK_TLS1_3
/* wolfSSL takes a PSK with TLS1-3-AES-128-GCM-SHA256 */
static int PskTls13(void)
{
    int ok = PskPeers(MBEDTLS_SSL_VERSION_TLS1_3) &&
        ConfPsk(&srv, PSK_KEY) == 0 && PskConnected() &&
        mbedtls_ssl_get_ciphersuite_id_from_ssl(&cli.ssl) ==
            MBEDTLS_TLS1_3_AES_128_GCM_SHA256;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Adds bytes to the big-endian length of sz bytes at p */
static void LenAdd(unsigned char* p, int sz, size_t add)
{
    size_t len = 0;
    int i;

    for (i = 0; i < sz; i++) {
        len = len << 8 | p[i];
    }
    len += add;
    for (i = sz - 1; i >= 0; i--) {
        p[i] = (unsigned char)len;
        len >>= 8;
    }
}

/* Adds an empty extension after the last of the ClientHello in p, the
 * pre_shared_key extension */
static int ExtAfterPsk(Pipe* p)
{
    static const unsigned char ext[] = { 0xfe, 0x00, 0x00, 0x00 };
    /* The record and handshake headers, the version and the random */
    size_t at = 5 + 4 + 2 + 32;

    if (p->len < 5 || p->len != 5 + ((size_t)p->buf[3] << 8 | p->buf[4]) ||
            p->len + sizeof(ext) > sizeof(p->buf)) {
        return 0;
    }
    /* The session ID, the cipher suites and the compression methods */
    at = (at < p->len) ? at + 1 + p->buf[at] : p->len;
    at = (at + 1 < p->len) ?
        at + 2 + ((size_t)p->buf[at] << 8 | p->buf[at + 1]) : p->len;
    at = (at < p->len) ? at + 1 + p->buf[at] : p->len;
    if (at + 2 > p->len) {
        return 0;
    }
    LenAdd(p->buf + 3, 2, sizeof(ext));
    LenAdd(p->buf + 6, 3, sizeof(ext));
    LenAdd(p->buf + at, 2, sizeof(ext));
    memcpy(p->buf + p->len, ext, sizeof(ext));
    p->len += sizeof(ext);
    return 1;
}

/* wolfSSL fails an extension after pre_shared_key with PSK_KEY_ERROR, also
 * without a PSK. The server's lookup rejected no identity. */
static int PskNotLast(void)
{
    int s = 0;
    int c;
    int ok = PskPeers(MBEDTLS_SSL_VERSION_TLS1_3) &&
        mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        ExtAfterPsk(&toServer);

    if (ok) {
        c = Handshake(&s);
        ok = s == MBEDTLS_ERR_SSL_INTERNAL_ERROR &&
            ClientAlerted(c, MBEDTLS_SSL_ALERT_MSG_ILLEGAL_PARAMETER);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* PSK_TLS1_3 */

/* The callback's PSK, which comes before the config's, and the config's */
static const struct {
    const char* cbKey;
    const char* confKey;
    int setRet;
} pskLookups[] = {
    { PSK_KEY, NULL, 0 },
    { PSK_KEY, OTHER_PSK_KEY, 0 },
    /* As Mbed TLS's test helper: the callback sets none */
    { NULL, PSK_KEY, 0 },
    { longPskKey, PSK_KEY, MBEDTLS_ERR_SSL_BAD_INPUT_DATA }
};

static int PskLookupVersion(mbedtls_ssl_protocol_version version)
{
    PskLookup l;
    size_t i;
    int ok = 1;

    memset(longPskKey, 'a', sizeof(longPskKey) - 1);
    for (i = 0; ok && i < sizeof(pskLookups) / sizeof(pskLookups[0]); i++) {
        memset(&l, 0, sizeof(l));
        l.key = pskLookups[i].cbKey;
        ok = PskPeers(version) && (pskLookups[i].confKey == NULL ||
            ConfPsk(&srv, pskLookups[i].confKey) == 0);
        if (ok) {
            mbedtls_ssl_conf_psk_cb(&srv.conf, PskLookupCb, &l);
            ok = PskConnected() && l.calls == 1 && l.ssl == &srv.ssl &&
                strcmp(l.identity, PSK_ID) == 0 &&
                l.setRet == pskLookups[i].setRet;
        }
        if (!ok) {
            printf("FAIL: PSK lookup case %zu, %d calls\n", i, l.calls);
        }
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

/* Keys that differ fail the handshake at both ends */
static int PskWrongKey(mbedtls_ssl_protocol_version version)
{
    int s = 0;
    int c;
    int ok = PskPeers(version) && ConfPsk(&srv, OTHER_PSK_KEY) == 0;

    if (ok) {
        c = Handshake(&s);
        ok = c != 0 && s != 0 && !Waiting(c) && !Waiting(s);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A server with a PSK and without a certificate */
static int PskServerNoCert(void)
{
    PeerInit(&srv, MBEDTLS_SSL_IS_SERVER);
    return mbedtls_ssl_config_defaults(&srv.conf, MBEDTLS_SSL_IS_SERVER,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
        ConfPsk(&srv, PSK_KEY) == 0 &&
        mbedtls_ssl_setup(&srv.ssl, &srv.conf) == 0;
}

/* In TLS 1.2, a client that offers each suite gets a PSK one */
static int PskServerOnly(mbedtls_ssl_protocol_version version)
{
    int ok = PskClient(version) && PskServerNoCert();

    if (ok) {
        mbedtls_ssl_conf_ciphersuites(&cli.conf, NULL);
        ok = PskConnected();
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* And fails a client without a PSK with an alert. In TLS 1.3, as in Mbed
 * TLS, with MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE. */
static int PskServerOnlyNoPsk(mbedtls_ssl_protocol_version version)
{
    int s = 0;
    int c;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 && PskServerNoCert();

    if (ok) {
        mbedtls_ssl_conf_min_tls_version(&cli.conf, version);
        mbedtls_ssl_conf_max_tls_version(&cli.conf, version);
        c = Handshake(&s);
        ok = ClientAlerted(c, MBEDTLS_SSL_ALERT_MSG_HANDSHAKE_FAILURE) &&
            s != 0 && !Waiting(s) &&
            (version != MBEDTLS_SSL_VERSION_TLS1_3 ||
            s == MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A server that takes no PSK sends its certificate. As in Mbed TLS, the
 * client then needs a host name. A TLS 1.3 server with a callback that
 * rejects the identity does the same, after one lookup. */
static int PskCertVersion(mbedtls_ssl_protocol_version version, int reject)
{
    PskLookup l;
    int s = 0;
    int ok = PskPeers(version);

    memset(&l, 0, sizeof(l));
    l.ret = MBEDTLS_ERR_SSL_UNKNOWN_IDENTITY;
    if (ok) {
        mbedtls_ssl_conf_ciphersuites(&cli.conf, NULL);
        mbedtls_ssl_conf_authmode(&srv.conf, MBEDTLS_SSL_VERIFY_NONE);
        if (reject) {
            mbedtls_ssl_conf_psk_cb(&srv.conf, PskLookupCb, &l);
        }
        ok = Handshake(&s) ==
                MBEDTLS_ERR_SSL_CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME &&
            l.calls == reject &&
            mbedtls_ssl_get_verify_result(&cli.ssl) == 0xFFFFFFFF &&
            mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
            mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
            mbedtls_ssl_set_hostname(&cli.ssl, HOST_NAME) == 0;
    }
    if (ok) {
        memset(&toClient, 0, sizeof(toClient));
        memset(&toServer, 0, sizeof(toServer));
        ok = Connected() && mbedtls_ssl_get_peer_cert(&cli.ssl) != NULL &&
            mbedtls_ssl_get_verify_result(&cli.ssl) == 0 &&
            l.calls == 2 * reject;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* As in Mbed TLS, a server with a PSK or only the callback still needs a
 * certificate from a client without a PSK */
static int PskNoClientCertVersion(mbedtls_ssl_protocol_version version)
{
    PskLookup l;
    int lookup;
    int s = 0;
    int ok = 1;

    memset(&l, 0, sizeof(l));
    for (lookup = 0; ok && lookup <= 1; lookup++) {
        ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT,
                MBEDTLS_SSL_VERIFY_REQUIRED, 1, HOST_NAME) == 0 &&
            PeerNew(&srv, MBEDTLS_SSL_IS_SERVER,
                MBEDTLS_SSL_VERIFY_REQUIRED, 0, NULL) == 0 &&
            (lookup || ConfPsk(&srv, PSK_KEY) == 0);
        if (ok) {
            if (lookup) {
                mbedtls_ssl_conf_psk_cb(&srv.conf, PskLookupCb, &l);
            }
            mbedtls_ssl_conf_min_tls_version(&cli.conf, version);
            mbedtls_ssl_conf_max_tls_version(&cli.conf, version);
            (void)Handshake(&s);
            ok = s == MBEDTLS_ERR_SSL_NO_CLIENT_CERTIFICATE && l.calls == 0;
        }
        PeerFree(&cli);
        PeerFree(&srv);
    }
    return ok;
}

static int PskVersions(int (*test)(mbedtls_ssl_protocol_version))
{
    int ok = 1;

#ifdef PSK_TLS1_2
    ok = test(MBEDTLS_SSL_VERSION_TLS1_2);
#endif /* PSK_TLS1_2 */
#ifdef PSK_TLS1_3
    ok = ok && test(MBEDTLS_SSL_VERSION_TLS1_3);
#endif /* PSK_TLS1_3 */
    return ok;
}

static int PskLookups(void)
{
    return PskVersions(PskLookupVersion);
}

static int PskWrongKeys(void)
{
    return PskVersions(PskWrongKey);
}

static int PskServerOnlyBoth(void)
{
    return PskVersions(PskServerOnly) && PskVersions(PskServerOnlyNoPsk);
}

static int PskNoClientCert(void)
{
    return PskVersions(PskNoClientCertVersion);
}

static int PskCertNoPsk(mbedtls_ssl_protocol_version version)
{
    return PskCertVersion(version, 0);
}

static int PskCert(void)
{
    int ok = PskVersions(PskCertNoPsk);

#ifdef PSK_TLS1_3
    ok = ok && PskCertVersion(MBEDTLS_SSL_VERSION_TLS1_3, 1);
#endif /* PSK_TLS1_3 */
    return ok;
}

/* A host name set during the handshake applies from the next one, so the
 * server's certificate still fails without one */
static int PskHostLateVersion(mbedtls_ssl_protocol_version version)
{
    int s = 0;
    int ok = PskPeers(version);

    if (ok) {
        mbedtls_ssl_conf_ciphersuites(&cli.conf, NULL);
        mbedtls_ssl_conf_authmode(&srv.conf, MBEDTLS_SSL_VERIFY_NONE);
        ok = mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
            mbedtls_ssl_set_hostname(&cli.ssl, HOST_NAME) == 0 &&
            Handshake(&s) ==
                MBEDTLS_ERR_SSL_CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int PskHostLate(void)
{
    return PskVersions(PskHostLateVersion);
}

/* A failed allocation sets no PSK. The PSK and identity are copies. */
static int PskCopied(void)
{
    unsigned char key[sizeof(PSK_KEY) - 1];
    unsigned char id[sizeof(PSK_ID) - 1];
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    int ret;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_VERIFY_REQUIRED, 0, NULL) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        ConfPsk(&srv, PSK_KEY) == 0;

    memcpy(key, PSK_KEY, sizeof(key));
    memcpy(id, PSK_ID, sizeof(id));
    (void)wolfSSL_GetAllocators(&realMalloc, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailMalloc, ff, rf);
    allocs = 0;
    failAt = 1;
    ret = mbedtls_ssl_conf_psk(&cli.conf, key, sizeof(key), id, sizeof(id));
    failAt = 0;
    (void)wolfSSL_SetAllocators(realMalloc, ff, rf);
    ok = ok && ret == MBEDTLS_ERR_SSL_ALLOC_FAILED && cli.conf.psk == NULL &&
        mbedtls_ssl_conf_psk(&cli.conf, key, sizeof(key), id,
            sizeof(id)) == 0;
    memset(key, 0, sizeof(key));
    memset(id, 'x', sizeof(id));
    ok = ok && PskConnected();
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* As in Mbed TLS, one PSK, before config_defaults too. wolfSSL takes no
 * identity with a zero byte or longer than MAX_PSK_ID_LEN. Only the PSK
 * callback sets a handshake's PSK. */
static int PskInput(void)
{
    static unsigned char longId[MAX_PSK_ID_LEN + 1];
    static const unsigned char longKey[MBEDTLS_PSK_MAX_LEN + 1];
    const unsigned char* key = (const unsigned char*)PSK_KEY;
    const unsigned char* id = (const unsigned char*)PSK_ID;
    mbedtls_ssl_config conf;
    int ok;

    memset(longId, 'a', sizeof(longId));
    mbedtls_ssl_config_init(&conf);
    ok = mbedtls_ssl_conf_psk(NULL, key, 1, id, 1) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_psk(&conf, NULL, 1, id, 1) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_psk(&conf, key, 0, id, 1) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_psk(&conf, longKey, sizeof(longKey), id, 1) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_psk(&conf, key, 1, NULL, 1) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_psk(&conf, key, 1, id, 0) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_psk(&conf, key, 1, (const unsigned char*)"a\0b",
            3) == MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_psk(&conf, key, 1, longId, sizeof(longId)) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        conf.psk == NULL &&
        mbedtls_ssl_conf_psk(&conf, longKey, sizeof(longKey) - 1, longId,
            sizeof(longId) - 1) == 0 &&
        mbedtls_ssl_conf_psk(&conf, key, 1, id, 1) ==
            MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE &&
        conf.psk_len == sizeof(longKey) - 1 &&
        mbedtls_ssl_set_hs_psk(NULL, key, 1) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    mbedtls_ssl_config_free(&conf);

    ok = ok && PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
            0, NULL) == 0 &&
        ConfPsk(&srv, PSK_KEY) == 0 &&
        mbedtls_ssl_set_hs_psk(&srv.ssl, key, 1) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    PeerFree(&srv);
    return ok;
}
#endif /* MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED && MBEDTLS_SSL_SRV_C */

/* The same endpoint and transport again keep the config */
static int EndpointSame(void)
{
    int s = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    if (ok) {
        mbedtls_ssl_conf_endpoint(&srv.conf, MBEDTLS_SSL_IS_SERVER);
        mbedtls_ssl_conf_transport(&srv.conf, MBEDTLS_SSL_TRANSPORT_STREAM);
        ok = mbedtls_ssl_context_get_config(&srv.ssl) == &srv.conf &&
            mbedtls_ssl_conf_get_endpoint(&srv.conf) ==
                MBEDTLS_SSL_IS_SERVER &&
            mbedtls_ssl_conf_get_endpoint(&cli.conf) ==
                MBEDTLS_SSL_IS_CLIENT &&
            Handshake(&s) == 0 && s == 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* MBEDTLS_SSL_VERIFY_UNSET in Mbed TLS, only for SNI */
static void ConfAuthmodeUnset(mbedtls_ssl_config* conf)
{
    mbedtls_ssl_conf_authmode(conf, 3);
}

static void ConfAuthmodeNone(mbedtls_ssl_config* conf)
{
    mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_NONE);
}

static void ConfEndpoint(mbedtls_ssl_config* conf)
{
    mbedtls_ssl_conf_endpoint(conf, MBEDTLS_SSL_IS_CLIENT);
}

static void ConfTransport(mbedtls_ssl_config* conf)
{
    mbedtls_ssl_conf_transport(conf, MBEDTLS_SSL_TRANSPORT_DATAGRAM);
}

/* A conf_* failure after a server's mbedtls_ssl_setup, returned by next as
 * err. Then fix, when set, clears it. */
static int ConfError(void (*fail)(mbedtls_ssl_config*), int err,
    int (*next)(mbedtls_ssl_context*), void (*fix)(mbedtls_ssl_config*))
{
    int ok = PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
        NULL) == 0;

    if (ok) {
        fail(&srv.conf);
        ok = next(&srv.ssl) == err;
    }
    if (ok && fix != NULL) {
        fix(&srv.conf);
        ok = next(&srv.ssl) == 0;
    }
    PeerFree(&srv);
    return ok;
}

static int ResetConfError(void)
{
    return ConfError(ConfEndpoint, MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE,
        mbedtls_ssl_session_reset, NULL);
}

static int HandshakeConfError(void)
{
    return ConfError(ConfAuthmodeUnset, MBEDTLS_ERR_SSL_BAD_INPUT_DATA,
        mbedtls_ssl_handshake, NULL);
}

/* Mbed TLS's x509_verify cases with CRLs, as handshakes, without a host
 * name. Certificates without an authority key identifier for the CAs without
 * one, as wolfSSL looks a CA up by its key identifier. */
static const struct {
    const char* ca;
    const char* crl;
    const char* own;
    const char* key;
    uint32_t flags;
    const char* above; /* sent after own when set */
} crlCases[] = {
    { "test-ca2.crt", "crl-ec-sha256.pem", "server5.crt", "server5.key", 0 },
    { "test-ca2.crt", "crl-ec-sha256.pem", "server6.crt", "server6.key",
        MBEDTLS_X509_BADCERT_REVOKED },
    /* The CA must be allowed to sign CRLs, but only its own CRLs count */
    { "test-ca2.ku-crt_crl.crt", "crl-ec-sha256.pem", "ecdsa_secp256r1.crt",
        "ecdsa_secp256r1.key", 0 },
    { "test-ca2.ku-crt.crt", "crl-ec-sha256.pem", "ecdsa_secp256r1.crt",
        "ecdsa_secp256r1.key", MBEDTLS_X509_BADCRL_NOT_TRUSTED },
    { "test-ca2.ku-crt.crt", "crl.pem", "ecdsa_secp256r1.crt",
        "ecdsa_secp256r1.key", 0 },
    /* A future CRL still revokes. Its issuer has other string types. */
    { "test-ca2.crt", "crl-future.pem", "server5.crt", "server5.key",
        MBEDTLS_X509_BADCRL_FUTURE },
    { "test-ca2.crt", "crl-future.pem", "server6.crt", "server6.key",
        MBEDTLS_X509_BADCERT_REVOKED | MBEDTLS_X509_BADCRL_FUTURE },
    /* The root's expired CRL, for intermediate CA 2 */
    { ROOT_FILE, ROOT_CRL_FILE, CHAIN_FILE, LEAF_KEY_FILE,
        MBEDTLS_X509_BADCRL_EXPIRED },
    /* RSASSA-PSS, from wolfSSL: Mbed TLS's salts are longer than the hash */
    { RSAPSS_CA_FILE, RSAPSS_CRL_FILE, RSAPSS_LEAF_FILE, RSAPSS_LEAF_KEY_FILE,
        0 },
    { RSAPSS_CA_FILE, RSAPSS_CRL_FILE, RSAPSS_REVOKED_FILE,
        RSAPSS_REVOKED_KEY_FILE, MBEDTLS_X509_BADCERT_REVOKED },
    /* The CRLs of two CAs, either first */
    { "test-ca_cat12.crt", "crl_cat_rsa-ec.pem", "server6.crt", "server6.key",
        MBEDTLS_X509_BADCERT_REVOKED },
    { "test-ca_cat12.crt", "crl_cat_ecfut-rsa.pem", "server6.crt",
        "server6.key",
        MBEDTLS_X509_BADCERT_REVOKED | MBEDTLS_X509_BADCRL_FUTURE },
    /* The other CA from the list, sent after the certificate, is not its
     * issuer */
    { "test-ca_cat12.crt", CRL_FILE, REVOKED_FILE, REVOKED_KEY_FILE,
        MBEDTLS_X509_BADCERT_REVOKED, ROOT_FILE },
    { "test-ca_cat12.crt", ROOT_CRL_FILE, CERT_FILE, KEY_FILE, 0, ROOT_FILE }
};

static int CrlCases(void)
{
    size_t i;
    int ok = 1;

    for (i = 0; i < sizeof(crlCases) / sizeof(crlCases[0]); i++) {
        if (!ClientVerifyCrlFiles(crlCases[i].ca, crlCases[i].crl,
                crlCases[i].own, crlCases[i].above, crlCases[i].key, NULL,
                (crlCases[i].flags == 0) ? 0 :
                    MBEDTLS_ERR_X509_CERT_VERIFY_FAILED,
                crlCases[i].flags)) {
            printf("FAIL: CRL case %zu\n", i);
            ok = 0;
        }
    }
    return ok;
}

/* Parses the CRL in file into crls, with its signature's last byte changed */
static int CrlParseBadSig(mbedtls_x509_crl* crls, const char* file)
{
    mbedtls_x509_crl good;
    unsigned char* der = NULL;
    int ok;

    mbedtls_x509_crl_init(&good);
    ok = mbedtls_x509_crl_parse_file(&good, file) == 0 &&
        (der = (unsigned char*)malloc(good.raw.len)) != NULL;
    if (ok) {
        memcpy(der, good.raw.p, good.raw.len);
        der[good.raw.len - 1] ^= 0x01;
        ok = mbedtls_x509_crl_parse_der(crls, der, good.raw.len) == 0;
    }
    free(der);
    mbedtls_x509_crl_free(&good);
    return ok;
}

/* wolfSSL's chain, with rootCrl and the CRLs of the intermediate CAs the
 * server sends, checked with their keys, CA 2's with a bad signature when
 * int2BadSig. flag is on the certificate at depth, CA 1 at 2. */
static int CrlChain(const char* rootCrl, int int2BadSig, int depth,
    uint32_t flag)
{
    mbedtls_x509_crt wolfRoot;
    mbedtls_x509_crl crls;
    mbedtls_x509_crt own;
    mbedtls_pk_context ownKey;
    const Certs certs = { &wolfRoot, &own, &ownKey, &crls };
    Verify v;
    int s;
    int i;
    int ok;

    mbedtls_x509_crt_init(&wolfRoot);
    mbedtls_x509_crl_init(&crls);
    mbedtls_x509_crt_init(&own);
    mbedtls_pk_init(&ownKey);
    VerifyInit(&v);
    ok = mbedtls_x509_crt_parse_file(&wolfRoot, WOLF_ROOT_FILE) == 0 &&
        mbedtls_x509_crl_parse_file(&crls, rootCrl) == 0 &&
        mbedtls_x509_crl_parse_file(&crls, WOLF_INT_CRL_FILE) == 0 &&
        (int2BadSig ? CrlParseBadSig(&crls, WOLF_INT2_CRL_FILE) :
            mbedtls_x509_crl_parse_file(&crls, WOLF_INT2_CRL_FILE) == 0) &&
        mbedtls_x509_crt_parse_file(&own, WOLF_CHAIN_FILE) == 0 &&
        mbedtls_pk_parse_keyfile(&ownKey, WOLF_CHAIN_KEY_FILE, NULL) == 0 &&
        VerifyPeers(MBEDTLS_SSL_VERIFY_REQUIRED, &certs, NULL, &v) &&
        Handshake(&s) ==
            ((flag == 0) ? 0 : MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) &&
        TopDown(&v, 4) && mbedtls_ssl_get_verify_result(&cli.ssl) == flag;
    for (i = 0; ok && i < 4; i++) {
        ok = v.flags[i] == ((i == 3 - depth) ? flag : 0);
    }
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_pk_free(&ownKey);
    mbedtls_x509_crt_free(&own);
    mbedtls_x509_crl_free(&crls);
    mbedtls_x509_crt_free(&wolfRoot);
    return ok;
}

static int CrlIntermediate(void)
{
    return CrlChain(WOLF_ROOT_CRL_FILE, 0, 0, 0) &&
        CrlChain(WOLF_INT_REVOKED_CRL_FILE, 0, 2,
            MBEDTLS_X509_BADCERT_REVOKED) &&
        CrlChain(WOLF_ROOT_CRL_FILE, 1, 0, MBEDTLS_X509_BADCRL_NOT_TRUSTED);
}

/* The verify callback gets REVOKED for the server's certificate. authmode
 * and the flags the callback clears decide the result. */
static int CrlRevokedCb(int authmode, uint32_t clear, int want,
    uint32_t flags)
{
    Verify v;
    int s;
    int ok;

    VerifyInit(&v);
    v.clear = clear;
    ok = VerifyPeers(authmode, &revokedCerts, HOST_NAME, &v) &&
        Handshake(&s) == want && TopDown(&v, 2) && v.flags[0] == 0 &&
        v.flags[1] == MBEDTLS_X509_BADCERT_REVOKED &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == flags;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int CrlRevoked(void)
{
    return CrlRevokedCb(MBEDTLS_SSL_VERIFY_REQUIRED, 0,
            MBEDTLS_ERR_X509_CERT_VERIFY_FAILED,
            MBEDTLS_X509_BADCERT_REVOKED) &&
        CrlRevokedCb(MBEDTLS_SSL_VERIFY_OPTIONAL, 0, 0,
            MBEDTLS_X509_BADCERT_REVOKED) &&
        CrlRevokedCb(MBEDTLS_SSL_VERIFY_REQUIRED,
            MBEDTLS_X509_BADCERT_REVOKED, 0, 0);
}

/* CRL_FILE with a bad signature revokes nothing */
static int CrlBadSig(void)
{
    mbedtls_x509_crl bad;
    const Certs certs = { &ca, &revoked, &revokedKey, &bad };
    int ok;

    mbedtls_x509_crl_init(&bad);
    ok = CrlParseBadSig(&bad, CRL_FILE) &&
        ClientVerify(&certs, HOST_NAME, MBEDTLS_ERR_X509_CERT_VERIFY_FAILED,
            MBEDTLS_X509_BADCRL_NOT_TRUSTED);
    mbedtls_x509_crl_free(&bad);
    return ok;
}

/* As Mbed TLS, the chain ends at the first CA from the list, CA 3. CA 2,
 * sent after it, is not checked against the root's expired CRL. */
static int CrlAboveCa(void)
{
    mbedtls_x509_crt cas;
    mbedtls_x509_crl crls;
    const Certs certs = { &cas, &chain, &leafKey, &crls };
    int ok;

    mbedtls_x509_crt_init(&cas);
    mbedtls_x509_crl_init(&crls);
    ok = mbedtls_x509_crt_parse_file(&cas, INT_CA3_FILE) == 0 &&
        mbedtls_x509_crt_parse_file(&cas, ROOT_FILE) == 0 &&
        mbedtls_x509_crl_parse_file(&crls, ROOT_CRL_FILE) == 0 &&
        ClientVerify(&certs, HOST_NAME, 0, 0);
    mbedtls_x509_crl_free(&crls);
    mbedtls_x509_crt_free(&cas);
    return ok;
}

/* The certificate at position n of the list crt */
static const mbedtls_x509_crt* ListAt(const mbedtls_x509_crt* crt, int n)
{
    for (; crt != NULL && n > 0; n--) {
        crt = crt->next;
    }
    return crt;
}

/* path has the positions in own, the server's first, up to the CA at caAt */
static int VerifyPath(mbedtls_x509_crt* cas, int caAt, mbedtls_x509_crl* crls,
    mbedtls_x509_crt* own, const char* keyFile, const int* path, int len,
    uint32_t flags)
{
    mbedtls_pk_context ownKey;
    const Certs certs = { cas, own, &ownKey, crls };
    const int want = (flags == 0) ? 0 : MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
    const int calls = (caAt < 0) ? len : len + 1;
    Verify v;
    int s;
    int i;
    int ok;

    mbedtls_pk_init(&ownKey);
    VerifyInit(&v);
    if (caAt >= 0) {
        v.want[len] = ListAt(cas, caAt);
    }
    for (i = 0; i < len; i++) {
        v.want[i] = ListAt(own, path[i]);
    }
    ok = mbedtls_pk_parse_keyfile(&ownKey, keyFile, NULL) == 0 &&
        VerifyPeers(MBEDTLS_SSL_VERIFY_REQUIRED, &certs, NULL, &v) &&
        Handshake(&s) == want && TopDown(&v, calls) && v.same &&
        mbedtls_ssl_get_verify_result(&cli.ssl) == flags;
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_pk_free(&ownKey);
    return ok;
}

static const struct {
    const char* cas[2];
    const char* crl;
    const char* own[4];
    const char* key;
    int len;
    int path[3];
    uint32_t flags;
    int caAt; /* -1 for no CA */
} pathCases[] = {
    /* A CA sent with CA 3's name but another key is not on the path */
    { { ROOT_FILE }, ROOT_CRL_FILE,
        { LEAF_FILE, FORGED_CA3_FILE, INT_CA3_FILE, INT_CA2_FILE },
        LEAF_KEY_FILE, 3, { 0, 2, 3 }, MBEDTLS_X509_BADCRL_EXPIRED },
    /* A server certificate in the CA list is checked against its CA's CRL */
    { { CA_FILE, REVOKED_FILE }, CRL_FILE, { REVOKED_FILE },
        REVOKED_KEY_FILE, 1, { 0 }, MBEDTLS_X509_BADCERT_REVOKED },
    /* A CA:FALSE certificate is not an issuer, in the CA list or sent */
    { { NOT_CA_FILE }, NULL, { NOT_CA_LEAF_FILE }, NOT_CA_LEAF_KEY_FILE,
        1, { 0 }, MBEDTLS_X509_BADCERT_NOT_TRUSTED, -1 },
    { { NOT_CA_FILE, NOT_CA_ROOT_FILE }, NULL,
        { NOT_CA_LEAF_FILE, NOT_CA_FILE }, NOT_CA_LEAF_KEY_FILE,
        1, { 0 }, MBEDTLS_X509_BADCERT_NOT_TRUSTED, -1 },
    /* Nor is one without basic constraints, even with no key usage */
    { { NO_CA_BIT_FILE }, NULL, { NO_CA_BIT_LEAF_FILE },
        SINGLE_LABEL_KEY_FILE, 1, { 0 }, MBEDTLS_X509_BADCERT_NOT_TRUSTED,
        -1 },
    /* A CA:FALSE one is trusted as the server's own, when self-signed */
    { { "server5-selfsigned.crt" }, NULL, { "server5-selfsigned.crt" },
        KEY_FILE, 1, { 0 }, 0, -1 },
    /* A CA without keyCertSign is no issuer, the next of its name can be */
    { { "test-ca2.ku-crl.crt" }, NULL, { "ecdsa_secp256r1.crt" },
        "ecdsa_secp256r1.key", 1, { 0 }, MBEDTLS_X509_BADCERT_NOT_TRUSTED,
        -1 },
    { { "test-ca2.ku-crl.crt", "test-ca2.ku-crt.crt" }, NULL,
        { "ecdsa_secp256r1.crt" }, "ecdsa_secp256r1.key", 1, { 0 }, 0, 1 },
    /* An X.509 v1 certificate is an issuer only in the CA list */
    { { "test-ca-v1.crt" }, NULL, { "server1-v1.crt" }, "server1.key",
        1, { 0 }, 0, 0 },
    { { "test-ca-v1.crt" }, NULL, { "server2-v1.crt", "server1-v1.crt" },
        "server2.key", 1, { 0 }, MBEDTLS_X509_BADCERT_NOT_TRUSTED, -1 }
};

static int ParseFiles(mbedtls_x509_crt* crts, const char* const* files,
    size_t n)
{
    size_t i;

    for (i = 0; i < n && files[i] != NULL; i++) {
        if (mbedtls_x509_crt_parse_file(crts, files[i]) != 0) {
            return 0;
        }
    }
    return 1;
}

static int PathCases(void)
{
    mbedtls_x509_crt cas;
    mbedtls_x509_crl crls;
    mbedtls_x509_crt own;
    size_t i;
    int ok = 1;

    for (i = 0; i < sizeof(pathCases) / sizeof(pathCases[0]); i++) {
        const char* const crlFile = pathCases[i].crl;

        mbedtls_x509_crt_init(&cas);
        mbedtls_x509_crl_init(&crls);
        mbedtls_x509_crt_init(&own);
        if (!ParseFiles(&cas, pathCases[i].cas, 2) ||
                (crlFile != NULL &&
                    mbedtls_x509_crl_parse_file(&crls, crlFile) != 0) ||
                !ParseFiles(&own, pathCases[i].own, 4) ||
                !VerifyPath(&cas, pathCases[i].caAt, &crls, &own,
                    pathCases[i].key, pathCases[i].path, pathCases[i].len,
                    pathCases[i].flags)) {
            printf("FAIL: path case %zu\n", i);
            ok = 0;
        }
        mbedtls_x509_crt_free(&own);
        mbedtls_x509_crl_free(&crls);
        mbedtls_x509_crt_free(&cas);
    }
    return ok;
}

/* Parses file with a 1-byte serial, and akid if not NULL, signed by keyFile */
static int ParseResigned(mbedtls_x509_crt* crts, const char* file,
    const char* keyFile, unsigned char serial, const mbedtls_x509_buf* akid)
{
    const psa_algorithm_t alg = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256);
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id = PSA_KEY_ID_NULL;
    mbedtls_x509_crt from;
    mbedtls_pk_context caKey;
    unsigned char keyDer[2048];
    unsigned char* der = NULL;
    unsigned char* tbs;
    size_t oidEnd;
    size_t sigSz;
    size_t len;
    int keyLen = 0;
    int ok;

    mbedtls_x509_crt_init(&from);
    mbedtls_pk_init(&caKey);
    ok = mbedtls_x509_crt_parse_file(&from, file) == 0 &&
        mbedtls_pk_parse_keyfile(&caKey, keyFile, NULL) == 0 &&
        (keyLen = mbedtls_pk_write_key_der(&caKey, keyDer,
            sizeof(keyDer))) > 0 &&
        (der = (unsigned char*)malloc(from.raw.len)) != NULL;
    if (ok) {
        memcpy(der, from.raw.p, from.raw.len);
        tbs = der + (from.tbs.p - from.raw.p);
        /* sha256WithRSAEncryption, in the TBS and after it past 2 headers */
        oidEnd = (size_t)(from.sig_oid.p - from.raw.p) + from.sig_oid.len;
        der[oidEnd - 1] = 0x0B;
        tbs[from.tbs.len + 4 + from.sig_oid.len - 1] = 0x0B;
        der[from.serial.p - from.raw.p] = serial;
        if (akid != NULL) {
            memcpy(der + (from.authority_key_id.keyIdentifier.p - from.raw.p),
                akid->p, akid->len);
        }
        psa_set_key_type(&attr, PSA_KEY_TYPE_RSA_KEY_PAIR);
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
        psa_set_key_algorithm(&attr, alg);
        /* keyDer ends with the key, and der with the signature */
        sigSz = PSA_BITS_TO_BYTES(mbedtls_pk_get_bitlen(&caKey));
        ok = psa_import_key(&attr, keyDer + sizeof(keyDer) - keyLen,
                (size_t)keyLen, &id) == PSA_SUCCESS &&
            psa_sign_message(id, alg, tbs, from.tbs.len,
                der + from.raw.len - sigSz, sigSz, &len) == PSA_SUCCESS &&
            mbedtls_x509_crt_parse_der(crts, der, from.raw.len) == 0;
    }
    (void)psa_destroy_key(id);
    free(der);
    mbedtls_pk_free(&caKey);
    mbedtls_x509_crt_free(&from);
    return ok;
}

/* Two CAs with one name. The second issued the server's certificate. */
static int PathSameName(void)
{
    static const int path[] = { 0, 1 };
    mbedtls_x509_crt cas;
    mbedtls_x509_crl crls;
    mbedtls_x509_crt own;
    int ok;

    mbedtls_x509_crt_init(&cas);
    mbedtls_x509_crl_init(&crls);
    mbedtls_x509_crt_init(&own);
    ok = mbedtls_x509_crt_parse_file(&cas, ROOT_FILE) == 0 &&
        mbedtls_x509_crl_parse_file(&crls, ROOT_CURRENT_CRL_FILE) == 0 &&
        ParseResigned(&own, NO_AKID_FILE, ALT_ROOT_KEY_FILE, 2, NULL) &&
        ParseResigned(&own, ALT_ROOT_FILE, ROOT_KEY_FILE, 1,
            &root.subject_key_id) &&
        /* The first in the CA list, the second sent and issued by it */
        VerifyPath(&cas, 0, NULL, &own, NO_AKID_KEY_FILE, path, 2, 0) &&
        /* Revoked by the first's CRL, which has the second's name too */
        VerifyPath(&cas, 0, &crls, &own, NO_AKID_KEY_FILE, path, 2,
            MBEDTLS_X509_BADCERT_REVOKED | MBEDTLS_X509_BADCRL_NOT_TRUSTED) &&
        /* Both in the CA list */
        mbedtls_x509_crt_parse_file(&cas, ALT_ROOT_FILE) == 0 &&
        VerifyPath(&cas, 1, NULL, &own, NO_AKID_KEY_FILE, path, 1, 0);
    mbedtls_x509_crt_free(&own);
    mbedtls_x509_crl_free(&crls);
    mbedtls_x509_crt_free(&cas);
    return ok;
}

/* Fails each allocation after the CA's verify callback, before the one for
 * the server's certificate, which its CRL check makes. The handshake fails,
 * also with VERIFY_OPTIONAL, and the verify result is not available. */
static int CrlNoMemory(int authmode)
{
    const Certs certs = { &ca, &cert, &key, &crl };
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    int at[2];
    int from = 0;
    int to = 0;
    int ret;
    int s;
    int i;
    int ok = 1;

    (void)wolfSSL_GetAllocators(&realMalloc, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailMalloc, ff, rf);
    for (i = 0; ok && (i == 0 || from + i <= to); i++) {
        at[0] = -1;
        at[1] = -1;
        ok = PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT, authmode, &certs, 1,
                HOST_NAME) == 0 &&
            PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
                &certs, 0, NULL) == 0;
        if (ok) {
            mbedtls_ssl_conf_verify(&cli.conf, AllocsCb, at);
            allocs = 0;
            failAt = (i == 0) ? 0 : from + i;
            ret = Handshake(&s);
            failAt = 0;
            ok = (i == 0) ? (ret == 0 && at[0] > at[1] && at[1] > 0) :
                (ret != 0 &&
                 mbedtls_ssl_get_verify_result(&cli.ssl) == 0xFFFFFFFF);
        }
        if (i == 0) {
            from = at[1];
            to = at[0];
        }
        PeerFree(&cli);
        PeerFree(&srv);
    }
    (void)wolfSSL_SetAllocators(realMalloc, ff, rf);
    return ok;
}

static int CrlNoMemoryModes(void)
{
    return CrlNoMemory(MBEDTLS_SSL_VERIFY_REQUIRED) &&
        CrlNoMemory(MBEDTLS_SSL_VERIFY_OPTIONAL);
}

/* A server checks the client's certificate against its CRLs */
static int CrlServer(void)
{
    const Certs srvCerts = { &ca, &cert, &key, &crl };
    int s = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        mbedtls_ssl_conf_own_cert(&cli.conf, &revoked, &revokedKey) == 0 &&
        mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
        PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_REQUIRED,
            &srvCerts, 0, NULL) == 0;

    if (ok) {
        (void)Handshake(&s);
        ok = s == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED &&
            mbedtls_ssl_get_verify_result(&srv.ssl) ==
                MBEDTLS_X509_BADCERT_REVOKED;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* As the CAs, a CRL set before mbedtls_ssl_config_defaults is kept */
static int CrlBeforeDefaults(void)
{
    int s = 0;
    int ok;

    PeerInit(&cli, MBEDTLS_SSL_IS_CLIENT);
    mbedtls_ssl_conf_ca_chain(&cli.conf, &ca, &crl);
    ok = mbedtls_ssl_config_defaults(&cli.conf, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
        mbedtls_ssl_setup(&cli.ssl, &cli.conf) == 0 &&
        mbedtls_ssl_set_hostname(&cli.ssl, HOST_NAME) == 0 &&
        PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
            &revokedCerts, 0, NULL) == 0 &&
        Handshake(&s) == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED &&
        mbedtls_ssl_get_verify_result(&cli.ssl) ==
            MBEDTLS_X509_BADCERT_REVOKED;
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* As curl and nng pass it: a CRL from mbedtls_x509_crl_init() alone is none */
static int EmptyCrl(void)
{
    mbedtls_x509_crl empty;
    int s = 0;
    int ok;

    mbedtls_x509_crl_init(&empty);
    ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED, 1,
            HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;
    if (ok) {
        mbedtls_ssl_conf_ca_chain(&cli.conf, &ca, &empty);
        ok = Handshake(&s) == 0 && s == 0;
    }
    PeerFree(&srv);
    PeerFree(&cli);
    return ok;
}

/* As Mbed TLS reads the list during the handshake, a CRL parsed into it
 * after mbedtls_ssl_setup() applies */
static int CrlParsedLater(void)
{
    mbedtls_x509_crl later;
    const Certs certs = { &ca, &revoked, &revokedKey, &later };
    int s = 0;
    int ok;

    mbedtls_x509_crl_init(&later);
    ok = PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_VERIFY_REQUIRED, &certs, 1, HOST_NAME) == 0 &&
        PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
            &certs, 0, NULL) == 0 &&
        mbedtls_x509_crl_parse_file(&later, CRL_FILE) == 0 &&
        Handshake(&s) == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED &&
        mbedtls_ssl_get_verify_result(&cli.ssl) ==
            MBEDTLS_X509_BADCERT_REVOKED;
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_x509_crl_free(&later);
    return ok;
}

/* A new CA list without the CRL, set after mbedtls_ssl_setup() */
static int CrlRemoved(void)
{
    int s = 0;
    int ok = PeerNewCerts(&cli, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_VERIFY_REQUIRED, &revokedCerts, 1, HOST_NAME) == 0 &&
        PeerNewCerts(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE,
            &revokedCerts, 0, NULL) == 0;

    if (ok) {
        mbedtls_ssl_conf_ca_chain(&cli.conf, &ca, NULL);
        ok = Handshake(&s) == 0 && s == 0 &&
            mbedtls_ssl_get_verify_result(&cli.ssl) == 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

static int AuthmodeCleared(void)
{
    return ConfError(ConfAuthmodeUnset, MBEDTLS_ERR_SSL_BAD_INPUT_DATA,
        mbedtls_ssl_session_reset, ConfAuthmodeNone);
}

static int EndpointChanged(void)
{
    return ConfError(ConfEndpoint, MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE,
        mbedtls_ssl_handshake, NULL);
}

static int TransportChanged(void)
{
    return ConfError(ConfTransport, MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE,
        mbedtls_ssl_handshake, NULL);
}

/* A server's setup fails without a certificate and key */
static int ServerNoCert(void)
{
    int ok;

    PeerInit(&srv, MBEDTLS_SSL_IS_SERVER);
    ok = mbedtls_ssl_close_notify(&srv.ssl) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_config_defaults(&srv.conf, MBEDTLS_SSL_IS_SERVER,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
        mbedtls_ssl_setup(&srv.ssl, &srv.conf) == MBEDTLS_ERR_SSL_BAD_CONFIG &&
        mbedtls_ssl_close_notify(&srv.ssl) == MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    PeerFree(&srv);
    return ok;
}

/* wolfSSL's own code for a key it refuses is not returned. Setup fails until
 * a certificate and key load. */
static int OwnKeyTooSmall(void)
{
    mbedtls_pk_context small;
    int ok;

    mbedtls_pk_init(&small);
    PeerInit(&srv, MBEDTLS_SSL_IS_SERVER);
    ok = mbedtls_pk_parse_keyfile(&small, "rsa_pkcs1_768_clear.der",
            NULL) == 0 &&
        mbedtls_ssl_config_defaults(&srv.conf, MBEDTLS_SSL_IS_SERVER,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
        mbedtls_ssl_conf_own_cert(&srv.conf, &cert, &small) == 0 &&
        mbedtls_ssl_setup(&srv.ssl, &srv.conf) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_own_cert(&srv.conf, &cert, &key) == 0 &&
        mbedtls_ssl_setup(&srv.ssl, &srv.conf) == 0;
    PeerFree(&srv);
    mbedtls_pk_free(&small);
    return ok;
}

/* A certificate needs a key. A server's setup and reset fail with an empty
 * one. */
static int OwnKeyEmpty(void)
{
    mbedtls_pk_context empty;
    int ok;

    mbedtls_pk_init(&empty);
    ok = PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        mbedtls_ssl_conf_own_cert(&srv.conf, &cert, NULL) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        mbedtls_ssl_conf_own_cert(&srv.conf, &cert, &empty) == 0 &&
        mbedtls_ssl_session_reset(&srv.ssl) == MBEDTLS_ERR_SSL_BAD_CONFIG &&
        mbedtls_ssl_setup(&srv.ssl, &srv.conf) == MBEDTLS_ERR_SSL_BAD_CONFIG;
    PeerFree(&srv);
    mbedtls_pk_free(&empty);
    return ok;
}

/* Reset loads the config's certificate, cleared by NULL as in Mbed TLS */
static int OwnCertCleared(void)
{
    int s = 0;
    int ok = PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        mbedtls_ssl_conf_own_cert(&srv.conf, NULL, NULL) == 0 &&
        mbedtls_ssl_session_reset(&srv.ssl) == MBEDTLS_ERR_SSL_BAD_CONFIG &&
        mbedtls_ssl_conf_own_cert(&srv.conf, &cert, &key) == 0 &&
        mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
        PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED, 1,
            HOST_NAME) == 0 &&
        Handshake(&s) == 0 && s == 0;

    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Sets up srv, with its config made, and connects a client to it */
static int ServerConnect(void)
{
    int s = 0;

    return mbedtls_ssl_setup(&srv.ssl, &srv.conf) == 0 &&
        PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED, 1,
            HOST_NAME) == 0 &&
        Handshake(&s) == 0 && s == 0;
}

/* As in Mbed TLS, the certificate set before config_defaults is kept */
static int OwnCertBeforeDefaults(void)
{
    int ok;

    PeerInit(&srv, MBEDTLS_SSL_IS_SERVER);
    ok = mbedtls_ssl_conf_own_cert(&srv.conf, &cert, &key) == 0 &&
        mbedtls_ssl_config_defaults(&srv.conf, MBEDTLS_SSL_IS_SERVER,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
        ServerConnect();
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* The certificate and key parsed after mbedtls_ssl_conf_own_cert are used */
static int OwnCertParsedAfter(void)
{
    mbedtls_x509_crt own;
    mbedtls_pk_context ownKey;
    int ok;

    mbedtls_x509_crt_init(&own);
    mbedtls_pk_init(&ownKey);
    PeerInit(&srv, MBEDTLS_SSL_IS_SERVER);
    ok = mbedtls_ssl_config_defaults(&srv.conf, MBEDTLS_SSL_IS_SERVER,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
        mbedtls_ssl_conf_own_cert(&srv.conf, &own, &ownKey) == 0 &&
        mbedtls_ssl_setup(&srv.ssl, &srv.conf) == MBEDTLS_ERR_SSL_BAD_CONFIG &&
        mbedtls_x509_crt_parse_file(&own, CERT_FILE) == 0 &&
        mbedtls_pk_parse_keyfile(&ownKey, KEY_FILE, NULL) == 0 &&
        ServerConnect();
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_pk_free(&ownKey);
    mbedtls_x509_crt_free(&own);
    return ok;
}

#define OWN_CERT 0x1
#define OWN_KEY  0x2

/* Parses the parts, OWN_CERT and OWN_KEY, of a certificate and key */
static int OwnParse(mbedtls_x509_crt* own, mbedtls_pk_context* ownKey,
    int parts)
{
    return (!(parts & OWN_CERT) ||
            mbedtls_x509_crt_parse_file(own, CERT_FILE) == 0) &&
        (!(parts & OWN_KEY) ||
            mbedtls_pk_parse_keyfile(ownKey, KEY_FILE, NULL) == 0);
}

/* A client's certificate and key, with the parts parsed before and after the
 * reset that makes its connection */
static int ClientOwnCert(int before, int after, int srvAuthmode)
{
    mbedtls_x509_crt own;
    mbedtls_pk_context ownKey;
    int s = 0;
    int ok;

    mbedtls_x509_crt_init(&own);
    mbedtls_pk_init(&ownKey);
    ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED, 1,
            HOST_NAME) == 0 &&
        mbedtls_ssl_conf_own_cert(&cli.conf, &own, &ownKey) == 0 &&
        OwnParse(&own, &ownKey, before) &&
        mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
        OwnParse(&own, &ownKey, after) &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, srvAuthmode, 0, NULL) == 0 &&
        Handshake(&s) == 0 && s == 0;
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_pk_free(&ownKey);
    mbedtls_x509_crt_free(&own);
    return ok;
}

/* As in Mbed TLS, a client's empty certificate and key are not an error */
static int ClientOwnCertEmpty(void)
{
    return ClientOwnCert(0, 0, MBEDTLS_SSL_VERIFY_NONE);
}

/* As in Mbed TLS, the handshake sends them once parsed */
static int ClientOwnCertParsedAfter(void)
{
    return ClientOwnCert(0, OWN_CERT | OWN_KEY, MBEDTLS_SSL_VERIFY_REQUIRED);
}

static int ClientOwnKeyParsedAfter(void)
{
    return ClientOwnCert(OWN_CERT, OWN_KEY, MBEDTLS_SSL_VERIFY_REQUIRED);
}

#ifdef MBEDTLS_THREADING_C
typedef struct {
    int nameFirst;
    size_t count;
    const char* name;
} SuiteLookup;

static void* SuiteThread(void* arg)
{
    SuiteLookup* l = (SuiteLookup*)arg;
    const int* ids;

    if (l->nameFirst) {
        l->name = mbedtls_ssl_get_ciphersuite_name(SUITE_ID);
    }
    ids = mbedtls_ssl_list_ciphersuites();
    if (!l->nameFirst) {
        l->name = mbedtls_ssl_get_ciphersuite_name(SUITE_ID);
    }
    while (ids[l->count] != 0) {
        l->count++;
    }
    return NULL;
}

/* Threads that make the first lookups at once each see the whole list */
static int SuitesThreads(void)
{
    pthread_t threads[SUITE_THREADS];
    SuiteLookup l[SUITE_THREADS];
    int started;
    int i;
    int ok = 1;

    memset(l, 0, sizeof(l));
    for (started = 0; started < SUITE_THREADS; started++) {
        l[started].nameFirst = started % 2;
        if (pthread_create(&threads[started], NULL, SuiteThread,
                &l[started]) != 0) {
            ok = 0;
            break;
        }
    }
    for (i = 0; i < started; i++) {
        (void)pthread_join(threads[i], NULL);
    }
    for (i = 0; ok && i < SUITE_THREADS; i++) {
        ok = l[i].count > 0 && l[i].count == l[0].count &&
            strcmp(l[i].name, SUITE_NAME) == 0;
    }
    return ok;
}
#else
/* Only a suite's info and name need memory. A failed lookup can be retried. */
static int SuitesNoMemory(void)
{
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    int ok;

    (void)wolfSSL_GetAllocators(&realMalloc, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailMalloc, ff, rf);
    allocs = 0;
    failAt = 1;
    ok = mbedtls_ssl_list_ciphersuites()[0] != 0 &&
        mbedtls_ssl_get_ciphersuite_id(SUITE_NAME) == SUITE_ID &&
        allocs == 0 && mbedtls_ssl_ciphersuite_from_id(SUITE_ID) == NULL &&
        strcmp(mbedtls_ssl_get_ciphersuite_name(SUITE_ID), SUITE_NAME) == 0 &&
        mbedtls_ssl_ciphersuite_from_id(SUITE_ID) != NULL && allocs == 2;
    failAt = 0;
    (void)wolfSSL_SetAllocators(realMalloc, ff, rf);
    return ok;
}
#endif /* MBEDTLS_THREADING_C */

static int IsNonBlocking(int fd)
{
    return (fcntl(fd, F_GETFL) & O_NONBLOCK) != 0;
}

/* Waits at most a second for data, or a connection, on fd */
static int Readable(int fd)
{
    struct pollfd p;

    p.fd = fd;
    p.events = POLLIN;
    p.revents = 0;
    return poll(&p, 1, 1000) == 1;
}

/* fd is non-blocking if nonBlock is set, blocking if not, and bound to addr */
static int StillBound(int fd, int nonBlock,
    const struct sockaddr_storage* addr, socklen_t addrLen)
{
    struct sockaddr_storage now;
    socklen_t nowLen = (socklen_t)sizeof(now);

    return IsNonBlocking(fd) == nonBlock &&
        getsockname(fd, (struct sockaddr*)&now, &nowLen) == 0 &&
        nowLen == addrLen && memcmp(&now, addr, addrLen) == 0;
}

static int AcceptBlock(int proto)
{
    mbedtls_net_context bound;
    mbedtls_net_context client;
    int ok;

    mbedtls_net_init(&bound);
    mbedtls_net_init(&client);
    ok = mbedtls_net_bind(&bound, "127.0.0.1", "0", proto) == 0 &&
        mbedtls_net_set_nonblock(&bound) == 0 &&
        mbedtls_net_accept(&bound, &client, NULL, 0, NULL) ==
            MBEDTLS_ERR_SSL_WANT_READ;
    mbedtls_net_free(&client);
    mbedtls_net_free(&bound);
    return ok;
}

static int AcceptWouldBlock(void)
{
    return AcceptBlock(MBEDTLS_NET_PROTO_TCP);
}

static int AcceptWouldBlockUdp(void)
{
    return AcceptBlock(MBEDTLS_NET_PROTO_UDP);
}

/* Reads byte b from a UDP socket, waiting at most a second */
static int UdpRecvByte(mbedtls_net_context* net, unsigned char b)
{
    unsigned char got = (unsigned char)~b;

    return Readable(net->fd) && mbedtls_net_recv(net, &got, 1) == 1 &&
        got == b;
}

/* The accepted socket reads the client's first datagram, b, and returns it */
static int UdpEcho(mbedtls_net_context* accepted, mbedtls_net_context* conn,
    unsigned char b)
{
    return UdpRecvByte(accepted, b) && mbedtls_net_send(accepted, &b, 1) == 1 &&
        UdpRecvByte(conn, b);
}

/* The address bound is bound to, and its port as text */
static int BoundAddr(const mbedtls_net_context* bound,
    struct sockaddr_storage* addr, socklen_t* addrLen, char* port,
    socklen_t portSz)
{
    *addrLen = (socklen_t)sizeof(*addr);
    return getsockname(bound->fd, (struct sockaddr*)addr, addrLen) == 0 &&
        getnameinfo((struct sockaddr*)addr, *addrLen, NULL, 0, port, portSz,
            NI_NUMERICSERV) == 0;
}

/* Accepts two clients of host, with client_ip one byte short of ip's size,
 * then of its size */
static int AcceptIp(const char* bindHost, const char* host,
    const unsigned char* ip, size_t ipLen, int proto, int nonBlock)
{
    mbedtls_net_context bound;
    mbedtls_net_context conn[2];
    mbedtls_net_context client[2];
    struct sockaddr_storage addr;
    socklen_t addrLen = (socklen_t)sizeof(addr);
    unsigned char buf[16];
    char port[8];
    unsigned char i;
    size_t bufSz;
    size_t len;
    int udp = (proto == MBEDTLS_NET_PROTO_UDP);
    int ok;

    mbedtls_net_init(&bound);
    for (i = 0; i < 2; i++) {
        mbedtls_net_init(&conn[i]);
        mbedtls_net_init(&client[i]);
    }
    ok = mbedtls_net_bind(&bound, bindHost, "0", proto) == 0 &&
        (!nonBlock || mbedtls_net_set_nonblock(&bound) == 0) &&
        BoundAddr(&bound, &addr, &addrLen, port, sizeof(port));
    for (i = 0; ok && i < 2; i++) {
        bufSz = ipLen - 1 + i;
        memset(buf, 0, sizeof(buf));
        len = 0;
        ok = mbedtls_net_connect(&conn[i], host, port, proto) == 0 &&
            (!udp || mbedtls_net_send(&conn[i], &i, 1) == 1) &&
            Readable(bound.fd) &&
            mbedtls_net_accept(&bound, &client[i], buf, bufSz, &len) ==
                ((bufSz < ipLen) ? MBEDTLS_ERR_NET_BUFFER_TOO_SMALL : 0) &&
            len == ipLen && (bufSz < ipLen || memcmp(buf, ip, ipLen) == 0) &&
            StillBound(bound.fd, nonBlock, &addr, addrLen) &&
            (!udp || UdpEcho(&client[i], &conn[i], i));
    }
    for (i = 0; i < 2; i++) {
        mbedtls_net_free(&client[i]);
        mbedtls_net_free(&conn[i]);
    }
    mbedtls_net_free(&bound);
    return ok;
}

/* AcceptIp on 127.0.0.1, or ::1 with ipv6 set; any binds every address */
static int AcceptLoopback(int ipv6, int any, int proto, int nonBlock)
{
    static const unsigned char ip4[] = { 127, 0, 0, 1 };
    static const unsigned char ip6[] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };

    if (ipv6) {
        return AcceptIp(any ? "::" : "::1", "::1", ip6, sizeof(ip6), proto,
            nonBlock);
    }
    return AcceptIp(any ? "0.0.0.0" : "127.0.0.1", "127.0.0.1", ip4,
        sizeof(ip4), proto, nonBlock);
}

static int AcceptIpv4(void)
{
    return AcceptLoopback(0, 0, MBEDTLS_NET_PROTO_TCP, 1);
}

static int AcceptIpv6(void)
{
    return AcceptLoopback(1, 0, MBEDTLS_NET_PROTO_TCP, 1);
}

static int AcceptUdpIpv4(void)
{
    return AcceptLoopback(0, 0, MBEDTLS_NET_PROTO_UDP, 1);
}

static int AcceptUdpIpv6(void)
{
    return AcceptLoopback(1, 0, MBEDTLS_NET_PROTO_UDP, 1);
}

static int AcceptUdpAnyIpv4(void)
{
    return AcceptLoopback(0, 1, MBEDTLS_NET_PROTO_UDP, 1);
}

static int AcceptUdpAnyIpv6(void)
{
    return AcceptLoopback(1, 1, MBEDTLS_NET_PROTO_UDP, 1);
}

static int AcceptUdpBlocking(void)
{
    return AcceptLoopback(0, 0, MBEDTLS_NET_PROTO_UDP, 0);
}

/* conn, connected over TCP on 127.0.0.1 to accepted */
static int TcpPair(mbedtls_net_context* conn, mbedtls_net_context* accepted)
{
    mbedtls_net_context bound;
    struct sockaddr_storage addr;
    socklen_t addrLen;
    char port[8];
    int ok;

    mbedtls_net_init(&bound);
    mbedtls_net_init(conn);
    mbedtls_net_init(accepted);
    ok = mbedtls_net_bind(&bound, "127.0.0.1", "0",
            MBEDTLS_NET_PROTO_TCP) == 0 &&
        BoundAddr(&bound, &addr, &addrLen, port, sizeof(port)) &&
        mbedtls_net_connect(conn, "127.0.0.1", port,
            MBEDTLS_NET_PROTO_TCP) == 0 &&
        mbedtls_net_accept(&bound, accepted, NULL, 0, NULL) == 0;
    mbedtls_net_free(&bound);
    return ok;
}

static int NetBlocking(void)
{
    mbedtls_net_context conn;
    mbedtls_net_context accepted;
    unsigned char b;
    int ok = TcpPair(&conn, &accepted) &&
        mbedtls_net_set_nonblock(&conn) == 0 && IsNonBlocking(conn.fd) &&
        mbedtls_net_recv(&conn, &b, 1) == MBEDTLS_ERR_SSL_WANT_READ &&
        mbedtls_net_set_block(&conn) == 0 && !IsNonBlocking(conn.fd);

    mbedtls_net_free(&accepted);
    mbedtls_net_free(&conn);
    return ok;
}

/* With a timeout of 0, the events ready now */
static int NetPoll(void)
{
    const uint32_t rw = MBEDTLS_NET_POLL_READ | MBEDTLS_NET_POLL_WRITE;
    mbedtls_net_context conn;
    mbedtls_net_context accepted;
    int ok = TcpPair(&conn, &accepted) &&
        mbedtls_net_poll(&conn, rw, 0) == MBEDTLS_NET_POLL_WRITE &&
        mbedtls_net_poll(&conn, MBEDTLS_NET_POLL_READ, SHORT_WAIT_MS) == 0 &&
        mbedtls_net_poll(&conn, MBEDTLS_NET_POLL_WRITE, UINT32_MAX) ==
            MBEDTLS_NET_POLL_WRITE &&
        mbedtls_net_send(&accepted, (const unsigned char*)"x", 1) == 1 &&
        mbedtls_net_poll(&conn, MBEDTLS_NET_POLL_READ, LONG_WAIT_MS) ==
            MBEDTLS_NET_POLL_READ &&
        mbedtls_net_poll(&conn, rw, 0) == (int)rw &&
        mbedtls_net_poll(&conn, rw + 1, 0) == MBEDTLS_ERR_NET_BAD_INPUT_DATA;

    mbedtls_net_free(&accepted);
    mbedtls_net_free(&conn);
    return ok;
}

/* A timeout of 0 waits until data comes */
static int NetRecvTimeout(void)
{
    mbedtls_net_context conn;
    mbedtls_net_context accepted;
    unsigned char b = 0;
    int ok = TcpPair(&conn, &accepted) &&
        mbedtls_net_recv_timeout(&conn, &b, 1, SHORT_WAIT_MS) ==
            MBEDTLS_ERR_SSL_TIMEOUT &&
        mbedtls_net_set_nonblock(&conn) == 0 &&
        mbedtls_net_send(&accepted, (const unsigned char*)"x", 1) == 1 &&
        mbedtls_net_recv_timeout(&conn, &b, 1, LONG_WAIT_MS) == 1 &&
        b == 'x' &&
        mbedtls_net_send(&accepted, (const unsigned char*)"y", 1) == 1 &&
        mbedtls_net_recv_timeout(&conn, &b, 1, 0) == 1 && b == 'y';

    mbedtls_net_free(&accepted);
    ok = ok && mbedtls_net_recv_timeout(&conn, &b, 1, LONG_WAIT_MS) == 0;
    mbedtls_net_free(&conn);
    return ok;
}

/* No socket, or one that select() does not take */
static int NetBadContext(void)
{
    mbedtls_net_context net;
    unsigned char b;
    int ok;

    mbedtls_net_init(&net);
    ok = mbedtls_net_set_block(&net) == MBEDTLS_ERR_NET_INVALID_CONTEXT &&
        mbedtls_net_set_nonblock(NULL) == MBEDTLS_ERR_NET_INVALID_CONTEXT &&
        mbedtls_net_poll(&net, MBEDTLS_NET_POLL_READ, 0) ==
            MBEDTLS_ERR_NET_INVALID_CONTEXT &&
        mbedtls_net_poll(NULL, MBEDTLS_NET_POLL_READ, 0) ==
            MBEDTLS_ERR_NET_INVALID_CONTEXT &&
        mbedtls_net_recv_timeout(&net, &b, 1, 0) ==
            MBEDTLS_ERR_NET_INVALID_CONTEXT &&
        mbedtls_net_recv_timeout(NULL, &b, 1, 0) ==
            MBEDTLS_ERR_NET_INVALID_CONTEXT;
    /* At least FD_SETSIZE */
    net.fd = INT_MAX;
    return ok && mbedtls_net_poll(&net, MBEDTLS_NET_POLL_READ, 0) ==
            MBEDTLS_ERR_NET_POLL_FAILED &&
        mbedtls_net_recv_timeout(&net, &b, 1, 0) ==
            MBEDTLS_ERR_NET_POLL_FAILED;
}

#ifdef MBEDTLS_HAVE_TIME
static void OnAlarm(int sig)
{
    (void)sig;
}

/* A signal does not make a poll longer, and ends a timed receive */
static int NetInterrupted(void)
{
    struct sigaction onAlarm;
    struct sigaction old;
    struct itimerval alarmAt;
    mbedtls_net_context conn;
    mbedtls_net_context accepted;
    mbedtls_ms_time_t start = 0;
    unsigned char b;
    int ok;

    memset(&onAlarm, 0, sizeof(onAlarm));
    onAlarm.sa_handler = OnAlarm;
    memset(&alarmAt, 0, sizeof(alarmAt));
    alarmAt.it_value.tv_usec = SIGNAL_AT_MS * 1000;
    ok = TcpPair(&conn, &accepted) &&
        sigaction(SIGALRM, &onAlarm, &old) == 0;
    if (ok) {
        start = mbedtls_ms_time();
        ok = setitimer(ITIMER_REAL, &alarmAt, NULL) == 0 &&
            mbedtls_net_poll(&conn, MBEDTLS_NET_POLL_READ,
                SIGNAL_WAIT_MS) == 0 &&
            mbedtls_ms_time() - start < SIGNAL_WAIT_MS + SIGNAL_AT_MS &&
            setitimer(ITIMER_REAL, &alarmAt, NULL) == 0 &&
            mbedtls_net_recv_timeout(&conn, &b, 1, SIGNAL_WAIT_MS) ==
                MBEDTLS_ERR_SSL_WANT_READ;
        (void)sigaction(SIGALRM, &old, NULL);
    }
    mbedtls_net_free(&accepted);
    mbedtls_net_free(&conn);
    return ok;
}
#endif /* MBEDTLS_HAVE_TIME */

/* The handshake and a read called again after a timeout, over TCP */
static int ReadTimeoutTcp(void)
{
    mbedtls_net_context conn;
    mbedtls_net_context accepted;
    unsigned char buf[16];
    int s;
    int ok = TcpPair(&conn, &accepted) &&
        mbedtls_net_set_nonblock(&accepted) == 0 &&
        PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED, 1,
            HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;

    if (ok) {
        mbedtls_ssl_conf_read_timeout(&cli.conf, SHORT_WAIT_MS);
        mbedtls_ssl_set_bio(&cli.ssl, &conn, mbedtls_net_send, NULL,
            mbedtls_net_recv_timeout);
        mbedtls_ssl_set_bio(&srv.ssl, &accepted, mbedtls_net_send,
            mbedtls_net_recv, NULL);
        srv.net = &accepted;
        /* Before the server answers */
        ok = mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_TIMEOUT &&
            Handshake(&s) == 0 && s == 0 &&
            mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) ==
                MBEDTLS_ERR_SSL_TIMEOUT &&
            mbedtls_ssl_write(&srv.ssl, (const unsigned char*)"hello",
                5) == 5 &&
            mbedtls_net_poll(&conn, MBEDTLS_NET_POLL_READ, LONG_WAIT_MS) ==
                MBEDTLS_NET_POLL_READ &&
            mbedtls_ssl_read(&cli.ssl, buf, sizeof(buf)) == 5 &&
            memcmp(buf, "hello", 5) == 0;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    mbedtls_net_free(&accepted);
    mbedtls_net_free(&conn);
    return ok;
}

/* Each listed suite's name gives back its ID */
static int SuiteIdFromName(void)
{
    const int* ids = mbedtls_ssl_list_ciphersuites();
    int ok = ids[0] != 0 &&
        mbedtls_ssl_get_ciphersuite_id(SUITE_NAME) == SUITE_ID &&
        mbedtls_ssl_get_ciphersuite_id("TLS-NO-SUCH-SUITE") == 0 &&
        mbedtls_ssl_get_ciphersuite_id(NULL) == 0;
    size_t i;

    for (i = 0; ok && ids[i] != 0; i++) {
        ok = mbedtls_ssl_get_ciphersuite_id(
            mbedtls_ssl_get_ciphersuite_name(ids[i])) == ids[i];
    }
    return ok;
}

/* ID, name and version of each listed suite, TLS 1.3 for the 0x13 suites */
static int SuiteInfo(void)
{
    const int* ids = mbedtls_ssl_list_ciphersuites();
    const mbedtls_ssl_ciphersuite_t* info;
    mbedtls_ssl_protocol_version version;
    size_t i;
    int ok = mbedtls_ssl_ciphersuite_from_id(0) == NULL &&
        mbedtls_ssl_ciphersuite_from_id(0xFFFF) == NULL &&
        mbedtls_ssl_ciphersuite_from_string("TLS-NO-SUCH-SUITE") == NULL &&
        mbedtls_ssl_ciphersuite_from_string(NULL) == NULL;

    for (i = 0; ok && ids[i] != 0; i++) {
        info = mbedtls_ssl_ciphersuite_from_id(ids[i]);
        version = ((ids[i] >> 8) == 0x13) ? MBEDTLS_SSL_VERSION_TLS1_3 :
            MBEDTLS_SSL_VERSION_TLS1_2;
        ok = info != NULL && mbedtls_ssl_ciphersuite_get_id(info) == ids[i] &&
            mbedtls_ssl_ciphersuite_get_name(info) ==
                mbedtls_ssl_get_ciphersuite_name(ids[i]) &&
            mbedtls_ssl_ciphersuite_from_string(
                mbedtls_ssl_ciphersuite_get_name(info)) == info &&
            info->MBEDTLS_PRIVATE(min_tls_version) == version &&
            info->MBEDTLS_PRIVATE(max_tls_version) == version;
    }
    return ok;
}

/* A listed suite uses a PSK when its name has one. ECDHE-PSK does, listed
 * or not. */
static int SuitesPsk(void)
{
    const int* ids = mbedtls_ssl_list_ciphersuites();
#if defined(MBEDTLS_SSL_PROTO_TLS1_2) && defined(PSA_WANT_ALG_ECDH)
    mbedtls_ssl_ciphersuite_t psk;
#endif
    size_t i;
    int ok = !mbedtls_ssl_ciphersuite_uses_psk(NULL);

    for (i = 0; ok && ids[i] != 0; i++) {
        ok = (mbedtls_ssl_ciphersuite_uses_psk(
            mbedtls_ssl_ciphersuite_from_id(ids[i])) != 0) ==
            (strstr(mbedtls_ssl_get_ciphersuite_name(ids[i]), "-PSK-") !=
            NULL);
    }
#if defined(MBEDTLS_SSL_PROTO_TLS1_2) && defined(PSA_WANT_ALG_ECDH)
    memset(&psk, 0, sizeof(psk));
    psk.MBEDTLS_PRIVATE(id) = PSK_SUITE_ID;
    ok = ok && mbedtls_ssl_ciphersuite_uses_psk(&psk);
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 && PSA_WANT_ALG_ECDH */
    return ok;
}

/* The key size that a part of a suite's name gives */
static const struct {
    const char* part;
    size_t bits;
} suiteKeyBits[] = {
    { "-128-", 128 },
    { "-256-", 256 },
    { "-CHACHA20-", 256 },
    { "-SM4-", 128 },
    { "-3DES-", 192 },
    { "-NULL-", 0 },
    { "TLS-SHA256-SHA256", 0 },
    { "TLS-SHA384-SHA384", 0 }
};

/* Each listed suite's key size, as its name gives it, and an unknown one */
static int SuitesKeyBits(void)
{
    const size_t n = sizeof(suiteKeyBits) / sizeof(suiteKeyBits[0]);
    const int* ids = mbedtls_ssl_list_ciphersuites();
    const mbedtls_ssl_ciphersuite_t* info;
    mbedtls_ssl_ciphersuite_t unknown;
    const char* name;
    size_t i;
    size_t j;
    int ok = mbedtls_ssl_ciphersuite_get_cipher_key_bitlen(NULL) == 0;

    for (i = 0; ok && ids[i] != 0; i++) {
        info = mbedtls_ssl_ciphersuite_from_id(ids[i]);
        name = mbedtls_ssl_ciphersuite_get_name(info);
        for (j = 0; j < n && strstr(name, suiteKeyBits[j].part) == NULL; j++) {
        }
        ok = j < n && mbedtls_ssl_ciphersuite_get_cipher_key_bitlen(info) ==
            suiteKeyBits[j].bits;
        if (!ok) {
            printf("%s: %zu bits\n", name,
                mbedtls_ssl_ciphersuite_get_cipher_key_bitlen(info));
        }
    }
    memset(&unknown, 0, sizeof(unknown));
    unknown.MBEDTLS_PRIVATE(id) = 0xFFFF;
    return ok && mbedtls_ssl_ciphersuite_get_cipher_key_bitlen(&unknown) == 0;
}

/* The state that applications read in place of is_handshake_over, kept
 * through reads and writes, and reset by session_reset, even one that
 * fails */
static int HandshakeOver(void)
{
    unsigned char buf[16];
    int s = 0;
    int ok = !mbedtls_ssl_is_handshake_over(NULL) &&
        PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED, 1,
            HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0 &&
        !mbedtls_ssl_is_handshake_over(&cli.ssl) &&
        !mbedtls_ssl_is_handshake_over(&srv.ssl) &&
        StateIs(&cli, MBEDTLS_SSL_HELLO_REQUEST) &&
        StateIs(&srv, MBEDTLS_SSL_HELLO_REQUEST) &&
        mbedtls_ssl_handshake(&cli.ssl) == MBEDTLS_ERR_SSL_WANT_READ &&
        StateIs(&cli, MBEDTLS_SSL_CLIENT_HELLO) &&
        Handshake(&s) == 0 && s == 0 &&
        mbedtls_ssl_is_handshake_over(&cli.ssl) &&
        mbedtls_ssl_is_handshake_over(&srv.ssl) &&
        StateIs(&cli, MBEDTLS_SSL_HANDSHAKE_OVER) &&
        StateIs(&srv, MBEDTLS_SSL_HANDSHAKE_OVER) &&
        mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"hello", 5) == 5 &&
        mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) == 5 &&
        StateIs(&cli, MBEDTLS_SSL_HANDSHAKE_OVER) &&
        StateIs(&srv, MBEDTLS_SSL_HANDSHAKE_OVER) &&
        mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
        StateIs(&cli, MBEDTLS_SSL_HELLO_REQUEST);

    mbedtls_ssl_conf_authmode(&srv.conf, -1);
    ok = ok && mbedtls_ssl_session_reset(&srv.ssl) ==
            MBEDTLS_ERR_SSL_BAD_INPUT_DATA &&
        StateIs(&srv, MBEDTLS_SSL_HELLO_REQUEST);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* Zero after init, kept through a session reset */
static int UserData(void)
{
    int x = 0;
    int ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED,
            1, HOST_NAME) == 0 &&
        mbedtls_ssl_conf_get_user_data_p(&cli.conf) == NULL &&
        mbedtls_ssl_get_user_data_n(&cli.ssl) == 0;

    if (ok) {
        mbedtls_ssl_conf_set_user_data_n(&cli.conf, 42);
        mbedtls_ssl_set_user_data_p(&cli.ssl, &x);
        ok = mbedtls_ssl_session_reset(&cli.ssl) == 0 &&
            mbedtls_ssl_conf_get_user_data_n(&cli.conf) == 42 &&
            mbedtls_ssl_get_user_data_p(&cli.ssl) == &x;
    }
    if (ok) {
        mbedtls_ssl_conf_set_user_data_p(&cli.conf, &x);
        mbedtls_ssl_set_user_data_n(&cli.ssl, 7);
        ok = mbedtls_ssl_conf_get_user_data_p(&cli.conf) == &x &&
            mbedtls_ssl_get_user_data_n(&cli.ssl) == 7;
    }
    PeerFree(&cli);
    return ok;
}

static int debugCalls;

static void DebugCb(void* ctx, int level, const char* file, int line,
    const char* str)
{
    (void)ctx;
    (void)level;
    (void)file;
    (void)line;
    (void)str;
    debugCalls++;
}

/* As in Mbed TLS without MBEDTLS_DEBUG_C */
static int DebugIgnored(void)
{
    int s = 0;
    int ok;

    debugCalls = 0;
    mbedtls_debug_set_threshold(4);
    ok = PeerNew(&cli, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_VERIFY_REQUIRED, 1,
            HOST_NAME) == 0 &&
        PeerNew(&srv, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_VERIFY_NONE, 0,
            NULL) == 0;
    if (ok) {
        mbedtls_ssl_conf_dbg(&cli.conf, DebugCb, NULL);
        mbedtls_ssl_conf_dbg(&srv.conf, DebugCb, NULL);
        ok = Handshake(&s) == 0 && s == 0 && debugCalls == 0;
    }
    mbedtls_debug_set_threshold(0);
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

#ifdef MBEDTLS_TIMING_C
/* Setting the callbacks cancels the delay running */
static int TimerCb(void)
{
    mbedtls_ssl_context ssl;
    mbedtls_timing_delay_context timer;
    int ok;

    mbedtls_ssl_init(&ssl);
    mbedtls_timing_set_delay(&timer, 100, 200);
    ok = mbedtls_timing_get_delay(&timer) == 0;
    mbedtls_ssl_set_timer_cb(&ssl, &timer, mbedtls_timing_set_delay,
        mbedtls_timing_get_delay);
    ok = ok && mbedtls_timing_get_delay(&timer) == -1;
    mbedtls_ssl_set_timer_cb(&ssl, NULL, NULL, NULL);
    mbedtls_ssl_set_timer_cb(NULL, &timer, mbedtls_timing_set_delay,
        mbedtls_timing_get_delay);
    mbedtls_ssl_free(&ssl);
    return ok;
}

/* The read timeout on the timer callbacks, for non-blocking I/O */
static int TimerReadTimeout(void)
{
    mbedtls_timing_delay_context timer;
    unsigned char buf[16];
    int ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0;

    if (ok) {
        mbedtls_ssl_conf_read_timeout(&srv.conf, SHORT_WAIT_MS);
        mbedtls_ssl_set_timer_cb(&srv.ssl, &timer, mbedtls_timing_set_delay,
            mbedtls_timing_get_delay);
        ok = mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
                MBEDTLS_ERR_SSL_WANT_READ &&
            mbedtls_timing_get_delay(&timer) >= 0;
        mbedtls_net_usleep(2 * SHORT_WAIT_MS * 1000);
        /* As in Mbed TLS, the timer stays expired until it is set again */
        ok = ok && mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
                MBEDTLS_ERR_SSL_TIMEOUT &&
            mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
                MBEDTLS_ERR_SSL_TIMEOUT;
        mbedtls_ssl_set_timer_cb(&srv.ssl, &timer, mbedtls_timing_set_delay,
            mbedtls_timing_get_delay);
        ok = ok && mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"hello",
                5) == 5 &&
            mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) == 5 &&
            mbedtls_timing_get_delay(&timer) == -1 &&
            mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) ==
                MBEDTLS_ERR_SSL_WANT_READ &&
            mbedtls_timing_get_delay(&timer) >= 0 &&
            mbedtls_ssl_session_reset(&srv.ssl) == 0 &&
            mbedtls_timing_get_delay(&timer) == -1;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}

/* A zero-length read that gets a record stops the timer, as Mbed TLS does */
static int TimerBufferedRead(void)
{
    mbedtls_timing_delay_context timer;
    unsigned char buf[16];
    int ok = Connect(MBEDTLS_SSL_VERIFY_NONE) == 0;

    if (ok) {
        mbedtls_ssl_conf_read_timeout(&srv.conf, LONG_WAIT_MS);
        mbedtls_ssl_set_timer_cb(&srv.ssl, &timer, mbedtls_timing_set_delay,
            mbedtls_timing_get_delay);
        ok = mbedtls_ssl_write(&cli.ssl, (const unsigned char*)"hello",
                5) == 5 &&
            mbedtls_ssl_read(&srv.ssl, buf, 0) == 0 &&
            mbedtls_ssl_get_bytes_avail(&srv.ssl) == 5 &&
            mbedtls_timing_get_delay(&timer) == -1 &&
            mbedtls_ssl_read(&srv.ssl, buf, 2) == 2 &&
            mbedtls_timing_get_delay(&timer) == -1 &&
            mbedtls_ssl_read(&srv.ssl, buf, sizeof(buf)) == 3 &&
            mbedtls_timing_get_delay(&timer) == -1;
    }
    PeerFree(&cli);
    PeerFree(&srv);
    return ok;
}
#endif /* MBEDTLS_TIMING_C */

static const struct {
    const char* name;
    int (*test)(void);
} cases[] = {
#ifdef MBEDTLS_THREADING_C
    /* First: the list is made on the first lookup */
    { "cipher suite lookups, threads at once", SuitesThreads },
#else
    /* First: the names are allocated on the first lookup */
    { "cipher suite lookups, no memory", SuitesNoMemory },
#endif /* MBEDTLS_THREADING_C */
    { "no client certificate, OPTIONAL", NoClientCertOptional },
    { "no client certificate, REQUIRED", NoClientCertRequired },
#ifdef MBEDTLS_SSL_PROTO_TLS1_2
    { "fatal alert from the peer, TLS 1.2", PeerAlertTls12 },
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    { "fatal alert from the peer, TLS 1.3", PeerAlertTls13 },
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
    { "fatal alert from the server name callback", OwnAlert },
    { "no server certificate, OPTIONAL", NoServerCertOptional },
    { "host name not set", HostNotSet },
    { "host name cleared", HostCleared },
    { "host name replaced", HostReplaced },
    { "IP address and DNS name replaced", HostKindReplaced },
    { "wrong host name", HostWrong },
    { "host name refused", HostRefused },
    { "server name, not an IP address", ServerNameSent },
    { "host name set after the handshake", HostAfterHandshake },
    { "chain with intermediate CAs", VerifyChain },
    { "untrusted chain", VerifyUntrusted },
    { "chain ends at a trusted intermediate CA", VerifyToIntermediate },
    { "chain with a CA that issued none of the others", VerifySpurious },
    { "IP address SANs", IpSan },
    { "wrong IP address or DNS name", IpSanWrong },
    { "host name without a dot", SingleLabel },
#ifdef TEST_RSA_4096
    { "RSA-4096 server key", Rsa4096Key },
    { "RSA-4096 CA", Rsa4096Ca },
#endif /* TEST_RSA_4096 */
#ifdef TEST_MLDSA
    { "ML-DSA server and client", MlDsa },
#endif /* TEST_MLDSA */
    { "client certificate for servers only", ClientCertUsage },
    { "VERIFY_NONE", VerifyNone },
    { "VERIFY_NONE, server certificate for clients only", VerifyNoneUsage },
    { "CA list set before config_defaults", CaChainBeforeDefaults },
    { "verify callback, top down", VerifyTopDown },
    { "verify callback clears NOT_TRUSTED", VerifyClear },
    { "verify callback clears NOT_TRUSTED, CA with a bad signature",
        VerifyClearBadSig },
    { "verify callback clears NOT_TRUSTED on the top only", VerifyPinTop },
    { "verify callback clears NOT_TRUSTED, self-signed",
        VerifyClearSelfSigned },
    { "verify callback clears CN_MISMATCH", VerifyClearHost },
    { "verify callback gets the CA wolfSSL loaded", VerifyCaLoaded },
    { "allocation failures before the CA's verify callback", VerifyNoMemory },
    { "verify callback cannot clear EXT_KEY_USAGE", VerifyUsage },
    { "verify callback sets a flag", VerifySet },
    { "verify callback error", VerifyError },
    { "verify callback returns CERT_VERIFY_FAILED", VerifyErrorVerifyFailed },
    { "verify callback on the context", VerifyContext },
    { "accepted chain CA not kept, OPTIONAL", NoCaCacheOptional },
    { "accepted chain CA not kept, cleared", NoCaCacheCleared },
    { "accepted chain CA not kept, rejected", NoCaCacheRejected },
    { "chain CA kept, not trusted without the chain", NoCaCacheCrl },
    { "accepted chain CA not used during the verify callback",
        NoCaCacheDuringVerify },
    { "peer certificate, client, each authmode", PeerCertClient },
    { "peer certificate, server, after a session reset", PeerCertServer },
    { "peer certificate only once the handshake is over",
        PeerCertHandshakeOver },
    { "peer certificate allocation failures, VERIFY_NONE",
        PeerCertNoMemory },
    { "write and read", ReadWrite },
    { "context moved before a flush, a write and an alert", ContextMoved },
    { "data pending", CheckPending },
    { "zero-length write", WriteZero },
    { "EOF without close_notify", ReadEof },
    { "close_notify", ReadCloseNotify },
    { "alert before the handshake, and after WANT_WRITE", SendAlertPlain },
    { "alerts after the handshake", SendAlertPeer },
    { "alert after a failed verify", SendAlertVerifyFailed },
    { "alert sent by the next handshake call", SendAlertHandshake },
    { "failed verify, alert blocked", VerifyAlertBlocked },
    { "BIO errors", BioErrors },
    { "read after a timeout", ReadTimeout },
    { "BIO error kept only when it ends the connection", BioErrorKept },
    { "write and close_notify sent once after a retry", SendRetry },
    { "flush after a write's WANT_WRITE", FlushOutput },
    { "flush during the handshake", FlushHandshake },
    { "flush during the handshake, send timeout", FlushHandshakeTimeout },
#ifdef MBEDTLS_SSL_PROTO_TLS1_2
    { "flush of a TLS 1.2 server's last Finished", FlushFinishedServer },
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */
    { "flush of an alert before the handshake", FlushAlert },
    { "alert after a handshake message's WANT_WRITE", SendAlertFlight },
    { "alert after a write's WANT_WRITE", SendAlertAfterWrite },
    { "length over INT_MAX", LargeLength },
    { "record expansion", RecordExpansion },
#ifdef MBEDTLS_SSL_MAX_FRAGMENT_LENGTH
    { "max fragment length, TLS 1.2", MaxFragLenTls12 },
    { "max fragment length, TLS 1.3", MaxFragLenTls13 },
    { "max fragment length, write before the handshake",
        MaxFragLenWriteFirst },
    { "max fragment length, bad input", MaxFragLenInvalid },
#endif /* MBEDTLS_SSL_MAX_FRAGMENT_LENGTH */
#ifdef MBEDTLS_SSL_KEYING_MATERIAL_EXPORT
    { "key export, TLS 1.2", ExportTls12 },
    { "key export, TLS 1.3", ExportTls13 },
    { "key export, input limits", ExportLimits },
#endif /* MBEDTLS_SSL_KEYING_MATERIAL_EXPORT */
#ifdef MBEDTLS_SSL_ALPN
#ifdef MBEDTLS_SSL_PROTO_TLS1_2
    { "ALPN, TLS 1.2", AlpnTls12 },
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    { "ALPN, TLS 1.3", AlpnTls13 },
#if defined(PSA_WANT_ECC_SECP_R1_256) && defined(PSA_WANT_ECC_SECP_R1_384)
    { "ALPN, TLS 1.3 HelloRetryRequest", AlpnRetry },
#endif /* PSA_WANT_ECC_SECP_R1_256 && PSA_WANT_ECC_SECP_R1_384 */
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
    { "ALPN on each new connection object", AlpnNewConnection },
    { "ALPN, bad input", AlpnInput },
    { "ALPN, each allocation of setup fails", AlpnNoMemory },
#ifdef MBEDTLS_SSL_PROTO_TLS1_2
    { "ALPN, ClientHello longer than a record, TLS 1.2", AlpnHelloTls12 },
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    { "ALPN, ClientHello longer than a record, TLS 1.3", AlpnHelloTls13 },
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
#endif /* MBEDTLS_SSL_ALPN */
#ifdef MBEDTLS_SSL_RENEGOTIATION
    { "renegotiation by the client", RenegoClient },
    { "renegotiation by the client, after a write's WANT_WRITE",
        RenegoClientQueued },
    { "renegotiation by the client, data before the server's reply",
        RenegoClientData },
    { "renegotiation requested by the server, after WANT_WRITE",
        RenegoServer },
    { "server's renegotiation request refused by default", RenegoRefused },
    { "client's renegotiation refused, config from the next handshake",
        RenegoRefusedServer },
    { "renegotiation off by default, handshake resources freed",
        RenegoOff },
    { "renegotiation with a CBC suite, encrypted ClientHello sent",
        RenegoCbc },
    { "renegotiation before the handshake is over", RenegoNotOver },
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    { "no renegotiation in TLS 1.3", RenegoTls13 },
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
    { "renegotiation, server certificate changed", RenegoServerCertChanged },
    { "renegotiation, client certificate changed", RenegoClientCertChanged },
#ifndef WOLFSSL_HARDEN_TLS_NO_SCR_CHECK
    { "legacy renegotiation settings, peer without RFC 5746", Legacy },
    { "LEGACY_BREAK_HANDSHAKE, peers with RFC 5746", LegacyBreakCompliant },
#else
    { "LEGACY_BREAK_HANDSHAKE without wolfSSL's check", LegacyBreakUnchecked },
#endif /* !WOLFSSL_HARDEN_TLS_NO_SCR_CHECK */
#endif /* MBEDTLS_SSL_RENEGOTIATION */
    { "client certificate set after setup", ClientCertAfterSetup },
    { "server certificate replaced after setup", ServerCertReplaced },
    { "cipher suites set after setup", SuitesAfterSetup },
    { "authmode set after setup", AuthmodeAfterSetup },
    { "own cert profile, no checked key in the chain", OwnCertProfile },
    { "cert profile, RSA key that signed the chain", CertProfileChain },
    { "cert profile, the peer's own RSA key", CertProfileOwnKey },
    { "cert profile, the default's RSA minimum", CertProfileDefault },
    { "bad version range at setup", VersionsAtSetup },
    { "bad version range set after setup", VersionsAfterSetup },
    { "version ranges", VersionRanges },
#if defined(PSA_WANT_ECC_SECP_R1_256) && defined(PSA_WANT_ECC_SECP_R1_384)
#ifdef MBEDTLS_SSL_PROTO_TLS1_2
    { "groups, TLS 1.2", GroupsTls12 },
    { "group the client did not offer, TLS 1.2", GroupNotOffered },
    { "group the client does not have, TLS 1.2", GroupUnknown },
    { "peer certificate curve not in the groups", GroupsCertCurve },
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    { "groups, TLS 1.3", GroupsTls13 },
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
    { "no supported group or too many, and the default again", GroupsNone },
    { "groups set after setup, then config_defaults", GroupsAfterSetup },
#endif /* PSA_WANT_ECC_SECP_R1_256 && PSA_WANT_ECC_SECP_R1_384 */
#ifdef TEST_HYBRID_GROUP
    { "groups with a hybrid only, TLS 1.3 and TLS 1.2", HybridGroups },
#endif /* TEST_HYBRID_GROUP */
#ifdef TEST_HYBRID_KEY_SHARE
    { "hybrid key share, TLS 1.3", HybridKeyShare },
#endif /* TEST_HYBRID_KEY_SHARE */
    { "VERIFY_NONE set after setup, no host name", AuthmodeNoneAfterSetup },
#ifndef NO_SESSION_CACHE
    { "session resumed, REQUIRED", ResumeRequired },
    { "session resumed, OPTIONAL", ResumeOptional },
    { "session without a client certificate, server REQUIRED",
        ResumeServerRequired },
    { "session resumed, leaf too large for the session", ResumeLargeLeaf },
    { "session resumed by the server, client certificate", ResumeServerPeer },
    { "session resumed through a write and a read", ResumeServerPeerIo },
    { "session resumed by the server, untrusted client certificate",
        ResumeServerUntrusted },
#ifdef MBEDTLS_SSL_CACHE_C
    { "session cache, TLS 1.2 session set and got", CacheResumed },
    { "session cache, each of several sessions resumed", CacheSeveral },
    { "session cache not set, not resumed", CacheNone },
    { "session cache, older than wolfSSL's timeout", CacheOld },
#ifdef MBEDTLS_HAVE_TIME
    { "session cache, expired, not resumed", CacheExpired },
    { "session cache, expiry and timeout", CacheTimeout },
#endif /* MBEDTLS_HAVE_TIME */
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    { "session cache, TLS 1.3 session not set", CacheTls13 },
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
    { "session cache, suite removed from the config, not resumed",
        CacheSuiteRemoved },
    { "session cache, suite the client does not offer, not resumed",
        CacheSuiteNotOffered },
    { "session cache, removed after a fatal alert", CacheFatalAlert },
#ifdef MBEDTLS_SSL_PROTO_TLS1_2
    { "session cache, set once the last flight is sent", CacheSetWhenSent },
    { "session cache, not set when the last flight fails", CacheSendFailed },
#if defined(PSA_WANT_ECC_SECP_R1_256) && defined(PSA_WANT_ECC_SECP_R1_384)
    { "TLS 1.2 session resumed with groups", GroupsResumedTls12 },
#endif /* PSA_WANT_ECC_SECP_R1_256 && PSA_WANT_ECC_SECP_R1_384 */
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */
    { "session cache, entries replaced, removed and refused", CacheEntries },
    { "session cache, allocation failures", CacheNoMemory },
#ifdef MBEDTLS_THREADING_C
    { "session cache, threads", CacheThreads },
#endif /* MBEDTLS_THREADING_C */
#endif /* MBEDTLS_SSL_CACHE_C */
#ifdef SESSION_CERTS
    { "session resumed, allocation failures for the peer certificate",
        ResumeNoMemory },
#endif /* SESSION_CERTS */
#ifdef HAVE_EXT_CACHE
    { "session saved, loaded and resumed", ResumeSaved },
    { "session from before the handshake not set up by it", SessionCopied },
#else
    { "session save and load unavailable, then resumed", ResumeSaved },
#endif /* HAVE_EXT_CACHE */
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    { "TLS 1.3 session without a ticket not saved", SaveTls13 },
#endif /* MBEDTLS_SSL_PROTO_TLS1_3 */
#else
    { "session reset, and get, set, save and load unavailable",
        SessionUnavailable },
#endif /* !NO_SESSION_CACHE */
#if defined(MBEDTLS_SSL_TICKET_C) && defined(MBEDTLS_SSL_PROTO_TLS1_2)
    { "TLS 1.2 ticket by default, resumed", Tls12TicketDefault },
    { "TLS 1.2 tickets off, not resumed", Tls12TicketOff },
    { "TLS 1.2 tickets off after a ticket, not resumed",
        Tls12TicketOffAfter },
    { "TLS 1.2 tickets on after a handshake without, not resumed",
        Tls12TicketOnAfter },
    { "TLS 1.2 tickets on after the session is set, resumed",
        Tls12TicketOnAfterSet },
    { "flush of a resumed TLS 1.2 client's last Finished",
        FlushFinishedResumed },
    { "server tickets with a cache, TLS 1.2: the ticket resumes",
        TicketWithCache },
    { "server tickets, cached session of a client asking for a ticket: "
        "a new ticket", TicketNotCached },
#endif /* MBEDTLS_SSL_TICKET_C && MBEDTLS_SSL_PROTO_TLS1_2 */
#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_RENEGOTIATION)
    { "renegotiation of a resumed session", RenegoResumed },
#endif /* MBEDTLS_SSL_SESSION_TICKETS && MBEDTLS_SSL_RENEGOTIATION */
#if defined(MBEDTLS_SSL_TICKET_C) && defined(MBEDTLS_SSL_PROTO_TLS1_3)
    { "TLS 1.3 ticket read before data, saved and resumed",
        Tls13TicketSignaled },
    { "TLS 1.3 ticket not signaled", Tls13TicketNotSignaled },
    { "TLS 1.3 ticket with no lifetime not signaled", Tls13TicketNoLifetime },
    { "TLS 1.3 ticket flushed after WANT_WRITE", Tls13TicketFlush },
    { "TLS 1.3 ticket sent by a write, then the write flushed",
        Tls13TicketWriteFlush },
    { "TLS 1.3 ticket resumed with TLS 1.2 tickets off",
        Tls13TicketTls12Off },
#if defined(PSA_WANT_ECC_SECP_R1_256) && defined(PSA_WANT_ECC_SECP_R1_384)
    { "TLS 1.3 ticket resumed with other groups", GroupsResumed },
#endif /* PSA_WANT_ECC_SECP_R1_256 && PSA_WANT_ECC_SECP_R1_384 */
    { "server tickets, TLS 1.3: as many as configured", TicketCount },
    { "server tickets, TLS 1.3: the rest after a blocked one",
        TicketCountBlocked },
    { "server tickets, TLS 1.3: more than 256 refused", TicketCountTooMany },
    { "server tickets, TLS 1.3: 256, the last one resumed", TicketCountMost },
#endif /* MBEDTLS_SSL_TICKET_C && MBEDTLS_SSL_PROTO_TLS1_3 */
#ifdef MBEDTLS_SSL_TICKET_C
    { "server tickets: resumed, with the context's lifetime", TicketResumed },
    { "server tickets: none without the callbacks Mbed TLS needs",
        TicketsNone },
    { "server tickets: the application's callbacks", TicketCallbacks },
    { "server tickets: a failed write", TicketWriteFails },
    { "server tickets: a failed allocation for the write",
        TicketWriteNoMemory },
    { "server tickets: a lifetime over 7 days", TicketLongLifetime },
    { "server tickets: key rotation", TicketRotate },
    { "server tickets: a context shared by configs", TicketShared },
    { "server tickets: the verify result kept", TicketVerifyResult },
    { "server tickets: only the first verify result",
        TicketVerifyFirst },
    { "server tickets: a mark or length that is wrong", TicketBadFields },
    { "server tickets: parsed state wolfSSL cannot use", TicketParsedState },
#ifdef MBEDTLS_SSL_PROTO_TLS1_2
    { "server tickets, TLS 1.2: resumed after wolfSSL's timeout",
        TicketTls12Timeout },
#endif /* MBEDTLS_SSL_PROTO_TLS1_2 */
    { "server tickets: the server's session", TicketServerSession },
    { "server tickets: each AEAD of the stock callbacks", TicketAeads },
    { "server tickets: stock callback checks", TicketStockChecks },
    { "server tickets: state wolfSSL cannot use", TicketStateChecks },
#ifdef MBEDTLS_HAVE_TIME
    { "server tickets: a failed key rotation, then another",
        TicketRotateNoMemory },
#endif /* MBEDTLS_HAVE_TIME */
#ifdef MBEDTLS_THREADING_C
    { "server tickets: a context shared by threads", TicketThreads },
    { "server tickets: a key rotation that waits for another",
        TicketRotateWaits },
    { "server tickets: lifetimes of connections at once",
        TicketLifetimeThreads },
#endif /* MBEDTLS_THREADING_C */
#endif /* MBEDTLS_SSL_TICKET_C */
#if defined(MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED) && \
    defined(MBEDTLS_SSL_SRV_C)
#ifdef PSK_TLS1_2
    { "PSK, TLS 1.2 suites", PskTls12 },
    { "PSK, unknown identity, TLS 1.2", PskUnknownTls12 },
#ifndef NO_SESSION_CACHE
    { "PSK session resumed, TLS 1.2", PskResumeTls12 },
#endif /* !NO_SESSION_CACHE */
    { "PSK suites not offered without a PSK, TLS 1.2", PskSuiteNotOffered },
    { "PSK set after setup, only PSK suites, TLS 1.2", PskAfterSetup },
#ifdef MBEDTLS_SSL_RENEGOTIATION
    { "PSK looked up again in a renegotiation", PskRenego },
#endif /* MBEDTLS_SSL_RENEGOTIATION */
#endif /* PSK_TLS1_2 */
#ifdef PSK_TLS1_3
    { "PSK, TLS 1.3", PskTls13 },
    { "PSK extension not last, TLS 1.3", PskNotLast },
#endif /* PSK_TLS1_3 */
    { "PSK from the server's callback", PskLookups },
    { "PSKs that differ", PskWrongKeys },
    { "PSK, server without a certificate", PskServerOnlyBoth },
    { "PSK client, server certificate and host name", PskCert },
    { "PSK server, client without a PSK or certificate", PskNoClientCert },
    { "PSK client, host name set during the handshake", PskHostLate },
    { "PSK copied, allocation failure", PskCopied },
    { "PSK, bad input", PskInput },
#endif /* MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED && MBEDTLS_SSL_SRV_C */
    { "same endpoint and transport set again", EndpointSame },
    { "session reset after a conf error", ResetConfError },
    { "handshake after a conf error", HandshakeConfError },
    { "CRLs, verify cases as handshakes", CrlCases },
    { "CRLs of the CAs sent, revoking CA 1 or with a bad signature",
        CrlIntermediate },
    { "CRL revoking the server, verify callback and authmode", CrlRevoked },
    { "CRL with a bad signature", CrlBadSig },
    { "CRL of a CA above the first CA from the list", CrlAboveCa },
    { "paths, with CAs that may not sign certificates", PathCases },
    { "path with two CAs of the same name", PathSameName },
    { "allocation failures in a CRL check", CrlNoMemoryModes },
    { "CRL of a server revoking the client", CrlServer },
    { "empty CRL, as from mbedtls_x509_crl_init", EmptyCrl },
    { "CRL set before config_defaults", CrlBeforeDefaults },
    { "CRL parsed after setup", CrlParsedLater },
    { "CRL removed by a new CA list after setup", CrlRemoved },
    { "authmode error cleared by a new authmode", AuthmodeCleared },
    { "server without a certificate", ServerNoCert },
    { "endpoint changed after config_defaults", EndpointChanged },
    { "transport changed after config_defaults", TransportChanged },
    { "own key too small", OwnKeyTooSmall },
    { "own key empty", OwnKeyEmpty },
    { "own certificate cleared", OwnCertCleared },
    { "own certificate set before config_defaults", OwnCertBeforeDefaults },
    { "own certificate parsed after conf_own_cert", OwnCertParsedAfter },
    { "client with an empty certificate and key", ClientOwnCertEmpty },
    { "client certificate parsed after setup", ClientOwnCertParsedAfter },
    { "client key parsed after setup", ClientOwnKeyParsedAfter },
    { "accept would block", AcceptWouldBlock },
    { "accept, IPv4 client address", AcceptIpv4 },
    { "accept, IPv6 client address", AcceptIpv6 },
    { "UDP accept would block", AcceptWouldBlockUdp },
    { "UDP accept, IPv4 client address", AcceptUdpIpv4 },
    { "UDP accept, IPv6 client address", AcceptUdpIpv6 },
    { "UDP accept, bound to every IPv4 address", AcceptUdpAnyIpv4 },
    { "UDP accept, bound to every IPv6 address", AcceptUdpAnyIpv6 },
    { "UDP accept, blocking listener", AcceptUdpBlocking },
    { "blocking and non-blocking socket", NetBlocking },
    { "poll", NetPoll },
    { "receive with a timeout", NetRecvTimeout },
    { "network calls without a usable socket", NetBadContext },
#ifdef MBEDTLS_HAVE_TIME
    { "poll and timed receive interrupted", NetInterrupted },
#endif /* MBEDTLS_HAVE_TIME */
    { "read timeout over TCP", ReadTimeoutTcp },
    { "cipher suite ID from its name", SuiteIdFromName },
    { "cipher suite info", SuiteInfo },
    { "cipher suites that use a PSK", SuitesPsk },
    { "cipher suite key sizes", SuitesKeyBits },
    { "handshake over and state", HandshakeOver },
    { "debug threshold and callback ignored", DebugIgnored },
#ifdef MBEDTLS_TIMING_C
    { "timer callbacks", TimerCb },
    { "read timeout on the timer callbacks", TimerReadTimeout },
    { "read timer with buffered data", TimerBufferedRead },
#endif /* MBEDTLS_TIMING_C */
    { "user data kept through session reset", UserData }
};

int main(void)
{
    size_t i;
    int fails = 0;

    mbedtls_x509_crt_init(&ca);
    mbedtls_x509_crl_init(&crl);
    mbedtls_x509_crt_init(&cert);
    mbedtls_pk_init(&key);
    mbedtls_x509_crt_init(&root);
    mbedtls_x509_crt_init(&chain);
    mbedtls_x509_crt_init(&badSig);
    mbedtls_x509_crt_init(&leaf);
    mbedtls_pk_init(&leafKey);
    mbedtls_x509_crt_init(&ekuSrv);
    mbedtls_x509_crt_init(&ipSan);
    mbedtls_x509_crt_init(&singleLabel);
    mbedtls_pk_init(&singleLabelKey);
    mbedtls_x509_crt_init(&revoked);
    mbedtls_pk_init(&revokedKey);
    if (psa_crypto_init() != PSA_SUCCESS ||
            mbedtls_x509_crt_parse_file(&ca, CA_FILE) != 0 ||
            mbedtls_x509_crl_parse_file(&crl, CRL_FILE) != 0 ||
            mbedtls_x509_crt_parse_file(&cert, CERT_FILE) != 0 ||
            mbedtls_pk_parse_keyfile(&key, KEY_FILE, NULL) != 0 ||
            mbedtls_x509_crt_parse_file(&root, ROOT_FILE) != 0 ||
            mbedtls_x509_crt_parse_file(&chain, CHAIN_FILE) != 0 ||
            mbedtls_x509_crt_parse_file(&badSig, BAD_SIG_FILE) != 0 ||
            mbedtls_x509_crt_parse_file(&badSig, INT_CA2_FILE) != 0 ||
            mbedtls_x509_crt_parse_file(&leaf, LEAF_FILE) != 0 ||
            mbedtls_pk_parse_keyfile(&leafKey, LEAF_KEY_FILE, NULL) != 0 ||
            mbedtls_x509_crt_parse_file(&ekuSrv, EKU_SRV_FILE) != 0 ||
            mbedtls_x509_crt_parse_file(&ipSan, IP_SAN_FILE) != 0 ||
            mbedtls_x509_crt_parse_file(&singleLabel, SINGLE_LABEL_FILE) != 0 ||
            mbedtls_pk_parse_keyfile(&singleLabelKey, SINGLE_LABEL_KEY_FILE,
                NULL) != 0 ||
            mbedtls_x509_crt_parse_file(&revoked, REVOKED_FILE) != 0 ||
            mbedtls_pk_parse_keyfile(&revokedKey, REVOKED_KEY_FILE,
                NULL) != 0) {
        printf("FAIL: loading the certificates and keys\n");
        return 1;
    }
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (cases[i].test()) {
            printf("PASS: %s\n", cases[i].name);
        }
        else {
            printf("FAIL: %s\n", cases[i].name);
            fails++;
        }
    }
#ifndef TEST_RSA_4096
    printf("SKIP: RSA-4096 cases, RSA_MAX_SIZE below 4096\n");
#endif /* !TEST_RSA_4096 */
    mbedtls_pk_free(&revokedKey);
    mbedtls_x509_crt_free(&revoked);
    mbedtls_pk_free(&singleLabelKey);
    mbedtls_x509_crt_free(&singleLabel);
    mbedtls_x509_crt_free(&ipSan);
    mbedtls_x509_crt_free(&ekuSrv);
    mbedtls_pk_free(&leafKey);
    mbedtls_x509_crt_free(&leaf);
    mbedtls_x509_crt_free(&badSig);
    mbedtls_x509_crt_free(&chain);
    mbedtls_x509_crt_free(&root);
    mbedtls_pk_free(&key);
    mbedtls_x509_crt_free(&cert);
    mbedtls_x509_crl_free(&crl);
    mbedtls_x509_crt_free(&ca);
    mbedtls_psa_crypto_free();
    return (fails == 0) ? 0 : 1;
}
