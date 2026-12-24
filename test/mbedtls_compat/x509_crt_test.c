/* x509_crt_test.c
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

/* Certificate and CRL parsing, and certificate verify, through the Mbed TLS
 * 4.x API, one node per certificate or CRL. The cases of
 * mbedtls_x509_crt_parse_file and mbedtls_x509_crt_parse_path come from Mbed
 * TLS's tests/suites/test_suite_x509parse.data, and the info, CRL and verify
 * cases are read from it. Run from framework/data_files in an Mbed TLS
 * checkout. */

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef MBEDTLS_THREADING_C
#include <pthread.h>
#endif /* MBEDTLS_THREADING_C */

#include <psa/crypto.h>
#include <mbedtls/oid.h>
#include <mbedtls/pem.h>
#include <mbedtls/x509_crt.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/asn_public.h>

/* Any error code */
#define ERR -1
/* ret with WOLFSSL_ASN_ORIGINAL. wolfCrypt's template parser rejects the
 * certificate first. */
#ifdef WOLFSSL_ASN_TEMPLATE
    #define ASN_ORIGINAL_RET(ret) MBEDTLS_ERR_X509_INVALID_FORMAT
#else
    #define ASN_ORIGINAL_RET(ret) (ret)
#endif /* WOLFSSL_ASN_TEMPLATE */
#define IN "parse_input/"

typedef int (*Parse)(mbedtls_x509_crt* chain, const char* path);

typedef struct {
    const char* file;
    int ret;    /* number that failed, or ERR */
    int certs;
} Case;

static const Case cases[] = {
    { IN "server5.basic-constraints-integer-first.badsign.crt", 0, 1 },
    { IN "server5.basic-constraints-integer-first.selfsigned.crt", 0, 1 },
    { IN "server1_pathlen_int_max.crt", ERR, 0 },
    { "dir3/Readme", ERR, 0 },
    { "dir3/test-ca2.crt", 0, 1 },
    { "dir3/test-ca.crt", 0, 1 },
    { IN "server7_int-ca.crt", 0, 2 },
    { IN "server7_trailing_space.crt", 0, 2 },
    { IN "cli-rsa-sha256-badalg.crt.der", ERR, 0 },
    { IN "server5.basic-constraints-sequence-overflow.badsign.crt", ERR, 0 },
    { IN "server5.basic-constraints-sequence-overflow.selfsigned.crt", ERR,
        0 },
    { "authorityKeyId_subjectKeyId_issuer_tag2_malformed.crt.der", ERR, 0 },
    { "authorityKeyId_subjectKeyId_tag_len_malformed.crt.der", ERR, 0 },
    { "authorityKeyId_no_keyid.crt.der", 0, 1 },
    { IN "test-ca-any_policy_with_qualifier.crt", 0, 1 },
    /* Over WOLFSSL_MAX_PATH_LEN. Mbed TLS: 0, 1 */
    { IN "server1_pathlen_int_max-1.crt", ERR, 0 },
    /* wolfSSL skips spaces in base64. Mbed TLS: 1, 1 and ERR, 0 */
    { IN "server7_pem_space.crt", 0, 2 },
    { IN "server7_all_space.crt", 0, 2 },
    /* Not in Mbed TLS's cases */
    { "test-ca.der", 0, 1 },
    { "missing.crt", MBEDTLS_ERR_PK_FILE_IO_ERROR, 0 },
    /* NULL parameters after the ECDSA signature OID */
    { "test-ca2.crt", 0, 1 }
};

static const Case dirs[] = {
    { "dir1", 0, 1 },
    { "dir2", 0, 2 },
    { "dir3", 1, 2 },
    /* Not in Mbed TLS's cases */
    { "missing-dir", MBEDTLS_ERR_X509_FILE_IO_ERROR, 0 }
};

/* PEM blocks in one NUL terminated buffer, for ParseBundle(). G is
 * server5.crt, B does not decode and D is not a certificate. */
static const Case bundles[] = {
    { "GBG", 1, 2 },
    { "DG", 1, 1 },
    { "BD", ERR, 0 }
};

static char pem[1024];

/* -1 for an empty node, apart from the first when no certificate parsed */
static int CountCerts(const mbedtls_x509_crt* chain)
{
    const mbedtls_x509_crt* cur;
    int certs = 0;
    int nodes = 0;

    for (cur = chain; cur != NULL; cur = cur->next) {
        nodes++;
        if (cur->raw.p != NULL) {
            certs++;
        }
    }
    return (certs == nodes || (certs == 0 && nodes == 1)) ? certs : -1;
}

/* Returns 1 when parse of path does not give the result of c */
static int Check(Parse parse, const char* path, const Case* c)
{
    mbedtls_x509_crt crt;
    int certs;
    int ret;

    mbedtls_x509_crt_init(&crt);
    ret = parse(&crt, path);
    certs = CountCerts(&crt);
    mbedtls_x509_crt_free(&crt);
    if ((c->ret == ERR ? ret < 0 : ret == c->ret) && certs == c->certs) {
        printf("PASS: %s\n", c->file);
        return 0;
    }
    printf("FAIL: %s: returned %d with %d certificates, expected %d with %d\n",
        c->file, ret, certs, c->ret, c->certs);
    return 1;
}

/* Returns 1 when ret is not expected */
static int Expect(const char* what, int ret, int expected)
{
    if (ret == expected) {
        printf("PASS: %s\n", what);
        return 0;
    }
    printf("FAIL: %s: returned %d, expected %d\n", what, ret, expected);
    return 1;
}

/* Each case, also parsed into all, which only grows. Returns the number that
 * failed. */
static int CheckAll(Parse parse, const Case* c, size_t n,
    mbedtls_x509_crt* all, int* total)
{
    size_t i;
    int fails = 0;

    for (i = 0; i < n; i++) {
        fails += Check(parse, c[i].file, &c[i]);
        (void)parse(all, c[i].file);
        *total += c[i].certs;
    }
    return fails;
}

/* Reads file into pem */
static int LoadPem(const char* file)
{
    FILE* f = fopen(file, "rb");
    size_t n = 0;

    if (f != NULL) {
        n = fread(pem, 1, sizeof(pem) - 1, f);
        (void)fclose(f);
    }
    pem[n] = '\0';
    return n > 0 && n < sizeof(pem) - 1;
}

/* Parses the PEM blocks named in parts, as in bundles */
static int ParseBundle(mbedtls_x509_crt* chain, const char* parts)
{
    static const char notBase64[] =
        "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    static const char notCert[] =
        "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
    char buf[3 * sizeof(pem)];
    const char* block;

    buf[0] = '\0';
    for (; *parts != '\0'; parts++) {
        block = (*parts == 'G') ? pem : (*parts == 'B') ? notBase64 : notCert;
        if (strlen(buf) + strlen(block) >= sizeof(buf)) {
            return ERR;
        }
        strcat(buf, block);
    }
    return mbedtls_x509_crt_parse(chain, (const unsigned char*)buf,
        strlen(buf) + 1);
}

/* Writes the len bytes at buf to path */
static int WriteFile(const char* path, const unsigned char* buf, size_t len)
{
    FILE* f = fopen(path, "wb");
    int ok = f != NULL && fwrite(buf, 1, len, f) == len;

    if (f != NULL && fclose(f) != 0) {
        ok = 0;
    }
    return ok;
}

/* Writes the DER of the certificate in file to path */
static int WriteDer(const char* file, const char* path)
{
    mbedtls_x509_crt crt;
    int ok;

    mbedtls_x509_crt_init(&crt);
    ok = mbedtls_x509_crt_parse_file(&crt, file) == 0 &&
        WriteFile(path, crt.raw.p, crt.raw.len);
    mbedtls_x509_crt_free(&crt);
    return ok;
}

/* Bad arguments, empty data, PEM without the NUL that Mbed TLS needs, and a
 * path too long with each entry name. Needs pem loaded. */
static int BadInput(void)
{
    static const unsigned char nul[1] = { 0 };
    char longPath[MBEDTLS_X509_MAX_FILE_PATH_LEN];
    mbedtls_x509_crt crt;
    size_t i;
    int fails;

    /* "./././." */
    longPath[0] = '.';
    for (i = 1; i + 2 < sizeof(longPath); i += 2) {
        longPath[i] = '/';
        longPath[i + 1] = '.';
    }
    longPath[i] = '\0';

    mbedtls_x509_crt_init(&crt);
    fails = Expect("parse, NULL chain",
        mbedtls_x509_crt_parse(NULL, nul, sizeof(nul)),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("parse, NULL buf", mbedtls_x509_crt_parse(&crt, NULL, 0),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("parse, empty", mbedtls_x509_crt_parse(&crt, nul, 0),
        MBEDTLS_ERR_X509_INVALID_FORMAT);
    fails += Expect("parse, NUL only",
        mbedtls_x509_crt_parse(&crt, nul, sizeof(nul)),
        MBEDTLS_ERR_X509_INVALID_FORMAT);
    fails += Expect("parse, PEM without a NUL",
        mbedtls_x509_crt_parse(&crt, (const unsigned char*)pem, strlen(pem)),
        MBEDTLS_ERR_X509_INVALID_FORMAT);
    fails += Expect("parse_der, NULL chain",
        mbedtls_x509_crt_parse_der(NULL, nul, sizeof(nul)),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("parse_der, NULL buf",
        mbedtls_x509_crt_parse_der(&crt, NULL, 0),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("parse_der, empty",
        mbedtls_x509_crt_parse_der(&crt, nul, 0),
        MBEDTLS_ERR_X509_INVALID_FORMAT);
    fails += Expect("parse_der_nocopy, NULL chain",
        mbedtls_x509_crt_parse_der_nocopy(NULL, nul, sizeof(nul)),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("parse_der_nocopy, NULL buf",
        mbedtls_x509_crt_parse_der_nocopy(&crt, NULL, 0),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("parse_der_nocopy, empty",
        mbedtls_x509_crt_parse_der_nocopy(&crt, nul, 0),
        MBEDTLS_ERR_X509_INVALID_FORMAT);
    fails += Expect("parse_file, NULL chain",
        mbedtls_x509_crt_parse_file(NULL, "test-ca.der"),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("parse_file, NULL path",
        mbedtls_x509_crt_parse_file(&crt, NULL),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("parse_path, NULL chain",
        mbedtls_x509_crt_parse_path(NULL, "dir1"),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("parse_path, NULL path",
        mbedtls_x509_crt_parse_path(&crt, NULL),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("parse_path, long names",
        mbedtls_x509_crt_parse_path(&crt, longPath),
        MBEDTLS_ERR_X509_BUFFER_TOO_SMALL);
    fails += Expect("no certificate after bad input", CountCerts(&crt), 0);
    mbedtls_x509_crt_free(&crt);
    return fails;
}

/* A directory made here: empty, then with a dangling symlink, then also with
 * a subdirectory that has a certificate. As in Mbed TLS, the symlink is
 * skipped and a subdirectory is not read. */
static int TempDirs(void)
{
    static const Case empty = { "empty directory", 0, 0 };
    static const Case dangling = { "dangling symlink", 0, 0 };
    static const Case subdir = { "subdirectory", 0, 0 };
    char dir[] = "/tmp/x509_crt_test.XXXXXX";
    char sym[sizeof(dir) + 4];
    char sub[sizeof(dir) + 4];
    char der[sizeof(sub) + 7];
    int fails;

    if (mkdtemp(dir) == NULL) {
        printf("FAIL: mkdtemp\n");
        return 1;
    }
    (void)snprintf(sym, sizeof(sym), "%s/sym", dir);
    (void)snprintf(sub, sizeof(sub), "%s/sub", dir);
    (void)snprintf(der, sizeof(der), "%s/ca.der", sub);
    fails = Check(mbedtls_x509_crt_parse_path, dir, &empty);
    if (symlink("missing.crt", sym) == 0) {
        fails += Check(mbedtls_x509_crt_parse_path, dir, &dangling);
    }
    else {
        printf("FAIL: making %s\n", sym);
        fails++;
    }
    if (mkdir(sub, 0700) == 0 && WriteDer("test-ca2.crt", der)) {
        fails += Check(mbedtls_x509_crt_parse_path, dir, &subdir);
    }
    else {
        printf("FAIL: making %s\n", der);
        fails++;
    }
    (void)remove(der);
    (void)rmdir(sub);
    (void)remove(sym);
    (void)rmdir(dir);
    return fails;
}

static void* NoMalloc(size_t size)
{
    (void)size;
    return NULL;
}

/* Each allocation fails */
static int NoMemory(void)
{
    static const Case file = { "parse_file, no memory",
        MBEDTLS_ERR_X509_ALLOC_FAILED, 0 };
    static const Case bundle = { "parse, no memory",
        MBEDTLS_ERR_X509_ALLOC_FAILED, 0 };
    wolfSSL_Malloc_cb mf;
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    int fails;

    (void)wolfSSL_GetAllocators(&mf, &ff, &rf);
    (void)wolfSSL_SetAllocators(NoMalloc, ff, rf);
    fails = Check(mbedtls_x509_crt_parse_file, "test-ca.der", &file);
    fails += Check(ParseBundle, "G", &bundle);
    (void)wolfSSL_SetAllocators(mf, ff, rf);
    return fails;
}

typedef int (*ParseBuf)(mbedtls_x509_crt* chain, const unsigned char* buf,
    size_t buflen);

/* A DER buffer, as an embedded CA usually is. Mbed TLS ignores data after
 * the certificate, such as a NUL. */
static int ParseDerBuffer(void)
{
    static const struct {
        const char* what;
        ParseBuf parse;
        size_t extra;
        int nocopy; /* raw points into buf */
    } parses[] = {
        { "parse, DER", mbedtls_x509_crt_parse, 0, 0 },
        { "parse, DER and a NUL", mbedtls_x509_crt_parse, 1, 0 },
        { "parse_der, DER and a NUL", mbedtls_x509_crt_parse_der, 1, 0 },
        { "parse_der_nocopy, DER and a NUL",
            mbedtls_x509_crt_parse_der_nocopy, 1, 1 }
    };
    /* A SEQUENCE that is not a certificate */
    static const unsigned char notCert[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
    mbedtls_x509_crt ca;
    mbedtls_x509_crt crt;
    unsigned char buf[2048];
    size_t len = 0;
    size_t i;
    int fails = 0;
    int ret;

    mbedtls_x509_crt_init(&ca);
    if (mbedtls_x509_crt_parse_file(&ca, "test-ca.der") == 0 &&
            ca.raw.len < sizeof(buf)) {
        len = ca.raw.len;
        memcpy(buf, ca.raw.p, len);
        buf[len] = 0;
    }
    mbedtls_x509_crt_free(&ca);
    if (len == 0) {
        printf("FAIL: reading test-ca.der\n");
        return 1;
    }

    for (i = 0; i < sizeof(parses) / sizeof(parses[0]); i++) {
        mbedtls_x509_crt_init(&crt);
        ret = parses[i].parse(&crt, buf, len + parses[i].extra);
        if (ret == 0 && (CountCerts(&crt) != 1 || crt.raw.len != len ||
                (crt.raw.p == buf) != parses[i].nocopy)) {
            ret = ERR;
        }
        mbedtls_x509_crt_free(&crt);
        fails += Expect(parses[i].what, ret, 0);
    }

    /* Each node frees only its own copy */
    mbedtls_x509_crt_init(&crt);
    ret = mbedtls_x509_crt_parse_der_nocopy(&crt, buf, len);
    if (ret == 0) {
        ret = mbedtls_x509_crt_parse_der(&crt, buf, len);
    }
    if (ret == 0 && (CountCerts(&crt) != 2 || crt.raw.p != buf ||
            crt.next->raw.p == buf)) {
        ret = ERR;
    }
    if (ret == 0) {
        ret = mbedtls_x509_crt_parse_der_nocopy(&crt, notCert,
            sizeof(notCert));
    }
    mbedtls_x509_crt_free(&crt);
    fails += Expect("parse_der_nocopy and parse_der, then not a certificate",
        ret, MBEDTLS_ERR_X509_INVALID_FORMAT);
    return fails;
}

/* Parts of test certificates, with server5.crt's key and a bad signature */
#define BUILT_START "A003020102020101300A06082A8648CE3D040302" \
    "300D310B300906035504030C024341"
#define BUILT_KEY "3059301306072A8648CE3D020106082A8648CE3D030107034200" \
    "0437CC56D976091E5A723EC7592DFF206EEE7CF9069174D0AD14B5F76822596292" \
    "4EE500D82311FFEA2FD2345D5D16BD8A88C26B770D55CD8A2A0EFA01C8B4EDFF"
#define BUILT_SIG "300A06082A8648CE3D0403020309003006020101020101"

/* C=NL + O=PolarSSL, CN=Server, and UTCTime and GeneralizedTime without Z.
 * tag is the type of O's value. */
#define MVRDN(tag) "3081E93081CF" BUILT_START \
    "301E170C313930323130313434343036180E3230323930323130313434343036" \
    "302F311C3009060355040613024E4C300F060355040A" tag \
    "08506F6C617253534C310F300D06035504030C06536572766572" BUILT_KEY BUILT_SIG
static const char mvrdnHex[] = MVRDN("0C");

/* Up to the extensions: CN=Server, valid from the UTCTime from, in hex, to
 * 2029 */
#define BUILT_TBS(from) BUILT_START "301E170D" from \
    "170D3239303231303134343430365A" \
    "3011310F300D06035504030C06536572766572" BUILT_KEY
/* 190210144406Z */
#define BUILT_FROM "3139303231303134343430365A"
/* BUILT_TBS(from) and no extensions */
#define DATED(from) "3081CB3081B1" BUILT_TBS(from) BUILT_SIG

/* Decodes hex into out, and returns the length */
static size_t FromHex(const char* hex, unsigned char* out, size_t size)
{
    unsigned int b;
    size_t n = 0;

    while (n < size && sscanf(hex + 2 * n, "%2x", &b) == 1) {
        out[n++] = (unsigned char)b;
    }
    return n;
}

static int ParseHex(mbedtls_x509_crt* crt, const char* hex)
{
    unsigned char der[512];

    return mbedtls_x509_crt_parse_der(crt, der,
        FromHex(hex, der, sizeof(der)));
}

/* From Mbed TLS's x509_cert_info and mbedtls_x509_dn_gets cases */
typedef struct {
    const char* file;   /* or a name, with hex */
    int version;
    const char* serial;
    const char* issuer;
    const char* subject;
    const char* validity;
    int ca;     /* mbedtls_x509_crt_get_ca_istrue() */
    const char* hex;    /* DER, in place of the file */
} Fields;

#define NO_BC MBEDTLS_ERR_X509_INVALID_EXTENSIONS
#define TEST_CA "C=NL, O=PolarSSL, CN=PolarSSL Test CA"
#define SERVER1_DATES "2019-02-10 14:44:06 2029-02-10 14:44:06"
#define JP_NAME "C=JP, ST=Tokyo, " \
    "O=\\C3\\A3\\C2\\83\\C2\\86\\C3\\A3\\C2\\82\\C2\\B9\\C3\\A3\\C2\\83" \
    "\\C2\\88 Ltd, " \
    "CN=\\C3\\A3\\C2\\83\\C2\\86\\C3\\A3\\C2\\82\\C2\\B9\\C3\\A3\\C2\\83" \
    "\\C2\\88 CA"

static const Fields fields[] = {
    { IN "server1.crt", 3, "01", TEST_CA,
        "C=NL, O=PolarSSL, CN=PolarSSL Server 1", SERVER1_DATES, 0 },
    { IN "test-ca.crt", 3, "03", TEST_CA, TEST_CA,
        "2019-02-10 14:44:00 2029-02-10 14:44:00", 1 },
    { IN "test-ca-any_policy.crt", 3, "00", TEST_CA, TEST_CA,
        "2019-03-21 16:40:59 2029-03-21 16:40:59", 1 },
    { "server1-v1.crt", 1, "53:A2:B6:C7:04:CD:4D:8E:BC:80:0B:C1",
        "CN=PolarSSL Test CA v1, OU=testing, O=PolarSSL, C=NL",
        "CN=server1/int-ca-v1, OU=testing, O=PolarSSL, C=NL", SERVER1_DATES,
        NO_BC },
    { IN "bitstring-in-dn.pem", 3, "02",
        "CN=Test CA 01, ST=Ecnivorp, C=XX, emailAddress=tca@example.com, "
        "O=Test CA Authority",
        "C=XX, O=tca, ST=Ecnivorp, OU=TCA, CN=Client, "
        "emailAddress=client@example.com, serialNumber=7101012255, "
        "uniqueIdentifier=#030B0037313031303132323535",
        "2015-03-11 12:06:51 2025-03-08 12:06:51", 0 },
    { IN "non-ascii-string-in-issuer.crt", 3,
        "05:E6:53:E7:1B:74:F0:B5:D3:84:6D:0C:6D:DC:FA:3F:A4:5A:2B:E0",
        JP_NAME, JP_NAME, "2020-05-20 16:17:23 2020-06-19 16:17:23", 1 },
    { "server1.commas.crt", 3, "01", TEST_CA,
        "C=NL, O=PolarSSL\\, Commas, CN=PolarSSL Server 1", SERVER1_DATES,
        0 },
    { "server1.hashsymbol.crt", 3, "01", TEST_CA,
        "C=NL, O=\\#PolarSSL, CN=PolarSSL Server 1", SERVER1_DATES, 0 },
    { "server1.spaces.crt", 3, "01", TEST_CA,
        "C=NL, O=\\ PolarSSL\\ , CN=PolarSSL Server 1", SERVER1_DATES, 0 },
    { "server1.asciichars.crt", 3, "01", TEST_CA,
        "C=NL, O=\\E6\\9E\\81\\E5\\9C\\B0SSL, CN=PolarSSL Server 1",
        SERVER1_DATES, 0 },
    { "multi-valued RDN, dates without Z", 3, "01", "CN=CA",
        "C=NL + O=PolarSSL, CN=Server",
        "2019-02-10 14:44:06 2029-02-10 14:44:06", NO_BC, mvrdnHex }
};

/* Returns 1 when got is not want */
static int ExpectStr(const char* what, const char* got, const char* want)
{
    if (strcmp(got, want) == 0) {
        return 0;
    }
    printf("FAIL: %s: \"%s\", expected \"%s\"\n", what, got, want);
    return 1;
}

static int CheckFields(const Fields* f)
{
    mbedtls_x509_crt crt;
    char buf[512];
    size_t hdr;
    int fails = 0;
    int ret;

    mbedtls_x509_crt_init(&crt);
    ret = (f->hex != NULL) ? ParseHex(&crt, f->hex) :
        mbedtls_x509_crt_parse_file(&crt, f->file);
    if (ret != 0) {
        printf("FAIL: %s: parse returned %d\n", f->file, ret);
        return 1;
    }
    fails += Expect("version", crt.version, f->version);
    if (mbedtls_x509_serial_gets(buf, sizeof(buf), &crt.serial) < 0) {
        buf[0] = '\0';
    }
    fails += ExpectStr("serial", buf, f->serial);
    if (mbedtls_x509_dn_gets(buf, sizeof(buf), &crt.issuer) < 0) {
        buf[0] = '\0';
    }
    fails += ExpectStr("issuer", buf, f->issuer);
    if (mbedtls_x509_dn_gets(buf, sizeof(buf), &crt.subject) < 0) {
        buf[0] = '\0';
    }
    fails += ExpectStr("subject", buf, f->subject);
    (void)snprintf(buf, sizeof(buf),
        "%04d-%02d-%02d %02d:%02d:%02d %04d-%02d-%02d %02d:%02d:%02d",
        crt.valid_from.year, crt.valid_from.mon, crt.valid_from.day,
        crt.valid_from.hour, crt.valid_from.min, crt.valid_from.sec,
        crt.valid_to.year, crt.valid_to.mon, crt.valid_to.day,
        crt.valid_to.hour, crt.valid_to.min, crt.valid_to.sec);
    fails += ExpectStr("validity", buf, f->validity);
    fails += Expect("ca_istrue", mbedtls_x509_crt_get_ca_istrue(&crt), f->ca);
    /* The raw spans start with their own header */
    hdr = (crt.raw.p[1] & 0x80) ? 2 + (crt.raw.p[1] & 0x7F) : 2;
    if (crt.tbs.p != crt.raw.p + hdr || crt.issuer_raw.p[0] != 0x30 ||
            crt.subject_raw.p[0] != 0x30 || crt.pk_raw.p[0] != 0x30) {
        printf("FAIL: %s: raw spans\n", f->file);
        fails++;
    }
    mbedtls_x509_crt_free(&crt);
    printf("%s: %s fields\n", fails == 0 ? "PASS" : "FAIL", f->file);
    return fails;
}

/* From Mbed TLS's x509_check_key_usage and _extended_key_usage cases */
static int Usage(void)
{
    static const struct {
        const char* file;
        unsigned int usage;
        int ret;
    } ku[] = {
        { "server1.crt", MBEDTLS_X509_KU_KEY_CERT_SIGN, 0 },
        { "server1.key_usage.crt", 0, 0 },
        { "server1.key_usage.crt", MBEDTLS_X509_KU_DIGITAL_SIGNATURE |
            MBEDTLS_X509_KU_KEY_ENCIPHERMENT, 0 },
        { "server1.key_usage.crt", MBEDTLS_X509_KU_KEY_CERT_SIGN,
            MBEDTLS_ERR_X509_BAD_INPUT_DATA },
        { "server1.key_usage.crt", MBEDTLS_X509_KU_DIGITAL_SIGNATURE |
            MBEDTLS_X509_KU_KEY_ENCIPHERMENT |
            MBEDTLS_X509_KU_DECIPHER_ONLY, 0 },
        { "keyUsage.decipherOnly.crt", MBEDTLS_X509_KU_DIGITAL_SIGNATURE |
            MBEDTLS_X509_KU_KEY_ENCIPHERMENT,
            MBEDTLS_ERR_X509_BAD_INPUT_DATA },
        { "keyUsage.decipherOnly.crt", MBEDTLS_X509_KU_DIGITAL_SIGNATURE |
            MBEDTLS_X509_KU_KEY_ENCIPHERMENT |
            MBEDTLS_X509_KU_DECIPHER_ONLY, 0 }
    };
    static const struct {
        const char* file;
        const char* oid;
        int ret;
    } eku[] = {
        { "server5.crt", MBEDTLS_OID_SERVER_AUTH, 0 },
        { "server5.eku-cli.crt", MBEDTLS_OID_SERVER_AUTH,
            MBEDTLS_ERR_X509_BAD_INPUT_DATA },
        { "server5.eku-srv_cli.crt", MBEDTLS_OID_CLIENT_AUTH, 0 },
        { "server5.eku-srv_cli.crt", MBEDTLS_OID_CODE_SIGNING,
            MBEDTLS_ERR_X509_BAD_INPUT_DATA },
        { "server5.eku-cs_any.crt", "\x2b\x06\x01\x05\x05\x07\x03\xff", 0 }
    };
    mbedtls_x509_crt crt;
    size_t i;
    int fails = 0;
    int ret;

    for (i = 0; i < sizeof(ku) / sizeof(ku[0]); i++) {
        mbedtls_x509_crt_init(&crt);
        ret = mbedtls_x509_crt_parse_file(&crt, ku[i].file);
        if (ret == 0) {
            ret = mbedtls_x509_crt_check_key_usage(&crt, ku[i].usage);
        }
        mbedtls_x509_crt_free(&crt);
        fails += Expect(ku[i].file, ret, ku[i].ret);
    }
    for (i = 0; i < sizeof(eku) / sizeof(eku[0]); i++) {
        mbedtls_x509_crt_init(&crt);
        ret = mbedtls_x509_crt_parse_file(&crt, eku[i].file);
        if (ret == 0) {
            ret = mbedtls_x509_crt_check_extended_key_usage(&crt,
                eku[i].oid, strlen(eku[i].oid));
        }
        mbedtls_x509_crt_free(&crt);
        fails += Expect(eku[i].file, ret, eku[i].ret);
    }
    return fails;
}

/* BUILT_TBS with the extensions exts, in hex, up to 48 bytes */
static int ParseExts(mbedtls_x509_crt* crt, const char* exts)
{
    static const char tbs[] = BUILT_TBS(BUILT_FROM);
    char hex[600];
    unsigned int extLen = (unsigned int)strlen(exts) / 2;
    unsigned int tbsLen = (unsigned int)(sizeof(tbs) - 1) / 2 + 4 + extLen;

    (void)snprintf(hex, sizeof(hex), "3081%02X3081%02X%sA3%02X30%02X%s%s",
        3 + tbsLen + (unsigned int)(sizeof(BUILT_SIG) - 1) / 2, tbsLen, tbs,
        2 + extLen, extLen, exts, BUILT_SIG);
    return ParseHex(crt, hex);
}

/* Key identifiers, subject alternative names and policies */
static int Extensions(void)
{
    static const unsigned char keyId[] = {
        0xA5, 0x05, 0xE8, 0x64, 0xB8, 0xDC, 0xDF, 0x60, 0x0F, 0x50,
        0x12, 0x4D, 0x60, 0xA8, 0x64, 0xAF, 0x4D, 0x8B, 0x43, 0x93
    };
    /* 1.2.3.4, then anyPolicy */
    static const mbedtls_x509_buf policies[] = {
        { MBEDTLS_ASN1_OID, 3, (unsigned char*)"\x2A\x03\x04" },
        { MBEDTLS_ASN1_OID, 4, (unsigned char*)"\x55\x1D\x20\x00" }
    };
    /* Extensions Mbed TLS rejects */
    static const struct {
        const char* what;
        const char* exts;
        int ret;
        int alt;    /* also accepted, when wolfCrypt refuses it first */
    } bad[] = {
        { "policies twice, the second shorter",
            "30170603551D200410300E300506032A0304300506032A0305"
            "30100603551D2004093007300506032A0306",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "policies twice, the second longer",
            "30100603551D2004093007300506032A0304"
            "30170603551D200410300E300506032A0305300506032A0306",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "empty extended key usage", "30090603551D2504023000",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "empty policies", "30090603551D2004023000",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "authority cert issuer twice",
            "30190603551D2304123010A106820161820162A106820163820164",
            ASN_ORIGINAL_RET(MBEDTLS_ERR_X509_INVALID_EXTENSIONS) },
        { "subject alt name not context specific",
            "300C0603551D11040530030C0161",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "hardware module name with data after the serial number",
            "30220603551D11041B3019A01706082B06010505070804A00B3009"
            "06012A040131020100",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "empty directoryName", "300D0603551D1104063004A4023000",
            MBEDTLS_ERR_X509_INVALID_NAME },
        { "directoryName with an RDN not a SET",
            "30190603551D1104123010A40E300C300A300806035504030C0161",
            MBEDTLS_ERR_X509_INVALID_NAME },
        { "directoryName with data after an attribute value",
            "301B0603551D1104143012A410300E310C300A06035504030C01610500",
            MBEDTLS_ERR_X509_INVALID_NAME },
        { "otherName with a truncated OID",
            "300E0603551D1104073005A00306052B",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS,
            MBEDTLS_ERR_X509_INVALID_FORMAT },
        { "5 byte iPAddress", "30100603551D110409300787050102030405",
            MBEDTLS_ERR_X509_INVALID_FORMAT },
        { "authority cert issuer not context specific",
            "30110603551D23040A3008A1030C0161820101",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "authority cert issuer with an empty directoryName",
            "30120603551D23040B3009A104A4023000820101",
            MBEDTLS_ERR_X509_INVALID_NAME },
        { "authority cert issuer with a 5 byte iPAddress",
            "30150603551D23040E300CA10787050102030405820101",
            MBEDTLS_ERR_X509_BAD_INPUT_DATA },
        { "authority cert issuer with a truncated otherName OID",
            "30130603551D23040C300AA105A00306052B820101",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "authority cert issuer without a serial number",
            "300E0603551D2304073005A103820161",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "authority cert serial number without an issuer",
            "300F0603551D2304083006800101820101",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "policies in a SET", "30100603551D2004093107300506032A0304",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "data after the policies",
            "30120603551D20040B3007300506032A03040500",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "policy in a SET", "30100603551D2004093007310506032A0304",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "policy ID not an OID", "30100603551D2004093007300504032A0304",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "policy qualifiers not a SEQUENCE",
            "30120603551D20040B3009300706032A03040500",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "data after the policy qualifiers",
            "30140603551D20040D300B300906032A030430000500",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "policy longer than the policies", "300D0603551D200406300430050600",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "authority cert issuer name longer than the issuer",
            "30110603551D23040A3008A103820561820101",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "data after the authority key identifier",
            "300E0603551D23040730038001010500",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS },
        { "data after the key usage", "30100603551D0F0101FF0406030207800500",
            MBEDTLS_ERR_X509_INVALID_EXTENSIONS }
    };
    mbedtls_x509_crt crt;
    const mbedtls_x509_sequence* cur;
    const mbedtls_x509_authority* akid = &crt.authority_key_id;
    size_t i;
    int fails = 0;
    int n = 0;
    int ret;

    mbedtls_x509_crt_init(&crt);
    if (mbedtls_x509_crt_parse_file(&crt,
            "authorityKeyId_subjectKeyId.crt.der") != 0 ||
            crt.subject_key_id.len != sizeof(keyId) ||
            memcmp(crt.subject_key_id.p, keyId, sizeof(keyId)) != 0 ||
            akid->keyIdentifier.len != sizeof(keyId) ||
            memcmp(akid->keyIdentifier.p, keyId, sizeof(keyId)) != 0 ||
            akid->authorityCertIssuer.buf.tag != 0xA4 ||
            akid->authorityCertSerialNumber.len != 20 ||
            (crt.MBEDTLS_PRIVATE(ext_types) &
            MBEDTLS_X509_EXT_AUTHORITY_KEY_IDENTIFIER) == 0) {
        printf("FAIL: key identifiers\n");
        fails++;
    }
    mbedtls_x509_crt_free(&crt);

    /* Accepted by Mbed TLS 4.3.0 and later */
    mbedtls_x509_crt_init(&crt);
    ret = ParseExts(&crt, "30090603551D2304023000");
    if (ret == 0 && !mbedtls_x509_crt_has_ext_type(&crt,
            MBEDTLS_X509_EXT_AUTHORITY_KEY_IDENTIFIER)) {
        ret = -1;
    }
    mbedtls_x509_crt_free(&crt);
    fails += Expect("empty authority key identifier", ret, 0);

    mbedtls_x509_crt_init(&crt);
    if (mbedtls_x509_crt_parse_file(&crt, IN "multiple_san.crt") == 0) {
        for (cur = &crt.subject_alt_names; cur != NULL; cur = cur->next) {
            n++;
        }
    }
    if (!mbedtls_x509_crt_has_ext_type(&crt,
            MBEDTLS_X509_EXT_SUBJECT_ALT_NAME) ||
            mbedtls_x509_crt_has_ext_type(&crt, MBEDTLS_X509_EXT_KEY_USAGE)) {
        n = -1;
    }
    mbedtls_x509_crt_free(&crt);
    fails += Expect("subject alt names", n, 4);

    cur = NULL;
    n = 0;
    mbedtls_x509_crt_init(&crt);
    if (mbedtls_x509_crt_parse_file(&crt, IN "test-ca-multi_policy.crt") == 0) {
        cur = &crt.certificate_policies;
    }
    for (; cur != NULL && n < 2; cur = cur->next, n++) {
        if (cur->buf.tag != policies[n].tag ||
                cur->buf.len != policies[n].len ||
                memcmp(cur->buf.p, policies[n].p, policies[n].len) != 0) {
            break;
        }
    }
    if (cur != NULL || !mbedtls_x509_crt_has_ext_type(&crt,
            MBEDTLS_X509_EXT_CERTIFICATE_POLICIES)) {
        n = -1;
    }
    mbedtls_x509_crt_free(&crt);
    fails += Expect("certificate policies", n, 2);

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        mbedtls_x509_crt_init(&crt);
        ret = ParseExts(&crt, bad[i].exts);
        if (bad[i].alt != 0 && ret == bad[i].alt) {
            ret = bad[i].ret;
        }
        fails += Expect(bad[i].what, ret, bad[i].ret);
        mbedtls_x509_crt_free(&crt);
    }
    return fails;
}

/* A multi-valued RDN, C + O, then CN, and short buffers */
static int Names(void)
{
    static unsigned char serial[33];
    mbedtls_x509_buf sn = { MBEDTLS_ASN1_INTEGER, sizeof(serial), serial };
    mbedtls_x509_crt crt;
    mbedtls_x509_name empty;
    mbedtls_x509_name* o;
    mbedtls_x509_name* cn;
    char buf[128];
    int fails = 0;
    int i;

    mbedtls_x509_crt_init(&crt);
    if (ParseHex(&crt, mvrdnHex) != 0 || crt.subject.next == NULL ||
            crt.subject.next->next == NULL) {
        printf("FAIL: multi-valued RDN: parse\n");
        fails++;
    }
    else {
        o = crt.subject.next;
        cn = o->next;
        fails += Expect("C, merged", crt.subject.MBEDTLS_PRIVATE(next_merged),
            1);
        fails += Expect("O, not merged", o->MBEDTLS_PRIVATE(next_merged), 0);
        fails += Expect("dn_get_next",
            mbedtls_x509_dn_get_next(&crt.subject) == cn, 1);
        fails += Expect("dn_gets, short buffer",
            mbedtls_x509_dn_gets(buf, 10, &crt.subject),
            MBEDTLS_ERR_X509_BUFFER_TOO_SMALL);
        o->val.tag = MBEDTLS_ASN1_OCTET_STRING;
        cn->oid.len = 2;
        if (mbedtls_x509_dn_gets(buf, sizeof(buf), &crt.subject) < 0) {
            buf[0] = '\0';
        }
        fails += ExpectStr("hex value, numeric OID", buf,
            "C=NL + O=#0408506F6C617253534C, 2.5.4=#0C06536572766572");
    }
    mbedtls_x509_crt_free(&crt);

    /* As Mbed TLS, a value is a string or a BIT STRING */
    mbedtls_x509_crt_init(&crt);
    fails += Expect("T61String value", ParseHex(&crt, MVRDN("14")), 0);
    mbedtls_x509_crt_free(&crt);
    mbedtls_x509_crt_init(&crt);
    fails += Expect("OCTET STRING value", ParseHex(&crt, MVRDN("04")),
        ASN_ORIGINAL_RET(MBEDTLS_ERR_X509_INVALID_NAME));
    mbedtls_x509_crt_free(&crt);

    /* As Mbed TLS, over 32 bytes shows 28 and "....". Zero skipped. */
    for (i = 0; i < (int)sizeof(serial); i++) {
        serial[i] = (unsigned char)i;
    }
    if (mbedtls_x509_serial_gets(buf, sizeof(buf), &sn) < 0) {
        buf[0] = '\0';
    }
    fails += ExpectStr("long serial", buf,
        "01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:"
        "17:18:19:1A:1B....");
    fails += Expect("serial, short buffer",
        mbedtls_x509_serial_gets(buf, 4, &sn),
        MBEDTLS_ERR_X509_BUFFER_TOO_SMALL);

    memset(&empty, 0, sizeof(empty));
    strcpy(buf, "old");
    fails += Expect("empty name",
        mbedtls_x509_dn_gets(buf, sizeof(buf), &empty), 0);
    fails += ExpectStr("empty name", buf, "");
    sn.len = 0;
    strcpy(buf, "old");
    fails += Expect("empty serial",
        mbedtls_x509_serial_gets(buf, sizeof(buf), &sn), 0);
    fails += ExpectStr("empty serial", buf, "");
    return fails;
}

/* server5.crt's C, O and CN, found with MBEDTLS_OID_CMP */
static int NameOids(void)
{
    mbedtls_x509_crt crt;
    const mbedtls_x509_name* o;
    const mbedtls_x509_name* cn;
    int ok;

    mbedtls_x509_crt_init(&crt);
    ok = mbedtls_x509_crt_parse_file(&crt, "server5.crt") == 0;
    o = crt.subject.next;
    cn = (o != NULL) ? o->next : NULL;
    ok = ok && cn != NULL &&
        MBEDTLS_OID_CMP(MBEDTLS_OID_AT_COUNTRY, &crt.subject.oid) == 0 &&
        MBEDTLS_OID_CMP(MBEDTLS_OID_AT_ORGANIZATION, &o->oid) == 0 &&
        MBEDTLS_OID_CMP(MBEDTLS_OID_AT_CN, &cn->oid) == 0 &&
        MBEDTLS_OID_CMP_RAW(MBEDTLS_OID_AT_CN, cn->oid.p, cn->oid.len) == 0 &&
        MBEDTLS_OID_CMP(MBEDTLS_OID_AT_CN, &o->oid) != 0 &&
        MBEDTLS_OID_CMP(MBEDTLS_OID_AT, &cn->oid) != 0 &&
        cn->val.len == 9 && memcmp(cn->val.p, "localhost", 9) == 0;
    mbedtls_x509_crt_free(&crt);
    return Expect("MBEDTLS_OID_CMP on a subject's attribute types", ok, 1);
}

/* The first five are Mbed TLS's x509_oid_numstr cases */
static int OidNumeric(void)
{
    static const struct {
        const char* hex;
        size_t size;
        int ret;
        const char* want;
    } oids[] = {
        { "2B06010505070301", 20, 17, "1.3.6.1.5.5.7.3.1" },
        { "2B06010505070301", 18, 17, "1.3.6.1.5.5.7.3.1" },
        { "2B06010505070301", 17, PSA_ERROR_BUFFER_TOO_SMALL, NULL },
        { "2A864886F70D", 15, 14, "1.2.840.113549" },
        /* An arc over 32 bits */
        { "2A8648F9F8F7F6F5F4F3F2F1F001", 100, MBEDTLS_ERR_ASN1_INVALID_DATA,
            NULL },
        { "", 100, MBEDTLS_ERR_ASN1_OUT_OF_DATA, NULL },
        /* The last byte has the continuation bit */
        { "2A86", 100, MBEDTLS_ERR_ASN1_OUT_OF_DATA, NULL },
        /* An arc with a leading 0x80 */
        { "2A8048", 100, MBEDTLS_ERR_ASN1_INVALID_DATA, NULL },
        /* The first byte has the first two arcs */
        { "00", 100, 3, "0.0" },
        { "27", 100, 4, "0.39" },
        { "28", 100, 3, "1.0" },
        { "4F", 100, 4, "1.39" },
        { "50", 100, 3, "2.0" },
        { "8837", 100, 5, "2.999" },
        { "2A", 0, PSA_ERROR_BUFFER_TOO_SMALL, NULL }
    };
    unsigned char der[16];
    mbedtls_asn1_buf oid = { MBEDTLS_ASN1_OID, 0, der };
    char buf[100];
    char what[64];
    size_t i;
    int fails = 0;
    int ret;

    for (i = 0; i < sizeof(oids) / sizeof(oids[0]); i++) {
        (void)snprintf(what, sizeof(what), "numeric OID \"%s\", size %zu",
            oids[i].hex, oids[i].size);
        oid.len = FromHex(oids[i].hex, der, sizeof(der));
        memset(buf, '*', sizeof(buf));
        ret = mbedtls_oid_get_numeric_string(buf, oids[i].size, &oid);
        fails += Expect(what, ret, oids[i].ret);
        if (ret >= 0 && oids[i].want != NULL) {
            fails += ExpectStr(what, buf, oids[i].want);
        }
    }
    fails += Expect("numeric OID, size over INT_MAX",
        mbedtls_oid_get_numeric_string(buf, (size_t)INT_MAX + 1, &oid),
        MBEDTLS_ERR_ASN1_INVALID_LENGTH);
    return fails;
}

/* From Mbed TLS's x509_date_is_valid() */
static int Dates(void)
{
    static const struct {
        const char* from;
        const char* hex;
        int ret;
    } dates[] = {
        { "191310144406Z", DATED("3139313331303134343430365A"),
            MBEDTLS_ERR_X509_INVALID_DATE },
        { "190229144406Z", DATED("3139303232393134343430365A"),
            MBEDTLS_ERR_X509_INVALID_DATE },
        { "200229144406Z", DATED("3230303232393134343430365A"), 0 },
        { "190210244406Z", DATED("3139303231303234343430365A"),
            MBEDTLS_ERR_X509_INVALID_DATE }
    };
    mbedtls_x509_crt crt;
    size_t i;
    int fails = 0;

    for (i = 0; i < sizeof(dates) / sizeof(dates[0]); i++) {
        mbedtls_x509_crt_init(&crt);
        fails += Expect(dates[i].from, ParseHex(&crt, dates[i].hex),
            dates[i].ret);
        mbedtls_x509_crt_free(&crt);
    }
    return fails;
}

#ifndef NO_ASN_TIME
/* What is_past and is_future return when the time is past or future */
#define CLOCK_TRUE 1

/* A clock that fails, as time() can */
static time_t NoClock(time_t* t)
{
    if (t != NULL) {
        *t = (time_t)-1;
    }
    return (time_t)-1;
}
#else
/* Without a clock, they return 0 */
#define CLOCK_TRUE 0
#endif /* !NO_ASN_TIME */

/* From Mbed TLS's mbedtls_x509_time_is_past and _is_future cases */
static int Times(void)
{
#ifndef NO_ASN_TIME
    const mbedtls_x509_time y1950 = { 1950, 1, 1, 0, 0, 0 };
    const mbedtls_x509_time y2049 = { 2049, 12, 31, 23, 59, 59 };
#endif /* !NO_ASN_TIME */
    mbedtls_x509_crt crt;
    int fails = 0;

    mbedtls_x509_crt_init(&crt);
    if (mbedtls_x509_crt_parse_file(&crt, "server5-future.crt") == 0) {
        fails += Expect("future, valid_from",
            mbedtls_x509_time_is_future(&crt.valid_from), CLOCK_TRUE);
        fails += Expect("past, valid_to",
            mbedtls_x509_time_is_past(&crt.valid_to), 0);
    }
    else {
        fails++;
    }
    mbedtls_x509_crt_free(&crt);
    mbedtls_x509_crt_init(&crt);
    if (mbedtls_x509_crt_parse_file(&crt, "server5.crt") == 0) {
        fails += Expect("past, valid_from",
            mbedtls_x509_time_is_past(&crt.valid_from), CLOCK_TRUE);
        fails += Expect("future, valid_from",
            mbedtls_x509_time_is_future(&crt.valid_from), 0);
    }
    else {
        fails++;
    }
    mbedtls_x509_crt_free(&crt);
#ifndef NO_ASN_TIME
    /* As Mbed TLS, both are true when the clock fails */
    (void)wc_SetTimeCb(NoClock);
    fails += Expect("past, clock failed",
        mbedtls_x509_time_is_past(&y2049), 1);
    fails += Expect("future, clock failed",
        mbedtls_x509_time_is_future(&y1950), 1);
    (void)wc_SetTimeCb(NULL);
#endif /* !NO_ASN_TIME */
    return fails;
}

#if defined(MBEDTLS_THREADING_C) && !defined(NO_ASN_TIME)
#define RACE_LOOPS 100000

/* gmtime() of 1970 over and over, against the clock reads */
static void* GmtimeLoop(void* arg)
{
    const time_t epoch = 0;
    int i;

    (void)arg;
    for (i = 0; i < RACE_LOOPS; i++) {
        (void)gmtime(&epoch);
    }
    return NULL;
}

static int TimeThreads(void)
{
    const mbedtls_x509_time y2000 = { 2000, 1, 1, 0, 0, 0 };
    pthread_t thread;
    int past = 1;
    int i;

    if (pthread_create(&thread, NULL, GmtimeLoop, NULL) != 0) {
        printf("FAIL: pthread_create\n");
        return 1;
    }
    for (i = 0; i < RACE_LOOPS && past == 1; i++) {
        past = mbedtls_x509_time_is_past(&y2000);
    }
    (void)pthread_join(thread, NULL);
    return Expect("past, with gmtime() in another thread", past, 1);
}
#endif /* MBEDTLS_THREADING_C && !NO_ASN_TIME */

#if !defined(MBEDTLS_X509_REMOVE_INFO)
/* Mbed TLS's test data, from framework/data_files, and its cases */
#define X509PARSE_DATA "../../tests/suites/test_suite_x509parse.data"
#define CERT_INFO "x509_cert_info:\"../framework/data_files/"
#define CRL_INFO "mbedtls_x509_crl_info:\"../framework/data_files/"
#define CRL_PARSE "mbedtls_x509_crl_parse:\"../framework/data_files/"
#define CRL_HEX "x509parse_crl:\""
#define INFO_PREFIX "  | "
/* Without it, no hash after RSASSA-PSS in the info */
#define PSS_HASH "MBEDTLS_X509_RSASSA_PSS_SUPPORT"

/* mbedtls_x509_crt_info() or mbedtls_x509_crl_info() */
typedef int (*Info)(char* buf, size_t size, const char* prefix,
    const void* obj);
/* A case of the test data: its name, and its line after the function */
typedef int (*DataCase)(const char* name, char* line);

/* Removes the .data escapes from s, in place */
static void Unescape(char* s)
{
    char* out = s;

    for (; *s != '\0'; s++) {
        if (*s == '\\' && s[1] != '\0') {
            s++;
            *out++ = (*s == 'n') ? '\n' : *s;
        }
        else {
            *out++ = *s;
        }
    }
    *out = '\0';
}

/* want, with INFO_PREFIX starting each line but the empty last one */
static void Prefixed(char* out, size_t size, const char* want)
{
    size_t j = 0;
    size_t i;

    for (i = 0; want[i] != '\0' && j + sizeof(INFO_PREFIX) < size; i++) {
        if (i == 0 || want[i - 1] == '\n') {
            memcpy(out + j, INFO_PREFIX, sizeof(INFO_PREFIX) - 1);
            j += sizeof(INFO_PREFIX) - 1;
        }
        out[j++] = want[i];
    }
    out[j] = '\0';
}

static int CertInfoOf(char* buf, size_t size, const char* prefix,
    const void* crt)
{
    return mbedtls_x509_crt_info(buf, size, prefix,
        (const mbedtls_x509_crt*)crt);
}

static int CrlInfoOf(char* buf, size_t size, const char* prefix,
    const void* crl)
{
    return mbedtls_x509_crl_info(buf, size, prefix,
        (const mbedtls_x509_crl*)crl);
}

/* Each size up to the text's fails, then the text fits */
static int InfoSizes(Info info, const void* obj, const char* what, size_t len)
{
    char* buf;
    size_t size;
    int ret = MBEDTLS_ERR_X509_BUFFER_TOO_SMALL;

    for (size = 1; size <= len + 1 &&
            ret == MBEDTLS_ERR_X509_BUFFER_TOO_SMALL; size++) {
        buf = (char*)malloc(size);
        if (buf == NULL) {
            printf("FAIL: %s: malloc\n", what);
            return 1;
        }
        ret = info(buf, size, "", obj);
        free(buf);
    }
    if (size != len + 2 || ret != (int)len) {
        printf("FAIL: %s: size %zu returned %d\n", what, size - 1, ret);
        return 1;
    }
    return 0;
}

/* The info of obj is text, with no prefix, then a prefix and each size */
static int InfoText(Info info, const void* obj, const char* what,
    const char* text)
{
    char buf[2000];
    char want[2400];
    int fails;
    int ret;

    ret = info(buf, sizeof(buf), "", obj);
    if (ret < 0) {
        buf[0] = '\0';
    }
    fails = ExpectStr(what, buf, text);
    fails += Expect(what, ret, (int)strlen(text));
    Prefixed(want, sizeof(want), text);
    ret = info(buf, sizeof(buf), INFO_PREFIX, obj);
    if (ret < 0) {
        buf[0] = '\0';
    }
    fails += ExpectStr(what, buf, want);
    return fails + InfoSizes(info, obj, what, strlen(text));
}

/* Splits line, "a":"b" and the rest, at the quotes. Returns b unescaped, or
 * NULL. *rest, if rest is set, gets what follows b. */
static char* SplitCase(char* line, char** rest)
{
    char* text = strstr(line, "\":\"");
    char* end = strrchr(line, '"');

    if (text == NULL || end < text + 2) {
        printf("FAIL: cannot read %s", line);
        return NULL;
    }
    *text = '\0';
    *end = '\0';
    if (rest != NULL) {
        *rest = end + 1;
    }
    Unescape(text + 3);
    return text + 3;
}

/* Runs each case of function in the test data, but those that depend on
 * skip, if set. Returns the number that failed. */
static int DataCases(const char* function, DataCase run, const char* skip)
{
    char line[4096];
    char name[256] = "";
    const size_t len = strlen(function);
    FILE* f;
    int skipped = 0;
    int cases = 0;
    int fails = 0;

    f = fopen(X509PARSE_DATA, "r");
    if (f == NULL) {
        printf("FAIL: opening %s\n", X509PARSE_DATA);
        return 1;
    }
    while (fgets(line, sizeof(line), f) != NULL) {
        if (strncmp(line, "depends_on:", 11) == 0) {
            skipped = skip != NULL && strstr(line, skip) != NULL;
            continue;
        }
        if (!skipped && strncmp(line, function, len) == 0) {
            fails += run(name, line + len);
            cases++;
        }
        else {
            (void)snprintf(name, sizeof(name), "%.*s",
                (int)strcspn(line, "\n"), line);
        }
        skipped = 0;
    }
    (void)fclose(f);
    if (cases == 0) {
        printf("FAIL: no %s cases in %s\n", function, X509PARSE_DATA);
        fails++;
    }
    printf("%s: %d %.*s cases\n", fails == 0 ? "PASS" : "FAIL", cases,
        (int)strcspn(function, ":"), function);
    return fails;
}

static int CertInfoCase(const char* name, char* line)
{
    char* text = SplitCase(line, NULL);
    mbedtls_x509_crt crt;
    int fails = 1;

    mbedtls_x509_crt_init(&crt);
    /* Above 0 when some of the file's certificates did not parse */
    if (text != NULL && mbedtls_x509_crt_parse_file(&crt, line) == 0) {
        fails = InfoText(CertInfoOf, &crt, name, text);
    }
    else if (text != NULL) {
        printf("FAIL: %s: parsing %s\n", name, line);
    }
    mbedtls_x509_crt_free(&crt);
    return fails;
}

/* Mbed TLS's x509_cert_info cases, read from its test data */
static int CertInfo(void)
{
    char buf[64];
    int fails = DataCases(CERT_INFO, CertInfoCase, PSS_HASH);

    if (mbedtls_x509_crt_info(buf, sizeof(buf), "", NULL) < 0) {
        buf[0] = '\0';
    }
    fails += ExpectStr("no certificate", buf,
        "\nCertificate is uninitialised!\n");
    return fails;
}

#define ERR_NAME(e) { #e, e }
/* The high-level codes in the results of the CRL cases */
static const struct {
    const char* name;
    int value;
} highErrs[] = {
    ERR_NAME(MBEDTLS_ERR_X509_INVALID_FORMAT),
    ERR_NAME(MBEDTLS_ERR_X509_INVALID_VERSION),
    ERR_NAME(MBEDTLS_ERR_X509_INVALID_SERIAL),
    ERR_NAME(MBEDTLS_ERR_X509_INVALID_ALG),
    ERR_NAME(MBEDTLS_ERR_X509_INVALID_NAME),
    ERR_NAME(MBEDTLS_ERR_X509_INVALID_DATE),
    ERR_NAME(MBEDTLS_ERR_X509_INVALID_SIGNATURE),
    ERR_NAME(MBEDTLS_ERR_X509_INVALID_EXTENSIONS),
    ERR_NAME(MBEDTLS_ERR_X509_UNKNOWN_VERSION),
    ERR_NAME(MBEDTLS_ERR_X509_UNKNOWN_SIG_ALG),
    ERR_NAME(MBEDTLS_ERR_X509_SIG_MISMATCH),
    ERR_NAME(MBEDTLS_ERR_PEM_NO_HEADER_FOOTER_PRESENT)
};

/* A case's result as the layer returns it: 0, the high-level code, or ERR
 * when Mbed TLS returns only a low-level one */
static int HighErr(const char* result)
{
    size_t i;

    for (i = 0; i < sizeof(highErrs) / sizeof(highErrs[0]); i++) {
        if (strstr(result, highErrs[i].name) != NULL) {
            return highErrs[i].value;
        }
    }
    return (result[0] == '0') ? 0 : ERR;
}

/* Returns 1 when ret is not want, or not an error when want is ERR */
static int ExpectErr(const char* what, int ret, int want)
{
    if (want == ERR ? ret < 0 : ret == want) {
        return 0;
    }
    printf("FAIL: %s: returned %d, expected %d\n", what, ret, want);
    return 1;
}

static int CrlInfoCase(const char* name, char* line)
{
    char* text = SplitCase(line, NULL);
    mbedtls_x509_crl crl;
    int fails = 1;

    mbedtls_x509_crl_init(&crl);
    if (text != NULL) {
        fails = ExpectErr(name, mbedtls_x509_crl_parse_file(&crl, line), 0);
    }
    if (fails == 0) {
        fails = InfoText(CrlInfoOf, &crl, name, text);
    }
    mbedtls_x509_crl_free(&crl);
    return fails;
}

/* A file, then the result */
static int CrlParseCase(const char* name, char* line)
{
    char* end = strchr(line, '"');
    mbedtls_x509_crl crl;
    int ret;

    if (end == NULL) {
        printf("FAIL: cannot read %s", line);
        return 1;
    }
    *end = '\0';
    mbedtls_x509_crl_init(&crl);
    ret = mbedtls_x509_crl_parse_file(&crl, line);
    mbedtls_x509_crl_free(&crl);
    return ExpectErr(name, ret, HighErr(end + 2));
}

/* DER in hex, the info, then the result */
static int CrlHexCase(const char* name, char* line)
{
    unsigned char der[1024];
    char* rest = NULL;
    char* text = SplitCase(line, &rest);
    mbedtls_x509_crl crl;
    int want;
    int fails;

    if (text == NULL) {
        return 1;
    }
    want = HighErr(rest + 1);
    mbedtls_x509_crl_init(&crl);
    fails = ExpectErr(name, mbedtls_x509_crl_parse(&crl, der,
        FromHex(line, der, sizeof(der))), want);
    if (fails == 0 && want == 0) {
        fails = InfoText(CrlInfoOf, &crl, name, text);
    }
    mbedtls_x509_crl_free(&crl);
    return fails;
}

/* Mbed TLS's CRL cases, read from its test data */
static int CrlData(void)
{
    char buf[64];
    int fails = DataCases(CRL_INFO, CrlInfoCase, PSS_HASH);

    fails += DataCases(CRL_PARSE, CrlParseCase, PSS_HASH);
    fails += DataCases(CRL_HEX, CrlHexCase, PSS_HASH);
    fails += Expect("info, no CRL",
        mbedtls_x509_crl_info(buf, sizeof(buf), "", NULL),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    return fails;
}

#define DATA_DIR "../framework/data_files/"
#define CASE_FIELDS 8

/* The profiles of Mbed TLS's verify cases */
static const mbedtls_x509_crt_profile profileAll = {
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 1024
};
static const mbedtls_x509_crt_profile profileCompat = {
    MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA1) |
        MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_RIPEMD160) |
        MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA224) |
        MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA256) |
        MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA384) |
        MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA512),
    0xFFFFFFFF, 0xFFFFFFFF, 1024
};
static const mbedtls_x509_crt_profile profileRsa3072 = {
    MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA256) |
        MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA384) |
        MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA512),
    MBEDTLS_X509_ID_FLAG(1), 0, 3072 /* 1 is MBEDTLS_PK_RSA */
};
static const mbedtls_x509_crt_profile profileSha512 = {
    MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA512), 0xFFFFFFFF, 0xFFFFFFFF, 1024
};

/* The profile a case names, or NULL */
static const mbedtls_x509_crt_profile* CaseProfile(const char* name)
{
    static const struct {
        const char* name;
        const mbedtls_x509_crt_profile* profile;
    } profiles[] = {
        { "", &mbedtls_x509_crt_profile_default },
        { "next", &mbedtls_x509_crt_profile_next },
        { "suite_b", &mbedtls_x509_crt_profile_suiteb },
        { "suiteb", &mbedtls_x509_crt_profile_suiteb },
        { "compat", &profileCompat },
        { "all", &profileAll },
        { "rsa3072", &profileRsa3072 },
        { "sha512", &profileSha512 }
    };
    size_t i;

    for (i = 0; i < sizeof(profiles) / sizeof(profiles[0]); i++) {
        if (strcmp(profiles[i].name, name) == 0) {
            return profiles[i].profile;
        }
    }
    return NULL;
}

/* The names in the numbers of the verify cases */
static const struct {
    const char* name;
    int value;
} caseNames[] = {
    ERR_NAME(MBEDTLS_ERR_X509_CERT_VERIFY_FAILED),
    ERR_NAME(MBEDTLS_ERR_X509_FATAL_ERROR),
    ERR_NAME(MBEDTLS_ERR_X509_BAD_INPUT_DATA),
    ERR_NAME(MBEDTLS_X509_BADCERT_EXPIRED),
    ERR_NAME(MBEDTLS_X509_BADCERT_REVOKED),
    ERR_NAME(MBEDTLS_X509_BADCERT_CN_MISMATCH),
    ERR_NAME(MBEDTLS_X509_BADCERT_NOT_TRUSTED),
    ERR_NAME(MBEDTLS_X509_BADCRL_NOT_TRUSTED),
    ERR_NAME(MBEDTLS_X509_BADCRL_EXPIRED),
    ERR_NAME(MBEDTLS_X509_BADCERT_OTHER),
    ERR_NAME(MBEDTLS_X509_BADCERT_FUTURE),
    ERR_NAME(MBEDTLS_X509_BADCRL_FUTURE),
    ERR_NAME(MBEDTLS_X509_BADCERT_BAD_MD),
    ERR_NAME(MBEDTLS_X509_BADCERT_BAD_PK),
    ERR_NAME(MBEDTLS_X509_BADCERT_BAD_KEY),
    ERR_NAME(MBEDTLS_X509_BADCRL_BAD_MD),
    ERR_NAME(MBEDTLS_X509_BADCRL_BAD_PK),
    ERR_NAME(MBEDTLS_X509_MAX_INTERMEDIATE_CA)
};

#define WHY_PSS "an RSASSA-PSS salt longer than the hash, see the docs"
#define WHY_MD5 "wolfSSL verifies no MD5 signatures, see the docs"
#define WHY_BOOL "CA:TRUE as 01, not FF, which wolfSSL does not parse"
#define VERIFY "X509 CRT verification #"
#define CHAIN "X509 CRT verify chain #"

/* Cases left out, and why */
static const struct {
    const char* name;
    const char* why;
} verifySkips[] = {
    { VERIFY "13 (Valid Cert MD5 Digest, MD5 forbidden)", WHY_MD5 },
    { VERIFY "13 (Valid Cert MD5 Digest, MD5 allowed)", WHY_MD5 },
    { VERIFY "57 (Valid, RSASSA-PSS, SHA-1)", WHY_PSS },
    { VERIFY "58 (Valid, RSASSA-PSS, SHA-224)", WHY_PSS },
    { VERIFY "59 (Valid, RSASSA-PSS, SHA-256)", WHY_PSS },
    { VERIFY "60 (Valid, RSASSA-PSS, SHA-384)", WHY_PSS },
    { VERIFY "61 (Valid, RSASSA-PSS, SHA-512)", WHY_PSS },
    { VERIFY "62 (Revoked, RSASSA-PSS, SHA-1)", WHY_PSS },
    { VERIFY "63 (Revoked, RSASSA-PSS, SHA-1, CRL badsign)", WHY_PSS },
    { VERIFY "64 (Valid, RSASSA-PSS, SHA-1, not top)", WHY_PSS },
    { VERIFY "67 (Valid, RSASSA-PSS, all defaults)", WHY_PSS },
    { VERIFY "68 (RSASSA-PSS, wrong salt_len, USE_PSA)", WHY_PSS },
    { VERIFY "99 (Revoked Cert, revocation date in the future, _without_ "
        "MBEDTLS_HAVE_TIME_DATE)", "for builds without a clock" },
    { CHAIN "1 (zero pathlen intermediate)", WHY_BOOL },
    { CHAIN "2 (zero pathlen root)", WHY_BOOL },
    { CHAIN "3 (nonzero pathlen root)", WHY_BOOL },
    { CHAIN "4 (nonzero pathlen intermediate)", WHY_BOOL },
    { CHAIN "5 (nonzero maxpathlen intermediate)", WHY_BOOL },
    { CHAIN "6 (nonzero maxpathlen root)", WHY_BOOL },
    { CHAIN "7 (maxpathlen root, self signed in path)", WHY_BOOL },
    { CHAIN "8 (self signed maxpathlen root)", WHY_BOOL },
    { NULL, NULL }
};

/* Whether the case is left out, saying so */
static int CaseSkipped(const char* name)
{
    size_t i;

    for (i = 0; verifySkips[i].name != NULL; i++) {
        if (strcmp(verifySkips[i].name, name) == 0) {
            printf("SKIP: %s: %s\n", name, verifySkips[i].why);
            return 1;
        }
    }
    return 0;
}

/* Splits a case's line at the colons, with the quotes and .data escapes
 * removed and DATA_DIR taken off the paths. Returns the number of fields,
 * or 0 for more than CASE_FIELDS. */
static int CaseFields(char* line, char** f)
{
    const size_t dirLen = strlen(DATA_DIR);
    char* out = line;
    char* p = line;
    int n = 1;

    f[0] = line;
    while (*p != '\0' && *p != '\n') {
        if (strncmp(p, DATA_DIR, dirLen) == 0) {
            p += dirLen;
        }
        else if (*p == '"') {
            p++;
        }
        else if (*p == '\\' && p[1] != '\0') {
            *out++ = (p[1] == 'n') ? '\n' : p[1];
            p += 2;
        }
        else if (*p == ':') {
            if (n == CASE_FIELDS) {
                return 0;
            }
            *out++ = '\0';
            f[n++] = out;
            p++;
        }
        else {
            *out++ = *p++;
        }
    }
    *out = '\0';
    return n;
}

/* Sets *value to a case's number, of names and numbers joined by |, + and
 * -. Returns 1, saying so, when it cannot be read. */
static int CaseInt(const char* name, const char* s, int* value)
{
    const size_t count = sizeof(caseNames) / sizeof(caseNames[0]);
    char op = '|';
    char* end;
    long term;
    size_t n;
    size_t i;

    *value = 0;
    while (op != '\0') {
        s += strspn(s, " ");
        term = strtol(s, &end, 10);
        if (end == s) {
            n = strcspn(s, " |+-");
            for (i = 0; i < count && (strlen(caseNames[i].name) != n ||
                    strncmp(caseNames[i].name, s, n) != 0); i++) {
            }
            if (n == 0 || i == count) {
                printf("FAIL: %s: cannot read %s\n", name, s);
                return 1;
            }
            term = caseNames[i].value;
            end = (char*)s + n;
        }
        *value = (op == '|') ? (*value | (int)term) :
            (op == '+') ? *value + (int)term : *value - (int)term;
        s = end + strspn(end, " ");
        op = *s;
        if (op != '\0' && strchr("|+-", op) == NULL) {
            printf("FAIL: %s: cannot read %s\n", name, s);
            return 1;
        }
        s += (op != '\0');
    }
    return 0;
}

/* Returns 1, saying so, when got is not want */
static int CaseExpect(const char* name, const char* what, long got,
    long want)
{
    if (got == want) {
        return 0;
    }
    printf("FAIL: %s: %s %ld, expected %ld\n", name, what, got, want);
    return 1;
}

/* Parses each file of the list, separated by spaces, into crt */
static int CaseParse(const char* name, mbedtls_x509_crt* crt, char* files)
{
    char* file;
    int fails = 0;

    for (file = strtok(files, " "); fails == 0 && file != NULL;
            file = strtok(NULL, " ")) {
        fails = CaseExpect(name, file, mbedtls_x509_crt_parse_file(crt, file),
            0);
    }
    return fails;
}

/* The verify callbacks of Mbed TLS's cases */
static int VerifyNone(void* data, mbedtls_x509_crt* crt, int depth,
    uint32_t* flags)
{
    (void)data;
    (void)crt;
    (void)depth;
    *flags |= MBEDTLS_X509_BADCERT_OTHER;
    return 0;
}

static int VerifyAll(void* data, mbedtls_x509_crt* crt, int depth,
    uint32_t* flags)
{
    (void)data;
    (void)crt;
    (void)depth;
    *flags = 0;
    return 0;
}

/* Fails at each depth whose bit is set in *data */
static int VerifyFatal(void* data, mbedtls_x509_crt* crt, int depth,
    uint32_t* flags)
{
    (void)crt;
    if ((*(const int*)data & (1 << depth)) != 0) {
        *flags |= 1u << depth;
        return -1 - depth;
    }
    return 0;
}

typedef struct {
    char buf[512];
    size_t len;
} VerifyText;

/* A line for each call, as Mbed TLS's verify_print writes */
static int VerifyPrint(void* data, mbedtls_x509_crt* crt, int depth,
    uint32_t* flags)
{
    VerifyText* text = (VerifyText*)data;
    const size_t left = sizeof(text->buf) - text->len;
    char serial[128];
    char subject[512];
    int n;

    if (mbedtls_x509_serial_gets(serial, sizeof(serial), &crt->serial) < 0 ||
            mbedtls_x509_dn_gets(subject, sizeof(subject),
                &crt->subject) < 0) {
        return MBEDTLS_ERR_X509_BUFFER_TOO_SMALL;
    }
    n = snprintf(text->buf + text->len, left,
        "depth %d - serial %s - subject %s - flags 0x%08x\n", depth, serial,
        subject, (unsigned)*flags);
    if (n < 0 || (size_t)n >= left) {
        return MBEDTLS_ERR_X509_BUFFER_TOO_SMALL;
    }
    text->len += (size_t)n;
    return 0;
}

/* As x509_verify: the certificates, CAs, CRLs, name, result, flags,
 * profile and callback */
static int VerifyCase(const char* name, char* line)
{
    char* f[CASE_FIELDS];
    mbedtls_x509_crt crt;
    mbedtls_x509_crt ca;
    mbedtls_x509_crl crl;
    int (*vrfy)(void*, mbedtls_x509_crt*, int, uint32_t*) = NULL;
    uint32_t flags = 0;
    int want = 0;
    int wantFlags = 0;
    int fails;

    if (CaseSkipped(name)) {
        return 0;
    }
    mbedtls_x509_crt_init(&crt);
    mbedtls_x509_crt_init(&ca);
    mbedtls_x509_crl_init(&crl);
    fails = CaseFields(line, f) != 8 || CaseInt(name, f[4], &want) ||
        CaseInt(name, f[5], &wantFlags);
    if (!fails) {
        vrfy = (strcmp(f[7], "verify_none") == 0) ? VerifyNone :
            (strcmp(f[7], "verify_all") == 0) ? VerifyAll : NULL;
        fails = CaseParse(name, &crt, f[0]) + CaseParse(name, &ca, f[1]) +
            CaseExpect(name, f[2], mbedtls_x509_crl_parse_file(&crl, f[2]),
                0);
    }
    if (!fails) {
        fails = CaseExpect(name, "returned",
            mbedtls_x509_crt_verify_with_profile(&crt, &ca, &crl,
                CaseProfile(f[6]), (strcmp(f[3], "NULL") == 0) ? NULL : f[3],
                &flags, vrfy, NULL), want);
        fails += CaseExpect(name, "flags", (long)flags,
            (long)(uint32_t)wantFlags);
    }
    mbedtls_x509_crl_free(&crl);
    mbedtls_x509_crt_free(&ca);
    mbedtls_x509_crt_free(&crt);
    return fails != 0;
}

/* As x509_verify_callback: the certificates, CAs, name, result and what
 * VerifyPrint() wrote, with the compat profile */
static int VerifyCallbackCase(const char* name, char* line)
{
    char* f[CASE_FIELDS];
    VerifyText text;
    mbedtls_x509_crt crt;
    mbedtls_x509_crt ca;
    uint32_t flags = 0;
    int want = 0;
    int fails;

    if (CaseSkipped(name)) {
        return 0;
    }
    memset(&text, 0, sizeof(text));
    mbedtls_x509_crt_init(&crt);
    mbedtls_x509_crt_init(&ca);
    fails = CaseFields(line, f) != 5 || CaseInt(name, f[3], &want);
    if (!fails) {
        fails = CaseParse(name, &crt, f[0]) + CaseParse(name, &ca, f[1]);
    }
    if (!fails) {
        fails = CaseExpect(name, "returned",
            mbedtls_x509_crt_verify_with_profile(&crt, &ca, NULL,
                &profileCompat, (strcmp(f[2], "NULL") == 0) ? NULL : f[2],
                &flags, VerifyPrint, &text), want);
        if (strcmp(text.buf, f[4]) != 0) {
            printf("FAIL: %s: callback\n%sexpected\n%s", name, text.buf,
                f[4]);
            fails++;
        }
    }
    mbedtls_x509_crt_free(&ca);
    mbedtls_x509_crt_free(&crt);
    return fails != 0;
}

/* As mbedtls_x509_crt_verify_chain: the chain's files, the CA, flags,
 * result, profile and the depths at which VerifyFatal() fails */
static int VerifyChainCase(const char* name, char* line)
{
    char* f[CASE_FIELDS];
    mbedtls_x509_crt chain;
    mbedtls_x509_crt ca;
    uint32_t flags = 0;
    int levels = 0;
    int want = 0;
    int wantFlags = 0;
    int fails;

    if (CaseSkipped(name)) {
        return 0;
    }
    mbedtls_x509_crt_init(&chain);
    mbedtls_x509_crt_init(&ca);
    fails = CaseFields(line, f) != 6 || CaseInt(name, f[2], &wantFlags) ||
        CaseInt(name, f[3], &want) || CaseInt(name, f[5], &levels);
    if (!fails) {
        fails = CaseParse(name, &chain, f[0]) + CaseParse(name, &ca, f[1]);
    }
    if (!fails) {
        fails = CaseExpect(name, "returned",
            mbedtls_x509_crt_verify_with_profile(&chain, &ca, NULL,
                CaseProfile(f[4]), NULL, &flags, VerifyFatal, &levels), want);
        fails += CaseExpect(name, "flags", (long)flags,
            (long)(uint32_t)wantFlags);
    }
    mbedtls_x509_crt_free(&ca);
    mbedtls_x509_crt_free(&chain);
    return fails != 0;
}

/* As mbedtls_x509_crt_verify_max: the CA, a directory of chains, the
 * number of intermediates, result and flags */
static int VerifyMaxCase(const char* name, char* line)
{
    char* f[CASE_FIELDS];
    char file[256];
    mbedtls_x509_crt chain;
    mbedtls_x509_crt ca;
    uint32_t flags = 0;
    int ints = 0;
    int want = 0;
    int wantFlags = 0;
    int fails;

    if (CaseSkipped(name)) {
        return 0;
    }
    mbedtls_x509_crt_init(&chain);
    mbedtls_x509_crt_init(&ca);
    fails = CaseFields(line, f) != 5 || CaseInt(name, f[2], &ints) ||
        CaseInt(name, f[3], &want) || CaseInt(name, f[4], &wantFlags);
    if (!fails) {
        (void)snprintf(file, sizeof(file), "%s/c%02d.pem", f[1], ints + 1);
        fails = CaseParse(name, &ca, f[0]) + CaseParse(name, &chain, file);
    }
    if (!fails) {
        fails = CaseExpect(name, "returned", mbedtls_x509_crt_verify(&chain,
            &ca, NULL, NULL, &flags, NULL, NULL), want);
        fails += CaseExpect(name, "flags", (long)flags,
            (long)(uint32_t)wantFlags);
    }
    mbedtls_x509_crt_free(&ca);
    mbedtls_x509_crt_free(&chain);
    return fails != 0;
}

/* As x509_crt_parse_cn_inet_pton: the text, the address in hex and its
 * length */
static int InetPtonCase(const char* name, char* line)
{
    char* f[CASE_FIELDS];
    unsigned char want[16];
    uint32_t addr[4];
    size_t len = 0;
    int wantLen = 0;
    int fails;

    fails = CaseFields(line, f) != 3 || CaseInt(name, f[2], &wantLen);
    if (!fails) {
        len = mbedtls_x509_crt_parse_cn_inet_pton(f[0], addr);
        fails = CaseExpect(name, "length", (long)len, wantLen);
    }
    if (!fails && len > 0 && (FromHex(f[1], want, sizeof(want)) != len ||
            memcmp(want, addr, len) != 0)) {
        printf("FAIL: %s: address\n", name);
        fails = 1;
    }
    return fails;
}

/* IPv6 forms not in Mbed TLS's cases. "::" may be one group, as inet_pton()
 * allows. */
static int InetPtonForms(void)
{
    static const struct {
        const char* text;
        const char* hex; /* empty when not an address */
    } forms[] = {
        { "1::", "00010000000000000000000000000000" },
        { "ABCD::1", "ABCD0000000000000000000000000001" },
        { "1:2:3:4:5:6::7", "00010002000300040005000600000007" },
        { "1:2:3:4:5:6:1.2.3.4", "00010002000300040005000601020304" },
        { "::1.2.3.4", "00000000000000000000000001020304" },
        { "1:2:3:4:5:6:7::8", "" },
        { "1:2:3:4:5:6::1.2.3.4", "" },
        { "1::2::3", "" }
    };
    unsigned char want[16];
    uint32_t addr[4];
    size_t len;
    size_t i;
    int fails = 0;

    for (i = 0; i < sizeof(forms) / sizeof(forms[0]); i++) {
        len = mbedtls_x509_crt_parse_cn_inet_pton(forms[i].text, addr);
        if (len != FromHex(forms[i].hex, want, sizeof(want)) ||
                memcmp(want, addr, len) != 0) {
            printf("FAIL: inet_pton of %s\n", forms[i].text);
            fails++;
        }
    }
    if (fails == 0) {
        printf("PASS: inet_pton forms\n");
    }
    return fails;
}

/* wolfSSL's chains for path length, in place of those Mbed TLS's cases
 * have with CA:TRUE as 01 */
static int PathLength(void)
{
    static const struct {
        const char* chain;
        uint32_t flags;
    } chains[] = {
        { "chainA", 0 },
        { "chainB", 0 },
        { "chainF", MBEDTLS_X509_BADCERT_NOT_TRUSTED },
        { "chainH", MBEDTLS_X509_BADCERT_NOT_TRUSTED },
        { "chainI", 0 },
        { "chainJ", MBEDTLS_X509_BADCERT_NOT_TRUSTED }
    };
    char file[256];
    mbedtls_x509_crt chain;
    mbedtls_x509_crt ca;
    uint32_t flags = 0;
    size_t i;
    int fails;
    int ret;

    mbedtls_x509_crt_init(&ca);
    fails = Expect("path length, CA", mbedtls_x509_crt_parse_file(&ca,
        WOLFSSL_CERTS_DIR "/ca-cert.pem"), 0);
    for (i = 0; i < sizeof(chains) / sizeof(chains[0]); i++) {
        (void)snprintf(file, sizeof(file), "%s/test-pathlen/%s-assembled.pem",
            WOLFSSL_CERTS_DIR, chains[i].chain);
        mbedtls_x509_crt_init(&chain);
        ret = mbedtls_x509_crt_parse_file(&chain, file);
        if (ret == 0) {
            ret = mbedtls_x509_crt_verify(&chain, &ca, NULL, NULL, &flags,
                NULL, NULL);
        }
        fails += CaseExpect(chains[i].chain, "path length, returned", ret,
            (chains[i].flags == 0) ? 0 : MBEDTLS_ERR_X509_CERT_VERIFY_FAILED);
        fails += CaseExpect(chains[i].chain, "path length, flags",
            (long)flags, (long)chains[i].flags);
        mbedtls_x509_crt_free(&chain);
    }
    mbedtls_x509_crt_free(&ca);
    if (fails == 0) {
        printf("PASS: path length\n");
    }
    return fails;
}

/* Returns MBEDTLS_ERR_X509_CERT_VERIFY_FAILED */
static int VerifyFailed(void* data, mbedtls_x509_crt* crt, int depth,
    uint32_t* flags)
{
    (void)data;
    (void)crt;
    (void)depth;
    (void)flags;
    return MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
}

/* One verify of wolfSSL's chain file under the CAs of caFile */
static int VerifyFiles(const char* what, const char* file, const char* caFile,
    const mbedtls_x509_crt_profile* profile, const char* cn, int want,
    uint32_t wantFlags)
{
    mbedtls_x509_crt crt;
    mbedtls_x509_crt ca;
    uint32_t flags = 0;
    int fails;

    mbedtls_x509_crt_init(&crt);
    mbedtls_x509_crt_init(&ca);
    fails = CaseExpect(what, file, mbedtls_x509_crt_parse_file(&crt, file),
        0) || CaseExpect(what, caFile, mbedtls_x509_crt_parse_file(&ca,
            caFile), 0);
    if (!fails) {
        fails = CaseExpect(what, "returned",
            mbedtls_x509_crt_verify_with_profile(&crt, &ca, NULL, profile, cn,
                &flags, NULL, NULL), want);
        fails += CaseExpect(what, "flags", (long)flags, (long)wantFlags);
    }
    if (!fails) {
        printf("PASS: %s\n", what);
    }
    mbedtls_x509_crt_free(&ca);
    mbedtls_x509_crt_free(&crt);
    return fails != 0;
}

#define SERVER_FILE WOLFSSL_CERTS_DIR "/server-cert.pem"
#define CA_FILE WOLFSSL_CERTS_DIR "/ca-cert.pem"

/* What Mbed TLS's verify cases do not cover */
static int VerifyApi(void)
{
    const int failed = MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
    mbedtls_x509_crt crt;
    mbedtls_x509_crt ca;
    uint32_t flags = 0;
    int fails = 0;

    mbedtls_x509_crt_init(&crt);
    mbedtls_x509_crt_init(&ca);
    fails += Expect("verify, no flags", mbedtls_x509_crt_verify(&crt, &ca,
        NULL, NULL, NULL, NULL, NULL), MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("verify, no certificate", mbedtls_x509_crt_verify(NULL,
        &ca, NULL, NULL, &flags, NULL, NULL), MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("verify, no certificate, flags", (int)flags, -1);
    flags = 0;
    fails += Expect("verify, empty certificate", mbedtls_x509_crt_verify(&crt,
        &ca, NULL, NULL, &flags, NULL, NULL), MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("verify, empty certificate, flags", (int)flags, -1);
    if (mbedtls_x509_crt_parse_file(&crt, SERVER_FILE) == 0 &&
            mbedtls_x509_crt_parse_file(&ca, CA_FILE) == 0) {
        fails += Expect("verify, no CAs", mbedtls_x509_crt_verify(&crt, NULL,
            NULL, NULL, &flags, NULL, NULL), failed);
        fails += Expect("verify, no CAs, flags", (int)flags,
            MBEDTLS_X509_BADCERT_NOT_TRUSTED);
        /* As Mbed TLS, so it does not read as a failed verify */
        fails += Expect("verify, callback returns CERT_VERIFY_FAILED",
            mbedtls_x509_crt_verify(&crt, &ca, NULL, NULL, &flags,
                VerifyFailed, NULL), MBEDTLS_ERR_X509_FATAL_ERROR);
        fails += Expect("verify, callback returns CERT_VERIFY_FAILED, flags",
            (int)flags, -1);
    }
    else {
        printf("FAIL: verify, parsing %s and %s\n", SERVER_FILE, CA_FILE);
        fails++;
    }
    mbedtls_x509_crt_free(&ca);
    mbedtls_x509_crt_free(&crt);

    /* Only the SANs count when there are any, DNS names in any case */
    fails += VerifyFiles("verify, DNS name", SERVER_FILE, CA_FILE,
        &mbedtls_x509_crt_profile_default, "EXAMPLE.com", 0, 0);
    fails += VerifyFiles("verify, IP address", SERVER_FILE, CA_FILE,
        &mbedtls_x509_crt_profile_default, "127.0.0.1", 0, 0);
    fails += VerifyFiles("verify, CN with SANs", SERVER_FILE, CA_FILE,
        &mbedtls_x509_crt_profile_default, "www.wolfssl.com", failed,
        MBEDTLS_X509_BADCERT_CN_MISMATCH);
#ifdef HAVE_ED25519
    /* No profile can name Ed25519 */
    fails += VerifyFiles("verify, Ed25519, suiteb profile",
        WOLFSSL_CERTS_DIR "/ed25519/server-ed25519.pem",
        WOLFSSL_CERTS_DIR "/ed25519/root-ed25519.pem",
        &mbedtls_x509_crt_profile_suiteb, NULL, 0, 0);
    fails += VerifyFiles("verify, Ed25519, none profile",
        WOLFSSL_CERTS_DIR "/ed25519/server-ed25519.pem",
        WOLFSSL_CERTS_DIR "/ed25519/root-ed25519.pem",
        &mbedtls_x509_crt_profile_none, NULL, 0, 0);
#endif /* HAVE_ED25519 */
    return fails;
}

#define TEST_CERT(file) TEST_CERTS_DIR "/" file
#define SLHDSA_CERT(file) WOLFSSL_CERTS_DIR "/slhdsa/" file

/* Chains for what Mbed TLS's verify cases do not have */
static int VerifyChains(void)
{
    const int failed = MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
    mbedtls_x509_crt_profile profile;
    int fails = 0;

    /* The trusted CA's limit counts, a self-issued intermediate does not */
    fails += VerifyFiles("verify, pathlen 0 on the trusted CA",
        TEST_CERT("pathlen-root0-chain.pem"), TEST_CERT("pathlen-root0-ca.pem"),
        &mbedtls_x509_crt_profile_default, NULL, failed,
        MBEDTLS_X509_BADCERT_NOT_TRUSTED);
    fails += VerifyFiles("verify, self-issued intermediate",
        TEST_CERT("self-issued-chain.pem"), TEST_CERT("self-issued-ca.pem"),
        &mbedtls_x509_crt_profile_default, NULL, 0, 0);
    /* Name constraints are not checked, so a critical one stops the path */
    fails += VerifyFiles("verify, critical nameConstraints on the root",
        TEST_CERT("nc-root-leaf.pem"), TEST_CERT("nc-root-ca.pem"),
        &mbedtls_x509_crt_profile_default, NULL, failed,
        MBEDTLS_X509_BADCERT_NOT_TRUSTED);
    fails += VerifyFiles("verify, critical nameConstraints on an intermediate",
        TEST_CERT("nc-int-chain.pem"), TEST_CERT("nc-int-ca.pem"),
        &mbedtls_x509_crt_profile_default, NULL, failed,
        MBEDTLS_X509_BADCERT_NOT_TRUSTED);
    fails += VerifyFiles("verify, nameConstraints not critical",
        TEST_CERT("nc-noncrit-leaf.pem"), TEST_CERT("nc-noncrit-ca.pem"),
        &mbedtls_x509_crt_profile_default, NULL, 0, 0);
#ifdef HAVE_ECC
    /* MBEDTLS_PK_SIGALG_ECDSA is the id the profile checks */
    profile = mbedtls_x509_crt_profile_default;
    profile.allowed_pks &= ~MBEDTLS_X509_ID_FLAG(MBEDTLS_PK_SIGALG_ECDSA);
    fails += VerifyFiles("verify, ECDSA not allowed",
        WOLFSSL_CERTS_DIR "/server-ecc.pem",
        WOLFSSL_CERTS_DIR "/ca-ecc-cert.pem", &profile, NULL, failed,
        MBEDTLS_X509_BADCERT_BAD_PK);
#ifdef WOLFSSL_SHA3
    fails += VerifyFiles("verify, ECDSA with SHA3-256",
        TEST_CERT("sha3-leaf.pem"), TEST_CERT("sha3-ca.pem"),
        &mbedtls_x509_crt_profile_default, NULL, 0, 0);
    fails += VerifyFiles("verify, ECDSA with SHA3-256, next profile",
        TEST_CERT("sha3-leaf.pem"), TEST_CERT("sha3-ca.pem"),
        &mbedtls_x509_crt_profile_next, NULL, failed,
        MBEDTLS_X509_BADCERT_BAD_MD);
#endif /* WOLFSSL_SHA3 */
#endif /* HAVE_ECC */
#if defined(WOLFSSL_HAVE_SLHDSA) && defined(WOLFSSL_SLHDSA_SHA2)
    /* No profile can name SLH-DSA */
    fails += VerifyFiles("verify, SLH-DSA, suiteb profile",
        SLHDSA_CERT("server-slhdsa-sha2-128s.pem"),
        SLHDSA_CERT("root-slhdsa-sha2-128s.pem"),
        &mbedtls_x509_crt_profile_suiteb, NULL, 0, 0);
    fails += VerifyFiles("verify, ML-DSA key signed with SLH-DSA",
        SLHDSA_CERT("server-mldsa44-sha2.pem"),
        SLHDSA_CERT("root-slhdsa-sha2-128s.pem"),
        &mbedtls_x509_crt_profile_default, NULL, 0, 0);
#endif /* WOLFSSL_HAVE_SLHDSA && WOLFSSL_SLHDSA_SHA2 */
    (void)profile;
    return fails;
}

/* Mbed TLS's verify cases, read from its test data */
static int VerifyData(void)
{
    int fails = DataCases("x509_verify:", VerifyCase, NULL);

    fails += DataCases("x509_verify_callback:", VerifyCallbackCase, NULL);
    fails += DataCases("mbedtls_x509_crt_verify_chain:", VerifyChainCase,
        NULL);
    fails += DataCases("mbedtls_x509_crt_verify_max:", VerifyMaxCase, NULL);
    fails += DataCases("x509_crt_parse_cn_inet_pton:", InetPtonCase, NULL);
    return fails + InetPtonForms() + PathLength() + VerifyApi() +
        VerifyChains();
}

/* Subject alternative names not in Mbed TLS's x509_cert_info cases */
static int SanInfo(void)
{
    /* A hardware module name OID and no value */
    static unsigned char hwNoValue[] = {
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x04
    };
    static const struct {
        const char* what;
        const char* exts;
        unsigned char* other;   /* replaces the first name, as an otherName */
        const char* want;
    } sans[] = {
        { "registeredID", "300D0603551D110406300488022A03", NULL,
            "<unsupported>" },
        { "otherName of another type",
            "30180603551D110411300FA00D06032A0304A0060C0461626364", NULL,
            "<unsupported>" },
        { "malformed otherName, which parsing refuses",
            "300D0603551D110406300482026162", hwNoValue, "<malformed>" },
        { "IPv6 with a low byte under 0x10",
            "301B0603551D11041430128710" "20010DB8000000000000000000000001",
            NULL, "iPAddress : 2001:DB8:0:0:0:0:0:1" }
    };
    mbedtls_x509_buf* first;
    mbedtls_x509_crt crt;
    char buf[1000];
    char want[64];
    size_t i;
    int fails = 0;
    int ret;

    for (i = 0; i < sizeof(sans) / sizeof(sans[0]); i++) {
        mbedtls_x509_crt_init(&crt);
        ret = ParseExts(&crt, sans[i].exts);
        first = &crt.subject_alt_names.buf;
        if (ret == 0 && sans[i].other != NULL) {
            first->tag = 0xA0;
            first->p = sans[i].other;
            first->len = sizeof(hwNoValue);
        }
        if (ret == 0) {
            ret = mbedtls_x509_crt_info(buf, sizeof(buf), "", &crt);
        }
        (void)snprintf(want, sizeof(want), "subject alt name  :\n    %s\n",
            sans[i].want);
        if (ret < 0 || strstr(buf, want) == NULL) {
            printf("FAIL: %s: returned %d, no \"%s\"\n", sans[i].what, ret,
                sans[i].want);
            fails++;
        }
        mbedtls_x509_crt_free(&crt);
    }
    return fails;
}

/* From Mbed TLS's x509_verify_info cases */
static int VerifyInfo(void)
{
    static const struct {
        uint32_t flags;
        const char* prefix;
        const char* want;
    } infos[] = {
        { 0, "", "" },
        { MBEDTLS_X509_BADCERT_MISSING, "", "Certificate was missing\n" },
        { MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCRL_EXPIRED, "",
            "The certificate validity has expired\nThe CRL is expired\n" },
        { MBEDTLS_X509_BADCERT_OTHER | 0x80000000, "",
            "Other reason (can be used by verify callback)\n"
            "Unknown reason (this should not happen)\n" },
        { 0, "  ! ", "" },
        { MBEDTLS_X509_BADCERT_MISSING, "  ! ",
            "  ! Certificate was missing\n" },
        { MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCRL_EXPIRED, "  ! ",
            "  ! The certificate validity has expired\n"
            "  ! The CRL is expired\n" }
    };
    char buf[256];
    size_t i;
    int fails = 0;
    int ret;

    for (i = 0; i < sizeof(infos) / sizeof(infos[0]); i++) {
        /* Old text, which no flags must also clear */
        memset(buf, 'x', sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = '\0';
        ret = mbedtls_x509_crt_verify_info(buf, sizeof(buf), infos[i].prefix,
            infos[i].flags);
        fails += ExpectStr("verify info", buf, infos[i].want);
        fails += Expect("verify info length", ret,
            (int)strlen(infos[i].want));
    }
    ret = mbedtls_x509_crt_verify_info(buf, strlen(infos[2].want),
        "", infos[2].flags);
    fails += Expect("verify info, short buffer", ret,
        MBEDTLS_ERR_X509_BUFFER_TOO_SMALL);
    return fails;
}
#endif /* !MBEDTLS_X509_REMOVE_INFO */

/* wolfSSL's certificates with keys pk cannot hold parse with pk empty */
static int OtherKeys(void)
{
    static const char* const files[] = {
#ifdef HAVE_ED25519
        WOLFSSL_CERTS_DIR "/ed25519/server-ed25519.der",
#endif /* HAVE_ED25519 */
#ifdef HAVE_ED448
        WOLFSSL_CERTS_DIR "/ed448/server-ed448.der",
#endif /* HAVE_ED448 */
#ifdef WC_RSA_PSS
        WOLFSSL_CERTS_DIR "/rsapss/server-rsapss.der",
#endif /* WC_RSA_PSS */
        NULL
    };
    static const psa_algorithm_t algs[] = {
        PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
        PSA_ALG_RSA_PSS(PSA_ALG_SHA_256)
    };
    mbedtls_x509_crt crt;
    size_t i;
    size_t j;
    int fails = 0;
    int ret;
#if !defined(MBEDTLS_X509_REMOVE_INFO)
    char buf[2000];
#endif /* !MBEDTLS_X509_REMOVE_INFO */

    for (i = 0; files[i] != NULL; i++) {
        mbedtls_x509_crt_init(&crt);
        ret = mbedtls_x509_crt_parse_file(&crt, files[i]);
        fails += Expect(files[i], ret, 0);
        fails += Expect("bits", (int)mbedtls_pk_get_bitlen(&crt.pk), 0);
        for (j = 0; j < sizeof(algs) / sizeof(algs[0]); j++) {
            fails += Expect("can do", mbedtls_pk_can_do_psa(&crt.pk, algs[j],
                PSA_KEY_USAGE_VERIFY_HASH), 0);
        }
#if !defined(MBEDTLS_X509_REMOVE_INFO)
        if (ret == 0) {
            ret = mbedtls_x509_crt_info(buf, sizeof(buf), "", &crt);
        }
        if (ret < 0 || strstr(buf, "\nNONE key size     : 0 bits\n") == NULL) {
            printf("FAIL: %s: info\n", files[i]);
            fails++;
        }
#endif /* !MBEDTLS_X509_REMOVE_INFO */
        mbedtls_x509_crt_free(&crt);
    }
    return fails;
}

#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFSSL_MLDSA_NO_ASN1)
/* An ML-DSA certificate's key is in pk, and info names its signature */
static int MlDsaKeys(void)
{
    static const struct {
        const char* file;
        int bits;
        const char* sigAlg;
    } certs[] = {
#ifndef WOLFSSL_NO_ML_DSA_44
        { WOLFSSL_CERTS_DIR "/mldsa/mldsa44-cert.der", 128, "ML-DSA-44" },
#endif /* !WOLFSSL_NO_ML_DSA_44 */
#ifndef WOLFSSL_NO_ML_DSA_65
        { WOLFSSL_CERTS_DIR "/mldsa/mldsa65-cert.der", 192, "ML-DSA-65" },
#endif /* !WOLFSSL_NO_ML_DSA_65 */
#ifndef WOLFSSL_NO_ML_DSA_87
        { WOLFSSL_CERTS_DIR "/mldsa/mldsa87-cert.der", 256, "ML-DSA-87" },
#endif /* !WOLFSSL_NO_ML_DSA_87 */
        { NULL, 0, NULL }
    };
    mbedtls_x509_crt crt;
    size_t i;
    int fails = 0;
    int ret;
#if !defined(MBEDTLS_X509_REMOVE_INFO)
    char buf[2000];
    char want[96];
#endif /* !MBEDTLS_X509_REMOVE_INFO */

    for (i = 0; certs[i].file != NULL; i++) {
        mbedtls_x509_crt_init(&crt);
        ret = mbedtls_x509_crt_parse_file(&crt, certs[i].file);
        fails += Expect(certs[i].file, ret, 0);
        fails += Expect("bits", (int)mbedtls_pk_get_bitlen(&crt.pk),
            certs[i].bits);
#if !defined(MBEDTLS_X509_REMOVE_INFO)
        (void)snprintf(want, sizeof(want), "\nsigned using      : %s"
            "\nML-DSA key size   : %d bits\n", certs[i].sigAlg, certs[i].bits);
        if (ret == 0) {
            ret = mbedtls_x509_crt_info(buf, sizeof(buf), "", &crt);
        }
        if (ret < 0 || strstr(buf, want) == NULL) {
            printf("FAIL: %s: info\n", certs[i].file);
            fails++;
        }
#endif /* !MBEDTLS_X509_REMOVE_INFO */
        mbedtls_x509_crt_free(&crt);
    }
    return fails;
}
#endif /* WOLFSSL_HAVE_MLDSA && !WOLFSSL_MLDSA_NO_ASN1 */

static int allocs;
static int failAt;

static void* FailAtMalloc(size_t size)
{
    return (++allocs == failAt) ? NULL : malloc(size);
}

/* Each allocation in turn fails, leaving the chain as it was */
static int FailEachAlloc(void)
{
    mbedtls_x509_crt crt;
    mbedtls_x509_crt nocopy;
    wolfSSL_Malloc_cb mf;
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    int fails = 0;
    int ret;

    mbedtls_x509_crt_init(&crt);
    mbedtls_x509_crt_init(&nocopy);
    if (mbedtls_x509_crt_parse_file(&crt, "test-ca.der") != 0) {
        printf("FAIL: reading test-ca.der\n");
        return 1;
    }
    (void)wolfSSL_GetAllocators(&mf, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailAtMalloc, ff, rf);
    for (failAt = 1, ret = -1; ret != 0 && failAt < 100; failAt++) {
        allocs = 0;
        ret = mbedtls_x509_crt_parse_file(&crt, IN "bitstring-in-dn.pem");
        if (ret != 0 && (ret != MBEDTLS_ERR_X509_ALLOC_FAILED ||
                CountCerts(&crt) != 1)) {
            printf("FAIL: allocation %d failed: returned %d\n", failAt, ret);
            fails++;
        }
    }
    /* A failure must not free the DER, which crt owns */
    for (failAt = 1, ret = -1; ret != 0 && failAt < 100; failAt++) {
        allocs = 0;
        ret = mbedtls_x509_crt_parse_der_nocopy(&nocopy, crt.raw.p,
            crt.raw.len);
        if (ret != 0 && (ret != MBEDTLS_ERR_X509_ALLOC_FAILED ||
                CountCerts(&nocopy) != 0)) {
            printf("FAIL: allocation %d failed, nocopy: returned %d\n",
                failAt, ret);
            fails++;
        }
    }
    (void)wolfSSL_SetAllocators(mf, ff, rf);
    fails += Expect("each allocation fails", CountCerts(&crt), 2);
    /* A failed allocation does not leave the key empty */
    fails += Expect("each allocation fails, key",
        (crt.next != NULL) ? (int)mbedtls_pk_get_bitlen(&crt.next->pk) : 0,
        2048);
    fails += Expect("each allocation fails, nocopy", CountCerts(&nocopy), 1);
    mbedtls_x509_crt_free(&nocopy);
    mbedtls_x509_crt_free(&crt);
    return fails;
}

/* crl.pem, of test-ca.crt, revokes serials 01, server1.crt's, and 03 */
#define CRL_FILE "crl.pem"

/* The CRLs in chain, or -1 when an empty node follows the first */
static int CountCrls(const mbedtls_x509_crl* chain)
{
    const mbedtls_x509_crl* cur;
    int crls = 0;
    int nodes = 0;

    for (cur = chain; cur != NULL; cur = cur->next) {
        nodes++;
        if (cur->version != 0) {
            crls++;
        }
    }
    return (crls == nodes || (crls == 0 && nodes == 1)) ? crls : -1;
}

/* Bad arguments, empty data, and a DER file */
static int CrlInput(void)
{
    static const unsigned char byte[1] = { 0x30 };
    char path[] = "/tmp/x509_crl_test.XXXXXX";
    mbedtls_x509_crl crl;
    mbedtls_x509_crl der;
    int fd;
    int fails;

    mbedtls_x509_crl_init(NULL);
    mbedtls_x509_crl_free(NULL);
    mbedtls_x509_crl_init(&crl);
    mbedtls_x509_crl_init(&der);
    fails = Expect("CRL, no chain", mbedtls_x509_crl_parse_der(NULL, byte, 1),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("CRL, no data", mbedtls_x509_crl_parse_der(&crl, NULL, 1),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("CRL, empty", mbedtls_x509_crl_parse_der(&crl, byte, 0),
        MBEDTLS_ERR_X509_INVALID_FORMAT);
    fails += Expect("CRL PEM, no chain", mbedtls_x509_crl_parse(NULL, byte, 1),
        MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("CRL file, no path", mbedtls_x509_crl_parse_file(&crl,
        NULL), MBEDTLS_ERR_X509_BAD_INPUT_DATA);
    fails += Expect("CRL file missing", mbedtls_x509_crl_parse_file(&crl,
        "missing.pem"), MBEDTLS_ERR_PK_FILE_IO_ERROR);
    fd = mkstemp(path);
    if (fd >= 0) {
        (void)close(fd);
    }
    fails += Expect("DER CRL file", fd >= 0 &&
        mbedtls_x509_crl_parse_file(&crl, CRL_FILE) == 0 &&
        WriteFile(path, crl.raw.p, crl.raw.len) &&
        mbedtls_x509_crl_parse_file(&der, path) == 0 &&
        der.raw.len == crl.raw.len &&
        memcmp(der.raw.p, crl.raw.p, crl.raw.len) == 0, 1);
    (void)remove(path);
    mbedtls_x509_crl_free(&der);
    mbedtls_x509_crl_free(&crl);
    return fails;
}

/* Fields of a v1 and a v2 CRL that mbedtls_x509_crl_info() does not show */
static int CrlFields(void)
{
    const mbedtls_x509_crl_entry* e;
    mbedtls_x509_crl v1;
    mbedtls_x509_crl v2;
    int fails;

    mbedtls_x509_crl_init(&v1);
    mbedtls_x509_crl_init(&v2);
    fails = Expect("v1 and v2 CRL",
        mbedtls_x509_crl_parse_file(&v1, CRL_FILE) == 0 &&
        mbedtls_x509_crl_parse_file(&v2, "crl-ec-sha256.pem") == 0, 1);
    if (fails == 0) {
        e = &v1.entry;
        /* Inside raw, after its 4 byte header, up to the signature's
         * algorithm */
        fails += Expect("v1 CRL, TBS", v1.tbs.p == v1.raw.p + 4 &&
            v1.tbs.p[0] == 0x30 && v1.tbs.p[v1.tbs.len] == 0x30, 1);
        fails += Expect("v1 CRL, both algorithms",
            v1.sig_oid.len == v1.MBEDTLS_PRIVATE(sig_oid2).len &&
            memcmp(v1.sig_oid.p, v1.MBEDTLS_PRIVATE(sig_oid2).p,
            v1.sig_oid.len) == 0, 1);
        fails += Expect("v1 CRL, RSA-2048 signature",
            (int)v1.MBEDTLS_PRIVATE(sig).len, 256);
        fails += Expect("v1 CRL, entries", e->serial.len == 1 &&
            e->serial.p[0] == 1 && e->next != NULL &&
            e->next->serial.p[0] == 3 && e->next->next == NULL, 1);
        fails += Expect("v1 CRL, no extensions", (int)v1.crl_ext.len, 0);
        fails += Expect("v2 CRL, extensions", v2.crl_ext.tag == 0xA0 &&
            v2.crl_ext.len > 0 && v2.crl_ext.p[0] == 0x30, 1);
    }
    mbedtls_x509_crl_free(&v2);
    mbedtls_x509_crl_free(&v1);
    return fails;
}

/* CRLs in one PEM file, and failures that leave the chain as it was */
static int CrlChains(void)
{
    static const char notBase64[] =
        "-----BEGIN X509 CRL-----\n!!!!\n-----END X509 CRL-----\n";
    char buf[2 * sizeof(pem)];
    char dn[128];
    mbedtls_x509_crl crl;
    int fails;

    mbedtls_x509_crl_init(&crl);
    fails = Expect("crl_cat_ec-rsa.pem",
        mbedtls_x509_crl_parse_file(&crl, "crl_cat_ec-rsa.pem"), 0);
    fails += Expect("two CRLs", CountCrls(&crl), 2);
    dn[0] = '\0';
    if (crl.next != NULL) {
        (void)mbedtls_x509_dn_gets(dn, sizeof(dn), &crl.next->issuer);
    }
    fails += ExpectStr("second CRL, issuer", dn, TEST_CA);
    /* As Mbed TLS, a first block that does not decode is read as DER */
    fails += Expect("bad first PEM block", mbedtls_x509_crl_parse_file(&crl,
        "crl_cat_rsabadpem-ec.pem"), MBEDTLS_ERR_X509_INVALID_FORMAT);
    fails += Expect("DER that does not parse", mbedtls_x509_crl_parse_der(&crl,
        (const unsigned char*)"\x30\x00", 2), MBEDTLS_ERR_X509_INVALID_FORMAT);
    fails += Expect("CRLs after failures", CountCrls(&crl), 2);
    if (LoadPem(CRL_FILE)) {
        fails += Expect("PEM without the NUL", mbedtls_x509_crl_parse(&crl,
            (const unsigned char*)pem, strlen(pem)),
            MBEDTLS_ERR_X509_INVALID_FORMAT);
        (void)snprintf(buf, sizeof(buf), "%s%s", pem, notBase64);
        fails += Expect("bad PEM block after a CRL",
            mbedtls_x509_crl_parse(&crl, (const unsigned char*)buf,
            strlen(buf) + 1), MBEDTLS_ERR_PEM_INVALID_DATA);
        (void)snprintf(buf, sizeof(buf), "%stext\n", pem);
        fails += Expect("text after a CRL",
            mbedtls_x509_crl_parse(&crl, (const unsigned char*)buf,
            strlen(buf) + 1), MBEDTLS_ERR_PEM_NO_HEADER_FOOTER_PRESENT);
        /* wolfSSL skips line ends after a block. Mbed TLS:
         * MBEDTLS_ERR_PEM_NO_HEADER_FOOTER_PRESENT */
        (void)snprintf(buf, sizeof(buf), "%s\r\n\n", pem);
        fails += Expect("empty lines after a CRL",
            mbedtls_x509_crl_parse(&crl, (const unsigned char*)buf,
            strlen(buf) + 1), 0);
        (void)snprintf(buf, sizeof(buf), "%.*s \n", (int)strlen(pem) - 1,
            pem);
        fails += Expect("space after a CRL", mbedtls_x509_crl_parse(&crl,
            (const unsigned char*)buf, strlen(buf) + 1), 0);
        /* The CRL before each failure is kept, as in Mbed TLS */
        fails += Expect("CRLs kept", CountCrls(&crl), 6);
    }
    else {
        printf("FAIL: reading %s\n", CRL_FILE);
        fails++;
    }
    mbedtls_x509_crl_free(&crl);
    return fails;
}

/* The x509parse_crl case "TBSCertList, sig present", changed */
static const struct {
    const char* name;
    const char* hex;
    int ret;
} crlEncodings[] = {
    { "CRL, empty serial",
        "305a3045020100300d06092a864886f70d01010e0500300f310d300b06035504"
        "03130441424344170c303930313031303030303030301230108200170c303831"
        "323331323335393539300d06092a864886f70d01010e050003020001",
        MBEDTLS_ERR_X509_INVALID_SERIAL },
    { "CRL, other outer parameters",
        "305c3047020100300d06092a864886f70d01010e0500300f310d300b06035504"
        "03130441424344170c303930313031303030303030301430128202abcd170c30"
        "3831323331323335393539300d06092a864886f70d01010e040003020001",
        MBEDTLS_ERR_X509_SIG_MISMATCH },
    { "CRL, NULL outer parameters only",
        "305a3045020100300b06092a864886f70d01010e300f310d300b060355040313"
        "0441424344170c303930313031303030303030301430128202abcd170c303831"
        "323331323335393539300d06092a864886f70d01010e050003020001",
        0 },
    { "CRL, NULL inner parameters only",
        "305a3047020100300d06092a864886f70d01010e0500300f310d300b06035504"
        "03130441424344170c303930313031303030303030301430128202abcd170c30"
        "3831323331323335393539300b06092a864886f70d01010e03020001",
        0 }
};

/* Each of crlEncodings, added to a list that a failure leaves as it was */
static int CrlEncodings(void)
{
    unsigned char der[128];
    mbedtls_x509_crl crl;
    size_t i;
    int fails;

    mbedtls_x509_crl_init(&crl);
    fails = Expect(CRL_FILE, mbedtls_x509_crl_parse_file(&crl, CRL_FILE), 0);
    for (i = 0; i < sizeof(crlEncodings) / sizeof(crlEncodings[0]); i++) {
        fails += Expect(crlEncodings[i].name, mbedtls_x509_crl_parse_der(&crl,
            der, FromHex(crlEncodings[i].hex, der, sizeof(der))),
            crlEncodings[i].ret);
    }
    fails += Expect("CRLs after the encodings", CountCrls(&crl), 3);
    fails += Expect("first CRL kept", crl.version, 1);
    mbedtls_x509_crl_free(&crl);
    return fails;
}

/* As Mbed TLS, mbedtls_x509_crt_is_revoked() ignores the revocation date */
static int CrlRevoked(void)
{
    mbedtls_x509_crl crl;
    mbedtls_x509_crl future;
    mbedtls_x509_crt server1;
    mbedtls_x509_crt server2;
    int fails;

    mbedtls_x509_crl_init(&crl);
    mbedtls_x509_crl_init(&future);
    mbedtls_x509_crt_init(&server1);
    mbedtls_x509_crt_init(&server2);
    fails = Expect("CRLs and certificates",
        mbedtls_x509_crl_parse_file(&crl, CRL_FILE) == 0 &&
        mbedtls_x509_crl_parse_file(&future,
            "crl-futureRevocationDate.pem") == 0 &&
        mbedtls_x509_crt_parse_file(&server1, "server1.crt") == 0 &&
        mbedtls_x509_crt_parse_file(&server2, "server2.crt") == 0, 1);
    fails += Expect("revoked", mbedtls_x509_crt_is_revoked(&server1, &crl),
        1);
    fails += Expect("not revoked", mbedtls_x509_crt_is_revoked(&server2,
        &crl), 0);
    fails += Expect("revoked from a future date",
        mbedtls_x509_crt_is_revoked(&server1, &future), 1);
    fails += Expect("revoked, no CRL", mbedtls_x509_crt_is_revoked(&server1,
        NULL), 0);
    fails += Expect("revoked, no certificate",
        mbedtls_x509_crt_is_revoked(NULL, &crl), 0);
    mbedtls_x509_crt_free(&server2);
    mbedtls_x509_crt_free(&server1);
    mbedtls_x509_crl_free(&future);
    mbedtls_x509_crl_free(&crl);
    return fails;
}

/* Each allocation in turn fails, leaving the chain as it was. In a PEM file,
 * the CRLs before the failed block are kept. */
static int CrlFailEachAlloc(void)
{
    mbedtls_x509_crl crl;
    mbedtls_x509_crl pemCrl;
    wolfSSL_Malloc_cb mf;
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    int fails = 0;
    int kept = 0;
    int secondFailed = 0;
    int ret;

    mbedtls_x509_crl_init(&crl);
    if (mbedtls_x509_crl_parse_file(&crl, CRL_FILE) != 0) {
        printf("FAIL: reading %s\n", CRL_FILE);
        return 1;
    }
    (void)wolfSSL_GetAllocators(&mf, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailAtMalloc, ff, rf);
    for (failAt = 1, ret = -1; ret != 0 && failAt < 100; failAt++) {
        allocs = 0;
        ret = mbedtls_x509_crl_parse_der(&crl, crl.raw.p, crl.raw.len);
        if (ret != 0 && (ret != MBEDTLS_ERR_X509_ALLOC_FAILED ||
                CountCrls(&crl) != 1)) {
            printf("FAIL: CRL allocation %d failed: returned %d\n", failAt,
                ret);
            fails++;
        }
    }
    for (failAt = 1, ret = -1; ret != 0 && failAt < 100; failAt++) {
        allocs = 0;
        mbedtls_x509_crl_init(&pemCrl);
        ret = mbedtls_x509_crl_parse_file(&pemCrl, "crl_cat_ec-rsa.pem");
        if (ret != 0 && (ret != MBEDTLS_ERR_X509_ALLOC_FAILED ||
                CountCrls(&pemCrl) < kept || CountCrls(&pemCrl) > 1)) {
            printf("FAIL: PEM CRL allocation %d failed: returned %d\n",
                failAt, ret);
            fails++;
        }
        kept = CountCrls(&pemCrl);
        secondFailed |= (ret != 0 && kept == 1);
        mbedtls_x509_crl_free(&pemCrl);
    }
    (void)wolfSSL_SetAllocators(mf, ff, rf);
    fails += Expect("CRL, each allocation fails", CountCrls(&crl), 2);
    fails += Expect("PEM CRLs, each allocation fails", kept, 2);
    fails += Expect("PEM CRLs, second block fails", secondFailed, 1);
    mbedtls_x509_crl_free(&crl);
    return fails;
}

/* Before psa_crypto_init(): as certificates, CRLs, or PSA_ERROR_BAD_STATE
 * and no allocation in builds that need init */
static int CrlNotReady(void)
{
    static const unsigned char byte[1] = { 0x30 };
    mbedtls_x509_crt crt;
    mbedtls_x509_crl crl;
    wolfSSL_Malloc_cb mf;
    wolfSSL_Free_cb ff;
    wolfSSL_Realloc_cb rf;
    int ready;
    int fails;

    mbedtls_x509_crt_init(&crt);
    mbedtls_x509_crl_init(&crl);
    ready = mbedtls_x509_crt_parse_der(&crt, byte, 1) != PSA_ERROR_BAD_STATE;
    (void)wolfSSL_GetAllocators(&mf, &ff, &rf);
    (void)wolfSSL_SetAllocators(FailAtMalloc, ff, rf);
    failAt = 0;
    allocs = 0;
    fails = Expect("CRL file before init", mbedtls_x509_crl_parse_file(&crl,
        CRL_FILE), ready ? 0 : PSA_ERROR_BAD_STATE);
    fails += Expect("PEM CRL before init", LoadPem(CRL_FILE) ?
        mbedtls_x509_crl_parse(&crl, (const unsigned char*)pem,
        strlen(pem) + 1) : -1, ready ? 0 : PSA_ERROR_BAD_STATE);
    fails += Expect("DER CRL before init", mbedtls_x509_crl_parse_der(&crl,
        byte, 1), ready ? MBEDTLS_ERR_X509_INVALID_FORMAT :
        PSA_ERROR_BAD_STATE);
    (void)wolfSSL_SetAllocators(mf, ff, rf);
    if (!ready) {
        fails += Expect("no allocation before init", allocs, 0);
    }
    fails += Expect("CRLs before init", CountCrls(&crl), ready ? 2 : 0);
    mbedtls_x509_crl_free(&crl);
    mbedtls_x509_crt_free(&crt);
    return fails;
}

int main(void)
{
    mbedtls_x509_crt all;
    size_t i;
    int total = 0;
    int fails = 0;
    int certs;

    fails += CrlNotReady();
    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("FAIL: psa_crypto_init\n");
        return 1;
    }
    mbedtls_x509_crt_init(&all);
    fails += CheckAll(mbedtls_x509_crt_parse_file, cases,
        sizeof(cases) / sizeof(cases[0]), &all, &total);
    fails += CheckAll(mbedtls_x509_crt_parse_path, dirs,
        sizeof(dirs) / sizeof(dirs[0]), &all, &total);
    if (LoadPem("server5.crt")) {
        fails += CheckAll(ParseBundle, bundles,
            sizeof(bundles) / sizeof(bundles[0]), &all, &total);
    }
    else {
        printf("FAIL: reading server5.crt\n");
        fails++;
    }
    fails += BadInput();
    fails += TempDirs();
    fails += NoMemory();
    fails += ParseDerBuffer();
    for (i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        fails += CheckFields(&fields[i]);
    }
    fails += Usage();
    fails += Extensions();
    fails += Names();
    fails += NameOids();
    fails += OidNumeric();
    fails += Dates();
    fails += Times();
#if !defined(MBEDTLS_X509_REMOVE_INFO)
    fails += CertInfo();
    fails += CrlData();
    fails += VerifyData();
    fails += SanInfo();
    fails += VerifyInfo();
#endif /* !MBEDTLS_X509_REMOVE_INFO */
#if defined(MBEDTLS_THREADING_C) && !defined(NO_ASN_TIME)
    fails += TimeThreads();
#endif /* MBEDTLS_THREADING_C && !NO_ASN_TIME */
    fails += OtherKeys();
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFSSL_MLDSA_NO_ASN1)
    fails += MlDsaKeys();
#endif /* WOLFSSL_HAVE_MLDSA && !WOLFSSL_MLDSA_NO_ASN1 */
    fails += FailEachAlloc();
    fails += CrlInput();
    fails += CrlFields();
    fails += CrlChains();
    fails += CrlEncodings();
    fails += CrlRevoked();
    fails += CrlFailEachAlloc();
    certs = CountCerts(&all);
    if (certs == total) {
        printf("PASS: one chain\n");
    }
    else {
        printf("FAIL: one chain: %d certificates, expected %d\n", certs,
            total);
        fails++;
    }
    mbedtls_x509_crt_free(&all);
    mbedtls_psa_crypto_free();
    return (fails == 0) ? 0 : 1;
}
