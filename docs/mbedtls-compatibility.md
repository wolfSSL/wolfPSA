# Mbed TLS compatibility

Details of the Mbed TLS 4.x and 3.6 API that `MBEDTLS_COMPAT=1` adds, and
of the TF-PSA-Crypto parts that every build has. See
[README.md](../README.md#mbed-tls-compatibility) to build and use it.

## Build and configuration

- wolfSSL's TLS sources are compiled from `WOLFSSL_PATH` into
  `libwolfpsa.a`, like wolfCrypt, with the TLS settings in `user_settings.h`.
  Changing the option rebuilds everything.
- The feature macros, such as `MBEDTLS_SSL_TLS_C`, `MBEDTLS_NET_C` and
  `MBEDTLS_PEM_PARSE_C`, are in the generated config in `build/include`, so
  a build without the option does not define them. `mbedtls/build_info.h`
  and `mbedtls/mbedtls_config.h` include it.
- The same library has the Mbed TLS 3.6 API, for applications that support
  only 3.x. They define `WOLFPSA_MBEDTLS_3` when they compile, which gives
  the 3.6 names and version macros (3.6.8) in place of 4.x. Files compiled
  with and without it can be linked into one program. Most of the 3.6-only
  API is still to come (see Coming soon).
- The functions have the Mbed TLS names, so code that finds them by symbol
  name (`dlsym`, language bindings) works too.
- With `MBEDTLS_THREADING_C=1`, TLS is thread safe too.
- TLS uses wolfPSA's constant-time AES. `AES_FAST=1` applies to TLS too.
- As in Mbed TLS, certificates may have NULL parameters after an ECDSA
  signature OID, and serial number 0. This needs
  `WOLFSSL_ECC_SIGALG_PARAMS_NULL_ALLOWED` and `WOLFSSL_ASN_ALLOW_0_SERIAL`,
  which wolfPSA's `user_settings.h` defines. A build with its own
  `USER_SETTINGS_PATH` defines them too, or rejects such certificates, for
  example Mbed TLS's `test-ca2.crt` and `test-ca-any_policy.crt`.
- As in Mbed TLS, a chain verifies once it reaches a CA from the CA list,
  even when the peer also sends certificates above that CA, such as a
  cross-signed root. This needs `WOLFSSL_ALT_CERT_CHAINS`, which wolfPSA's
  `user_settings.h` defines. A build with its own `USER_SETTINGS_PATH`
  defines it too.
- As in Mbed TLS, a certificate in the CA list can only sign others if it has
  the CA basic constraint and, with a key usage extension, `keyCertSign`. X.509
  v1 and v2 certificates have no extensions and can always sign. A self-signed
  server certificate in the list is trusted without either, but TLS still
  checks its key usage and extended key usage.
- TLS 1.3 offers the ML-KEM hybrid groups first, and not ML-KEM on its own.
  A client sends an X25519MLKEM768 key share, so a server that has it needs
  no HelloRetryRequest. This needs `WOLFSSL_PQC_HYBRIDS` and
  `WOLFSSL_TLS_NO_MLKEM_STANDALONE`, which wolfPSA's `user_settings.h`
  defines, as wolfSSL's configure does. A build with its own
  `USER_SETTINGS_PATH` and without `WOLFSSL_PQC_HYBRIDS` offers ML-KEM only
  on its own, which browsers and OpenSSL do not offer by default. A TLS 1.3
  server without the hybrids sends a HelloRetryRequest, which costs a round
  trip and the 1216-byte key share the client made first. To send another
  key share first, define `WOLFSSL_KEY_SHARE_DEFAULT_GROUP`, for example as
  `WOLFSSL_ECC_SECP256R1`.
- The X.509 API needs wolfCrypt's certificate parsing: without it (`NO_ASN`
  or `NO_CERTS`), `MBEDTLS_X509_CRT_PARSE_C` and `MBEDTLS_X509_CRL_PARSE_C`
  are not defined.
- `mbedtls_ssl_get_session` and `mbedtls_ssl_set_session` need wolfSSL's
  session cache (no `NO_SESSION_CACHE`). `mbedtls_ssl_session_save` and
  `mbedtls_ssl_session_load` need it and `HAVE_EXT_CACHE`, which wolfPSA's
  `user_settings.h` defines. Without them, these functions return
  `MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE`. As TLS 1.3 resumes only with a
  ticket, `mbedtls_ssl_session_save` also returns it for a TLS 1.3 session
  until the client reads a ticket.
- Client session tickets (`MBEDTLS_SSL_SESSION_TICKETS`) need
  `HAVE_SESSION_TICKET`, `HAVE_EXT_CACHE` and wolfSSL's session cache (no
  `NO_SESSION_CACHE`), which wolfPSA's `user_settings.h` has, with
  `HAVE_SYS_TIME_H` for the ticket's age. A build with its own
  `USER_SETTINGS_PATH` defines them too. A server's tickets, and
  `MBEDTLS_SSL_TICKET_C`, need the same. In a build without wolfSSL's
  client (`NO_WOLFSSL_CLIENT`), a TLS 1.2 server that rejects a ticket
  sends no new one.
- The session cache (`MBEDTLS_SSL_CACHE_C`) needs `HAVE_EXT_CACHE` and
  wolfSSL's session cache (no `NO_SESSION_CACHE`), which wolfPSA's
  `user_settings.h` has. Without either, `mbedtls_ssl_conf_session_cache`
  keeps the callbacks but they are not called. Without `HAVE_EXT_CACHE`, a
  server resumes TLS 1.2 sessions from wolfSSL's session cache instead. A
  server that verifies client certificates then reports
  `MBEDTLS_X509_BADCERT_MISSING` for a resumed session, even when, with
  `SESSION_CERTS`, `mbedtls_ssl_get_peer_cert` returns the client's
  certificate. With `NO_SESSION_CACHE`, a server does not resume by session
  ID.
- With `HAVE_EXT_CACHE`, this API resumes no session from wolfSSL's own
  session cache, so wolfPSA's `user_settings.h` gives that cache its smallest
  size with `MICRO_SESSION_CACHE` and `NO_CLIENT_CACHE`. A build with its own
  `USER_SETTINGS_PATH` defines them too, or the cache takes about 19 KB of
  static RAM on a 32-bit part.
- `MBEDTLS_SSL_KEEP_PEER_CERTIFICATE` is defined with TLS, but
  `mbedtls_ssl_get_peer_cert` returns NULL after a resumed handshake unless
  wolfSSL has `SESSION_CERTS`, which wolfPSA's `user_settings.h` leaves out.
  Code that pins the peer's certificate has none to check then.
  It makes each wolfSSL session about 160 KB larger in wolfPSA's build, and
  each connection, each `mbedtls_ssl_session` and the one entry of wolfSSL's
  static session cache has one. Even with it, a resumed session keeps no peer
  certificate of `MAX_X509_SIZE` bytes or more, 9 KB with ML-DSA.
- TLS needs the X.509 API and wolfSSL's TLS with `HAVE_SNI`: without them,
  for example with `WOLFCRYPT_ONLY`, `MBEDTLS_SSL_TLS_C` is not defined.
  `MBEDTLS_NET_C` needs TLS and wolfSSL's socket I/O (no `WOLFSSL_USER_IO`).
  `MBEDTLS_PEM_PARSE_C` and `MBEDTLS_PEM_WRITE_C` need `MBEDTLS_BASE64_C`,
  which `NO_CODING` turns off. `MBEDTLS_PEM_PARSE_C` also needs PEM keys in
  `mbedtls_pk_parse_key`, which `NO_CERTS` turns off.
- The verify callbacks and `mbedtls_ssl_get_peer_cert` need
  `WOLFSSL_ALWAYS_VERIFY_CB`, and a server build (`MBEDTLS_SSL_SRV_C`) needs
  `WOLFSSL_CERT_SETUP_CB`. wolfPSA's `user_settings.h` defines both. A
  build with its own `USER_SETTINGS_PATH` defines them too.
- Renegotiation (`MBEDTLS_SSL_RENEGOTIATION`) needs wolfSSL's
  `HAVE_SECURE_RENEGOTIATION` and TLS 1.2. wolfPSA's `user_settings.h`
  defines it. Without it, as in an Mbed TLS built without the option,
  `mbedtls_ssl_conf_renegotiation` and `mbedtls_ssl_renegotiate` are not
  available.
- With TLS 1.2, `MBEDTLS_SSL_LEGACY_BREAK_HANDSHAKE` needs wolfSSL's
  `HAVE_SERVER_RENEGOTIATION_INFO`, which wolfPSA's `user_settings.h`
  defines, and on a client no `WOLFSSL_HARDEN_TLS_NO_SCR_CHECK`. Without
  them, `mbedtls_ssl_setup` returns `MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE`
  for a config with it.
- `mbedtls_ssl_conf_groups` needs wolfSSL's `HAVE_SUPPORTED_CURVES`, which
  wolfPSA's `user_settings.h` defines. Without it, `mbedtls_ssl_setup`
  returns `MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE` for a config with a list.

## Currently supported

Mbed TLS functions not listed here are not available.

TLS:

- `mbedtls_ssl_config_*`: init, free, defaults
- `mbedtls_ssl_conf_*`: authmode, ca_chain, own_cert, min_tls_version,
  max_tls_version, ciphersuites, groups, cert_profile, dbg, verify,
  read_timeout, endpoint, transport, get_endpoint, set_user_data_p,
  set_user_data_n, get_user_data_p, get_user_data_n
- `mbedtls_ssl_*`: init, free, setup, context_get_config, session_reset,
  set_bio, set_timer_cb, set_verify, set_hostname, set_session, get_session,
  handshake, is_handshake_over, get_verify_result, get_ciphersuite,
  get_ciphersuite_id_from_ssl, get_version, get_version_number,
  get_bytes_avail, check_pending, read, write, get_record_expansion,
  send_alert_message, close_notify, set_user_data_p, set_user_data_n,
  get_user_data_p, get_user_data_n, get_peer_cert
- An `mbedtls_ssl_context` can be moved between calls: copied to a new
  address, with the old copy no longer used.
- CRLs through `mbedtls_ssl_conf_ca_chain`, with `MBEDTLS_X509_CRL_PARSE_C`.
  As in Mbed TLS, the list is read each time the peer's chain is verified,
  so a CRL parsed into it later counts, though not for a resumed session,
  which keeps its verify result. Each certificate in the chain below the CA
  from the CA list is checked against the CRLs of the CA that signed it, with
  `MBEDTLS_X509_BADCERT_REVOKED` and `MBEDTLS_X509_BADCRL_NOT_TRUSTED`,
  `_EXPIRED` and `_FUTURE`. A CRL from `mbedtls_x509_crl_init` alone has
  none.
- Cipher suite lookup: `mbedtls_ssl_list_ciphersuites`,
  `mbedtls_ssl_get_ciphersuite_name`, `mbedtls_ssl_get_ciphersuite_id`,
  `mbedtls_ssl_ciphersuite_from_id`, `mbedtls_ssl_ciphersuite_from_string`,
  `mbedtls_ssl_ciphersuite_get_name`, `mbedtls_ssl_ciphersuite_get_id`,
  `mbedtls_ssl_ciphersuite_get_cipher_key_bitlen`
- `mbedtls_ssl_session_*`: init, free, save, load
- For applications that use Mbed TLS internals: the `state` field of
  `mbedtls_ssl_context`, and `mbedtls_ssl_flush_output` and
  `mbedtls_ssl_ciphersuite_uses_psk`. As with Mbed TLS, which has them only
  in its library headers, applications declare the two functions.
- `mbedtls_ssl_conf_max_frag_len` and
  `mbedtls_ssl_get_max_out_record_payload`, with
  `MBEDTLS_SSL_MAX_FRAGMENT_LENGTH`
- `mbedtls_ssl_export_keying_material`, with
  `MBEDTLS_SSL_KEYING_MATERIAL_EXPORT`
- ALPN: `mbedtls_ssl_conf_alpn_protocols` and
  `mbedtls_ssl_get_alpn_protocol`, with `MBEDTLS_SSL_ALPN`, for the client
  and the server. As in Mbed TLS, the list is kept by pointer, and a server
  with no protocol the client offers fails with
  `MBEDTLS_ERR_SSL_NO_APPLICATION_PROTOCOL` and a fatal alert, in TLS 1.2
  and TLS 1.3. With `WOLFPSA_MBEDTLS_3`, the list is 3.6's `const char **`.
- The three macros above need wolfSSL's `HAVE_MAX_FRAGMENT`,
  `HAVE_KEYING_MATERIAL` and `HAVE_ALPN`, which wolfPSA's `user_settings.h`
  defines.
- PSK, with `MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED`:
  `mbedtls_ssl_conf_psk`, `mbedtls_ssl_conf_psk_cb` and
  `mbedtls_ssl_set_hs_psk`, in TLS 1.2 with the `MBEDTLS_TLS_PSK_WITH_*`
  and `MBEDTLS_TLS_ECDHE_PSK_WITH_*` suites, and in TLS 1.3. As in Mbed
  TLS, a client offers PSK suites only with a PSK, a server picks them with
  a PSK or the callback, and the callback's PSK comes before the config's.
  A PSK handshake has no certificate and its verify result is 0, so a client
  with a PSK needs a host name only when the server sends its certificate.
  A server needs no certificate with a PSK, and in TLS 1.2 fails an unknown
  identity with `MBEDTLS_ERR_SSL_UNKNOWN_IDENTITY` and an alert. Without a
  certificate, a TLS 1.3 server fails a client that uses no PSK with
  `MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE` and an alert.
- PSK needs wolfSSL without `NO_PSK` and, with TLS 1.3, its suite for a
  PSK: `WOLFSSL_DEF_PSK_CIPHER`, by default `TLS_AES_128_GCM_SHA256`. The
  `MBEDTLS_TLS_PSK_WITH_*` suites (`MBEDTLS_KEY_EXCHANGE_PSK_ENABLED`) other
  than ChaCha20-Poly1305 need `WOLFSSL_STATIC_PSK`, and the alert for an
  unknown identity `WOLFSSL_PSK_IDENTITY_ALERT`. wolfPSA's `user_settings.h`
  has these. A PSK key exchange is enabled when wolfSSL builds one of its
  suites.
- Client session tickets, with `MBEDTLS_SSL_SESSION_TICKETS`:
  `mbedtls_ssl_conf_session_tickets` for TLS 1.2. As in Mbed TLS 4.x, a TLS
  1.3 client's `mbedtls_ssl_read` returns
  `MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET` for each ticket, before any
  data after it, and `mbedtls_ssl_get_session` then has the ticket.
- Server session tickets, with `MBEDTLS_SSL_SESSION_TICKETS`:
  `mbedtls_ssl_conf_session_tickets_cb`,
  `mbedtls_ssl_conf_new_session_tickets` and
  `mbedtls_ssl_session_get_ticket_creation_time`, and with
  `MBEDTLS_SSL_TICKET_C` the stock callbacks of `mbedtls/ssl_ticket.h`
  (`mbedtls_ssl_ticket_*`: init, setup, rotate, write, parse, free), with a
  PSA key for AES-GCM, AES-CCM or ChaCha20-Poly1305. As in Mbed TLS, a TLS
  1.3 server sends tickets with `f_ticket_write`, and a TLS 1.2 one only
  with `f_ticket_parse` too. The callbacks get the server's session to save
  and load, so an application's own callbacks, such as ones around the
  stock ones, work too. The callbacks decide how long a ticket lasts, a
  resumed session has the verify result of the handshake it came from, and
  a TLS 1.3 server sends
  `MBEDTLS_SSL_TLS1_3_DEFAULT_NEW_SESSION_TICKETS` (1) tickets after a full
  handshake and one after a resumed one.
- The server's session cache, with `MBEDTLS_SSL_CACHE_C`:
  `mbedtls_ssl_conf_session_cache` and `mbedtls/ssl_cache.h`
  (`mbedtls_ssl_cache_*`: init, free, get, set, remove, set_max_entries,
  set_timeout, get_timeout). As in Mbed TLS, a server resumes a TLS 1.2
  session only from the config's cache, the stock one or the application's
  callbacks, and the cache decides how long it is kept. The resumed session
  has the verify result of the handshake it came from. TLS 1.3 sessions are
  not cached.
- ML-DSA certificates and keys, which Mbed TLS does not have, as the own
  certificate of a TLS 1.3 server or client and in the peer's chain. This
  needs wolfCrypt's `WOLFSSL_HAVE_MLDSA`, which wolfPSA's `user_settings.h`
  defines, without `WOLFSSL_MLDSA_NO_ASN1` or `NO_ASN`.
- Renegotiation in TLS 1.2, with `MBEDTLS_SSL_RENEGOTIATION`:
  `mbedtls_ssl_renegotiate`, `mbedtls_ssl_conf_renegotiation` and
  `mbedtls_ssl_conf_legacy_renegotiation`. As in Mbed TLS, on a client
  `mbedtls_ssl_renegotiate` renegotiates, and a call after
  `MBEDTLS_ERR_SSL_WANT_READ` goes on with it. On a server it sends a
  HelloRequest, and the server's reads then take the client's
  renegotiation. Each end refuses the peer's renegotiation with a warning
  alert and goes on, unless `mbedtls_ssl_conf_renegotiation` turns it on.
  Once the server refuses, the client's `mbedtls_ssl_renegotiate` and
  `mbedtls_ssl_write` return `MBEDTLS_ERR_SSL_WAITING_SERVER_HELLO_RENEGO`,
  and its reads go on.
- Every `MBEDTLS_ERR_SSL_*` code, and `MBEDTLS_SSL_IN_CONTENT_LEN` and
  `MBEDTLS_SSL_OUT_CONTENT_LEN`, so clients compile. Most of the codes are
  not returned. A fatal alert from the peer returns
  `MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE`, but a bad MAC, a decode error and
  the other failures wolfSSL finds return `MBEDTLS_ERR_SSL_INTERNAL_ERROR`.

X.509:

- `mbedtls_x509_crt_*`: init, free, parse, parse_der, parse_der_nocopy,
  parse_file, parse_path, info, verify_info, get_ca_istrue, check_key_usage,
  check_extended_key_usage, has_ext_type, is_revoked
- `mbedtls_x509_crl_*`: init, free, parse, parse_der, parse_file, info
- `mbedtls_x509_*`: dn_gets, dn_get_next, serial_gets, time_is_past,
  time_is_future
- `mbedtls_x509_crt_profile`, with its fields and `MBEDTLS_X509_ID_FLAG`,
  and `mbedtls_x509_crt_profile_default`, `_next`, `_suiteb` and `_none`
- `mbedtls_oid_get_numeric_string`. Of the `MBEDTLS_OID_*` values,
  `mbedtls/oid.h` has only the attribute types of names, such as
  `MBEDTLS_OID_AT_CN`, the certificate extensions, such as
  `MBEDTLS_OID_BASIC_CONSTRAINTS`, the extended key usages, such as
  `MBEDTLS_OID_SERVER_AUTH`, and the prefixes they are built from, such as
  `MBEDTLS_OID_AT` and `MBEDTLS_OID_KP`. `mbedtls/asn1.h` has
  `MBEDTLS_OID_CMP` and `MBEDTLS_OID_CMP_RAW` to compare them.

Other:

- `mbedtls_strerror`
- `mbedtls_debug_set_threshold`
- `mbedtls_net_*`: init, connect, bind, accept (TCP and UDP), close, free,
  recv, recv_timeout, send, set_block, set_nonblock, poll, usleep
- `mbedtls_pem_*`: init, read_buffer, get_buffer, free, and write_buffer
  with `MBEDTLS_PEM_WRITE_C`
- `mbedtls_timing_*`: get_timer, set_delay, get_delay, get_final_delay
- `mbedtls_ms_time` and `mbedtls_time`
- The timers and `mbedtls_ms_time` use a monotonic clock.
  `MBEDTLS_TIMING_C` and `MBEDTLS_HAVE_TIME` need Windows or a Unix-like
  system.
- The version macros, such as `MBEDTLS_VERSION_NUMBER`, and
  `mbedtls_version_*`: get_number, get_string, get_string_full
  (`MBEDTLS_VERSION_C`)

Mbed TLS 3.6, with `WOLFPSA_MBEDTLS_3`:

- `mbedtls_ssl_conf_min_version` and `mbedtls_ssl_conf_max_version`, with
  `MBEDTLS_SSL_MAJOR_VERSION_3`, `MBEDTLS_SSL_MINOR_VERSION_3` and
  `MBEDTLS_SSL_MINOR_VERSION_4`. As in 3.6, `MBEDTLS_DEPRECATED_WARNING`
  warns on them and `MBEDTLS_DEPRECATED_REMOVED` removes them.
- `mbedtls_ssl_conf_rng`, and the RNG callback type `mbedtls_f_rng_t`
- `mbedtls_ssl_conf_tls13_enable_signal_new_session_tickets`. As in 3.6, a
  TLS 1.3 client returns no ticket from `mbedtls_ssl_read` until it is
  turned on.
- `mbedtls_ssl_ticket_setup` with `f_rng`, `p_rng` and a cipher:
  `MBEDTLS_CIPHER_AES_128_GCM`, `_192_GCM`, `_256_GCM`, `_128_CCM`,
  `_192_CCM`, `_256_CCM` or `MBEDTLS_CIPHER_CHACHA20_POLY1305`, which
  `mbedtls/cipher.h` defines. Others return
  `MBEDTLS_ERR_SSL_BAD_INPUT_DATA`. The keys and IVs come from the PSA RNG,
  not `f_rng`. `mbedtls_ssl_ticket_rotate` returns
  `MBEDTLS_ERR_CIPHER_BAD_INPUT_DATA`, also in `mbedtls/cipher.h`, for a
  short name or key.
- `mbedtls_ctr_drbg_*`: init, free, seed, random, reseed,
  set_prediction_resistance, on wolfCrypt's RNG
- `mbedtls_entropy_*`: init, free, add_source, func
- `mbedtls_sha256_*`: init, free, clone, starts, update, finish, and
  `mbedtls_sha256`, for SHA-256 (`MBEDTLS_SHA256_C`) and SHA-224
  (`MBEDTLS_SHA224_C`)
- `mbedtls_pk_ec` and `mbedtls_pk_rsa`, with `mbedtls_pk_get_type`, and
  `mbedtls_pk_setup` and `mbedtls_pk_info_from_type` for `MBEDTLS_PK_RSA`
  and `MBEDTLS_PK_ECKEY`
- `mbedtls_pk_parse_key`, `mbedtls_pk_parse_keyfile` and
  `mbedtls_pk_check_pair` with `f_rng` and `p_rng`
- `mbedtls_ecp_gen_key` and `mbedtls_rsa_gen_key` on a context from
  `mbedtls_pk_setup`, and `mbedtls_rsa_get_len`
- `mbedtls_pk_write_pubkey`, with `MBEDTLS_PK_WRITE_C`
- `mbedtls_high_level_strerr` and `mbedtls_low_level_strerr`
- `mbedtls_oid_*`: get_attr_short_name, get_pk_alg, get_oid_by_pk_alg,
  get_ec_grp, get_oid_by_ec_grp, get_sig_alg (`MBEDTLS_X509_CRT_PARSE_C`)
- `mbedtls_pk_get_len`
- `mbedtls_md_info_from_string`, with 3.6's names, such as `SHA256`

TF-PSA-Crypto, in every build:

- `mbedtls_pk_*`: init, free, parse_key, parse_keyfile, parse_public_key,
  parse_public_keyfile, get_bitlen, get_key_type, can_do_psa. Private keys
  are RSA, EC and ML-DSA, PEM or DER, traditional or PKCS #8. With
  `MBEDTLS_PKCS5_C`, from wolfCrypt's `HAVE_PKCS8` without `NO_PWDBASED`, a
  PKCS #8 key can be encrypted with a password: PBES2 with PBKDF2 and DES,
  3DES, AES-128 or AES-256 in CBC mode, or PKCS #12 PBE. Public keys are
  RSA, EC, X25519, X448 and ML-DSA, PEM or DER, SubjectPublicKeyInfo or,
  for RSA with wolfCrypt's `WOLFSSL_KEY_TO_DER`, PKCS #1. EC keys are on the
  curves the PSA engine has. PEM needs wolfCrypt's `WOLFSSL_PEM_TO_DER` and
  certificate code: with `NO_CERTS`, keys are DER.
- ML-DSA keys need wolfCrypt's `WOLFSSL_HAVE_MLDSA`, without
  `WOLFSSL_MLDSA_NO_ASN1` or `NO_ASN`. Private keys are PKCS #8 with the
  seed, the expanded key or both, or with the expanded key and then the
  public key, as liboqs writes them. A seed needs wolfCrypt's template
  parser: with `WOLFSSL_ASN_ORIGINAL`, keys with one return
  `MBEDTLS_ERR_PK_KEY_INVALID_FORMAT`. Public keys are SubjectPublicKeyInfo.
  `mbedtls_pk_get_bitlen` returns the security strength, 128, 192 or 256, as
  `psa_get_key_bits` does, so `mbedtls_pk_get_len` returns 16, 24 or 32,
  which is not a buffer size. `mbedtls_pk_get_key_type` returns
  `PSA_KEY_TYPE_ML_DSA_KEY_PAIR` or `PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY`.
  `mbedtls_pk_can_do_psa` returns 0 for them. `mbedtls_pk_write_pubkey_der`
  and `mbedtls_pk_write_pubkey_pem` write the SubjectPublicKeyInfo of a
  public key or a certificate's `pk` as it was parsed. The other write
  functions, and all of them for a private key, return
  `MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE`.
- `mbedtls_pk_write_*`: key_der, pubkey_der, key_pem, pubkey_pem, with
  `MBEDTLS_PK_WRITE_C`. As in Mbed TLS, private keys are written as PKCS #1
  or SEC1, also when parsed from PKCS #8, and public keys as
  SubjectPublicKeyInfo, from a public or private key or a certificate's
  `pk`. RSA keys need wolfCrypt's `WOLFSSL_KEY_TO_DER`, which
  `WOLFSSL_KEY_GEN` turns on, and EC keys `HAVE_ECC_KEY_EXPORT`. wolfPSA's
  `user_settings.h` has both. With neither, `MBEDTLS_PK_WRITE_C` is not
  defined; with one, keys of the other type return
  `MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE`. The PEM functions need
  `MBEDTLS_BASE64_C`. `mbedtls/pk.h` also has
  `MBEDTLS_ERR_ASN1_BUF_TOO_SMALL`, and `MBEDTLS_MPI_MAX_SIZE` (1024, as
  Mbed TLS's default) and `MBEDTLS_ECP_MAX_BYTES` (1 without EC curves, as
  in Mbed TLS), which applications use to size the buffers.
- `mbedtls_pk_check_pair`. RSA keys need what
  `mbedtls_pk_write_pubkey_der` does, EC keys wolfCrypt's
  `HAVE_ECC_MAKE_PUB`, off with `NO_ECC_MAKE_PUB` and hardware ECC such as
  `WOLFSSL_ATECC608A`, and ML-DSA keys `WOLFSSL_MLDSA_CHECK_KEY`, on by
  default. Without them, or with `WOLF_CRYPTO_CB_ONLY_ECC` or
  `WOLF_CRYPTO_CB_ONLY_MLDSA` when no device does it, it returns
  `MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE`. EC and ML-DSA public keys are
  checked against the private values. For RSA, as in TF-PSA-Crypto, only the
  modulus and public exponent are compared.
- `mbedtls_base64_*`: encode, decode
- `mbedtls_md_*`: info_from_type, init, free, setup, clone, get_size,
  get_size_from_type, get_type, starts, update, finish, and `mbedtls_md`,
  for the hashes the PSA engine has
- `mbedtls/psa_util.h`: `mbedtls_md_psa_alg_from_type` and
  `mbedtls_md_type_from_psa_alg`
- `mbedtls/threading.h` with `MBEDTLS_THREADING_C`, on pthreads
- `mbedtls_psa_crypto_free`, `mbedtls_platform_zeroize`,
  `mbedtls_ct_memcmp` (`mbedtls/constant_time.h`) and `mbedtls/platform.h`

## Coming soon

TLS:

- Opaque keys, and opaque PSKs (`mbedtls_ssl_conf_psk_opaque`,
  `mbedtls_ssl_set_hs_psk_opaque`)
- `mbedtls_ssl_conf_tls13_key_exchange_modes`. Until then, a TLS 1.3
  client with a PSK offers each mode, as by default in Mbed TLS.
- DTLS, with timers, cookies, connection ID, and context save and load.
  Until then, `mbedtls_ssl_config_defaults` returns
  `MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE` for `MBEDTLS_SSL_TRANSPORT_DATAGRAM`.
- A config without `mbedtls_ssl_config_defaults`
- Signature algorithms (`mbedtls_ssl_conf_sig_algs`) and
  `mbedtls_ssl_get_supported_group_list`
- The server name callback (`mbedtls_ssl_conf_sni`) and the
  `mbedtls_ssl_set_hs_*` functions
- TLS 1.3 early data
- `mbedtls_ssl_get_max_in_record_payload` and
  `mbedtls_ssl_set_export_keys_cb`

X.509:

- `mbedtls_x509_crt_verify` and `mbedtls_x509_crt_verify_with_profile`
- `mbedtls_x509_parse_subject_alt_name`
- `mbedtls_x509_get_sig_alg` and `mbedtls_x509_oid_get_md_alg`
- CSR parsing (`mbedtls/x509_csr.h`)
- Certificate and CSR writing (`mbedtls_x509write_crt_*`,
  `mbedtls_x509write_csr_*`)

Other:

- The rest of `mbedtls/pk.h`: sign and verify, PSA key wrapping,
  `mbedtls_pk_write_pubkey_psa`
- The `mbedtls/asn1.h` functions. The header has the types and constants.
- `mbedtls/asn1write.h` and `mbedtls/nist_kw.h`
- The rest of `mbedtls/psa_util.h`: `mbedtls_psa_get_random` and ECDSA
  signature conversion
- Build files: pkg-config, a CMake package and Mbed TLS's library names
  (`libmbedtls`, `libmbedx509`, `libtfpsacrypto`)
- A Zephyr option for the compatibility layer

Mbed TLS 3.6:

- `mbedtls_ssl_conf_curves` and the other names that 4.x removed or made
  private

## Known differences from Mbed TLS

TLS:

- A config needs `mbedtls_ssl_config_defaults`. `mbedtls_ssl_conf_endpoint`
  and `mbedtls_ssl_conf_transport` cannot change the endpoint and transport
  it set: `mbedtls_ssl_setup` and the handshake then return
  `MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE`. wolfSSL makes its config for one
  endpoint and transport.
- `mbedtls_ssl_setup` and `mbedtls_ssl_session_reset` load the certificates
  and key of `mbedtls_ssl_conf_own_cert`, and return a failed load's error.
  Mbed TLS reads them during the handshake. A client whose certificate or
  key is still empty at setup loads them at its first handshake. Each
  connection copies and decodes them, where Mbed TLS uses the application's.
  As in Mbed TLS, the application keeps them, and the data they point to,
  valid while the config is in use. Without them, a server's setup fails
  with `MBEDTLS_ERR_SSL_BAD_CONFIG`, unless it has a PSK or the PSK
  callback.
- `mbedtls_ssl_setup`, `mbedtls_ssl_session_reset` and the handshake return
  `MBEDTLS_ERR_SSL_BAD_CONFIG` for a `mbedtls_ssl_conf_groups` list with no
  group the build has. Mbed TLS fails in the handshake. They also return it
  for a list with more groups the build has than `WOLFSSL_MAX_GROUP_COUNT`,
  36 with ML-KEM and 10 without, where Mbed TLS has no limit. Repeats count
  toward it. NULL is the default list, and the list can have wolfSSL's ML-KEM
  hybrid groups, such as 0x11EC for X25519MLKEM768, which a list without them
  turns off. ML-KEM groups are left out when `max_tls_version` is TLS 1.2, so
  a list of only them fails then.
- In TLS 1.2, a server takes a group of both lists by its size, not by the
  order of its list. When there is none, it returns
  `MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE`, as Mbed TLS does, but sends no alert.
  It fails then even when a suite without ECDHE, such as a PSK suite, would
  do, where Mbed TLS takes that suite. A client returns
  `MBEDTLS_ERR_SSL_ILLEGAL_PARAMETER` for a server's group not in its list,
  as Mbed TLS does, but may send no alert.
- A second `mbedtls_ssl_conf_own_cert` replaces the first. Mbed TLS keeps
  both and picks one for each handshake.
- A host name that wolfSSL does not take as a DNS name, such as `my_host`,
  `12345` or the URI `sip:voip.example.com`, fails with
  `MBEDTLS_ERR_SSL_BAD_INPUT_DATA` from `mbedtls_ssl_set_hostname`, or from
  `mbedtls_ssl_setup` when set before it. Mbed TLS takes any name of up to
  255 characters, and matches a URI exactly against the URI SANs.
- `mbedtls_ssl_set_hostname` during a handshake applies from the next
  `mbedtls_ssl_session_reset`. Mbed TLS uses the new name for the rest of
  that handshake.
- A saved session has an 8-byte header, the 4-byte verify result, then
  wolfSSL's session data. The header has a format number, the wolfSSL
  version, the wolfSSL build options that change the data and the sizes of
  its hash fields, so a session saved by Mbed TLS, with another format, or by
  another wolfSSL release or build, fails to load with
  `MBEDTLS_ERR_SSL_VERSION_MISMATCH`. wolfSSL development builds between
  releases can have the same version and other session data. The header
  does not tell those apart, and loading fails with
  `MBEDTLS_ERR_SSL_BAD_INPUT_DATA` when the data's length differs.
- `mbedtls_ssl_session_load` returns `MBEDTLS_ERR_SSL_BAD_INPUT_DATA` when
  wolfSSL fails to allocate the session, since wolfSSL's decoder does not
  say why it failed.
- A server resumes a cached session whenever its config still has the
  session's cipher suite and the client offers it. Mbed TLS resumes only when
  it is the suite it would pick for a full handshake. A server looks up only
  session IDs of 32 bytes, the length Mbed TLS and wolfSSL servers send.
- A client whose config no longer has the session's cipher suite may send
  no session ID, so the server's cache is not checked. Mbed TLS sends the
  ID and the server falls back to a full handshake.
- The stock cache keeps each session as `mbedtls_ssl_session_save` writes
  it. When full, it replaces the entry set longest ago; Mbed TLS replaces
  the one with the oldest time, in seconds, which can differ for entries
  set within the same second. Each get and set frees the expired entries,
  which Mbed TLS keeps until it replaces them.
- As wolfSSL does with its own cache, a server removes a session from the
  stock cache when its connection ends with a fatal alert, so that it is
  not resumed, as RFC 5246 asks. Mbed TLS keeps it. A cache of the
  application's own callbacks keeps it too, having no callback to remove
  it.
- A server's ticket has wolfSSL's layout: a 16-byte key name, a 16-byte
  IV, a length, the encrypted part and a 32-byte MAC. What `f_ticket_write`
  writes is spread over them, and it gets room for wolfSSL's ticket state
  and 91 bytes: 252 bytes in wolfPSA's build, where a stock ticket takes
  219. Mbed TLS gives it the rest of the record.
- A TLS 1.3 server sends at most 256 tickets after a handshake, as wolfSSL
  numbers them with one byte. With more in
  `mbedtls_ssl_conf_new_session_tickets`, `mbedtls_ssl_setup` returns
  `MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE`. Mbed TLS takes up to 65535.
- The server's session that the ticket callbacks get is wolfSSL's ticket
  state, with the verify result and creation time. `mbedtls_ssl_session_save`
  and `mbedtls_ssl_session_load` take it with another format number in the
  header, and the wolfSSL options and size of that state, so servers with
  another build do not resume the ticket. `mbedtls_ssl_set_session` refuses
  it with `MBEDTLS_ERR_SSL_BAD_INPUT_DATA`. Mbed TLS saves a server's
  session as it does a client's.
- When `f_ticket_write` fails in TLS 1.2, the server sends a ticket that
  never parses, where Mbed TLS sends an empty one. In TLS 1.3, as in Mbed
  TLS, the handshake fails with its error.
- A TLS 1.2 server sends a ticket lifetime over 7 days as 7 days, the most
  wolfSSL takes. Mbed TLS sends it as it is. A TLS 1.3 server fails with
  `MBEDTLS_ERR_SSL_BAD_INPUT_DATA`, as in Mbed TLS.
- A TLS 1.2 server with tickets does not resume a cached session for a
  client that asks for a ticket: the server makes a full handshake and
  sends a ticket. Mbed TLS resumes the session from the cache.
- Of the tickets a TLS 1.3 client offers, the server takes only those with
  the verify result of the first that parses, since wolfSSL may resume any
  that parsed. Mbed TLS resumes the first that it can.
- A TLS 1.3 client keeps each ticket, even when `mbedtls_ssl_read` does not
  return it (the Mbed TLS 3.6 default), so a session from
  `mbedtls_ssl_get_session` after a ticket arrived resumes with it. Mbed TLS
  drops the ticket. Tickets in one record are returned once, and the session
  has the last.
- After a TLS 1.3 ticket with no lifetime, which `mbedtls_ssl_read` does not
  return, `mbedtls_ssl_get_session` returns a session that
  `mbedtls_ssl_set_session` rejects with `MBEDTLS_ERR_SSL_BAD_INPUT_DATA`.
  Mbed TLS returns `MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE` from
  `mbedtls_ssl_get_session` until the next ticket. Neither keeps the ticket
  before it.
- `mbedtls_ssl_export_keying_material` takes shorter inputs, as wolfSSL's
  key derivation limits them: in TLS 1.2 a label of at most 64 bytes, or 62
  for the label and context together; in TLS 1.3 a label of at most 53
  bytes (69 with a SHA-256 cipher suite) and a context of at most 65535.
  Longer ones return `MBEDTLS_ERR_SSL_BAD_INPUT_DATA`, as do labels that
  start with one of the TLS 1.2 key schedule's, such as `master secret`.
- With `MBEDTLS_SSL_KEYING_MATERIAL_EXPORT`, each connection keeps wolfSSL's
  handshake secrets and randoms, among them the TLS 1.3 master secret, until
  it is freed or reset. Mbed TLS keeps only what the export needs.
- `MBEDTLS_SSL_IN_CONTENT_LEN` and `MBEDTLS_SSL_OUT_CONTENT_LEN` are 16384,
  wolfSSL's record limit, and neither the library nor an app builds with
  other values. Mbed TLS takes smaller ones to save memory.
- In TLS 1.3, a client sends the max fragment length extension, and a
  server sends records of at most the length its client asks for. Mbed TLS
  uses the extension in TLS 1.2 only.
- A server picks the first protocol of the client's list that it has. Mbed
  TLS picks the first of the server's list that the client offers.
- `mbedtls_ssl_conf_alpn_protocols` returns
  `MBEDTLS_ERR_SSL_BAD_INPUT_DATA` for a name with a comma, a list of more
  than 257 names, or a list of more than 65529 bytes with a length byte for
  each name, which does not fit in the ClientHello's extensions. Mbed TLS
  takes these. It takes NULL, which sets no list, where Mbed TLS reads
  through the pointer. An empty list is the same as none: a client sends no
  ALPN extension and a server ignores the client's. Mbed TLS sends an empty
  extension, which servers reject, and a server with an empty list fails
  each client that sends one.
- `mbedtls_ssl_get_alpn_protocol` finds the protocol in the config's list
  when called, so after a new list it returns that list's entry, or NULL.
  Mbed TLS returns the entry of the list the handshake used.
- A server that picks a protocol the client did not offer fails the client's
  handshake with `MBEDTLS_ERR_SSL_NO_APPLICATION_PROTOCOL`, or
  `MBEDTLS_ERR_SSL_INTERNAL_ERROR` when the client offered none. Mbed TLS
  returns other codes.
- wolfSSL takes a PSK identity as text: `mbedtls_ssl_conf_psk` returns
  `MBEDTLS_ERR_SSL_BAD_INPUT_DATA` for one with a zero byte or longer than
  wolfSSL's `MAX_PSK_ID_LEN`, 238 bytes in wolfPSA's build. Mbed TLS takes
  any bytes, up to 16384. A server's PSK callback gets a client's identity
  up to its first zero byte.
- `mbedtls_ssl_set_hs_psk` returns `MBEDTLS_ERR_SSL_BAD_INPUT_DATA` for an
  empty PSK.
- In TLS 1.3, wolfSSL uses a PSK with `TLS1-3-AES-128-GCM-SHA256`, which
  both ends must allow. Mbed TLS takes any cipher suite with SHA-256. A
  server whose client offers more than one PSK identity may call the PSK
  callback more than once for each. Mbed TLS calls it once.
- `mbedtls_ssl_list_ciphersuites` also has
  `TLS-ECDHE-PSK-WITH-AES-128-GCM-SHA256`, which Mbed TLS does not.
- `mbedtls_ssl_conf_dbg` and `mbedtls_debug_set_threshold` are accepted and
  ignored. `MBEDTLS_DEBUG_C` is not defined, and the debug callback is never
  called.
- In TLS 1.3, `mbedtls_ssl_get_record_expansion` counts no padding, as
  wolfSSL adds none: 22 bytes with a 16-byte tag. Mbed TLS pads to
  `MBEDTLS_SSL_CID_TLS1_3_PADDING_GRANULARITY` bytes, 16 by default, and
  returns 37.
- After a fatal alert from `mbedtls_ssl_send_alert_message`, wolfSSL sends
  nothing more, and `mbedtls_ssl_write` returns `MBEDTLS_ERR_SSL_CONN_EOF`.
  Mbed TLS leaves the connection as it was.
- `mbedtls_ssl_ciphersuite_t` has the ID, name and TLS versions only, not the
  cipher, MAC, key exchange or flags. The first lookup that returns one, or a
  name, allocates them all. `mbedtls_psa_crypto_free` frees them, so do not
  use them after it. Without memory for it, `mbedtls_ssl_ciphersuite_from_id`
  returns NULL and `mbedtls_ssl_get_ciphersuite_name` returns `"unknown"`.
- The `state` field is `MBEDTLS_SSL_HELLO_REQUEST` before the handshake,
  `MBEDTLS_SSL_CLIENT_HELLO` while it or a renegotiation runs and
  `MBEDTLS_SSL_HANDSHAKE_OVER` once `mbedtls_ssl_is_handshake_over` returns
  1, which can be before the last handshake message is all sent. Mbed TLS
  has a state for each handshake message.
- `mbedtls_ssl_conf_renegotiation` applies from the next handshake, as the
  other `mbedtls_ssl_conf_*` calls, and `mbedtls_ssl_renegotiate` needs it
  too: without it, the call returns `MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE`.
  Mbed TLS reads it when the peer's renegotiation arrives, and
  `mbedtls_ssl_renegotiate` works without it.
- A TLS 1.2 connection with renegotiation on keeps wolfSSL's handshake
  resources once the handshake is over, for the next one: the handshake
  hashes and the input buffer at its largest. With renegotiation off, the
  default, they are freed. Mbed TLS frees its handshake data in both cases.
- wolfSSL renegotiates only with a peer that has RFC 5746 secure
  renegotiation. With a peer without it, `mbedtls_ssl_renegotiate` returns
  `MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE`, as in TLS 1.3. A client refuses
  such a server's request with a warning alert. A server's read fails on
  such a client's renegotiation with `MBEDTLS_ERR_SSL_INTERNAL_ERROR`, and
  no alert is sent. `MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION` only lets a
  client connect to a TLS 1.2 server without it. Mbed TLS renegotiates with
  such a peer, or refuses with a warning alert.
- A client's renegotiation asks for a session ticket, also with
  `MBEDTLS_SSL_SESSION_TICKETS_DISABLED`, as wolfSSL adds the extension to
  each renegotiation. Mbed TLS asks for none.
- By default (`MBEDTLS_SSL_LEGACY_NO_RENEGOTIATION`), a TLS 1.2 client
  refuses a server without RFC 5746 with `MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE`,
  as with `MBEDTLS_SSL_LEGACY_BREAK_HANDSHAKE`. wolfSSL checks this by
  default, as RFC 9325 asks. Mbed TLS connects.
- A server with `MBEDTLS_SSL_LEGACY_BREAK_HANDSHAKE` refuses a TLS 1.2
  client without RFC 5746 in a full handshake, with an internal_error alert.
  Mbed TLS checks resumed handshakes too, and sends handshake_failure.
- A server also fails a renegotiation in which the client's certificate
  changed, as the client does for the server's. Mbed TLS checks on the
  client only.
- During a renegotiation, `mbedtls_ssl_get_peer_cert` returns NULL and
  `mbedtls_ssl_get_verify_result` can return all ones. Mbed TLS returns
  those of the handshake before until it is over.
- `mbedtls_ssl_conf_renegotiation_enforced` and
  `mbedtls_ssl_conf_renegotiation_period` do nothing. A server whose
  request the client refuses or ignores goes on, where Mbed TLS's reads fail
  with `MBEDTLS_ERR_SSL_UNEXPECTED_MESSAGE` after 16 records by default, and
  the record counters start no renegotiation.
- Until the last handshake message is sent, `mbedtls_ssl_flush_output` goes
  on with the handshake, as wolfSSL moves on from a message only after it
  sends it itself. It receives nothing, and returns 0 once the handshake
  waits for the peer.
- The timers of `mbedtls_ssl_set_timer_cb` are used only for
  `mbedtls_ssl_conf_read_timeout`. Mbed TLS also uses them for DTLS
  retransmission.

Certificate verification:

- The verify flags come from wolfSSL, which reports one failure from each
  certificate's signature and date checks, and one from the later checks of
  the peer's own, such as the host name. So the verify callback and
  `mbedtls_ssl_get_verify_result` can report fewer flags than Mbed TLS: an
  untrusted certificate that has also expired is only `NOT_TRUSTED`.
- For a chain that reaches no CA from the CA list, `NOT_TRUSTED` is on the
  peer's own certificate, at depth 0, and wolfSSL checks no signature or
  date in the chain. Mbed TLS sets `NOT_TRUSTED` on the top of the chain,
  and flags each certificate that has expired or has a bad signature. So a
  callback that clears `NOT_TRUSTED`, for example for a pinned peer
  certificate, also accepts a CA in such a chain that has expired or has a
  bad signature. A callback that clears it only on the top, for example to
  pin a root, does not accept such a chain: add the root to the CA list.
- `mbedtls_ssl_conf_ca_chain` leaves out a CA that wolfSSL does not load,
  such as an expired one. A peer certificate from that CA then fails as
  `NOT_TRUSTED`, where Mbed TLS reports `EXPIRED`.
- wolfSSL tries one CA for each certificate: the one with its authority key
  identifier, or without one, the first found with its issuer's name. Mbed
  TLS tries each CA with that name. So a certificate can fail as
  `NOT_TRUSTED` if it has no authority key identifier and two CAs have its
  issuer's name, or if it has one and its CA has no subject key identifier.
- A certificate's issuer name must match its CA's subject name exactly, as
  encoded. Mbed TLS also takes names that differ only in letter case or in
  string type (PrintableString or UTF8String). Such a certificate fails as
  `NOT_TRUSTED`. For example, Mbed TLS's test certificate `cli2.crt` has
  issuer `PolarSSL Test EC CA`, and its CA `test-ca2.crt` has subject
  `Polarssl Test EC CA`.
- An IP address host name is matched against the certificate's IP address
  SANs only. Mbed TLS also matches a DNS SAN with the same text, or the CN
  of a certificate without SANs. It is not sent as the server name, which
  RFC 6066 does not allow and Mbed TLS does.
- A trailing dot in the host name or a DNS SAN is ignored, so `router.`
  matches `router`. Mbed TLS compares the names as they are.

X.509:

- `mbedtls_x509_crt` has the public fields. A certificate whose key
  `mbedtls_pk_parse_public_key` does not accept returns an empty `pk`,
  where Mbed TLS rejects it. This includes Ed25519, Ed448 and RSA-PSS
  keys, EC keys on a curve the PSA engine does not have, and RSA or EC
  keys that pk does not decode. pk calls on it fail, and
  `mbedtls_x509_crt_info` shows `NONE key size`. An ML-DSA key is in `pk`,
  with `WOLFSSL_HAVE_MLDSA` and without `WOLFSSL_MLDSA_NO_ASN1`, and
  `mbedtls_x509_crt_info` shows `ML-DSA key size`. A certificate that
  wolfCrypt rejects returns `MBEDTLS_ERR_X509_INVALID_FORMAT`, where
  Mbed TLS often returns a more specific error.
- `mbedtls_x509_crt_info` and `mbedtls_x509_crl_info` do not name the hash
  of an RSASSA-PSS signature, as Mbed TLS without
  `MBEDTLS_X509_RSASSA_PSS_SUPPORT`. A CRL's RSASSA-PSS parameters are not
  checked when it is parsed.
- `mbedtls_x509_crl` has the public fields, and `sig_oid2` and `sig`. A CRL
  that does not parse returns the high-level error alone, such as
  `MBEDTLS_ERR_X509_INVALID_FORMAT`, without Mbed TLS's low-level part.
  Empty lines after the last PEM CRL are skipped, where Mbed TLS returns
  `MBEDTLS_ERR_PEM_NO_HEADER_FOOTER_PRESENT`. A CRL that does not parse is
  not added, where Mbed TLS adds an empty node to the list. As in Mbed TLS,
  the CRLs of earlier PEM blocks stay in the list.
- `mbedtls_x509_crt_info` prints each IPv6 group as one 16-bit value, such
  as `2001:DB8:0:0:0:0:0:1`. Mbed TLS prints the two bytes of a group
  without padding, as `201:DB8:00:00:00:00:00:01`.
- With `NO_ASN_TIME`, `mbedtls_x509_time_is_past` and
  `mbedtls_x509_time_is_future` return 0, as Mbed TLS does without
  `MBEDTLS_HAVE_TIME_DATE`.
- `mbedtls_x509_crt_parse_path` needs `<dirent.h>`. On Windows, or with
  `NO_WOLFSSL_DIR`, it returns `MBEDTLS_ERR_X509_FILE_IO_ERROR`.
- Of the profile (`mbedtls_ssl_conf_cert_profile`, by default
  `mbedtls_x509_crt_profile_default`), only RSA and ML-DSA keys are checked:
  RSA keys against `rsa_min_bitlen` and RSA in `allowed_pks`, and ML-DSA
  keys against `MBEDTLS_X509_ID_FLAG(24)` in `allowed_pks`, which the default
  and next profiles have and suiteb does not. As in Mbed TLS, a certificate
  signed with such a key, and the peer's certificate with one, get
  `MBEDTLS_X509_BADCERT_BAD_KEY` for a shorter RSA key and
  `MBEDTLS_X509_BADCERT_BAD_PK` when the key's type is not allowed.
  RSASSA-PSS counts as RSA. The hashes, curves and other key types are not
  checked, nor a CRL's signature algorithm (no `MBEDTLS_X509_BADCRL_BAD_MD`
  or `_BAD_PK`), and wolfSSL's own limits hold too.
- An RSASSA-PSS signature with a salt longer than its hash does not verify,
  as wolfSSL is built without `WOLFSSL_PSS_LONG_SALT`. Mbed TLS's RSASSA-PSS
  test certificates and CRLs have such salts.
- wolfSSL parses some certificates differently. For example, it rejects a
  pathlen above `WOLFSSL_MAX_PATH_LEN` and accepts spaces in PEM.

Other:

- A wolfSSL error with no Mbed TLS match returns a general code for the
  call, such as `MBEDTLS_ERR_SSL_INTERNAL_ERROR`. wolfSSL's own codes are not
  returned: some Mbed TLS 4.x codes are PSA values (-128 to -160), which
  overlap wolfCrypt codes.
- `mbedtls_strerror` also describes the codes of TF-PSA-Crypto's modules,
  such as `MBEDTLS_ERR_PK_FILE_IO_ERROR`, which Mbed TLS 4.x reports as
  unknown. As in Mbed TLS, PSA codes, and the codes that are PSA values such
  as `MBEDTLS_ERR_SSL_BAD_INPUT_DATA`, are unknown.
- `mbedtls_pem_read_buffer` returns `MBEDTLS_ERR_PEM_FEATURE_UNAVAILABLE`
  for encrypted PEM.
- `mbedtls_pk_parse_key` and `mbedtls_pk_parse_public_key` do not take EC
  keys with a compressed public key. `mbedtls_pk_parse_key` returns
  `MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE` for a traditional encrypted PEM key
  (`Proc-Type: 4,ENCRYPTED`) and for an encrypted PKCS #8 key with
  AES-192. It takes a PBKDF2 PRF other than HMAC-SHA256 as HMAC-SHA1, so
  a key with HMAC-SHA224, -SHA384 or -SHA512 returns
  `MBEDTLS_ERR_PK_PASSWORD_MISMATCH`. It decrypts PKCS #12 PBE keys, as
  Mbed TLS 3.6 does, where TF-PSA-Crypto 1.x returns
  `MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE`.
- `MBEDTLS_PK_DECRYPT_MAX_ITERATIONS` is not used. The PBKDF2 iteration
  limit is wolfCrypt's `WC_PBKDF_DEFAULT_MAX_ITERATIONS` (10000000, as in
  Mbed TLS) or `wc_PBKDF_max_iterations_set()`, which also limits PSA's
  PBKDF2.
- `MBEDTLS_PEM_WRITE_C` needs `MBEDTLS_COMPAT=1`, but
  `mbedtls_pk_write_key_pem` and `mbedtls_pk_write_pubkey_pem` are in every
  build with `MBEDTLS_PK_WRITE_C`.
- `mbedtls_pk_write_key_der` of an EC public key returns
  `PSA_ERROR_NOT_SUPPORTED`, also with a buffer too small for the public
  key and curve, where TF-PSA-Crypto returns `PSA_ERROR_BUFFER_TOO_SMALL`.
- `mbedtls/md.h` has the public API only. The functions TF-PSA-Crypto
  declares only with `MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS` are not
  implemented, such as `mbedtls_md_hmac_setup`, `mbedtls_md_hmac_starts`,
  `mbedtls_md_hmac`, `mbedtls_md_file` and `mbedtls_md_list`. For HMAC, use
  `psa_mac_*`. `mbedtls_md_info_from_string`, public in 3.6, is there with
  `WOLFPSA_MBEDTLS_3`.
- No global mutexes such as `mbedtls_threading_gmtime_mutex`.
- `mbedtls_net_set_block` and `mbedtls_net_set_nonblock` return
  `MBEDTLS_ERR_NET_INVALID_CONTEXT` without a socket and
  `MBEDTLS_ERR_NET_SOCKET_FAILED` when the system call fails. Mbed TLS
  returns the system call's result, -1 on failure.
- After a UDP `mbedtls_net_accept`, the new listening socket has the old
  one's address and, except on Windows, its blocking mode. Mbed TLS binds
  it to the accepted socket's address, which for a socket bound to every
  address is a single one, such as `127.0.0.1`, and leaves it blocking.

Mbed TLS 3.6:

- With `WOLFPSA_MBEDTLS_3`, the error codes that are PSA values in 4.x,
  such as `MBEDTLS_ERR_SSL_BAD_INPUT_DATA`, keep those values, so that one
  library serves both APIs. Code that compares with the names works, but the
  numbers differ from 3.6, `mbedtls_strerror` reports them as unknown, and
  `mbedtls_high_level_strerr` and `mbedtls_low_level_strerr` return NULL for
  them.
- `mbedtls_ssl_conf_rng` is accepted and ignored: wolfSSL draws its own
  random numbers.
- `mbedtls_ctr_drbg_*` use wolfCrypt's RNG, a hash DRBG, not an AES
  CTR_DRBG. wolfCrypt seeds and reseeds it from its own seed source and
  adds the entropy function's output and the custom or additional data,
  without crediting them as entropy. So the same entropy, for example a
  fixed one in a test, gives other output each time, where Mbed TLS gives
  the same. `mbedtls_ctr_drbg_random` and `mbedtls_ctr_drbg_reseed` on a
  context that is not seeded return
  `MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED`. They need wolfCrypt's hash
  DRBG, so they are not built with `WC_NO_HASHDRBG`, or with
  `CUSTOM_RAND_GENERATE_BLOCK` or `HAVE_INTEL_RDRAND`, which bypass it.
- When wolfPSA needs `psa_crypto_init` first, `mbedtls_ctr_drbg_seed` and
  `mbedtls_entropy_func` return `PSA_ERROR_BAD_STATE` before it, as the
  parsing and TLS setup functions do.
- `mbedtls_entropy_init` adds one source, wolfCrypt's seed source
  `wc_GenerateSeed`, in place of Mbed TLS's platform, hardware and NV seed
  sources. With `CUSTOM_RAND_GENERATE_BLOCK` or `WC_RNG_SEED_CB` it is
  wolfCrypt's RNG instead. Sources from
  `mbedtls_entropy_add_source` are polled as in Mbed TLS. Each
  `mbedtls_entropy_func` output is a hash of what the sources gave for it;
  Mbed TLS also keeps what they gave for earlier outputs. The hash is
  SHA-512, or SHA-256 without it, through wolfCrypt's hash wrapper, so
  `mbedtls_entropy_*` are not built with `NO_HASH_WRAPPER` or without both.
- `mbedtls_sha256_*` run wolfCrypt's software SHA-256, without the default
  devId, and keep its state in the context as Mbed TLS does, so a context
  can be copied and need not be freed. They are not built when wolfCrypt
  can keep the state elsewhere: with `WOLFSSL_NO_HASH_RAW`,
  `WOLF_CRYPTO_CB_ONLY_SHA256`, `WOLF_CRYPTO_CB_FIND`, whose find callback
  can choose a device for any devId, or a port of wolfCrypt's SHA-256 to
  hardware, such as `STM32_HASH_SHA2` or `WOLFSSL_ESP32_CRYPT` (the list is
  in `tools/psa_want_probe.c`). Each starts, update and finish initializes
  a wolfCrypt SHA-256, which with `WOLFSSL_SMALL_STACK_CACHE` allocates, so
  they can return `PSA_ERROR_INSUFFICIENT_MEMORY`. Mbed TLS's do not.
- `mbedtls_pk_ec` and `mbedtls_pk_rsa` are macros that take the context's
  address, so the argument must be a variable or field such as `pk` or
  `*ctx`, not a function's return value. The keys they return are opaque:
  they work with the functions above, but have no fields such as `grp` or
  `N`, and an `mbedtls_ecp_keypair` or `mbedtls_rsa_context` cannot be
  declared on its own.
- `mbedtls_pk_parse_key`, `mbedtls_pk_parse_keyfile` and
  `mbedtls_pk_check_pair` are macros for inline functions that take 3.6's
  `f_rng` and `p_rng`, do not call `f_rng`, and call the 4.x functions.
  Code that finds them by symbol name gets the 4.x functions, and must call
  them without `f_rng` and `p_rng`.
- `mbedtls_pk_check_pair` checks the keys as in 4.x. It takes a NULL
  `f_rng`, where 3.6 returns `MBEDTLS_ERR_PK_BAD_INPUT_DATA`. `pub` must be
  a public key: 3.6 also takes a key pair. Keys that do not match return
  `MBEDTLS_ERR_PK_TYPE_MISMATCH`, where 3.6 returns
  `MBEDTLS_ERR_ECP_BAD_INPUT_DATA` or `MBEDTLS_ERR_RSA_KEY_CHECK_FAILED`,
  and RSA private keys are not checked as 3.6 checks them.
- `mbedtls_pk_context` has none of Mbed TLS's private fields, such as
  `priv_id`, `pub_raw` and `pub_raw_len`. Code that reads them does not
  compile, such as OpenVPN 2.7.10's workaround for an Mbed TLS 4.1.0 bug in
  `mbedtls_pk_check_pair`, a bug wolfPSA does not have.
- `mbedtls_ecp_gen_key` and `mbedtls_rsa_gen_key` do not call `f_rng`: the
  keys come from wolfCrypt's RNG, as for `psa_generate_key`. In builds that
  need `psa_crypto_init`, with memory tracking, crypto callbacks or hardware
  crypto, they return `PSA_ERROR_BAD_STATE` before it. EC keys are on the
  curves the PSA engine has, other than Curve25519 and Curve448.
- RSA keys are from the larger of wolfCrypt's `RSA_MIN_SIZE` and
  `MBEDTLS_RSA_GEN_KEY_MIN_BITS`, as the library was built, to wolfCrypt's
  `RSA_MAX_SIZE`. Odd sizes and sizes outside that range fail with
  `MBEDTLS_ERR_RSA_BAD_INPUT_DATA`. Even sizes that are not a multiple of 16
  bits fail with `MBEDTLS_ERR_RSA_KEY_GEN_FAILED`.
- `mbedtls_pk_info_from_type` returns NULL for `MBEDTLS_PK_ECKEY_DH`,
  `MBEDTLS_PK_ECDSA` and the other types. `mbedtls_pk_get_type` returns
  `MBEDTLS_PK_ECKEY` for EC, X25519 and X448 keys, and `MBEDTLS_PK_ML_DSA`,
  which Mbed TLS does not have, for ML-DSA keys. Its value, 24, leaves room
  for new Mbed TLS types, and is ML-DSA's id in a profile's `allowed_pks`.
  Like `MBEDTLS_PK_OPAQUE`, it has no info, as a context set up for it could
  not get a key.
- `mbedtls_pk_write_key_der` and `mbedtls_pk_write_key_pem` of a public key
  return the 4.x codes, `PSA_ERROR_INVALID_HANDLE` for RSA and
  `PSA_ERROR_NOT_SUPPORTED` for EC keys, where 3.6 returns
  `MBEDTLS_ERR_RSA_BAD_INPUT_DATA` and `MBEDTLS_ERR_ECP_BAD_INPUT_DATA`. The
  write functions return `MBEDTLS_ERR_PK_FEATURE_UNAVAILABLE` for a context
  from `mbedtls_pk_setup` without a key.
- `MBEDTLS_ERR_ASN1_BUF_TOO_SMALL` and `MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL`
  are the 4.x `PSA_ERROR_BUFFER_TOO_SMALL` (-138), where 3.6 has -0x006C
  and -0x002A.
- `mbedtls_oid_get_ec_grp` and `mbedtls_oid_get_oid_by_ec_grp` know every
  curve of 3.6, where Mbed TLS knows only the curves in its build.
  `mbedtls_oid_get_sig_alg` knows every signature algorithm of 3.6, where
  Mbed TLS knows only those whose hash and key type are in its build, and
  ML-DSA-44, ML-DSA-65 and ML-DSA-87, with `MBEDTLS_MD_NONE` and
  `MBEDTLS_PK_ML_DSA`.
- `mbedtls_ssl_conf_alpn_protocols` is a macro for an inline function that
  takes 3.6's `const char **` and calls the 4.x function. Code that finds
  `mbedtls_ssl_conf_alpn_protocols` by symbol name gets the 4.x function,
  and must call it with the 4.x type, which takes `const char *const *`.

## Tests

```
make MBEDTLS_COMPAT=1 mbedtls-compat-test
```

runs these against `libwolfpsa.a`. Each is also a target of its own;
`make help` lists them all.

- `mbedtls-compat-unit`: `test/mbedtls_compat/error_test.c` checks
  `mbedtls_strerror`. `x509_crt_test.c`, `pk_test.c` and `pem_test.c` parse
  Mbed TLS's test certificates and keys. `pk_test.c` also writes keys, with
  the cases of Mbed TLS's pkwrite suite, and `pem_test.c` writes PEM.
  `x509_crt_test.c` also parses CRLs, and runs the `x509_cert_info` and CRL
  cases of Mbed TLS's x509parse suite.
  `ssl_test.c` checks return codes, verify results and the verify callbacks,
  with CRLs too, client and server in one process. `timing_test.c` checks
  the timers and `mbedtls_ms_time`, and `version_test.c` the version macros
  and functions.
  `mbedtls3_test.c` checks the Mbed TLS 3.6 API, built with
  `WOLFPSA_MBEDTLS_3`.
- `mbedtls-compat-programs`: the Mbed TLS migration guide client
  (`test/mbedtls_compat/client-tls-mbedtls.c`) and Mbed TLS's sample
  programs, built unchanged. The clients run against the wolfSSL example
  server and the servers against the wolfSSL example client and
  `ssl_client1`. `load_roots` and `crl_app` need neither. With
  `MBEDTLS_SSL_CACHE_C`, `ssl_server` resumes the example client's TLS 1.2
  session from its session cache. With `MBEDTLS_THREADING_C=1`,
  `ssl_pthread_server` serves clients at the same time, then, with the
  cache, resumes one from the cache they share. `udp_proxy` forwards DTLS
  between the wolfSSL example client and server.
- `mbedtls-compat-suite`: Mbed TLS's TLS unit tests, the cases that test
  the public API (below).

`mbedtls-compat-freertos`, not part of `mbedtls-compat-test`, builds
FreeRTOS's coreMQTT Basic TLS demo and its Mbed TLS transport unchanged,
with `WOLFPSA_MBEDTLS_3`, on the FreeRTOS POSIX port. The platform files
are in `test/mbedtls_compat/freertos`. The demo runs against mosquitto on
localhost with TLS 1.2 and 1.3, then with a server certificate from another
CA, which it must reject. It needs mosquitto and openssl, and network access
to fetch FreeRTOS at the commits in `freertos/fetch.sh`. Where AppArmor's
mosquitto profile is loaded, as on Ubuntu 26.04, mosquitto cannot read the
test's files until it is unloaded with
`sudo apparmor_parser -R /etc/apparmor.d/mosquitto`.

`mbedtls-compat-libgit2`, also not part of `mbedtls-compat-test`, builds
libgit2 with its Mbed TLS backend on `libwolfpsa.a`, with
`WOLFPSA_MBEDTLS_3`, and runs its online tests as libgit2's CI does. They
clone over HTTPS from GitHub, GitLab, Azure DevOps and googlesource, and
check custom CA files at test.libgit2.org. `online::badssl`, which checks
bad certificates at badssl.com, is skipped, as that site resets connections
from CI runners for hours at a time. Before the tests,
`test/mbedtls_compat/libgit2/run.sh` checks each server in `servers.txt`
with curl, on the system's TLS library, and skips the test suites of a
server curl cannot connect to, so that a server that is down does not fail
the run. It fails when no server is reachable. As in libgit2's CI, each run
is tried up to 5 times. It needs cmake, curl and openssl, and network access
to fetch libgit2 at `LIBGIT2_REF` in `test/mbedtls_compat/Makefile`.

`mbedtls-compat-curl`, also not part of `mbedtls-compat-test`, builds curl
with its Mbed TLS backend on `libwolfpsa.a`, curl's other optional libraries
off, and no default CA file or directory, as the tests use their own. It
runs curl's test suite as curl's CI does. It needs cmake, perl, openssl and
stunnel, and network access to fetch curl at `CURL_REF` in
`test/mbedtls_compat/Makefile`. CI builds the library with
`MBEDTLS_THREADING_C=1`, which curl's tests do not need.

`mbedtls-compat-ixwebsocket`, also not part of `mbedtls-compat-test`, builds
IXWebSocket with its Mbed TLS backend on `libwolfpsa.a` twice: for the 4.x
API, and with `WOLFPSA_MBEDTLS_3` for the 3.6 API. Each runs all of
IXWebSocket's tests: TLS clients and servers on localhost among them, and
writes over TLS 1.2 PSK. It needs cmake, a C++ compiler and openssl, and
network access to fetch IXWebSocket at `IXWEBSOCKET_REF` in
`test/mbedtls_compat/Makefile`. CI builds the library with
`MBEDTLS_THREADING_C=1`.

`mbedtls-compat-openldap`, not part of `mbedtls-compat-test` either, builds
OpenLDAP's slapd and client tools with `WOLFPSA_MBEDTLS_3`, statically on
`libwolfpsa.a`, and runs OpenLDAP's TLS tests: `test067-tls` (StartTLS and
ldaps, certificate checks, a minimum TLS version, key pins), and
`test069-delta-multiprovider-starttls` and
`test070-delta-multiprovider-ldaps` (replication over each). A test that
skips a step fails, as does an ASan report with `ASAN=1`. It needs
`MBEDTLS_THREADING_C=1`, as slapd's threads share a TLS configuration,
openssl for the key pins, and network access to fetch the OpenLDAP release
in `test/mbedtls_compat/openldap/fetch.sh`. That script applies the
patches in the same directory, fixes to OpenLDAP that are not in the
release.

`mbedtls-compat-gauche`, not part of `mbedtls-compat-test` either, builds
the Gauche release in `test/mbedtls_compat/gauche/fetch.sh` with its TLS
module, `rfc.tls.mbed`, on `libwolfpsa.so` and `WOLFPSA_MBEDTLS_3`, and
runs the module's test: a server thread on localhost with a self-signed
certificate and an encrypted PKCS #8 key, clients that verify it, a 64 KB
line, and polls. It needs `MBEDTLS_THREADING_C=1` for the test's threads,
and network access to fetch Gauche. With `ASAN=1`, Gauche is built with
ASan too.

`mbedtls-compat-eepp`, not part of `mbedtls-compat-test` either, builds the
eepp commit in `test/mbedtls_compat/eepp/fetch.sh` and its unit tests with
`WOLFPSA_MBEDTLS_3`, on `libwolfpsa.so` in place of eepp's own copy of Mbed
TLS, and runs the tests of its HTTPS client: against `openssl s_server` on
localhost, TLS 1.2 and 1.3, a trusted certificate, a wrong host name, an
untrusted certificate and session resumption, and a failed handshake. It
needs `MBEDTLS_THREADING_C=1`, as eepp's Mbed TLS has it, SDL3, libuuid
and unzip for the build, openssl, and network access to fetch eepp and
premake. The build is large: the eepp library and its modules. eepp is
built without SFTP, as its libssh2 calls Mbed TLS crypto functions that
the layer does not have.

`mbedtls-compat-mongoose`, not part of `mbedtls-compat-test` either, builds
mongoose's unit tests with its Mbed TLS backend on `libwolfpsa.a` twice: for
the 4.x API, and with `WOLFPSA_MBEDTLS_3` for the 3.6 API. The TLS tests are
an HTTPS client and server on localhost, with session tickets and with client
certificates, MQTT over TLS to mosquitto on localhost, and HTTPS to
cesanta.com, with a wrong host name and without a CA too. mongoose's client
never resumes a session, so its tickets are only issued, and with the 3.6 API
mongoose skips the wrong host name check without a CA, for Mbed TLS issue
7075. When cesanta.com is down, its tests do not count. IPv6 is off, as in
mongoose's CI, and the SNTP result is ignored. It needs mosquitto and curl,
ports 1883 and 8883, AppArmor's mosquitto profile unloaded as for
`mbedtls-compat-freertos`, and network access to fetch mongoose at
`MONGOOSE_REF` in `test/mbedtls_compat/Makefile`.

`mbedtls-compat-openvpn`, not part of `mbedtls-compat-test` either, builds
the OpenVPN release in `test/mbedtls_compat/openvpn/fetch.sh` with its Mbed
TLS backend on `libwolfpsa.a`, for the 4.x API, without data channel
offload, and runs its `make check`: unit tests of its crypto, TLS and packet
code, each data channel cipher over loopback, a TLS client and server, and
servers on tun devices with clients over UDP and TCP, IPv4 and IPv6
(`t_server_null.sh`). Two more clients, in `openvpn/t_server_null.rc`, set
`--tls-groups`, one of them with TLS 1.2 only. A test script or program
that skips fails, but for `t_client.sh`, which needs a remote server and
skips in OpenVPN's CI too. A cmocka `skip()` does not fail, nor do the lwip
clients of `t_server_null.sh`, skipped without lwipovpn. It fails when the
crypto, ssl or tls_crypt unit tests did not run, as when OpenVPN's configure
leaves them out without cmocka. With `ASAN=1`, an ASan report from any
process fails, the servers' too. `t_server_null.sh` and `t_net.sh` need
root, or sudo without a password, with `/dev/net/tun` and `CAP_NET_ADMIN`,
as on a GitHub runner but not in most containers. It needs autoconf,
automake, libtool, pkg-config, LZO, LZ4, PAM, libcap-ng, cmocka,
python3-docutils, and network access to fetch OpenVPN. `fetch.sh` applies
the patch in the same directory, which removes a workaround for an Mbed TLS
4.1.0 bug that reads private fields of `mbedtls_pk_context`, fields wolfPSA
does not have. Without it, OpenVPN does not compile.

Notes:

- The tests clone Mbed TLS at `MBEDTLS_REF` (set in
  `test/mbedtls_compat/Makefile`) into the build directory, so the first
  run needs network access. `MBEDTLS_PATH` uses an Mbed TLS 4.x checkout
  with its `framework` and `tf-psa-crypto` submodules instead, for unit and
  programs. The suite always uses the clone, since it changes it.
- The example server and client come from a wolfSSL configured out of tree
  from `WOLFSSL_PATH`, which must not be configured in place. The tests use
  the certificates in its `certs/`. This needs autoconf, automake and
  libtool.
- Also needs python3 with jinja2. Without faketime, the case that needs it
  is skipped.
- `WRAP` prefixes each test program, for example `WRAP=valgrind`. Server
  programs are stopped by the script, so their exit codes are not checked.
- `libwolfpsa.a` has no Mbed TLS code. The tests link Mbed TLS's test
  certificate data, and the suite its test code, changed by
  `test/mbedtls_compat/ssl_suite/mbedtls.patch` (Mbed TLS's license).

### mbedtls-compat-suite

Most of Mbed TLS's TLS unit tests check its internals: the record layer,
the handshake state machine, the key schedule. `mbedtls-compat-suite` runs
the cases whose test logic uses the public API. `ssl_suite/cases.txt`
lists them, each with its test function and the result it should have:
pass; fail, with the feature it waits on; or not run, with the reason.
The target prints how many pass and what the rest wait on, and fails when
a result differs. A case that passes where fail is listed is an error too,
so the change that adds a feature also marks its cases pass.

- Mbed TLS's test helpers (`ssl_helpers.c`) reach its internals.
  `mbedtls.patch` turns those parts off and `ssl_helpers_port.c` does the
  same through the public API. For example, the session the save and load
  cases use comes from a handshake, where Mbed TLS's helper sets its
  fields.
- `mbedtls-compat-suite-ref` runs the same cases on Mbed TLS's own
  libraries, built from the clone with CMake, and every case must pass.
  This shows the changed helpers still test what Mbed TLS's do. It needs
  no wolfSSL, but needs cmake and python3 with jinja2 and jsonschema.
- To change the patch, edit the clone (`build/mbedtls_compat/mbedtls` by
  default), then run `make MBEDTLS_COMPAT=1 mbedtls-compat-suite-patch`. A
  newer `mbedtls.patch` resets the clone, dropping edits made there.
- After a change of `MBEDTLS_REF`, the suite build fails when `cases.txt`
  lists a case Mbed TLS dropped, or lacks a new case of a test function it
  uses. If the patch does not apply, `git apply --reject` in the clone
  leaves the parts that fail in `.rej` files; fix them, then save the
  patch.
