# wolfPSA

wolfPSA provides the Mbed TLS 4.x API on top of wolfCrypt, wolfSSL's crypto
library. Built with `MBEDTLS_COMPAT=1` against wolfSSL 5.9.6 or later, it lets
applications written for Mbed TLS 4.x build without source changes and link
`libwolfpsa.a` in place of Mbed TLS's libraries. Parts of the API are not
available yet, such as server session tickets and DTLS, and some behave
differently: see [coming soon][soon] and the [known differences][differences].

[soon]: docs/mbedtls-compatibility.md#coming-soon
[differences]: docs/mbedtls-compatibility.md#known-differences-from-mbed-tls

wolfPSA also implements the PSA Crypto API and parts of TF-PSA-Crypto, the
crypto library of Mbed TLS 4.x. Without the Mbed TLS layer, it serves as a
PSA Crypto engine for PSA clients such as wolfSSL compiled with
`WOLFSSL_HAVE_PSA` or the Arm PSA Architecture Test Suite.

## What it provides

- The Mbed TLS 4.x TLS, X.509, PEM and network API, when built with
  `MBEDTLS_COMPAT=1`. See [Mbed TLS compatibility](#mbed-tls-compatibility).
- Implements the PSA Crypto API 1.4 specification and selected algorithms from
  its PQC extension. SLH-DSA supports SHA2 and SHAKE parameter sets, hedged and
  deterministic signatures, and prehashed signatures. The default Make build
  enables SLH-DSA. Custom wolfCrypt
  configurations enable it with `WOLFSSL_HAVE_SLHDSA` and add
  `WOLFSSL_SLHDSA_SHA2` for the SHA2 parameter sets. Define
  `WOLFSSL_SLHDSA_VERIFY_ONLY` to keep public-key verification and disable
  key-pair import, generation, derivation, and signing.
- wolfCrypt as the backend crypto provider.
- The default make target creates a static library (`libwolfpsa.a`) built directly
  from wolfPSA sources plus the required wolfCrypt objects.
- Parts of TF-PSA-Crypto, in every build: `mbedtls/pk.h` key parsing and
  writing, `mbedtls/base64.h`, `mbedtls/md.h` hashing, `mbedtls/threading.h`
  and `mbedtls/platform.h`. See
  [currently supported](docs/mbedtls-compatibility.md#currently-supported).

## Mbed TLS compatibility

`MBEDTLS_COMPAT=1` adds the Mbed TLS 4.x TLS, X.509, PEM and network API on
top of wolfSSL. wolfPSA already provides the TF-PSA-Crypto side (`psa_*`,
`mbedtls_pk_*`, `mbedtls_base64_*`, `mbedtls_md_*`, `mbedtls_psa_crypto_free`,
`mbedtls/platform.h`).

Build wolfPSA with `MBEDTLS_COMPAT=1` as in [Build](#build). Applications
then use `-I<wolfPSA>/wolfpsa`, `-I<wolfPSA>/wolfpsa/mbedtls_compat` and
`-I<wolfPSA>/build/include`, and link `libwolfpsa.a`, in place of Mbed TLS's
libraries. The headers include no wolfSSL header. `libwolfpsa.so` has the
layer too, and can take the place of all three of Mbed TLS's shared
libraries. Its link uses GNU ld options (`--version-script`), as on Linux.

Applications that support only Mbed TLS 3.x define `WOLFPSA_MBEDTLS_3` when
they compile, for the Mbed TLS 3.6 API of the same library. Most of the
3.6-only API is still to come.

To run the compatibility tests:

```
make MBEDTLS_COMPAT=1 mbedtls-compat-test
```

See [docs/mbedtls-compatibility.md](docs/mbedtls-compatibility.md) for the
supported functions, what is coming soon, the known differences from Mbed TLS,
and the build and test details.

## Build

wolfPSA requires a C99 compiler, as TF-PSA-Crypto and Mbed TLS do.

wolfPSA compiles wolfCrypt, and with `MBEDTLS_COMPAT=1` wolfSSL's TLS, from a
wolfSSL source tree. By default this is `../wolfssl`, a clone of wolfSSL
master next to this repository:

```
git clone https://github.com/wolfSSL/wolfssl ../wolfssl
```

wolfPSA master needs wolfSSL 5.9.6 or later and is tested against wolfSSL
master and `v5.9.6-stable`. To use a wolfSSL tree elsewhere, set
`WOLFSSL_PATH`, for example `make WOLFSSL_PATH=~/src/wolfssl`.

Build with the Mbed TLS API:

```
make MBEDTLS_COMPAT=1
```

Or with the PSA Crypto API only:

```
make
```

Options, which can be combined (`make help` lists them all):

- `ASAN=1`: AddressSanitizer build.
- `DES3=1` (`WOLFPSA_DES3`): accept 3DES keys. wolfCrypt's software 3DES is
  not constant time, so by default `psa_import_key()` returns
  `PSA_ERROR_NOT_SUPPORTED` for them, and a 3DES key already in the store can
  only be exported or destroyed. Zephyr has `CONFIG_WOLFPSA_DES3`. This covers
  PSA keys only: wolfCrypt's 3DES stays in the build, and the Mbed TLS layer
  uses it to decrypt PKCS#8 keys. To remove it, replace `#undef NO_DES3` in
  `user_settings.h` with `#define NO_DES3`.
- `MBEDTLS_THREADING_C=1`: thread-safe build, as Mbed TLS with
  `MBEDTLS_THREADING_C`: wolfCrypt without `SINGLE_THREADED`, a mutex around
  the key store (`WOLFPSA_THREAD_SAFE`, see `src/psa_lock.h`) and the
  TF-PSA-Crypto threading API in `mbedtls/threading.h`, on pthreads.
  Applications define `MBEDTLS_THREADING_C` too, as in their Mbed TLS
  configuration, and link with `-pthread`.

The build generates the `PSA_WANT_*` macros from the wolfCrypt configuration
into `$(BUILD_DIR)/include/crypto_config_generated.h` (`build/include` by
default), using python3. Set `PYTHON` to use another interpreter. Code that
includes `<psa/crypto.h>` needs that directory on its include path next to
`wolfpsa/`, and builds only after `make` has generated the header.

`PSA_WANT_WITHOUT` removes an algorithm from the PSA surface while wolfCrypt
keeps its primitive, for example when the application seals with one-shot
AES-GCM but should not offer GCM through PSA:
`make PSA_WANT_WITHOUT=PSA_WANT_ALG_GCM`. It takes `PSA_WANT_ALG_GCM`,
`PSA_WANT_ALG_CCM`, `PSA_WANT_ALG_CCM_STAR_NO_TAG` (CTR stays),
`PSA_WANT_ALG_CHACHA20_POLY1305`, `PSA_WANT_ALG_SP800_108_COUNTER_HMAC` and
`PSA_WANT_ALG_SP800_108_COUNTER_CMAC`,
and that algorithm then returns `PSA_ERROR_NOT_SUPPORTED`. Every other algorithm follows the wolfCrypt
build, so turn it off there. 3DES also needs `DES3=1`.

`WOLFPSA_ECC_SP_DIRECT` runs P-256 ECDSA (randomized only), ECDH, key
generation and key import straight on wolfCrypt's SP code, so `ecc.c` and the
multi-precision math leave a P-256-only build. It keeps `ecc.c`'s checks: the
private key is in [1, n-1], public points are on the curve with coordinates
below p, and r and s are in [1, n-1]. It needs `WOLFSSL_HAVE_SP_ECC` and
`ECC_USER_CURVES` with every other curve off; `test/ecc-direct` is an example
configuration, and `wolfpsa/psa_p256.h` declares the same primitives for
code built into the same image.

Signing, RSA encryption and decryption and the `psa_aead_*()` calls accept an
output that overlaps an input, and may allocate a temporary buffer for it.
`psa_cipher_encrypt()`, `psa_cipher_decrypt()` and ECB or CBC
`psa_cipher_update()` return `PSA_ERROR_NOT_SUPPORTED` when the input overlaps
any part of the declared output buffer; the other cipher modes accept it in
`psa_cipher_update()`.

Signing may read its inputs and the signature buffer more than once. If another
thread or a client changes them during the call, the private key can leak. A
Secure service must sign from and into memory that its clients cannot write.

## Key store

By default, persistent keys are files in `./.store`. The environment variable
`WOLFPSA_TOKEN_PATH` names another directory, and the C define
`-DWOLFPSA_DEFAULT_TOKEN_PATH=/var/lib/app/keys` (without quotes) changes the
default. wolfPSA creates the directory for the current user only, but not the
directories above it. Zephyr builds keep keys in secure storage instead (see
`zephyr/README.md`), and `WOLFPSA_CUSTOM_STORE` replaces the file store with
your own.

The file store refuses a directory that another account can change, and returns
`PSA_ERROR_STORAGE_FAILURE`:

- The store directory itself must not be a symbolic link or a junction.
- On POSIX systems, the directory and every directory above it have to belong to
  the current user or root and must not be writable by group or others. Above
  the store, a sticky directory such as `/tmp` is fine.
- On Windows, only the current user, the system and administrators may change
  the directory. Other accounts may add files to the directories above it, but
  not rename, delete or take over any of them, or write to a junction in the
  path. Folders created directly under `C:\` usually let every logged-in user
  rename them, so put the store below the user profile instead.

On Windows, the store path must not be only a drive, such as `D:`, or end in a
space or in a name with a trailing dot, such as `keys.`. wolfPSA checks the path
as written and the directory it finally resolves to. If the target of a junction
contains another junction, the directories in between are not checked, so avoid
such paths.

wolfPSA does not create or destroy keys with the read-only lifetime
(`PSA_KEY_PERSISTENCE_READ_ONLY`). To remove one that an older version created,
delete its record from the store: `psa_key_<id>_0000000000000000`, with the key
id as 16 hexadecimal digits, in the file store.

An RSA key that an older version imported in a SubjectPublicKeyInfo or PKCS#8
wrapper still works, but `psa_export_key()` returns it with the wrapper. Import
the key again to store it as PKCS#1.

A store that an older version created on Windows keeps the permissions it
inherited. If wolfPSA refuses the directory because of them, or other accounts
can read it, copy the keys to a new directory. Stop the application, then run
these commands in `cmd.exe` as administrator. `NEW` and `OLD` stand for the full
paths of the two directories, and `ACCOUNT` for the account that runs wolfPSA:

```
mkdir "NEW"
icacls "NEW" /inheritance:r /grant:r "ACCOUNT:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
copy "OLD\psa_key_*" "NEW"
```

Only that account and administrators (`*S-1-5-32-544`) can access the copies. Set
`WOLFPSA_TOKEN_PATH` to the new directory and delete the old one.

## Repository layout

- `src/` : wolfPSA implementation sources.
- `wolfpsa/` : public headers.
- `user_settings.h` : configuration header.
- `Makefile` : build for `libwolfpsa.a`.

`WOLFPSA_AEAD_BORROW` lets one-shot GCM and CCM read the caller's AAD and
message in place instead of copying them, which saves a message-sized buffer.
Define it only when nothing else can change those buffers during the call,
for example a Secure service whose inputs sit in its own memory. Outputs that
partly overlap the input or overlap the AAD still take the copying path.

`WOLFPSA_GCM_ONESHOT_STREAM` runs one-shot GCM on the GCM stream, so an image
linked with `-ffunction-sections -Wl,--gc-sections` drops `wc_AesGcmEncrypt()`
and `wc_AesGcmDecrypt()` unless other code calls them. It also builds
`wolfPSA_AesGcmEncrypt()` and `wolfPSA_AesGcmDecrypt()` for other code in the
same image. It needs `WOLFSSL_AESGCM_STREAM` and software GCM: ports that run
GCM whole in hardware, and `WOLF_CRYPTO_CB_FIND`, stop the build. With a
crypto callback device selected, one-shot GCM still goes to the device whole.

`WOLFPSA_AEAD_STREAM_AAD` feeds multipart GCM and ChaCha20-Poly1305 AAD into
the cipher as `psa_aead_update_ad()` receives it, so the operation holds no
copy of the AAD however long it is. `psa_aead_update()` then needs an output
buffer, as the PSA Crypto API requires: the buffered mode that takes a NULL
output and emits everything from `psa_aead_finish()` is refused.

## Testing (PSA Architecture Test Suite)

See `test-psa-api/README.md` for instructions on how to run the tests.

### Current PSA crypto test results (wolfSSL v5.9.6-stable):

```
************ Crypto Suite Report ************
TOTAL TESTS     : 78
TOTAL PASSED    : 65
TOTAL SIM ERROR : 0
TOTAL FAILED    : 0
TOTAL SKIPPED   : 13
******************************************
```


## License

See `COPYING`.

## ChangeLog

See `CHANGELOG.md`.
