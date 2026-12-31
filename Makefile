# Simple static build for wolfPSA. make help lists the "## " lines: options
# and targets.

## WOLFSSL_PATH=dir: wolfSSL source tree, default ../wolfssl
WOLFSSL_PATH ?= ../wolfssl
USER_SETTINGS_PATH ?= $(CURDIR)/wolfpsa
PSA_INCLUDE ?=

BUILD_DIR ?= build
OBJDIR := $(BUILD_DIR)/obj
OBJDIR_PIC := $(BUILD_DIR)/obj.pic
LIBNAME := libwolfpsa.a
SHLIBNAME := libwolfpsa.so
EXPORT_MAP := $(CURDIR)/wolfpsa.map

CC ?= cc
AR ?= ar
RANLIB ?= ranlib

SRC := $(wildcard src/*.c src/mbedtls/*.c)
OBJ := $(patsubst src/%.c,$(OBJDIR)/%.o,$(SRC))
OBJ_PIC := $(patsubst src/%.c,$(OBJDIR_PIC)/%.o,$(SRC))

WOLFCRYPT_SRC := \
	$(WOLFSSL_PATH)/wolfcrypt/src/aes.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/ascon.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/asn.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/chacha.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/chacha20_poly1305.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/cmac.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/coding.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/cpuid.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/cryptocb.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/curve25519.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/curve448.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/des3.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/dsa.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/ecc.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/ecc_fp.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/ed25519.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/ed448.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/error.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/fe_low_mem.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/fe_operations.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/ge_low_mem.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/ge_operations.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/fe_448.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/ge_448.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/hash.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/hmac.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/integer.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/kdf.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/logging.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/md5.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/memory.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/poly1305.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/pwdbased.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/random.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/ripemd.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/rsa.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/sha.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/sha256.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/sha3.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/sha512.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/signature.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/sp_c32.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/sp_c64.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/sp_int.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/sp_x86_64.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/tfm.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/wc_encrypt.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/wc_lms.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/wc_lms_impl.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/wc_mldsa.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/wc_mlkem.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/wc_mlkem_poly.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/wc_port.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/wc_slhdsa.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/wc_xmss.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/wc_xmss_impl.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/wolfentropy.c \
	$(WOLFSSL_PATH)/wolfcrypt/src/wolfmath.c

WOLFCRYPT_OBJ := $(patsubst $(WOLFSSL_PATH)/wolfcrypt/src/%.c,$(OBJDIR)/wolfcrypt_%.o,$(WOLFCRYPT_SRC))
WOLFCRYPT_OBJ_PIC := $(patsubst $(WOLFSSL_PATH)/wolfcrypt/src/%.c,$(OBJDIR_PIC)/wolfcrypt_%.o,$(WOLFCRYPT_SRC))

## MBEDTLS_COMPAT=1: add the Mbed TLS 4.x and 3.6 API, for mbedtls-compat-*
# The TLS, X.509 and network API, on wolfSSL's TLS compiled from WOLFSSL_PATH
# like wolfCrypt. See src/mbedtls/.
WOLFSSL_TLS_SRC :=
ifeq ($(MBEDTLS_COMPAT),1)
CPPFLAGS += -DWOLFPSA_MBEDTLS_COMPAT -I$(CURDIR)/wolfpsa/mbedtls_compat
WOLFSSL_TLS_SRC := $(addprefix $(WOLFSSL_PATH)/src/,internal.c keys.c ssl.c \
	tls.c tls13.c wolfio.c)
endif
WOLFSSL_TLS_OBJ := $(patsubst $(WOLFSSL_PATH)/src/%.c,$(OBJDIR)/wolfssl_%.o, \
	$(WOLFSSL_TLS_SRC))
WOLFSSL_TLS_OBJ_PIC := $(patsubst $(WOLFSSL_PATH)/src/%.c, \
	$(OBJDIR_PIC)/wolfssl_%.o,$(WOLFSSL_TLS_SRC))

## MBEDTLS_THREADING_C=1: thread safe library, as in Mbed TLS
# See user_settings.h. Applications define MBEDTLS_THREADING_C too.
ifeq ($(MBEDTLS_THREADING_C),1)
CPPFLAGS += -DMBEDTLS_THREADING_C
LDFLAGS += -pthread
endif

# Changing one of these options rebuilds every object
OPTIONS_STAMP := $(BUILD_DIR)/options_$(if \
	$(filter 1,$(MBEDTLS_COMPAT)),compat,nocompat)_$(if \
	$(filter 1,$(MBEDTLS_THREADING_C)),threads,nothreads)_$(if \
	$(filter 1,$(ASAN)),asan,noasan)_$(if \
	$(filter 1,$(DES3)),des3,nodes3)

WOLFSSL_CPPFLAGS ?= -DWOLFSSL_USER_SETTINGS

CPPFLAGS += -I$(WOLFSSL_PATH) -I$(USER_SETTINGS_PATH) \
	-I$(CURDIR) -I$(CURDIR)/wolfpsa -I$(CURDIR)/src -I$(BUILD_DIR)/include \
	$(WOLFSSL_CPPFLAGS)
ifneq ($(strip $(PSA_INCLUDE)),)
CPPFLAGS += -I$(PSA_INCLUDE)
endif

DEPFLAGS := -MMD -MP
CFLAGS ?= -O2
WARNFLAGS ?= -Wall -Wextra -Werror
CFLAGS += $(WARNFLAGS)
## DEBUG=1: build with -ggdb
DEBUG_FLAGS :=
ifeq ($(DEBUG),1)
DEBUG_FLAGS = -ggdb
endif
## ASAN=1: build with AddressSanitizer
SANITIZE_FLAGS :=
ifeq ($(ASAN),1)
SANITIZE_FLAGS = -fsanitize=address
endif
## AES_FAST=1: faster AES, not constant time
# Waives the PSA constant-time AES requirement and takes wolfCrypt's faster
# T-table core instead. See src/psa_config.h.
ifeq ($(AES_FAST),1)
CPPFLAGS += -DWOLFPSA_AES_FAST
endif
## DES3=1: accept 3DES keys, not constant time in software
ifeq ($(DES3),1)
CPPFLAGS += -DWOLFPSA_DES3
endif
## ENROLLMENT_ALG=1: Mbed TLS enrollment algorithm on volatile keys
ifeq ($(ENROLLMENT_ALG),1)
CPPFLAGS += -DWOLFPSA_ENROLLMENT_ALG
endif
CFLAGS += $(DEBUG_FLAGS) $(SANITIZE_FLAGS)
LDFLAGS += $(SANITIZE_FLAGS)

# gcov coverage (make cov): instrument the library and the unit tests, run
# the tests, and emit an HTML report of which lines of src/*.c they cover.
# The unit tests link the instrumented shared library, so the runtime .gcda
# files land next to the PIC objects in build/obj.pic.
COV_DIR := build/coverage
COV_COMPAT_DIR := $(BUILD_DIR)/cov-compat
# Removed before and after the coverage run, for a later plain build
COV_BUILD := $(OBJDIR) $(OBJDIR_PIC) $(COV_COMPAT_DIR) $(LIBNAME) \
	$(SHLIBNAME)
# One line per failed test step
COV_FAILED := $(BUILD_DIR)/.cov-failed
# For --gcov-ignore-errors and --merge-mode-functions
GCOVR_MIN := 6
OPEN_CMD := $(shell command -v open >/dev/null 2>&1 && echo open || echo xdg-open)
ifeq ($(COV),1)
CFLAGS += --coverage
LDFLAGS += --coverage
endif

.PHONY: all clean psa-objects unit-run run-tests cov covclean \
	want-surface-test help

## all: build libwolfpsa.a and libwolfpsa.so
all: $(LIBNAME) $(SHLIBNAME)

## psa-objects: compile wolfPSA's own sources only
# Compile only wolfPSA's own sources, skipping the wolfCrypt sources pulled
# in from WOLFSSL_PATH. Used by build-config-matrix lanes that exercise a
# configuration where wolfPSA's own exclusions are the point and the
# bundled wolfCrypt sources are out of scope.
psa-objects: $(OBJ)

# Made again, so that objects of another MBEDTLS_COMPAT build are not kept
$(LIBNAME): $(OBJ) $(WOLFCRYPT_OBJ) $(WOLFSSL_TLS_OBJ)
	rm -f $@
	$(AR) rcs $@ $^
	$(RANLIB) $@

$(SHLIBNAME): $(OBJ_PIC) $(WOLFCRYPT_OBJ_PIC) $(WOLFSSL_TLS_OBJ_PIC) \
		$(EXPORT_MAP)
	$(CC) -shared -Wl,--version-script,$(EXPORT_MAP) -Wl,-Bsymbolic-functions -o $@ $(filter-out $(EXPORT_MAP),$^) $(LDFLAGS)

# Build the PSA_WANT_* macros based on what the wolfCrypt build supports.
# Consumers of <psa/crypto.h> add $(BUILD_DIR)/include to the include path.
PSA_CONFIG := $(BUILD_DIR)/include/crypto_config_generated.h
PYTHON ?= python3

$(PSA_CONFIG): FORCE
	@mkdir -p $(dir $@)
	$(PYTHON) tools/gen-crypto-config.py \
		$(foreach w,$(PSA_WANT_WITHOUT),--without $(w)) $@ "$(CC)" \
		tools/psa_want_probe.c $(CPPFLAGS) $(CFLAGS)

$(OBJ) $(OBJ_PIC) $(WOLFCRYPT_OBJ) $(WOLFCRYPT_OBJ_PIC) $(WOLFSSL_TLS_OBJ) \
		$(WOLFSSL_TLS_OBJ_PIC): $(PSA_CONFIG)

FORCE:

## want-surface-test: build and run psa_want_surface_test
want-surface-test: $(LIBNAME) $(SHLIBNAME)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $(BUILD_DIR)/psa_want_surface_test \
		test/psa_server/psa_want_surface_test.c $(LIBNAME) $(LDFLAGS) \
		-lpthread -lm
	$(BUILD_DIR)/psa_want_surface_test

$(OBJ) $(WOLFCRYPT_OBJ) $(WOLFSSL_TLS_OBJ) $(OBJ_PIC) $(WOLFCRYPT_OBJ_PIC) \
		$(WOLFSSL_TLS_OBJ_PIC): $(OPTIONS_STAMP)

$(OPTIONS_STAMP):
	@mkdir -p $(@D)
	rm -f $(BUILD_DIR)/options_*
	touch $@

$(OBJDIR)/%.o: src/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -c $< -o $@

$(OBJDIR)/wolfcrypt_%.o: $(WOLFSSL_PATH)/wolfcrypt/src/%.c
	@mkdir -p $(OBJDIR)
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -c $< -o $@

$(OBJDIR_PIC)/%.o: src/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -fPIC -c $< -o $@

$(OBJDIR_PIC)/wolfcrypt_%.o: $(WOLFSSL_PATH)/wolfcrypt/src/%.c
	@mkdir -p $(OBJDIR_PIC)
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -fPIC -c $< -o $@

$(OBJDIR)/wolfssl_%.o: $(WOLFSSL_PATH)/src/%.c
	@mkdir -p $(OBJDIR)
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -c $< -o $@

$(OBJDIR_PIC)/wolfssl_%.o: $(WOLFSSL_PATH)/src/%.c
	@mkdir -p $(OBJDIR_PIC)
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -fPIC -c $< -o $@

# The unit tests. The servers (psa_tls_client, psa_tls_server) and the
# benchmark are not unit tests and are not listed.
UNIT_TESTS := psa_api_test \
	psa_crypto_init_test \
	psa_aead_multipart_test \
	psa_copy_key_narrowing_test \
	psa_ecc_bit_inference_test \
	psa_des3_stack_scrub_test \
	psa_ecc_curve_id_test \
	psa_random_size_test \
	psa_rsa_pss_interop_test \
	psa_mldsa_test \
	psa_slhdsa_test \
	psa_mlkem_test \
	psa_xof_test \
	psa_key_wrap_test \
	psa_sign_context_test \
	psa_lms_xmss_verify_test \
	psa_ascon_xchacha_test \
	psa_sp800_108_test \
	psa_14_misc_test \
	psa_xof_input_wrap_test \
	psa_pbkdf2_cmac_test \
	psa_input_checks_test \
	psa_kdf_input_key_test \
	psa_ecc_verify_curve_test \
	psa_ecc_ecdh_curve_test \
	psa_xof_output_wrap_test \
	psa_kdf_length_check_test \
	psa_kdf_expand_context_test \
	psa_kdf_error_state_test \
	psa_kdf_repeat_step_test \
	psa_kdf_psk_to_ms_size_test \
	psa_mldsa_det_sign_test \
	psa_mldsa_any_hash_test \
	psa_ecc_curve_caps_test \
	psa_xof_no_backend_test \
	psa_ecc_sig_len_test \
	psa_rsa_status_test \
	psa_rsa_4096_test \
	psa_xof_set_context_test \
	psa_cipher_inplace_test \
	psa_operation_state_test \
	psa_cipher_overlap_test \
	psa_buffer_overlap_test \
	psa_des3_pkcs7_test \
	psa_aead_call_order_test \
	psa_eddsa_mont_export_test \
	psa_eddsa_mont_gen_test \
	psa_pure_eddsa_context_test \
	psa_sign_hash_eddsa_test \
	psa_key_infer_bits_test \
	psa_cipher_oneshot_len_test \
	psa_reset_outputs_test \
	psa_pqc_export_seed_test \
	psa_key_declared_bits_test \
	psa_import_key_probe_test \
	psa_cxx_headers_test \
	psa_store_commit_test \
	psa_store_read_open_test \
	psa_store_dir_validation_test \
	psa_devid_cryptocb_test \
	psa_enrollment_alg_test \
	psa_kdf_zeroize_output_test \
	psa_import_zero_length_test \
	psa_import_key_data_test \
	psa_copy_key_cross_lifetime_test \
	psa_zero_capacity_buffer_test \
	psa_want_surface_test \
	psa_tf_psa_extra_test \
	psa_aead_gcm_short_tag_test \
	psa_tf_psa_pk_test \
	psa_tf_psa_base64_test \
	psa_tf_psa_md_test \
	psa_tf_psa_threading_test \
	psa_track_memory_test

## run-tests: run the unit tests, already built
# From the repo root: psa_rsa_pss_interop_test reads its certificate relative
# to the root.
run-tests:
	@for t in $(UNIT_TESTS); do \
	    echo "=== $$t ==="; \
	    rm -rf .store test/.store; \
	    ./test/$$t || exit 1; \
	done

## unit-run: build the library and the unit tests, run them
unit-run: all
	@$(MAKE) -C test $(UNIT_TESTS)
	@$(MAKE) run-tests

## MBEDTLS_PATH=dir: Mbed TLS tree for unit, programs and cov, or a clone
## WRAP=cmd: compat test programs run under cmd, like valgrind
## mbedtls-compat-test: unit, programs and suite
## mbedtls-compat-unit: our own tests of the Mbed TLS API
## mbedtls-compat-programs: Mbed TLS's sample programs, with wolfSSL peers
## mbedtls-compat-suite: Mbed TLS's ssl tests, as we modified them
## mbedtls-compat-suite-ref: the modified ssl tests, on Mbed TLS itself
## mbedtls-compat-suite-patch: save the clone's edits to mbedtls.patch
## mbedtls-compat-freertos: FreeRTOS's MQTT TLS demo, against mosquitto
## mbedtls-compat-libgit2: libgit2's online tests, on its Mbed TLS backend
## mbedtls-compat-curl: curl's test suite, on its Mbed TLS backend
## mbedtls-compat-ixwebsocket: IXWebSocket's tests, on its Mbed TLS backend
## mbedtls-compat-openldap: OpenLDAP's TLS tests (MBEDTLS_THREADING_C=1)
## mbedtls-compat-gauche: Gauche's TLS test (MBEDTLS_THREADING_C=1)
## mbedtls-compat-eepp: eepp's TLS tests (MBEDTLS_THREADING_C=1)
## mbedtls-compat-mongoose: mongoose's unit tests, against mosquitto
## mbedtls-compat-openvpn: OpenVPN's make check (root or sudo, /dev/net/tun)
MBEDTLS_COMPAT_MAKE = $(MAKE) -C test/mbedtls_compat WOLFPSA_PATH=$(CURDIR) \
	WOLFPSA_LIB=$(abspath $(LIBNAME)) WOLFPSA_SHLIB=$(abspath $(SHLIBNAME)) \
	WOLFSSL_PATH=$(abspath $(WOLFSSL_PATH)) \
	$(if $(MBEDTLS_PATH),MBEDTLS_PATH=$(abspath $(MBEDTLS_PATH))) \
	BUILD_DIR=$(abspath $(BUILD_DIR))/mbedtls_compat \
	PSA_CONFIG_DIR=$(abspath $(dir $(PSA_CONFIG))) \
	WOLFSSL_FLAGS="-DWOLFPSA_MBEDTLS_COMPAT -I$(abspath $(WOLFSSL_PATH)) \
		-I$(abspath $(USER_SETTINGS_PATH)) $(WOLFSSL_CPPFLAGS)" \
	SANITIZE_FLAGS="$(SANITIZE_FLAGS)" WOLFPSA_LDFLAGS="$(LDFLAGS)"
# mbedtls-compat-<name> runs <name> in test/mbedtls_compat. These test
# libwolfpsa.a, MBEDTLS_COMPAT_SHARED libwolfpsa.so; suite-ref and
# suite-patch use neither.
MBEDTLS_COMPAT_TESTS := $(addprefix mbedtls-compat-,test unit programs suite \
	freertos libgit2 curl ixwebsocket openldap mongoose openvpn)
MBEDTLS_COMPAT_SHARED := $(addprefix mbedtls-compat-,gauche eepp)
MBEDTLS_COMPAT_TARGETS := $(MBEDTLS_COMPAT_TESTS) $(MBEDTLS_COMPAT_SHARED) \
	$(addprefix mbedtls-compat-,suite-ref suite-patch)
.PHONY: $(MBEDTLS_COMPAT_TARGETS)
ifeq ($(MBEDTLS_COMPAT),1)
$(MBEDTLS_COMPAT_TESTS): $(LIBNAME)
$(MBEDTLS_COMPAT_SHARED): $(SHLIBNAME)
$(MBEDTLS_COMPAT_TARGETS): mbedtls-compat-%:
	$(MBEDTLS_COMPAT_MAKE) $*
else
$(MBEDTLS_COMPAT_TARGETS):
	@echo "Run make MBEDTLS_COMPAT=1 $@"; exit 1
endif

## MBEDTLS_COMPAT=0: cov without the Mbed TLS compat unit tests
## cov: unit and compat unit test coverage, in build/coverage
# Build everything with gcov instrumentation, run the unit tests, and emit an
# HTML coverage report for src/*.c (the bundled wolfCrypt sources are
# excluded by the -f filter). The instrumented objects are dropped once the
# report exists: a later non-coverage build would otherwise reuse them and
# fail to link (undefined __gcov_init). The report itself is kept. A test
# failure is recorded and re-raised at the end rather than aborting the
# recipe, so the drop always happens. The Mbed TLS compat unit tests run
# too, on a library of their own in build/cov-compat, with the Mbed TLS
# clone of the mbedtls-compat-* targets. Some tests build the library in
# other configurations, where a function can start at another line, so
# gcovr reports those separately.
cov:
	@v=$$(gcovr --version 2>/dev/null | \
	    sed -n 's/^gcovr \([0-9]*\)\..*/\1/p'); \
	if [ "$${v:-0}" -lt $(GCOVR_MIN) ]; then \
	    echo "make cov needs gcovr $(GCOVR_MIN).0 or later"; \
	    exit 1; \
	fi
	@rm -rf $(COV_BUILD) $(COV_DIR) $(COV_FAILED)
	@$(MAKE) -C test clean
	@$(MAKE) all COV=1
	@$(MAKE) -C test $(UNIT_TESTS) COV=1
	@$(MAKE) run-tests || echo "unit tests" >> $(COV_FAILED)
ifneq ($(MBEDTLS_COMPAT),0)
	@$(MAKE) mbedtls-compat-unit MBEDTLS_COMPAT=1 \
	    BUILD_DIR=$(COV_COMPAT_DIR) LIBNAME=$(COV_COMPAT_DIR)/$(LIBNAME) \
	    MBEDTLS_CLONE=$(abspath $(BUILD_DIR))/mbedtls_compat/mbedtls \
	    COV=1 || echo "Mbed TLS compat unit tests" >> $(COV_FAILED)
endif
	@mkdir -p $(COV_DIR)
	@echo "[COV] gcovr html"
	@gcovr -r . -f '^src/.*\.c$$' test $(BUILD_DIR) \
	    --gcov-ignore-errors=no_working_dir_found \
	    --merge-mode-functions=separate \
	    --html-medium-threshold 60 \
	    --html-high-threshold 80 \
	    --html-details -o $(COV_DIR)/index.html \
	    --print-summary > $(COV_DIR)/summary.txt
	@cat $(COV_DIR)/summary.txt
	@echo "[COV] report: $(COV_DIR)/index.html"
	@echo "[COV] dropping instrumented objects"
	@rm -rf $(COV_BUILD)
	@$(MAKE) -C test clean
	@if [ -n "$$DISPLAY" ] || [ -n "$$WAYLAND_DISPLAY" ] || \
	    [ "$$(uname -s)" = "Darwin" ]; then \
	    $(OPEN_CMD) $(COV_DIR)/index.html || true; \
	fi
	@if [ -f $(COV_FAILED) ]; then \
	    sed 's/.*/[COV] & FAILED (report above is still valid)/' \
	        $(COV_FAILED); \
	    rm -f $(COV_FAILED); \
	    exit 1; \
	fi

## covclean: remove gcov files and the coverage report
covclean:
	find $(wildcard $(OBJDIR) $(OBJDIR_PIC) $(COV_COMPAT_DIR)) test \
	    \( -name '*.gcda' -o -name '*.gcno' \) -delete
	rm -rf $(COV_DIR)

## clean: remove the build directory and the libraries
clean:
	rm -rf $(BUILD_DIR) $(LIBNAME) $(SHLIBNAME)

## help: list these options and targets
help:
	@awk '/^## / { i = index($$0, ": "); n = substr($$0, 4, i - 4); \
		l = sprintf("  %-27s %s\n", n, substr($$0, i + 2)); \
		if (n ~ /=/) o = o l; else t = t l } \
		END { printf "Options:\n%sTargets:\n%s", o, t }' \
		$(firstword $(MAKEFILE_LIST))

-include $(OBJ:.o=.d) $(WOLFCRYPT_OBJ:.o=.d) $(WOLFSSL_TLS_OBJ:.o=.d)
-include $(OBJ_PIC:.o=.d) $(WOLFCRYPT_OBJ_PIC:.o=.d) \
	$(WOLFSSL_TLS_OBJ_PIC:.o=.d)

## slhdsa-verify-only-test: verify a known SLH-DSA signature in a verify-only build
.PHONY: slhdsa-verify-only-test
slhdsa-verify-only-test:
	$(MAKE) BUILD_DIR=$(abspath $(BUILD_DIR)/slhdsa-verify-only) \
		LIBNAME=$(abspath $(BUILD_DIR)/slhdsa-verify-only/libwolfpsa.a) \
		WOLFSSL_CPPFLAGS="$(WOLFSSL_CPPFLAGS) -DWOLFSSL_SLHDSA_VERIFY_ONLY" \
		$(abspath $(BUILD_DIR)/slhdsa-verify-only/libwolfpsa.a)
	$(CC) $(CFLAGS) -Iwolfpsa -I$(BUILD_DIR)/slhdsa-verify-only/include \
		test/psa_server/psa_slhdsa_test.c \
		$(BUILD_DIR)/slhdsa-verify-only/libwolfpsa.a $(LDFLAGS) -lm \
		-o $(BUILD_DIR)/slhdsa-verify-only/psa_slhdsa_test
	$(BUILD_DIR)/slhdsa-verify-only/psa_slhdsa_test \
		test/psa_server/slhdsa_shake128s_fixture.bin
