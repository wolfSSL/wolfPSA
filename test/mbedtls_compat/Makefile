# Build and run the Mbed TLS compatibility tests. Run by the mbedtls-compat-*
# targets in the wolfPSA root (make help there), which set the paths, all
# absolute.

ifeq ($(and $(WOLFPSA_PATH),$(BUILD_DIR)),)
$(error Run make MBEDTLS_COMPAT=1 mbedtls-compat-test in the wolfPSA root)
endif

CFLAGS ?= -O2
# Sources from other repositories build without -Werror. A mismatch with
# Mbed TLS's pointer types fails, as it does by default from GCC 14.
WARNFLAGS ?= -Wall -Werror=incompatible-pointer-types

# Tests use the layer in libwolfpsa.a, or in WOLFPSA_SHLIB when an
# application loads it from a shared library. WOLFPSA_LDFLAGS has what its
# build needs at link, such as -fsanitize=address with ASAN=1, and
# SANITIZE_FLAGS what the tests need to compile with it. PSA_CONFIG_DIR has
# the generated PSA_WANT_* header.
WOLFPSA_LIB := $(WOLFPSA_PATH)/libwolfpsa.a
WOLFPSA_SHLIB := $(WOLFPSA_PATH)/libwolfpsa.so
LAYER_FLAGS := -I$(WOLFPSA_PATH)/wolfpsa \
	-I$(WOLFPSA_PATH)/wolfpsa/mbedtls_compat -I$(PSA_CONFIG_DIR)
LAYER_LIBS := $(WOLFPSA_LIB) -lm $(WOLFPSA_LDFLAGS)
ifeq ($(MBEDTLS_THREADING_C),1)
LAYER_FLAGS += -DMBEDTLS_THREADING_C
LAYER_LIBS += -pthread
endif
# For projects that link Mbed TLS with -L and -l: its library names, links to
# libwolfpsa.a, in a directory without libwolfpsa.so
LAYER_SHIM := $(BUILD_DIR)/shim
LAYER_SHIM_LIBS := $(addprefix $(LAYER_SHIM)/lib, \
	$(addsuffix .a,mbedtls mbedx509 mbedcrypto))

# Mbed TLS 4.x: MBEDTLS_PATH, or by default a shallow clone of MBEDTLS_REF,
# the release in MBEDTLS_VERSION_STRING
MBEDTLS_URL := https://github.com/Mbed-TLS/mbedtls.git
MBEDTLS_REF := mbedtls-4.3.0
MBEDTLS_CLONE := $(BUILD_DIR)/mbedtls
MBEDTLS_PATH ?= $(MBEDTLS_CLONE)
# Named with the ref, so a new MBEDTLS_REF clones again
MBEDTLS_STAMP := $(MBEDTLS_CLONE)-$(MBEDTLS_REF)

# Mbed TLS's test data
DATA := $(MBEDTLS_PATH)/framework/data_files
# Our own tests of the Mbed TLS API
UNIT := $(addprefix $(BUILD_DIR)/,x509_crt_test pk_test pem_test ssl_test \
	timing_test error_test version_test mbedtls3_test)

# The peers are the wolfSSL example server and client, from a wolfSSL
# configured out of tree from WOLFSSL_PATH, so they do not depend on wolfPSA's
# settings
WOLFSSL_BUILD := $(BUILD_DIR)/wolfssl
# DTLS for udp_proxy. Mbed TLS's test CA test-ca2.crt has NULL ECDSA
# parameters, which ssl_server sends in its chain.
WOLFSSL_CONFIG := --enable-static --disable-shared --enable-dtls \
	CPPFLAGS=-DWOLFSSL_ECC_SIGALG_PARAMS_NULL_ALLOWED
WOLFSSL_SERVER := $(WOLFSSL_BUILD)/examples/server/server
WOLFSSL_CLIENT := $(WOLFSSL_BUILD)/examples/client/client

# Mbed TLS migration guide client
CLIENT := $(BUILD_DIR)/client-tls-mbedtls
# Mbed TLS sample programs, built unchanged from MBEDTLS_PATH
PROGRAMS := $(addprefix $(BUILD_DIR)/programs/ssl/,mini_client ssl_client1 \
	ssl_server ssl_fork_server)
# Threads, with MBEDTLS_THREADING_C=1
ifeq ($(MBEDTLS_THREADING_C),1)
PROGRAMS += $(BUILD_DIR)/programs/ssl/ssl_pthread_server
endif
PROGRAMS += $(BUILD_DIR)/programs/x509/load_roots \
	$(BUILD_DIR)/programs/x509/crl_app \
	$(BUILD_DIR)/programs/util/pem2der \
	$(BUILD_DIR)/tf-psa-crypto/programs/psa/key_ladder_demo \
	$(BUILD_DIR)/programs/test/udp_proxy
# strerror, run on each error code in the headers
PROGRAMS += $(BUILD_DIR)/programs/util/strerror
# Mbed TLS test certificates, data only. certs.c and the generated
# test_certs.h build against the headers of their Mbed TLS tree, CERTS_TREE:
# MBEDTLS_PATH for unit and programs, the clone for the suite.
CERTS := $(BUILD_DIR)/certs.o
CERTS_H := $(BUILD_DIR)/include/test/test_certs.h
MBEDTLS_FLAGS = -I$(@D)/include $(addprefix -I$(CERTS_TREE)/,include \
	tests/include $(addprefix tf-psa-crypto/,include core \
		drivers/builtin/include))

# Mbed TLS's ssl suite: the cases in cases.txt, on the clone and its patch
SUITE := $(CURDIR)/ssl_suite
SUITE_BUILD := $(BUILD_DIR)/ssl_suite
SUITE_PATCHED := $(MBEDTLS_CLONE)-patched
SUITE_NAME := $(SUITE_BUILD)/test_suite_ssl_public
SUITE_HELPERS := $(addprefix $(SUITE_BUILD)/,helpers.o random.o \
	threading_helpers.o test_memory.o)
SUITE_OBJS := $(SUITE_NAME).o $(SUITE_BUILD)/ssl_helpers.o \
	$(SUITE_BUILD)/ssl_helpers_port.o $(SUITE_BUILD)/psa_crypto_helpers.o \
	$(SUITE_HELPERS)
SUITE_CERTS := $(SUITE_BUILD)/certs.o
SUITE_CERTS_H := $(SUITE_BUILD)/include/test/test_certs.h
SUITE_TEMPLATES := $(MBEDTLS_CLONE)/tf-psa-crypto/tests/suites
# wolfPSA's headers first; Mbed TLS's public headers are not on the path.
# TEST_WOLFPSA leaves out the helpers' calls that wolfPSA does not have yet.
# Cases depend on the X.509 options, which wolfPSA does not define since it
# lacks the functions they enable.
SUITE_FLAGS := $(LAYER_FLAGS) -DTEST_WOLFPSA -DMBEDTLS_X509_USE_C \
	-DMBEDTLS_X509_RSASSA_PSS_SUPPORT -I$(SUITE) -I$(SUITE)/shim \
	$(addprefix -I$(MBEDTLS_CLONE)/,framework/tests/include tests/include \
		tf-psa-crypto/tests/include framework/tests/src) \
	-idirafter $(MBEDTLS_CLONE)/tf-psa-crypto/core
# grep -F options for headers in Mbed TLS's public include directories
SUITE_PUBLIC_HEADERS := $(foreach d,include tf-psa-crypto/include, \
	-e '$(MBEDTLS_CLONE)/$(d)/')
# The same suite and ssl_helpers_port.c on Mbed TLS's CMake build of the clone
REF_BUILD := $(BUILD_DIR)/ssl_suite_ref
REF_NAME := $(REF_BUILD)/test_suite_ssl_public

# FreeRTOS's coreMQTT Basic TLS demo and its Mbed TLS transport, built
# unchanged with WOLFPSA_MBEDTLS_3 on the FreeRTOS POSIX port. Our platform
# files are in freertos/, the FreeRTOS sources come from freertos/fetch.sh.
FREERTOS := $(CURDIR)/freertos
FREERTOS_BUILD := $(BUILD_DIR)/freertos
FREERTOS_SRC := $(FREERTOS_BUILD)/src
FREERTOS_STAMP := $(FREERTOS_SRC).stamp
FREERTOS_DEMO := $(FREERTOS_BUILD)/mqtt_basic_tls
# Our CA, and another CA the demo must reject
FREERTOS_CERTS := $(addsuffix /ca_pem.h,$(FREERTOS_BUILD) \
	$(FREERTOS_BUILD)/other)
FREERTOS_KERNEL := $(FREERTOS_SRC)/FreeRTOS-Kernel
FREERTOS_POSIX := $(FREERTOS_KERNEL)/portable/ThirdParty/GCC/Posix
FREERTOS_PLUS := $(FREERTOS_SRC)/FreeRTOS/FreeRTOS-Plus
FREERTOS_TRANSPORT := \
	$(FREERTOS_PLUS)/Source/Application-Protocols/network_transport
FREERTOS_MQTT_DEMO := $(FREERTOS_PLUS)/Demo/coreMQTT_Windows_Simulator
FREERTOS_MQTT := $(FREERTOS_SRC)/coreMQTT/source
FREERTOS_BACKOFF := $(FREERTOS_SRC)/backoffAlgorithm/source
FREERTOS_SRCS := $(FREERTOS)/main.c $(FREERTOS)/tcp_sockets_posix.c \
	$(FREERTOS_MQTT_DEMO)/MQTT_Basic_TLS/DemoTasks/BasicTLSMQTTExample.c \
	$(addprefix $(FREERTOS_TRANSPORT)/,transport_mbedtls.c \
		mbedtls_bio_tcp_sockets_wrapper.c) \
	$(addprefix $(FREERTOS_MQTT)/,core_mqtt.c core_mqtt_state.c \
		core_mqtt_serializer.c core_mqtt_serializer_private.c \
		core_mqtt_prop_serializer.c core_mqtt_prop_deserializer.c) \
	$(FREERTOS_BACKOFF)/backoff_algorithm.c \
	$(addprefix $(FREERTOS_KERNEL)/,tasks.c queue.c list.c \
		portable/MemMang/heap_4.c) \
	$(FREERTOS_POSIX)/port.c $(FREERTOS_POSIX)/utils/wait_for_event.c
FREERTOS_INCS := $(FREERTOS) $(FREERTOS_BUILD) $(FREERTOS_KERNEL)/include \
	$(FREERTOS_POSIX) $(FREERTOS_POSIX)/utils $(FREERTOS_MQTT_DEMO)/Common \
	$(FREERTOS_PLUS)/Source/Utilities/logging $(FREERTOS_TRANSPORT) \
	$(FREERTOS_TRANSPORT)/tcp_sockets_wrapper/include \
	$(FREERTOS_MQTT)/include $(FREERTOS_MQTT)/interface \
	$(FREERTOS_BACKOFF)/include

# libgit2's online tests on its Mbed TLS backend, with the 3.6 API. Its own
# SHA-1 and SHA-256, no NTLM, which needs DES and MD4.
LIBGIT2_URL := https://github.com/libgit2/libgit2.git
LIBGIT2_REF := v1.9.7
LIBGIT2 := $(BUILD_DIR)/libgit2
LIBGIT2_SRC := $(LIBGIT2)/src
LIBGIT2_STAMP := $(LIBGIT2_SRC)-$(LIBGIT2_REF)
LIBGIT2_BUILD := $(LIBGIT2)/build
LIBGIT2_TESTS := $(LIBGIT2_BUILD)/libgit2_tests
LIBGIT2_OPTS := -DCMAKE_BUILD_TYPE=Debug -DBUILD_SHARED_LIBS=OFF \
	-DBUILD_CLI=OFF -DUSE_HTTPS=mbedTLS -DUSE_SHA1=CollisionDetection \
	-DUSE_SHA256=Builtin -DUSE_NTLMCLIENT=OFF -DUSE_SSH=OFF \
	-DUSE_GSSAPI=OFF -DUSE_BUNDLED_ZLIB=ON \
	-DMBEDTLS_INCLUDE_DIR=$(WOLFPSA_PATH)/wolfpsa/mbedtls_compat \
	-DMBEDTLS_LIBRARY=$(LAYER_SHIM)/libmbedtls.a \
	-DMBEDX509_LIBRARY=$(LAYER_SHIM)/libmbedx509.a \
	-DMBEDCRYPTO_LIBRARY=$(LAYER_SHIM)/libmbedcrypto.a

# curl's test suite on its Mbed TLS backend, with curl's optional libraries
# off. No default CAs: the tests use their own, and curl would load the
# system's on every connection.
CURL_URL := https://github.com/curl/curl.git
CURL_REF := curl-8_23_0
CURL_SRC := $(BUILD_DIR)/curl/src
CURL_STAMP := $(CURL_SRC)-$(CURL_REF)
CURL_BUILD := $(BUILD_DIR)/curl/build
CURL_OPTS := -DCMAKE_BUILD_TYPE=Debug -DENABLE_DEBUG=ON \
	-DBUILD_SHARED_LIBS=OFF -DCURL_USE_MBEDTLS=ON \
	-DCURL_USE_PKGCONFIG=OFF -DCURL_USE_LIBPSL=OFF -DCURL_USE_LIBSSH2=OFF \
	-DUSE_LIBIDN2=OFF -DUSE_NGHTTP2=OFF -DCURL_ZLIB=OFF -DCURL_BROTLI=OFF \
	-DCURL_ZSTD=OFF -DCURL_DISABLE_LDAP=ON \
	-DCURL_CA_BUNDLE=none -DCURL_CA_PATH=none \
	-DMBEDTLS_INCLUDE_DIR=$(WOLFPSA_PATH)/wolfpsa/mbedtls_compat \
	-DMBEDTLS_LIBRARY=$(WOLFPSA_LIB) -DMBEDX509_LIBRARY=$(WOLFPSA_LIB) \
	-DMBEDCRYPTO_LIBRARY=$(WOLFPSA_LIB)
# runtests.pl options: no valgrind
CURL_TFLAGS := -n

# Without stunnel, curl's tests skip TLS and still pass
ifneq ($(filter curl,$(MAKECMDGOALS)),)
ifeq ($(shell command -v stunnel4 || command -v stunnel),)
$(error curl's TLS tests need stunnel)
endif
endif

# IXWebSocket's tests on its Mbed TLS backend, built for the 4.x API and, with
# WOLFPSA_MBEDTLS_3, for the 3.6 API
IXWEBSOCKET_URL := https://github.com/machinezone/IXWebSocket.git
IXWEBSOCKET_REF := v13.0.0
IXWEBSOCKET := $(BUILD_DIR)/ixwebsocket
IXWEBSOCKET_SRC := $(IXWEBSOCKET)/src
IXWEBSOCKET_STAMP := $(IXWEBSOCKET_SRC)-$(IXWEBSOCKET_REF)
IXWEBSOCKET_BUILDS := $(addprefix $(IXWEBSOCKET)/,mbedtls4 mbedtls3)
IXWEBSOCKET_CONFIGS := $(addsuffix /configured,$(IXWEBSOCKET_BUILDS))
IXWEBSOCKET_TESTS := $(addsuffix /test/IXSocketTLSServerTest, \
	$(IXWEBSOCKET_BUILDS))
IXWEBSOCKET_OPTS := -DCMAKE_BUILD_TYPE=Debug -DUSE_TLS=ON -DUSE_MBED_TLS=ON \
	-DUSE_TEST=ON -DUSE_ZLIB=OFF -DMBEDTLS_FOUND=ON \
	-DMBEDTLS_INCLUDE_DIRS=$(WOLFPSA_PATH)/wolfpsa/mbedtls_compat \
	-DMBEDTLS_LIBRARIES=$(WOLFPSA_LIB)

# IXWebSocket's tests run TLS servers in threads
ifneq ($(filter ixwebsocket,$(MAKECMDGOALS)),)
ifneq ($(MBEDTLS_THREADING_C),1)
$(error IXWebSocket's tests need MBEDTLS_THREADING_C=1)
endif
endif

# OpenLDAP from openldap/fetch.sh, with the fixes in openldap/*.patch
OPENLDAP := $(CURDIR)/openldap
OPENLDAP_SRC := $(BUILD_DIR)/openldap-src
OPENLDAP_STAMP := $(OPENLDAP_SRC).stamp
OPENLDAP_BUILD := $(BUILD_DIR)/openldap
# Made once build.sh has built it all. build.sh removes the directory first.
OPENLDAP_DONE := $(OPENLDAP_BUILD)/build.done

# Gauche from gauche/fetch.sh, its TLS module rfc.tls.mbed on WOLFPSA_SHLIB
GAUCHE := $(CURDIR)/gauche
GAUCHE_SRC := $(BUILD_DIR)/gauche-src
GAUCHE_STAMP := $(GAUCHE_SRC).stamp
GAUCHE_BUILD := $(BUILD_DIR)/gauche
# Made once build.sh has built it all. build.sh removes the directory first.
GAUCHE_DONE := $(GAUCHE_BUILD)/build.done

# eepp and premake from eepp/fetch.sh, built in place, eepp on WOLFPSA_SHLIB
EEPP := $(CURDIR)/eepp
EEPP_DIR := $(BUILD_DIR)/eepp
EEPP_STAMP := $(EEPP_DIR).stamp
EEPP_TESTS := $(EEPP_DIR)/eepp/bin/unit_tests/eepp-unit_tests

# mongoose's unit tests on its Mbed TLS backend, built for the 4.x API and,
# with WOLFPSA_MBEDTLS_3, for the 3.6 API. The options of its own Makefile, no
# IPv6 as in its CI, and a local MQTT broker. NO_ABORT: run all tests after a
# failure. NO_SNTP_CHECK: SNTP has no TLS, and needs public servers.
MONGOOSE_URL := https://github.com/cesanta/mongoose.git
MONGOOSE_REF := 7.24
MONGOOSE := $(BUILD_DIR)/mongoose
MONGOOSE_SRC := $(MONGOOSE)/src
MONGOOSE_STAMP := $(MONGOOSE_SRC)-$(MONGOOSE_REF)
MONGOOSE_TESTS := $(addprefix $(MONGOOSE)/,mbedtls4/unit_test \
	mbedtls3/unit_test)
MONGOOSE_OPTS := -DMG_TLS=MG_TLS_MBED -DMG_ENABLE_LINES -DMG_ENABLE_SSI=1 \
	-DMG_ENABLE_ASSERT=1 -DMG_ENABLE_IPV6=0 -DMG_ENABLE_MDASH=1 \
	-DMQTT_LOCALHOST -DNO_SNTP_CHECK -DNO_ABORT

# OpenVPN from openvpn/fetch.sh, with the changes in openvpn/*.patch, on the
# 4.x API
OPENVPN := $(CURDIR)/openvpn
OPENVPN_SRC := $(BUILD_DIR)/openvpn-src
OPENVPN_STAMP := $(OPENVPN_SRC).stamp
OPENVPN_BUILD := $(BUILD_DIR)/openvpn
# Made once build.sh has built it all. build.sh removes the directory first.
OPENVPN_DONE := $(OPENVPN_BUILD)/build.done
# ASan walks frame pointers to record an allocation's stack. Without them,
# it stops before the test function OpenVPN's leak suppressions match.
OPENVPN_CFLAGS := -g -fno-omit-frame-pointer $(CFLAGS) $(SANITIZE_FLAGS) \
	$(WARNFLAGS)

# $(call run_suite,title,check.py options) runs the suite $< from the clone's
# tests/, for the .data's ../framework/data_files paths. check.py compares
# each case with cases.txt, and the exit status with the outcomes.
# exitcode=23 makes ASan exit 23 on an error or leak, instead of 1 as for a
# failed case. 23 is arbitrary: any value other than 0 or 1 works.
define run_suite
@rm -f $(dir $<)outcome.csv
@echo "$(1), $(MBEDTLS_REF)"
cd $(MBEDTLS_CLONE)/tests && ASAN_OPTIONS=$$ASAN_OPTIONS:exitcode=23 \
	MBEDTLS_TEST_OUTCOME_FILE=$(dir $<)outcome.csv $(WRAP) $< \
	$(SUITE_NAME).datax > $<.log 2>&1; \
	python3 $(SUITE)/check.py $(2) $(SUITE)/cases.txt \
		$(dir $<)outcome.csv $$? || { echo "Log: $<.log"; exit 1; }
endef

# $(call link,flags,libraries) links the C source and objects among the
# prerequisites
link = $(CC) $(1) $(CPPFLAGS) $(CFLAGS) $(SANITIZE_FLAGS) $(WARNFLAGS) \
	-o $@ $(filter %.c %.o,$^) $(LDFLAGS) $(2)

# $(call clone,dir,url,ref) makes dir a shallow clone of ref. It removes the
# files named dir-*, such as the stamp of another ref.
define clone
rm -rf $(1) $(1)-*
git init -q $(1)
git -C $(1) fetch -q --depth 1 $(2) $(3)
git -C $(1) checkout -q FETCH_HEAD
endef

# $(call cmake_layer,lang) has the CMake options for another project's
# sources in lang, C or CXX: the layer's headers, and the libraries
# libwolfpsa.a needs, after it on the link line
LAYER_DEPS = $(filter-out $(WOLFPSA_LIB),$(LAYER_LIBS))
cmake_layer = -DCMAKE_$(1)_FLAGS="$(LAYER_FLAGS)" \
	-DCMAKE_$(1)_STANDARD_LIBRARIES="$(LAYER_DEPS)"

# $(call cmake_config,src,options) configures the build in $(@D), and touches
# $@, its stamp. A stamp, not CMakeCache.txt: CMake writes the cache even
# when configure fails, and configures again when the cache is touched.
define cmake_config
cmake -S $(1) -B $(@D) $(2) || { rm -f $@; exit 1; }
touch $@
endef

# Used by programs.sh
export BUILD_DIR WOLFSSL_PATH WOLFSSL_SERVER WOLFSSL_CLIENT MBEDTLS_PATH \
	MBEDTLS_THREADING_C WOLFPSA_PATH PSA_CONFIG_DIR
# With ASAN=1: let a preloaded library, such as faketime's, come first
ASAN_LINK_ORDER := verify_asan_link_order=0
export ASAN_OPTIONS := $(if $(ASAN_OPTIONS),$(ASAN_OPTIONS):)$(ASAN_LINK_ORDER)
# select.py and check.py import cases.py: no __pycache__ in the source tree
export PYTHONDONTWRITEBYTECODE := 1

.PHONY: test unit programs suite suite-ref suite-patch freertos libgit2 \
	curl ixwebsocket openldap gauche eepp mongoose openvpn data-check \
	wolfssl-check FORCE

# Everything that tests wolfPSA
test: unit programs suite

unit: $(UNIT) | data-check
	@fails=0; for t in $(UNIT); do \
		(cd $(DATA) && $(WRAP) $$t) || fails=$$((fails + 1)); \
	done; \
	[ $$fails -eq 0 ] || { echo "$$fails of $(words $(UNIT)) failed"; exit 1; }

programs: $(CLIENT) $(PROGRAMS) $(WOLFSSL_SERVER) $(WOLFSSL_CLIENT) | \
		data-check
	./programs.sh

suite: $(SUITE_NAME)
	$(call run_suite,Mbed TLS ssl suite)

# Run our modified suite on Mbed TLS's own libraries. Every case must pass,
# which shows the ported helpers still test what upstream's do.
suite-ref: $(REF_NAME)
	$(call run_suite,Mbed TLS ssl suite on Mbed TLS,--all-pass)

# The FreeRTOS demo against mosquitto, needs openssl for the certificates
freertos: $(FREERTOS_DEMO) $(FREERTOS_CERTS)
	sh $(FREERTOS)/run.sh $(FREERTOS_BUILD)

# libgit2's online tests, against public servers. Needs curl, which run.sh
# uses to skip the suites whose servers are down.
libgit2: $(LIBGIT2_TESTS)
	sh $(CURDIR)/libgit2/run.sh $<

# curl's test-ci target, needs perl, openssl and stunnel
curl: $(CURL_BUILD)/src/curl
	TFLAGS='$(CURL_TFLAGS)' cmake --build $(CURL_BUILD) --target test-ci

# IXWebSocket's tests for each API, need openssl for their certificates
ixwebsocket: $(IXWEBSOCKET_TESTS)
	@fails=0; for b in $(IXWEBSOCKET_BUILDS); do \
		echo "IXWebSocket, $$(basename $$b) API"; \
		ctest --test-dir $$b --output-on-failure || \
			fails=$$((fails + 1)); \
	done; \
	[ $$fails -eq 0 ]

# OpenLDAP's TLS tests on localhost; the key pins need openssl
openldap: $(OPENLDAP_DONE)
	sh $(OPENLDAP)/run.sh $(OPENLDAP_BUILD)

# Gauche's TLS test, a server thread and clients on localhost. With ASAN=1:
# Gauche's collector does not scan ASan's fake stack, and leaves objects to
# finalizers, which do not run at exit.
gauche: ASAN_OPTIONS := \
	$(ASAN_OPTIONS):detect_stack_use_after_return=0:detect_leaks=0
gauche: $(GAUCHE_DONE)
	sh $(GAUCHE)/run.sh $(GAUCHE_BUILD)

# eepp's TLS tests against openssl s_server on localhost
eepp: $(EEPP_TESTS)
	sh $(EEPP)/run.sh $(EEPP_DIR)

# mongoose's unit tests for each API, need mosquitto and curl
mongoose: $(MONGOOSE_TESTS)
	sh $(CURDIR)/mongoose/run.sh $(MONGOOSE)

# OpenVPN's make check on localhost, needs root or sudo, and /dev/net/tun
openvpn: $(OPENVPN_DONE)
	+sh $(OPENVPN)/run.sh $(OPENVPN_BUILD)

# Saves the clone's changes to mbedtls.patch, below its license lines. A
# clone that only unit or programs used has none.
suite-patch:
	@if git -C $(MBEDTLS_CLONE) diff --quiet HEAD; then \
		echo "No changes in $(MBEDTLS_CLONE)"; exit 1; \
	fi
	@mkdir -p $(SUITE_BUILD)
	{ sed '/^diff --git/,$$d' $(SUITE)/mbedtls.patch; \
		git -C $(MBEDTLS_CLONE) -c diff.suppressBlankEmpty=true \
		diff --no-ext-diff HEAD; } > $(SUITE_BUILD)/mbedtls.patch
	mv $(SUITE_BUILD)/mbedtls.patch $(SUITE)/mbedtls.patch
	touch $(SUITE_PATCHED)

data-check:
	@if [ ! -f $(DATA)/server5.crt ]; then \
		echo "$(DATA) not found, run git submodule update --init" \
			"in $(MBEDTLS_PATH)"; \
		exit 1; \
	fi

# Tests with wolfSSL's headers and options as for libwolfpsa.a
$(addprefix $(BUILD_DIR)/,x509_crt_test ssl_test mbedtls3_test pk_test \
	pem_test): \
	LAYER_FLAGS += $(WOLFSSL_FLAGS) -I$(WOLFPSA_PATH) \
	-DWOLFSSL_CERTS_DIR='"$(WOLFSSL_PATH)/certs"'

# The Mbed TLS 3.6 API, which applications choose with WOLFPSA_MBEDTLS_3
$(BUILD_DIR)/mbedtls3_test: LAYER_FLAGS += -DWOLFPSA_MBEDTLS_3

$(CLIENT): client-tls-mbedtls.c
$(UNIT): $(BUILD_DIR)/%: %.c
$(PROGRAMS): $(BUILD_DIR)/%: $(MBEDTLS_PATH)/%.c
$(PROGRAMS): override CPPFLAGS += -I$(MBEDTLS_PATH)/tests/include
# crl_app checks for these, which wolfPSA does not define. It calls no bignum
# or RSA function.
$(BUILD_DIR)/programs/x509/crl_app: override CPPFLAGS += -DMBEDTLS_BIGNUM_C \
	-DMBEDTLS_RSA_C
$(addprefix $(BUILD_DIR)/programs/ssl/,ssl_client1 ssl_server \
	ssl_fork_server ssl_pthread_server): $(CERTS)
$(CLIENT) $(UNIT) $(PROGRAMS): $(WOLFPSA_LIB)
	@mkdir -p $(@D)
	$(call link,$(LAYER_FLAGS),$(LAYER_LIBS))

$(LAYER_SHIM_LIBS): $(WOLFPSA_LIB)
	@mkdir -p $(@D)
	ln -sf $< $@

$(CERTS) $(CERTS_H): CERTS_TREE := $(MBEDTLS_PATH)
$(SUITE_CERTS) $(SUITE_CERTS_H): CERTS_TREE := $(MBEDTLS_CLONE)
$(SUITE_CERTS_H): $(MBEDTLS_STAMP)
$(CERTS_H) $(SUITE_CERTS_H):
	@mkdir -p $(@D)
	PYTHONPATH=$(CERTS_TREE)/framework/scripts python3 \
		$(CERTS_TREE)/framework/scripts/generate_test_cert_macros.py \
		--output $@

$(CERTS): $(MBEDTLS_PATH)/tests/src/certs.c $(CERTS_H)
$(SUITE_CERTS): $(MBEDTLS_CLONE)/tests/src/certs.c $(SUITE_CERTS_H)
$(CERTS) $(SUITE_CERTS):
	$(CC) $(MBEDTLS_FLAGS) $(CPPFLAGS) $(CFLAGS) $(SANITIZE_FLAGS) \
		$(WARNFLAGS) -c -o $@ $(filter %.c,$^)

$(MBEDTLS_STAMP):
	$(call clone,$(MBEDTLS_CLONE),$(MBEDTLS_URL),$(MBEDTLS_REF))
	git -C $(MBEDTLS_CLONE) submodule update -q --init --depth 1
	touch $@

ifeq ($(MBEDTLS_PATH),$(MBEDTLS_CLONE))
$(PROGRAMS) $(CERTS) $(CERTS_H): $(MBEDTLS_STAMP)
data-check: | $(MBEDTLS_STAMP)
endif
# Files from the clone exist once it is made
.PRECIOUS: $(MBEDTLS_CLONE)/%
$(MBEDTLS_CLONE)/%: | $(MBEDTLS_STAMP) ;

# A newer patch resets the clone, dropping edits made there
$(SUITE_PATCHED): $(SUITE)/mbedtls.patch $(MBEDTLS_STAMP)
	git -C $(MBEDTLS_CLONE) reset -q --hard
	git -C $(MBEDTLS_CLONE) apply $<
	touch $@

# One recipe writes the .c and the .datax
$(SUITE_NAME).datax: $(SUITE_NAME).c ;
$(SUITE_NAME).c: $(SUITE)/select.py $(SUITE)/cases.py $(SUITE)/cases.txt \
		$(SUITE_PATCHED)
	@mkdir -p $(@D)
	python3 $< $(SUITE)/cases.txt $(MBEDTLS_CLONE)/tests/suites $(@D)
	python3 $(MBEDTLS_CLONE)/framework/scripts/generate_test_code.py \
		-f $(SUITE_NAME).function -d $(SUITE_NAME).data \
		-t $(SUITE_TEMPLATES)/main_test.function \
		-p $(SUITE_TEMPLATES)/host_test.function -s $(SUITE_TEMPLATES) \
		--helpers-file $(SUITE_TEMPLATES)/helpers.function -o $(@D)

$(SUITE_HELPERS): $(SUITE_BUILD)/%.o: $(MBEDTLS_CLONE)/framework/tests/src/%.c
$(SUITE_BUILD)/ssl_helpers.o: \
	$(MBEDTLS_CLONE)/tests/src/test_helpers/ssl_helpers.c
$(SUITE_BUILD)/ssl_helpers_port.o: $(SUITE)/ssl_helpers_port.c
$(SUITE_BUILD)/psa_crypto_helpers.o: $(SUITE)/shim/psa_crypto_helpers.c
$(SUITE_NAME).o: $(SUITE_NAME).c
# The header's static functions include some for cases left out
$(SUITE_NAME).o: WARNFLAGS += -Wno-unused-function
$(SUITE_OBJS): $(SUITE_PATCHED)
	@mkdir -p $(@D)
	$(CC) $(SUITE_FLAGS) $(CPPFLAGS) $(CFLAGS) $(SANITIZE_FLAGS) \
		$(WARNFLAGS) -MD -MP -c -o $@ $(filter %.c,$^)
	@hdrs=$$(sed -n 's/:$$//p' $(@:.o=.d) | \
		grep -F $(SUITE_PUBLIC_HEADERS) | sort -u); \
	if [ -n "$$hdrs" ]; then \
		echo "$$hdrs"; \
		echo "$@: uses Mbed TLS's public headers"; rm $@; exit 1; \
	fi

$(SUITE_NAME): $(SUITE_OBJS) $(SUITE_CERTS) $(WOLFPSA_LIB) \
		$(SUITE_NAME).datax
	$(call link,,$(LAYER_LIBS))

# Mbed TLS's CMake build needs tf-psa-crypto's own framework submodule, and
# Python's jinja2 and jsonschema
$(REF_BUILD)/CMakeCache.txt: $(MBEDTLS_STAMP) | $(SUITE_PATCHED)
	git -C $(MBEDTLS_CLONE) submodule update -q --init --depth 1 --recursive
	cmake -S $(SUITE) -B $(REF_BUILD) -DCMAKE_BUILD_TYPE=Release \
		-DMBEDTLS_DIR=$(MBEDTLS_CLONE) -DSUITE_C=$(SUITE_NAME).c

# CMake tracks the sources
$(REF_NAME): $(REF_BUILD)/CMakeCache.txt $(SUITE_NAME).datax FORCE
	+cmake --build $(REF_BUILD) --target $(@F)

-include $(SUITE_OBJS:.o=.d)

# A changed fetch.sh fetches again
$(FREERTOS_STAMP): $(FREERTOS)/fetch.sh
	rm -rf $(FREERTOS_SRC)
	sh $< $(FREERTOS_SRC)
	touch $@

.PRECIOUS: $(FREERTOS_SRC)/%
$(FREERTOS_SRC)/%: | $(FREERTOS_STAMP) ;

$(FREERTOS_CERTS): $(FREERTOS)/certs.sh
	sh $< $(@D)

$(FREERTOS_DEMO): LAYER_FLAGS += -DWOLFPSA_MBEDTLS_3 \
	-DMBEDTLS_CONFIG_FILE='"wolfpsa_mbedtls_config.h"' \
	$(addprefix -I,$(FREERTOS_INCS))
# The demo keeps its topics in uint8_t arrays
$(FREERTOS_DEMO): WARNFLAGS += -Wno-pointer-sign
$(FREERTOS_DEMO): $(FREERTOS_SRCS) $(wildcard $(FREERTOS)/*.h) \
		$(FREERTOS_BUILD)/ca_pem.h $(WOLFPSA_LIB)
	$(call link,$(LAYER_FLAGS),$(LAYER_LIBS) -pthread)

$(LIBGIT2_STAMP):
	$(call clone,$(LIBGIT2_SRC),$(LIBGIT2_URL),$(LIBGIT2_REF))
	touch $@

# Configured again for a new library, whose options can change LAYER_FLAGS
$(LIBGIT2_BUILD)/configured: LAYER_FLAGS += -DWOLFPSA_MBEDTLS_3
$(LIBGIT2_BUILD)/configured: $(LIBGIT2_STAMP) $(LAYER_SHIM_LIBS) Makefile
	$(call cmake_config,$(LIBGIT2_SRC),$(LIBGIT2_OPTS) $(call cmake_layer,C))

# CMake tracks the sources, not the library it links with -l
$(LIBGIT2_TESTS): $(LIBGIT2_BUILD)/configured FORCE
	rm -f $@
	+cmake --build $(LIBGIT2_BUILD) --target libgit2_tests

$(CURL_STAMP):
	$(call clone,$(CURL_SRC),$(CURL_URL),$(CURL_REF))
	touch $@

# Configured again for a new library, whose options can change LAYER_FLAGS
$(CURL_BUILD)/configured: $(CURL_STAMP) $(WOLFPSA_LIB) Makefile
	$(call cmake_config,$(CURL_SRC),$(CURL_OPTS) $(call cmake_layer,C))

# CMake tracks the sources and libwolfpsa.a
$(CURL_BUILD)/src/curl: $(CURL_BUILD)/configured FORCE
	+cmake --build $(CURL_BUILD) --target all testdeps

$(IXWEBSOCKET_STAMP):
	$(call clone,$(IXWEBSOCKET_SRC),$(IXWEBSOCKET_URL),$(IXWEBSOCKET_REF))
	touch $@

# Configured again for a new library, whose options can change LAYER_FLAGS
$(IXWEBSOCKET)/mbedtls3/configured: LAYER_FLAGS += -DWOLFPSA_MBEDTLS_3
$(IXWEBSOCKET_CONFIGS): %/configured: $(IXWEBSOCKET_STAMP) $(WOLFPSA_LIB) \
		Makefile
	$(call cmake_config,$(IXWEBSOCKET_SRC),$(IXWEBSOCKET_OPTS) \
		$(call cmake_layer,C) $(call cmake_layer,CXX))

# CMake tracks the sources and libwolfpsa.a
$(IXWEBSOCKET_TESTS): %/test/IXSocketTLSServerTest: %/configured FORCE
	+cmake --build $*

# A changed fetch.sh or patch fetches again
$(OPENLDAP_STAMP): $(OPENLDAP)/fetch.sh $(wildcard $(OPENLDAP)/*.patch)
	rm -rf $(OPENLDAP_SRC)
	sh $< $(OPENLDAP_SRC)
	touch $@

# slapd's threads share a TLS config. A new libwolfpsa.a builds it all again.
$(OPENLDAP_DONE): $(OPENLDAP_STAMP) $(OPENLDAP)/build.sh $(LAYER_SHIM_LIBS)
	@if [ "$(MBEDTLS_THREADING_C)" != 1 ]; then \
		echo "Run with MBEDTLS_THREADING_C=1 for slapd's threads"; exit 1; \
	fi
	+CPPFLAGS="$(LAYER_FLAGS) -DWOLFPSA_MBEDTLS_3" \
		CFLAGS="-g $(CFLAGS) $(SANITIZE_FLAGS)" \
		LDFLAGS="-L$(LAYER_SHIM) $(WOLFPSA_LDFLAGS)" \
		sh $(OPENLDAP)/build.sh $(OPENLDAP_SRC) $(OPENLDAP_BUILD)
	touch $@

$(GAUCHE_STAMP): $(GAUCHE)/fetch.sh
	rm -rf $(GAUCHE_SRC)
	sh $< $(GAUCHE_SRC)
	touch $@

# The test's threads share the library. A new library builds it all again,
# as the module's structs come from wolfPSA's headers.
$(GAUCHE_DONE): $(GAUCHE_STAMP) $(GAUCHE)/build.sh $(WOLFPSA_SHLIB)
	@if [ "$(MBEDTLS_THREADING_C)" != 1 ]; then \
		echo "Run with MBEDTLS_THREADING_C=1 for the test's threads"; exit 1; \
	fi
	+MBEDTLS_CFLAGS="$(LAYER_FLAGS) -DWOLFPSA_MBEDTLS_3" \
		CFLAGS="-g $(CFLAGS) $(SANITIZE_FLAGS)" LDFLAGS="$(WOLFPSA_LDFLAGS)" \
		sh $(GAUCHE)/build.sh $(GAUCHE_SRC) $(GAUCHE_BUILD) $(WOLFPSA_SHLIB)
	touch $@

$(EEPP_STAMP): $(EEPP)/fetch.sh
	rm -rf $(EEPP_DIR)
	sh $< $(EEPP_DIR)
	touch $@

# eepp's own Mbed TLS has MBEDTLS_THREADING_C. Its makefiles follow changes to
# wolfPSA's headers.
$(EEPP_TESTS): $(EEPP_STAMP) $(EEPP)/build.sh $(WOLFPSA_SHLIB)
	@if [ "$(MBEDTLS_THREADING_C)" != 1 ]; then \
		echo "Run with MBEDTLS_THREADING_C=1, as eepp's Mbed TLS"; exit 1; \
	fi
	+CPPFLAGS="$(LAYER_FLAGS) -DWOLFPSA_MBEDTLS_3" CFLAGS="$(SANITIZE_FLAGS)" \
		CXXFLAGS="$(SANITIZE_FLAGS)" LDFLAGS="$(WOLFPSA_LDFLAGS)" \
		sh $(EEPP)/build.sh $(EEPP_DIR) $(WOLFPSA_SHLIB)
	touch $@

# packed_fs.c has the files the tests serve. CFLAGS for the tool that makes it.
$(MONGOOSE_STAMP):
	$(call clone,$(MONGOOSE_SRC),$(MONGOOSE_URL),$(MONGOOSE_REF))
	$(MAKE) -C $(MONGOOSE_SRC)/test packed_fs.c CFLAGS=
	touch $@

.PRECIOUS: $(MONGOOSE_SRC)/%
$(MONGOOSE_SRC)/%: | $(MONGOOSE_STAMP) ;

$(MONGOOSE)/mbedtls3/unit_test: LAYER_FLAGS += -DWOLFPSA_MBEDTLS_3
$(MONGOOSE_TESTS): $(addprefix $(MONGOOSE_SRC)/test/,mongoose.c unit_test.c \
		packed_fs.c) $(MONGOOSE_STAMP) $(WOLFPSA_LIB)
	@mkdir -p $(@D)
	$(call link,$(LAYER_FLAGS) $(MONGOOSE_OPTS),$(LAYER_LIBS) -pthread)

# A changed fetch.sh or patch fetches again
$(OPENVPN_STAMP): $(OPENVPN)/fetch.sh $(wildcard $(OPENVPN)/*.patch)
	rm -rf $(OPENVPN_SRC)
	sh $< $(OPENVPN_SRC)
	touch $@

# A new libwolfpsa.a or new flags build it all again
$(OPENVPN_DONE): $(OPENVPN_STAMP) $(OPENVPN)/build.sh $(WOLFPSA_LIB) Makefile
	+MBEDTLS_CFLAGS="$(LAYER_FLAGS)" MBEDTLS_LIBS="$(LAYER_LIBS)" \
		CFLAGS="$(OPENVPN_CFLAGS)" \
		LDFLAGS="$(WOLFPSA_LDFLAGS)" \
		sh $(OPENVPN)/build.sh $(OPENVPN_SRC) $(OPENVPN_BUILD)
	touch $@

# configure refuses a clone that is configured in place. autogen.sh only adds
# files git ignores.
wolfssl-check:
	@if [ -f $(WOLFSSL_PATH)/config.status ]; then \
		echo "Run make distclean in $(WOLFSSL_PATH)"; exit 1; \
	fi

$(WOLFSSL_PATH)/configure:
	cd $(@D) && ./autogen.sh

# Contains WOLFSSL_PATH. Another path starts the build again.
WOLFSSL_STAMP := $(WOLFSSL_BUILD).path
$(WOLFSSL_STAMP): FORCE
	@mkdir -p $(@D)
	@if [ "$$(cat $@ 2>/dev/null)" != "$(WOLFSSL_PATH)" ]; then \
		rm -rf $(WOLFSSL_BUILD); echo "$(WOLFSSL_PATH)" > $@; \
	fi

$(WOLFSSL_BUILD)/Makefile: Makefile $(WOLFSSL_STAMP) \
		$(WOLFSSL_PATH)/configure | wolfssl-check
	@mkdir -p $(@D)
	cd $(@D) && $(WOLFSSL_PATH)/configure CC="$(CC)" $(WOLFSSL_CONFIG)

# One make builds both, so the library is not built twice at once
$(WOLFSSL_CLIENT): $(WOLFSSL_SERVER)
$(WOLFSSL_SERVER): $(WOLFSSL_BUILD)/Makefile FORCE
	$(MAKE) -C $(WOLFSSL_BUILD) examples/server/server examples/client/client

FORCE:
