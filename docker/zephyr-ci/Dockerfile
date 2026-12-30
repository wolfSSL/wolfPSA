# Copyright (C) 2026 wolfSSL Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Zephyr workspace for building the wolfPSA samples and tests on native_sim.
# Uses the host gcc, so the Zephyr SDK is not included. The wolfSSL and wolfPSA
# modules are not included either: they are the code under test.
#
#   docker build --build-arg ZEPHYR_VERSION=v4.5.0 docker/zephyr-ci

FROM ubuntu:24.04

ARG ZEPHYR_VERSION
# Regular expressions, as the module names depend on the Zephyr version.
ARG WEST_FILTER="-.*,+mbedtls,+tf-psa-crypto.*"

ENV ZEPHYR_TOOLCHAIN_VARIANT=host \
    ZEPHYR_BASE=/workdir/zephyrproject/zephyr \
    PATH=/opt/venv/bin:$PATH

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y \
        --no-install-recommends \
        ca-certificates ccache cmake device-tree-compiler file g++ gcc git \
        gperf libc6-dev make ninja-build python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workdir/zephyrproject

RUN test -n "$ZEPHYR_VERSION" \
    && python3 -m venv /opt/venv \
    && pip install --no-cache-dir west \
    && west init --mr "$ZEPHYR_VERSION" -o=--depth=1 . \
    && west config manifest.project-filter -- "$WEST_FILTER" \
    && west update -n -o=--depth=1 \
    && pip install --no-cache-dir -r zephyr/scripts/requirements-base.txt \
    && west zephyr-export
