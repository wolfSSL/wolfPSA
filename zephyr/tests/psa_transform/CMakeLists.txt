# Copyright (C) 2026 wolfSSL Inc.
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(wolfpsa_psa_persistent)

target_sources(app PRIVATE src/main.c)
# For zephyr/secure_storage/its/store.h
target_include_directories(app PRIVATE
  ${ZEPHYR_BASE}/subsys/secure_storage/include/internal)
