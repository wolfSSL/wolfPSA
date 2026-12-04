/* wolfpsa_mbedtls_config.h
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

/* MBEDTLS_CONFIG_FILE for the FreeRTOS transport. wolfPSA has no
 * mbedtls/mbedtls_config.h; its settings come from build_info.h. The
 * transport gets task.h through FreeRTOS's own Mbed TLS config, as here.
 */

#include "FreeRTOS.h"
#include "task.h"
#include "mbedtls/build_info.h"
