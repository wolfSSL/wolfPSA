/* demo_config.h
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

/* MQTT_Basic_TLS demo settings: a local broker on 8883 whose CA the build
 * generates (ca_pem.h). Otherwise as in the Windows simulator's file.
 */

#ifndef DEMO_CONFIG_H
#define DEMO_CONFIG_H

#include "FreeRTOS.h"

#include "logging_levels.h"
#ifndef LIBRARY_LOG_NAME
    #define LIBRARY_LOG_NAME    "MQTTDemo"
#endif
#ifndef LIBRARY_LOG_LEVEL
    #define LIBRARY_LOG_LEVEL    LOG_INFO
#endif
#define SdkLog(message)    vLoggingPrintf message
#include "logging_stack.h"

#include "ca_pem.h"

#define democonfigMQTT_BROKER_ENDPOINT   "localhost"
#define democonfigMQTT_BROKER_PORT       (8883)
#define democonfigROOT_CA_PEM            DEMO_CA_PEM

#define democonfigDISABLE_SNI            (pdFALSE)
#define democonfigDEMO_STACKSIZE         configMINIMAL_STACK_SIZE
#define democonfigNETWORK_BUFFER_SIZE    (1024U)

UBaseType_t uxRand(void);
BaseType_t xPlatformIsNetworkUp(void);

#endif /* DEMO_CONFIG_H */
