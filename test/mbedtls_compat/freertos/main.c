/* main.c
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

/* Linux main for FreeRTOS's coreMQTT Basic TLS demo on the FreeRTOS POSIX
 * port, in place of the Windows simulator's main.c.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>

#include "FreeRTOS.h"
#include "task.h"

extern void vStartSimpleMQTTDemo(void);

void vLoggingPrintf(const char* pcFormatString, ...)
{
    va_list args;

    va_start(args, pcFormatString);
    (void)vprintf(pcFormatString, args);
    va_end(args);
    (void)fflush(stdout);
}

UBaseType_t uxRand(void)
{
    UBaseType_t r = 0;

    if (getrandom(&r, sizeof(r), 0) != (ssize_t)sizeof(r)) {
        abort();
    }
    return r;
}

BaseType_t xPlatformIsNetworkUp(void)
{
    return pdTRUE;
}

void vAssertCalled(const char* file, unsigned long line)
{
    (void)fprintf(stderr, "assert failed: %s:%lu\n", file, line);
    abort();
}

int main(void)
{
    vStartSimpleMQTTDemo();
    vTaskStartScheduler();

    return 1;
}
