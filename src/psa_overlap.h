/* psa_overlap.h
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


#ifndef WOLFPSA_OVERLAP_H
#define WOLFPSA_OVERLAP_H

#include <stddef.h>
#include <stdint.h>

/* Compared as uintptr_t: relational tests on pointers into different objects
 * are undefined (C99 6.5.8p5). */
static inline int wolfpsa_overlap(const void *a, size_t a_len, const void *b,
                                  size_t b_len)
{
    uintptr_t x = (uintptr_t)a;
    uintptr_t y = (uintptr_t)b;

    if (a == NULL || b == NULL || a_len == 0 || b_len == 0) {
        return 0;
    }
    return (x <= y) ? (y - x < a_len) : (x - y < b_len);
}

#endif /* WOLFPSA_OVERLAP_H */
