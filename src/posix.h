/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Feature-test macros.  Every source file includes this header before any
 * system header so that POSIX.1-2008 interfaces are declared in strict C99
 * mode.  No GNU extensions are requested.
 */
#ifndef RP_POSIX_H
#define RP_POSIX_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#endif
