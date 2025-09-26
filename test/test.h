/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/* Minimal test helpers.  Output is TAP-like; the exit status is the failures. */
#ifndef RP_TEST_H
#define RP_TEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int t_count, t_failed;
static const char *t_name = "test";

#define T_BEGIN(n) (t_name = (n), setvbuf(stdout, NULL, _IONBF, 0))

#define CHECK(c) do { \
	t_count++; \
	if (!(c)) { \
		t_failed++; \
		printf("not ok - %s:%d: %s\n", __FILE__, __LINE__, #c); \
	} \
} while (0)

#define CHECK_INT(a, b) do { \
	long t_a = (long)(a), t_b = (long)(b); \
	t_count++; \
	if (t_a != t_b) { \
		t_failed++; \
		printf("not ok - %s:%d: %s == %s (%ld vs %ld)\n", __FILE__, \
		    __LINE__, #a, #b, t_a, t_b); \
	} \
} while (0)

#define CHECK_STR(a, b) do { \
	const char *t_a = (a), *t_b = (b); \
	t_count++; \
	if (t_a == NULL || t_b == NULL ? t_a != t_b : strcmp(t_a, t_b) != 0) { \
		t_failed++; \
		printf("not ok - %s:%d: %s == %s (\"%s\" vs \"%s\")\n", \
		    __FILE__, __LINE__, #a, #b, t_a != NULL ? t_a : "(null)", \
		    t_b != NULL ? t_b : "(null)"); \
	} \
} while (0)

static int
t_done(void)
{
	printf("# %s: %d checks, %d failed\n", t_name, t_count, t_failed);
	return t_failed != 0;
}

#endif
