/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Writes N pairs of random version strings, one pair per line, for the
 * comparison with the vercmp oracle.  Usage: gen_vercmp N SEED
 * The pairs are partly unrelated and partly mutations of one base string, so
 * that near-equal cases are covered.
 */
#include "posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long long state;

static unsigned
rnd(unsigned n)
{
	state = state * 6364136223846793005ULL + 1442695040888963407ULL;
	return (unsigned)((state >> 33) % n);
}

static const char *words[] = {
	"a", "b", "c", "alpha", "beta", "rc", "pre", "r", "git", "svn", "p",
	"dev", "RC", "Beta", "x", "zz"
};
static const char *delims[] = { ".", ".", ".", "-", "_", "+", "~", "..", "." };

static void
gen(char *out, size_t cap)
{
	size_t n = 0;
	unsigned parts = 1 + rnd(5), i;

	out[0] = '\0';
	if (rnd(8) == 0)
		n += (size_t)snprintf(out + n, cap - n, "%u:", rnd(3));
	for (i = 0; i < parts; i++) {
		if (i > 0 && rnd(10) != 0)
			n += (size_t)snprintf(out + n, cap - n, "%s",
			    delims[rnd(9)]);
		switch (rnd(6)) {
		case 0:
			n += (size_t)snprintf(out + n, cap - n, "%s",
			    words[rnd(16)]);
			break;
		case 1:
			n += (size_t)snprintf(out + n, cap - n, "%u%s",
			    rnd(20), words[rnd(16)]);
			break;
		case 2:
			n += (size_t)snprintf(out + n, cap - n, "0%u", rnd(10));
			break;
		case 3:
			n += (size_t)snprintf(out + n, cap - n, "%u",
			    rnd(1000));
			break;
		default:
			n += (size_t)snprintf(out + n, cap - n, "%u", rnd(12));
			break;
		}
	}
	if (rnd(12) == 0)
		n += (size_t)snprintf(out + n, cap - n, "%s", delims[rnd(9)]);
	if (rnd(3) == 0) {
		if (rnd(4) == 0)
			n += (size_t)snprintf(out + n, cap - n, "-%u.%u",
			    1 + rnd(4), rnd(3));
		else
			n += (size_t)snprintf(out + n, cap - n, "-%u",
			    1 + rnd(5));
	}
}

static void
mutate(const char *in, char *out, size_t cap)
{
	size_t n = strlen(in), pos;
	static const char extra[] = ".-_+~0123456789abcxrp:";

	snprintf(out, cap, "%s", in);
	if (n == 0)
		return;
	pos = rnd((unsigned)n);
	switch (rnd(4)) {
	case 0:                /* change one character */
		out[pos] = extra[rnd((unsigned)strlen(extra))];
		break;
	case 1:                /* append */
		if (n + 2 < cap) {
			out[n] = extra[rnd((unsigned)strlen(extra))];
			out[n + 1] = '\0';
		}
		break;
	case 2:                /* delete one */
		memmove(out + pos, out + pos + 1, n - pos);
		break;
	default:               /* insert */
		if (n + 2 < cap) {
			memmove(out + pos + 1, out + pos, n - pos + 1);
			out[pos] = extra[rnd((unsigned)strlen(extra))];
		}
		break;
	}
}

int
main(int argc, char **argv)
{
	long n, i;
	char a[128], b[128];

	if (argc != 3)
		return 2;
	n = atol(argv[1]);
	state = (unsigned long long)atol(argv[2]) * 2654435761ULL + 1;
	for (i = 0; i < n; i++) {
		gen(a, sizeof a);
		if (rnd(2) == 0)
			gen(b, sizeof b);
		else
			mutate(a, b, sizeof b);
		if (a[0] == '\0' || b[0] == '\0' || a[0] == '-' || b[0] == '-')
			continue;
		printf("%s %s\n", a, b);
	}
	return 0;
}
