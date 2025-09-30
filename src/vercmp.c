/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * NOTICE: the segment comparison follows the algorithm of the alpm-types
 * crate (alpm-types/src/version/comparison.rs; license Apache-2.0 OR MIT;
 * Copyright (c) ALPM Contributors), rewritten in C.  The oracle is the vercmp
 * tool, run as a black box.  See docs/clean-room.rst.
 */
#include "posix.h"

#include <stdlib.h>
#include <string.h>

#include "vercmp.h"

static int
is_digit(int c)
{
	return c >= '0' && c <= '9';
}

static int
is_alpha(int c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static int
is_alnum(int c)
{
	return is_digit(c) || is_alpha(c);
}

struct seg {
	const char *p;
	size_t n;
	int is_seg;           /* a segment (1) or a sub-segment (0) */
	size_t delims;        /* leading delimiters, segments only */
};

struct segit {
	const char *s;
	int in_seg;
};

static int
seg_next(struct segit *it, struct seg *g)
{
	size_t delims = 0, n;
	const char *s = it->s;

	while (*s != '\0' && !is_alnum((unsigned char)*s)) {
		s++;
		delims++;
		it->in_seg = 0;
	}
	if (*s == '\0') {
		it->s = s;
		if (delims == 0)
			return 0;
		g->p = s;
		g->n = 0;
		g->is_seg = 1;
		g->delims = delims;
		return 1;
	}
	n = 0;
	if (is_digit((unsigned char)*s)) {
		while (is_digit((unsigned char)s[n]))
			n++;
	} else {
		while (is_alpha((unsigned char)s[n]))
			n++;
	}
	g->p = s;
	g->n = n;
	g->delims = delims;
	g->is_seg = !it->in_seg;
	it->in_seg = 1;
	it->s = s + n;
	return 1;
}

static int
all_alpha(const struct seg *g)
{
	size_t i;

	if (g->n == 0)
		return 0;
	for (i = 0; i < g->n; i++)
		if (!is_alpha((unsigned char)g->p[i]))
			return 0;
	return 1;
}

static int
all_digit(const struct seg *g)
{
	size_t i;

	if (g->n == 0)
		return 0;
	for (i = 0; i < g->n; i++)
		if (!is_digit((unsigned char)g->p[i]))
			return 0;
	return 1;
}

static int
sign(long v)
{
	return v < 0 ? -1 : v > 0 ? 1 : 0;
}

/* Digits compared as numbers of any length, without leading zeros. */
static int
num_cmp(const struct seg *a, const struct seg *b)
{
	const char *pa = a->p, *pb = b->p;
	size_t na = a->n, nb = b->n;

	while (na > 1 && *pa == '0') {
		pa++;
		na--;
	}
	while (nb > 1 && *pb == '0') {
		pb++;
		nb--;
	}
	if (na != nb)
		return na < nb ? -1 : 1;
	return sign(memcmp(pa, pb, na));
}

static int
str_cmp(const struct seg *a, const struct seg *b)
{
	size_t n = a->n < b->n ? a->n : b->n;
	int c = memcmp(a->p, b->p, n);

	if (c != 0)
		return sign(c);
	return a->n < b->n ? -1 : a->n > b->n ? 1 : 0;
}

int
rp_pkgver_cmp(const char *a, const char *b)
{
	struct segit ia, ib;
	struct seg ga, gb;

	if (strcmp(a, b) == 0)
		return 0;
	ia.s = a;
	ia.in_seg = 0;
	ib.s = b;
	ib.in_seg = 0;
	for (;;) {
		int ha = seg_next(&ia, &ga), hb = seg_next(&ib, &gb);
		int na, nb;

		if (!ha && !hb)
			return 0;
		if (ha && !hb) {
			/* a segment after a delimiter is newer; at the very start
			 * of the string it is judged like a sub-segment */
			if (ga.is_seg && ga.delims > 0)
				return 1;
			return all_alpha(&ga) ? -1 : 1;
		}
		if (!ha && hb) {
			if (gb.is_seg && gb.delims > 0)
				return -1;
			return all_alpha(&gb) ? 1 : -1;
		}
		if (ga.n == 0 && gb.n == 0)
			return 0;
		if (ga.n == 0)
			return all_alpha(&gb) ? 1 : -1;
		if (gb.n == 0)
			return all_alpha(&ga) ? -1 : 1;
		if (ga.is_seg && gb.is_seg) {
			if (ga.delims != gb.delims)
				return ga.delims < gb.delims ? -1 : 1;
		} else if (ga.is_seg) {
			return 1;
		} else if (gb.is_seg) {
			return -1;
		}
		na = all_digit(&ga);
		nb = all_digit(&gb);
		if (na && !nb)
			return 1;
		if (!na && nb)
			return -1;
		if (na && nb) {
			int c = num_cmp(&ga, &gb);

			if (c != 0)
				return c;
			continue;
		}
		{
			int c = str_cmp(&ga, &gb);

			if (c != 0)
				return c;
		}
	}
}

void
rp_ver_split(const char *s, struct rp_ver *v)
{
	const char *colon = strchr(s, ':'), *dash;
	size_t i;

	v->epoch = NULL;
	if (colon != NULL) {
		for (i = 0; s + i < colon; i++)
			if (!is_digit((unsigned char)s[i]))
				break;
		if (s + i == colon) {
			/* an empty epoch counts as 0, as the oracle does */
			v->epoch = colon > s ? rp_xstrndup(s, (size_t)(colon - s)) :
			    rp_xstrdup("0");
			s = colon + 1;
		}
	}
	if (v->epoch == NULL)
		v->epoch = rp_xstrdup("0");
	dash = strrchr(s, '-');
	if (dash != NULL) {
		v->ver = rp_xstrndup(s, (size_t)(dash - s));
		v->rel = rp_xstrdup(dash + 1);
	} else {
		v->ver = rp_xstrdup(s);
		v->rel = NULL;
	}
}

void
rp_ver_free(struct rp_ver *v)
{
	free(v->epoch);
	free(v->ver);
	free(v->rel);
	v->epoch = v->ver = v->rel = NULL;
}

int
rp_vercmp(const char *a, const char *b)
{
	struct rp_ver va, vb;
	struct seg ea, eb;
	int c;

	if (strcmp(a, b) == 0)
		return 0;
	rp_ver_split(a, &va);
	rp_ver_split(b, &vb);
	ea.p = va.epoch;
	ea.n = strlen(va.epoch);
	eb.p = vb.epoch;
	eb.n = strlen(vb.epoch);
	c = num_cmp(&ea, &eb);
	if (c == 0)
		c = rp_pkgver_cmp(va.ver, vb.ver);
	if (c == 0 && va.rel != NULL && vb.rel != NULL)
		c = rp_pkgver_cmp(va.rel, vb.rel);
	rp_ver_free(&va);
	rp_ver_free(&vb);
	return c;
}

/* ---- validation ---- */

static int
all_digits_str(const char *s)
{
	if (*s == '\0')
		return 0;
	for (; *s != '\0'; s++)
		if (!is_digit((unsigned char)*s))
			return 0;
	return 1;
}

int
rp_ver_check(const char *s, int with_rel, struct rp_err *e)
{
	const char *colon = strchr(s, ':'), *dash, *p, *orig = s;
	char *ver;
	int bad = 0;

	if (colon != NULL) {
		char *ep = rp_xstrndup(s, (size_t)(colon - s));

		bad = !all_digits_str(ep);
		free(ep);
		if (bad)
			return rp_err_set(e, RP_E_VERIFY, orig,
			    "the epoch is not a decimal number");
		s = colon + 1;
	}
	dash = strrchr(s, '-');
	if (dash == NULL) {
		if (with_rel)
			return rp_err_set(e, RP_E_VERIFY, orig,
			    "the version has no release");
		ver = rp_xstrdup(s);
	} else {
		const char *dot;
		char *rel = rp_xstrdup(dash + 1);

		dot = strchr(rel, '.');
		if (dot != NULL) {
			char *maj = rp_xstrndup(rel, (size_t)(dot - rel));

			bad = !all_digits_str(maj) || !all_digits_str(dot + 1);
			free(maj);
		} else {
			bad = !all_digits_str(rel);
		}
		free(rel);
		if (bad)
			return rp_err_set(e, RP_E_VERIFY, orig,
			    "the release is not a decimal number with an "
			    "optional minor part");
		ver = rp_xstrndup(s, (size_t)(dash - s));
	}
	if (*ver == '\0') {
		free(ver);
		return rp_err_set(e, RP_E_VERIFY, orig,
		    "the version is empty");
	}
	for (p = ver; *p != '\0'; p++) {
		unsigned char c = (unsigned char)*p;

		if (c <= ' ' || c >= 0x7f || c == ':' || c == '/' ||
		    c == '-' || c == '<' || c == '>' || c == '=') {
			free(ver);
			return rp_err_set(e, RP_E_VERIFY, orig,
			    "the version has a character that is not allowed");
		}
	}
	free(ver);
	return 0;
}

int
rp_pkgname_check(const char *s, struct rp_err *e)
{
	size_t i, n = strlen(s);

	if (n == 0 || n > 255)
		return rp_err_set(e, RP_E_VERIFY, s,
		    "the package name is empty or longer than 255 bytes");
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		int ok = (c >= 'a' && c <= 'z') || is_digit(c) || c == '_' ||
		    c == '@' || c == '+';

		if (i > 0 && (c == '-' || c == '.'))
			ok = 1;
		if (!ok)
			return rp_err_set(e, RP_E_VERIFY, s,
			    "the package name has a character that is not "
			    "allowed at position %lu", (unsigned long)i + 1);
	}
	return 0;
}

/* ---- relations ---- */

int
rp_rel_parse(const char *s, struct rp_rel *r, struct rp_err *e)
{
	size_t nl = strcspn(s, "<>=");
	const char *p = s + nl;

	r->name = NULL;
	r->ver = NULL;
	r->op = RP_OP_NONE;
	if (nl == 0)
		return rp_err_set(e, RP_E_VERIFY, s,
		    "the relation has no name");
	if (*p == '\0') {
		r->name = rp_xstrdup(s);
		return 0;
	}
	if (p[0] == '<' && p[1] == '=') {
		r->op = RP_OP_LE;
		p += 2;
	} else if (p[0] == '>' && p[1] == '=') {
		r->op = RP_OP_GE;
		p += 2;
	} else if (p[0] == '<') {
		r->op = RP_OP_LT;
		p++;
	} else if (p[0] == '>') {
		r->op = RP_OP_GT;
		p++;
	} else {
		r->op = RP_OP_EQ;
		p++;
	}
	if (*p == '\0' || strpbrk(p, "<>=") != NULL) {
		r->op = RP_OP_NONE;
		return rp_err_set(e, RP_E_VERIFY, s,
		    "the relation has no valid version");
	}
	r->name = rp_xstrndup(s, nl);
	r->ver = rp_xstrdup(p);
	return 0;
}

void
rp_rel_free(struct rp_rel *r)
{
	free(r->name);
	free(r->ver);
	r->name = r->ver = NULL;
}

int
rp_rel_matches(const struct rp_rel *r, const char *name, const char *ver)
{
	int c;

	if (strcmp(r->name, name) != 0)
		return 0;
	if (r->op == RP_OP_NONE)
		return 1;
	if (ver == NULL)
		return 0;
	c = rp_vercmp(ver, r->ver);
	switch (r->op) {
	case RP_OP_LT:
		return c < 0;
	case RP_OP_LE:
		return c <= 0;
	case RP_OP_EQ:
		return c == 0;
	case RP_OP_GE:
		return c >= 0;
	case RP_OP_GT:
		return c > 0;
	}
	return 0;
}

int
rp_rel_matches_dep(const struct rp_rel *r, const char *name, const char *ver,
    int ignore_ver)
{
	if (strcmp(r->name, name) != 0)
		return 0;
	if (ignore_ver || r->op == RP_OP_NONE)
		return 1;
	if (r->op == RP_OP_EQ && rp_ends(r->name, ".so"))
		return ver != NULL && strcmp(ver, r->ver) == 0;
	return rp_rel_matches(r, name, ver);
}

char *
rp_rel_name(const char *s)
{
	return rp_xstrndup(s, strcspn(s, "<>="));
}
