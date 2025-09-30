/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Version comparison and relations ([epoch:]pkgver[-pkgrel], "name>=ver").
 * docs/repoc-design.rst, "Version comparison".
 */
#ifndef RP_VERCMP_H
#define RP_VERCMP_H

#include "util.h"

/* Compares two upstream version strings (no epoch, no release). */
int rp_pkgver_cmp(const char *a, const char *b);

/*
 * Compares two full versions [epoch:]pkgver[-pkgrel].  Never fails: any
 * string is a version.  The release is compared only when both sides have one.
 * Returns -1, 0 or 1.
 */
int rp_vercmp(const char *a, const char *b);

/*
 * Splits a full version.  The strings are copies; epoch is "0" when absent
 * and release is NULL when absent.
 */
struct rp_ver {
	char *epoch;
	char *ver;
	char *rel;
};
void rp_ver_split(const char *s, struct rp_ver *v);
void rp_ver_free(struct rp_ver *v);

/*
 * Validates a full version as written in a package: epoch decimal,
 * pkgver ASCII without ": / - < > =" and blanks, pkgrel decimal with an
 * optional ".decimal" (docs/repoc-design.rst, "Character rules").
 * with_rel: pkgrel is required.
 */
int rp_ver_check(const char *s, int with_rel, struct rp_err *e);
int rp_pkgname_check(const char *s, struct rp_err *e);

enum rp_op {
	RP_OP_NONE = 0,
	RP_OP_LT,
	RP_OP_LE,
	RP_OP_EQ,
	RP_OP_GE,
	RP_OP_GT
};

struct rp_rel {
	char *name;
	int op;
	char *ver;            /* NULL when op is RP_OP_NONE */
};

int rp_rel_parse(const char *s, struct rp_rel *r, struct rp_err *e);
void rp_rel_free(struct rp_rel *r);
/*
 * Does a package or provision called name, with version ver (NULL for an
 * unversioned provision), satisfy the relation?  An unversioned provision
 * satisfies only an unversioned relation.
 */
int rp_rel_matches(const struct rp_rel *r, const char *name, const char *ver);
/*
 * Like rp_rel_matches, except soname relations ("foo.so=1-64") match the
 * version string literally rather than by vercmp, and when ignore_ver != 0
 * only the name is checked.
 */
int rp_rel_matches_dep(const struct rp_rel *r, const char *name,
    const char *ver, int ignore_ver);
/* Name part of a provision or relation string ("a>=1" -> "a"), malloc'ed. */
char *rp_rel_name(const char *s);

#endif
