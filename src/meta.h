/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Package metadata: the one record that recipes, packages and database
 * entries are turned into, so that the license engine and the closure walk
 * work on one shape.  The .PKGINFO reader and writer live here.
 */
#ifndef RP_META_H
#define RP_META_H

#include "kv.h"
#include "util.h"

struct rp_pmeta {
	char *name;
	char *base;
	char *version;        /* [epoch:]pkgver-pkgrel */
	char *desc;
	char *url;
	char *arch;
	char *packager;
	int64_t builddate;
	int has_builddate;
	uint64_t isize;       /* "size" of .PKGINFO, installed size */
	int has_isize;
	char *repo;           /* repository name, or NULL */
	struct rp_sl license, groups, depends, makedepends, checkdepends,
	    optdepends, provides, conflicts, replaces, backup, xdata;
};

void rp_pmeta_init(struct rp_pmeta *m);
void rp_pmeta_free(struct rp_pmeta *m);
/* Deep copy. */
void rp_pmeta_copy(struct rp_pmeta *dst, const struct rp_pmeta *src);
/* Value of "key=" in xdata, malloc'ed, or NULL. */
char *rp_pmeta_xdata(const struct rp_pmeta *m, const char *key);

/*
 * Reads the keys of a .PKGINFO.  Unknown keys are ignored.  pkgname, pkgbase
 * (defaults to pkgname), pkgver and arch are required; a repeated single key
 * is an error.  strict: also checks the character rules and the number of
 * license lines (as written by repoc).
 */
int rp_pmeta_from_kv(const struct rp_kv *kv, const char *obj, int strict,
    struct rp_pmeta *m, struct rp_err *e);
/*
 * Builds the .PKGINFO key list in writer order.  The metadata must hold
 * builddate and the size.  The caller frees kv.
 */
int rp_pmeta_to_kv(const struct rp_pmeta *m, struct rp_kv *kv,
    struct rp_err *e);

/* The package file name: name-[epoch:]ver-rel-arch.pkg.tar.zst */
char *rp_pmeta_filename(const struct rp_pmeta *m);

#endif
