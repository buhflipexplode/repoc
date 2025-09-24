/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * SPDX license expressions: parser, normalization, printing, evaluation.
 * docs/repoc-design.rst, "License engine".
 */
#ifndef RP_SPDX_H
#define RP_SPDX_H

#include "util.h"

#define RP_SPDX_MAXLEN 4096
#define RP_SPDX_MAXDEPTH 32
#define RP_SPDX_MAXNODES 1024

enum rp_spdx_kind {
	RP_SPDX_ATOM = 1,
	RP_SPDX_AND,
	RP_SPDX_OR
};

struct rp_spdx_node {
	int kind;
	/* atoms */
	char *id;             /* as written, without "+" */
	char *exc;            /* exception as written, or NULL */
	int plus;             /* "+" was written */
	int is_ref;           /* LicenseRef-... */
	int unparsed;         /* foreign value that does not parse */
	char *nid;            /* normalized identifier (GPL-2.0+ -> -or-later) */
	char *nexc;           /* normalized exception or NULL */
	/* AND, OR */
	struct rp_spdx_node *l, *r;
};

enum {
	RP_SPDX_FOREIGN = 1   /* an unparsable value becomes "<unparsed>" */
};

int rp_spdx_parse(const char *s, unsigned flags, struct rp_spdx_node **out,
    struct rp_err *e);
void rp_spdx_free(struct rp_spdx_node *n);
/* Expression text; redundant parentheses are dropped. */
void rp_spdx_print(const struct rp_spdx_node *n, struct rp_buf *out);
/* "ID" or "ID WITH EXCEPTION", normalized.  Malloc'ed. */
char *rp_spdx_atom_str(const struct rp_spdx_node *a);
int rp_spdx_equal(const struct rp_spdx_node *a, const struct rp_spdx_node *b);
/* Number of atoms in the tree. */
size_t rp_spdx_count(const struct rp_spdx_node *n);
/* Appends the normalized atom strings of the tree to l. */
void rp_spdx_atoms(const struct rp_spdx_node *n, struct rp_sl *l);

/* Normalized form of one deprecated identifier, or NULL (table lookup). */
const char *rp_spdx_normalize(const char *id, const char **exc);

/*
 * Ranks.  A callback ranks one atom (0 to 4, docs "Verdicts").  AND takes the
 * highest rank, OR the lowest.  decisive receives the atoms that decided
 * the rank, as "atom" strings.
 */
typedef int (*rp_atom_rank_fn)(void *ctx, const struct rp_spdx_node *atom);
int rp_spdx_rank(const struct rp_spdx_node *n, rp_atom_rank_fn fn, void *ctx,
    struct rp_sl *decisive);

#endif
