/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * The policy file and the verdicts of the license engine.
 * docs/repoc-design.rst, "Policy file", "Verdicts", "Allow-list and
 * acceptance".
 */
#ifndef RP_POLICY_H
#define RP_POLICY_H

#include "spdx.h"
#include "util.h"

enum rp_scope {
	RP_SCOPE_SHIPPED = 1,
	RP_SCOPE_BUILD,       /* "build-time" */
	RP_SCOPE_TEST         /* "test-time" */
};

enum rp_rank {
	RP_RANK_PERMITTED = 0,
	RP_RANK_EXCEPTED = 1,
	RP_RANK_ALLOWED = 2,
	RP_RANK_UNKNOWN = 3,
	RP_RANK_COPYLEFT = 4
};

enum rp_repo_kind {
	RP_REPO_BINARY = 1,
	RP_REPO_RECIPES
};

struct rp_pol_exc {
	char *pkg;            /* a name, or "*" */
	int scope;
	char *atom;           /* normalized atom string */
};

struct rp_pol_notice {
	char *pkg;
	char *path;           /* '*' allowed in the last component */
	char *marker;         /* NULL when none */
};

struct rp_pol_repo {
	char *name;
	int kind;
};

struct rp_policy {
	struct rp_sl permitted;     /* normalized atom strings */
	struct rp_sl prohibited;    /* patterns */
	struct rp_pol_exc *exc;
	size_t nexc;
	struct rp_pol_notice *notice;
	size_t nnotice;
	struct rp_pol_repo *repo;
	size_t nrepo;
};

void rp_policy_init(struct rp_policy *p);
void rp_policy_free(struct rp_policy *p);
int rp_policy_parse(const char *text, size_t len, const char *obj,
    struct rp_policy *p, struct rp_err *e);
int rp_policy_load(const char *path, struct rp_policy *p, struct rp_err *e);
/* Kind of a repository name; RP_REPO_BINARY for a name not listed. */
int rp_policy_repo_kind(const struct rp_policy *p, const char *name);
int rp_policy_repo_listed(const struct rp_policy *p, const char *name);

/* What an evaluation knows. */
struct rp_pctx {
	const char *pkg;            /* package name, for exceptions */
	int scope;                  /* RP_SCOPE_* the context allows */
	const struct rp_sl *allow;  /* allow-list patterns, or NULL */
};

struct rp_verdict {
	int rank;
	struct rp_sl atoms;         /* the atoms that decided the rank */
	char *why;                  /* one line, "atom: reason; ..." */
};

void rp_verdict_init(struct rp_verdict *v);
void rp_verdict_free(struct rp_verdict *v);
const char *rp_rank_name(int rank);
const char *rp_scope_name(int scope);

/* Rank of one atom.  why (optional) is a static or malloc-free short text. */
int rp_policy_atom_rank(const struct rp_policy *p, const struct rp_pctx *c,
    const struct rp_spdx_node *atom, char *why, size_t whylen);
int rp_policy_verdict(const struct rp_policy *p, const struct rp_pctx *c,
    const struct rp_spdx_node *expr, struct rp_verdict *v);
/*
 * The license lines of a package, combined with AND.  flags: RP_SPDX_FOREIGN
 * lets a value that does not parse count as unknown.
 */
int rp_policy_lines_verdict(const struct rp_policy *p, const struct rp_pctx *c,
    const struct rp_sl *lines, unsigned flags, struct rp_verdict *v,
    struct rp_err *e);
/* Core accepts rank 0 and 1; another repository accepts rank up to 2. */
int rp_verdict_acceptable(const struct rp_verdict *v, int is_core);

/*
 * The package check of "Package checks", first item: the license lines parse
 * and the verdict is acceptable.  For core the shipped context is tried, then
 * the build-time one (a build tool).  *scope_used gets the scope that
 * worked.  allow may be NULL.
 */
int rp_policy_check_licenses(const struct rp_policy *p, const char *pkg,
    const struct rp_sl *lines, const struct rp_sl *allow, int is_core,
    unsigned flags, struct rp_verdict *v, int *scope_used, struct rp_err *e);

/* Notice records of one package, as indexes into p->notice. */
size_t rp_policy_notices(const struct rp_policy *p, const char *pkg,
    size_t **idx);

#endif
