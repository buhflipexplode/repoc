/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Recipes: the harness runner, the record parser, the model, the lint and the
 * --printsrcinfo output.  docs/repoc-design.rst, "Recipe format".
 */
#ifndef RP_RECIPE_H
#define RP_RECIPE_H

#include "meta.h"
#include "util.h"

#define RP_RECIPE_MAXFILE (1u << 20)
#define RP_RECIPE_MAXRECORDS (16u << 20)

/* Bits of the per-package override mask. */
enum {
	RP_OV_DESC = 1u << 0,
	RP_OV_URL = 1u << 1,
	RP_OV_LICENSE = 1u << 2,
	RP_OV_DEPENDS = 1u << 3,
	RP_OV_OPTDEPENDS = 1u << 4,
	RP_OV_PROVIDES = 1u << 5,
	RP_OV_CONFLICTS = 1u << 6,
	RP_OV_REPLACES = 1u << 7,
	RP_OV_BACKUP = 1u << 8,
	RP_OV_GROUPS = 1u << 9,
	RP_OV_INSTALL = 1u << 10
};

struct rp_rpkg {
	char *name;
	char *fn;             /* mapped name: package_<fn> */
	struct rp_pmeta meta; /* base values with the overrides applied */
	unsigned overrides;
	char *install;        /* scriptlet file name, or NULL */
	int has_func;
};

struct rp_recipe {
	char *dir;
	char file_sha256[65];
	char *pkgbase;
	char *pkgver, *pkgrel;
	unsigned long epoch;
	char *fullver;        /* [epoch:]pkgver-pkgrel */
	struct rp_sl arch;
	struct rp_sl source, sha256sums, noextract, options;
	struct rp_sl makedepends, checkdepends;
	char *install;        /* base scriptlet */
	char *ownership;      /* raw text, or NULL */
	char *varying;        /* raw text, or NULL */
	struct rp_pmeta basem;  /* the base values, before the overrides */
	struct rp_rpkg *pkgs;
	size_t npkgs;
	int split;
	int has_prepare, has_build, has_check, has_package;
	struct rp_sl funcs;   /* every function the recipe defined */
	int funcs_known;      /* the shell could list its functions */
	struct rp_sl errors;  /* lint */
	struct rp_sl warnings;
};

void rp_recipe_init(struct rp_recipe *r);
void rp_recipe_free(struct rp_recipe *r);

struct rp_eval_opts {
	const char *shell;    /* default /bin/sh */
	int timeout;          /* seconds, default 60 */
	const char *env_path; /* PATH for the shell; default from the process */
};

/*
 * Runs the harness on dir/PKGBUILD with the shell, in the current process
 * tree: the caller is the sandbox (the evaluation of a recipe is code
 * execution).  Fills the model and the lint messages.  Returns RP_E_BUILD
 * when the shell fails, RP_E_VERIFY when the recipe is malformed (the
 * messages are in r->errors).
 */
int rp_recipe_eval(const char *dir, const struct rp_eval_opts *o,
    struct rp_recipe *r, struct rp_err *e);

/* The pieces, for tests: the records of a harness run, as bytes. */
int rp_recipe_from_records(const char *dir, const char *file_text,
    size_t file_len, const char *rec, size_t reclen, struct rp_recipe *r,
    struct rp_err *e);

/* "package_" and the name with every byte outside A-Za-z0-9_ replaced. */
char *rp_recipe_fnname(const char *pkgname);

/* The package architecture for a build on carch (default x86_64). */
const char *rp_recipe_pkgarch(const struct rp_recipe *r, const char *carch);

/* The --printsrcinfo output. */
void rp_recipe_printsrcinfo(const struct rp_recipe *r, struct rp_buf *out);

/* Number of lint errors; each message is "name: text". */
size_t rp_recipe_errors(const struct rp_recipe *r);

/* The embedded POSIX sh recipe harness text (src/sh/harness.sh). */
const char *rp_recipe_harness(void);

#endif
