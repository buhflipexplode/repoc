/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Packaging from a prepared tree: the finalize step of the worker
 * ("Finalize"), without the ELF scan (work item W7) and without strip.
 */
#ifndef RP_FINALIZE_H
#define RP_FINALIZE_H

#include "conf.h"
#include "lint.h"
#include "policy.h"
#include "recipe.h"

struct rp_build_params {
	int64_t sde;                    /* SOURCE_DATE_EPOCH */
	const char *packager;           /* NULL: Unknown Packager */
	const char *carch;              /* NULL: x86_64 */
	unsigned walk_flags;            /* RP_WALK_FS_OWNER or 0 */
	/* the [build] section of the configuration (NULL: defaults) */
	const struct rp_conf *conf;
	/* .BUILDINFO and soname scan providers */
	const struct rp_sl *installed;  /* name-[epoch:]ver-rel-arch */
	const char *dbpath;             /* optional local DB for soname provides */
	const struct rp_sl *providers;  /* optional extra provided sonames */
	const char *image_digest;       /* NULL: not recorded */
	/* policy checks; pol NULL skips them */
	const struct rp_policy *pol;
	const struct rp_sl *allow;
	const char *repo;               /* repository the recipe belongs to */
	const char *recipe_digest;      /* NULL: not recorded */
	int is_core;
};

/*
 * Builds every package of the recipe from <prepared>/<name>/ and writes the
 * packages into outdir.  outfiles gets the paths.  Each package is read back
 * and verified before it is delivered.
 */
int rp_build_all(const struct rp_recipe *r, const char *prepared,
    const char *outdir, const struct rp_build_params *bp,
    struct rp_sl *outfiles, struct rp_sl *warnings, struct rp_err *e);

/* The text of .BUILDINFO, for tests. */
char *rp_buildinfo_text(const struct rp_recipe *r, const struct rp_pmeta *m,
    const struct rp_build_params *bp, const struct rp_sl *eff_options);

#endif
