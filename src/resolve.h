/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Dependency resolver: target expansion (names, repo/name, groups, provides),
 * versioned dependencies and soname relations, conflicts and replaces,
 * topological ordering with cycle breaking, upgrades (-Su), removal (-R with
 * -c/-s/-u/-d/HoldPkg), and the ADR 0019 license gate.
 * docs/repoc-design.rst, "Resolution" and "Allow-list and acceptance".
 */
#ifndef RP_RESOLVE_H
#define RP_RESOLVE_H

#include "conf.h"
#include "db.h"
#include "localdb.h"
#include "pkg.h"
#include "policy.h"
#include "util.h"

struct rp_resolve_opts {
	int sysupgrade;       /* -Su */
	int needed;           /* --needed */
	int nodeps;           /* 1: ignore versions; >=2: ignore all deps */
	int asdeps;           /* --asdeps */
	int asexplicit;       /* --asexplicit */
	int cascade;          /* -Rc */
	int recursive;        /* -Rs */
	int unneeded;         /* -Ru */
	int noscriptlet;      /* --noscriptlet */
	int print_only;       /* -p: finish plan & verdicts even if license fails */
	struct rp_sl ignorepkg;
	struct rp_sl ignoregroup;
};

struct rp_plan_pkg {
	struct rp_pmeta meta;
	const struct rp_dbent *sync_ent; /* NULL for -U */
	char *local_file;                /* non-NULL for -U */
	int is_recipe;                   /* recipes-only repo entry */
	int is_upgrade;                  /* replaces same-named installed pkg */
	char *old_version;               /* installed version when is_upgrade */
	int reason;                      /* 0 explicit, 1 dependency */
	int explicit_target;
	int has_install_script;          /* known for -U */
	struct rp_verdict verdict;
	int has_verdict;
	int verdict_accepted;
};

struct rp_plan_rm {
	char *name;
	char *version;
	char *replaced_by;    /* non-NULL when removed via replaces */
	int is_holdpkg;
};

struct rp_plan {
	struct rp_plan_rm *remove;
	size_t nremove;
	struct rp_plan_pkg *install;
	size_t ninstall;
	struct rp_sl notes;
	struct rp_sl warnings;
	struct rp_sl license_errors;
	int license_failed;
};

void rp_resolve_opts_init(struct rp_resolve_opts *ro);
void rp_resolve_opts_free(struct rp_resolve_opts *ro);

void rp_plan_init(struct rp_plan *p);
void rp_plan_free(struct rp_plan *p);

/* Resolves -S / -Su targets against sync_dbs and ldb. */
int rp_resolve_sync(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_localdb *ldb, const struct rp_db *sync_dbs,
    size_t nsync, const struct rp_sl *targets, const struct rp_resolve_opts *ro,
    struct rp_plan *plan, struct rp_err *e);

/* Resolves -U local package files (already read by rp_pkg_read). */
int rp_resolve_upgrade(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_localdb *ldb, const struct rp_db *sync_dbs,
    size_t nsync, const struct rp_pkgfile *pkgs, const char *const *paths,
    size_t npkgs, const struct rp_resolve_opts *ro, struct rp_plan *plan,
    struct rp_err *e);

/* Resolves -R removal targets against ldb. */
int rp_resolve_remove(const struct rp_conf *conf, const struct rp_localdb *ldb,
    const struct rp_sl *targets, const struct rp_resolve_opts *ro,
    struct rp_plan *plan, struct rp_err *e);

/* Helper: does meta (name + provides) satisfy relation r? */
int rp_pmeta_satisfies(const struct rp_pmeta *m, const struct rp_rel *r,
    int ignore_ver);

#endif
