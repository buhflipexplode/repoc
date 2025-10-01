/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "resolve.h"
#include "test.h"

static void
add_sync_ent(struct rp_db *db, const char *name, const char *ver,
    const char *lic, const char *deps, const char *provs,
    const char *confs, const char *repls, const char *grps)
{
	struct rp_dbent ent;

	rp_dbent_init(&ent);
	ent.meta.name = rp_xstrdup(name);
	ent.meta.base = rp_xstrdup(name);
	ent.meta.version = rp_xstrdup(ver);
	ent.meta.arch = rp_xstrdup("x86_64");
	ent.meta.repo = rp_xstrdup(db->repo);
	ent.meta.builddate = 1700000000;
	ent.meta.has_builddate = 1;
	ent.meta.isize = 100;
	ent.meta.has_isize = 1;
	ent.filename = rp_xprintf("%s-%s-x86_64.pkg.tar.zst", name, ver);
	ent.csize = 50;
	ent.has_csize = 1;
	rp_sl_add(&ent.meta.license, lic != NULL ? lic : "MIT");
	if (deps != NULL)
		rp_sl_split_words(&ent.meta.depends, deps);
	if (provs != NULL)
		rp_sl_split_words(&ent.meta.provides, provs);
	if (confs != NULL)
		rp_sl_split_words(&ent.meta.conflicts, confs);
	if (repls != NULL)
		rp_sl_split_words(&ent.meta.replaces, repls);
	if (grps != NULL)
		rp_sl_split_words(&ent.meta.groups, grps);
	rp_db_upsert(db, &ent, NULL);
	rp_dbent_free(&ent);
}

static void
add_local_pkg(struct rp_localdb *ldb, const char *name, const char *ver,
    int reason, const char *deps, const char *provs, const char *confs,
    const char *grps)
{
	struct rp_local_pkg *p;

	if (ldb->n == ldb->cap) {
		ldb->cap = ldb->cap != 0 ? ldb->cap * 2 : 16;
		ldb->p = rp_xrealloc(ldb->p, ldb->cap * sizeof *ldb->p);
	}
	p = &ldb->p[ldb->n++];
	rp_local_pkg_init(p);
	p->meta.name = rp_xstrdup(name);
	p->meta.base = rp_xstrdup(name);
	p->meta.version = rp_xstrdup(ver);
	p->meta.arch = rp_xstrdup("x86_64");
	p->reason = reason;
	p->dir_name = rp_xprintf("%s-%s", name, ver);
	rp_sl_add(&p->meta.license, "MIT");
	if (deps != NULL)
		rp_sl_split_words(&p->meta.depends, deps);
	if (provs != NULL)
		rp_sl_split_words(&p->meta.provides, provs);
	if (confs != NULL)
		rp_sl_split_words(&p->meta.conflicts, confs);
	if (grps != NULL)
		rp_sl_split_words(&p->meta.groups, grps);
}

static void
make_policy(struct rp_policy *pol)
{
	struct rp_err e;
	static const char txt[] =
	    "permitted MIT\n"
	    "permitted ISC\n"
	    "prohibited GPL-*\n"
	    "repository core binary\n"
	    "repository extra recipes\n";

	rp_policy_init(pol);
	CHECK_INT(rp_policy_parse(txt, sizeof txt - 1, "test.pol", pol, &e), 0);
}

static void
test_deps_provides_order(void)
{
	struct rp_conf conf;
	struct rp_policy pol;
	struct rp_localdb ldb;
	struct rp_db dbs[2];
	struct rp_sl targets;
	struct rp_resolve_opts ro;
	struct rp_plan plan;
	struct rp_err e;

	rp_conf_init(&conf);
	make_policy(&pol);
	rp_localdb_init(&ldb, "/tmp/none");
	rp_db_init(&dbs[0], "core");
	rp_db_init(&dbs[1], "extra");

	add_sync_ent(&dbs[0], "libc", "2.40-1", "MIT", NULL,
	    "libc.so=6-64", NULL, NULL, "base");
	add_sync_ent(&dbs[0], "zlib", "1.3.1-1", "MIT", "libc>=2.30",
	    "libz.so=1-64", NULL, NULL, "base");
	add_sync_ent(&dbs[0], "app", "1.0-1", "ISC",
	    "zlib>=1.3 libz.so=1-64 sh", NULL, NULL, NULL, NULL);
	/* Two providers of 'sh': zeta and oksh -> byte order picks oksh! */
	add_sync_ent(&dbs[0], "zeta", "1.0-1", "MIT", "libc", "sh",
	    NULL, NULL, NULL);
	add_sync_ent(&dbs[0], "oksh", "7.9-1", "ISC", "libc", "sh",
	    NULL, NULL, "base");
	/* Unversioned provision sh MUST NOT satisfy sh>=1! */
	add_sync_ent(&dbs[0], "needver", "1.0-1", "MIT", "sh>=1", NULL,
	    NULL, NULL, NULL);

	rp_sl_init(&targets);
	rp_sl_add(&targets, "app");
	rp_resolve_opts_init(&ro);
	CHECK_INT(rp_resolve_sync(&conf, &pol, 1, &ldb, dbs, 2, &targets, &ro,
	    &plan, &e), 0);
	/* Expected topological order: libc before zlib & oksh; zlib & oksh before app. */
	CHECK_INT(plan.ninstall, 4);
	CHECK_STR(plan.install[0].meta.name, "libc");
	CHECK_STR(plan.install[3].meta.name, "app");
	/* Deterministic provider choice: oksh chosen over zeta with a note. */
	CHECK(strcmp(plan.install[1].meta.name, "oksh") == 0 ||
	    strcmp(plan.install[2].meta.name, "oksh") == 0);
	CHECK(plan.notes.n >= 1);
	rp_plan_free(&plan);

	/* Unversioned provision fails versioned relation sh>=1. */
	rp_sl_free(&targets);
	rp_sl_add(&targets, "needver");
	CHECK_INT(rp_resolve_sync(&conf, &pol, 1, &ldb, dbs, 2, &targets, &ro,
	    &plan, &e), RP_E_RESOLVE);
	CHECK(strstr(e.msg, "needver -> sh>=1") != NULL);
	rp_plan_free(&plan);

	/* Group expansion: -S base installs libc, zlib, oksh. */
	rp_sl_free(&targets);
	rp_sl_add(&targets, "base");
	CHECK_INT(rp_resolve_sync(&conf, &pol, 1, &ldb, dbs, 2, &targets, &ro,
	    &plan, &e), 0);
	CHECK_INT(plan.ninstall, 3);
	rp_plan_free(&plan);

	/* Repo priority: extra also has 'app', but core wins unless extra/app. */
	add_sync_ent(&dbs[1], "app", "9.0-1", "MIT", NULL, NULL, NULL, NULL,
	    NULL);
	rp_sl_free(&targets);
	rp_sl_add(&targets, "extra/app");
	CHECK_INT(rp_resolve_sync(&conf, &pol, 1, &ldb, dbs, 2, &targets, &ro,
	    &plan, &e), 0);
	CHECK_INT(plan.ninstall, 1);
	CHECK_STR(plan.install[0].meta.repo, "extra");
	CHECK_STR(plan.install[0].meta.version, "9.0-1");
	rp_plan_free(&plan);

	rp_resolve_opts_free(&ro);
	rp_sl_free(&targets);
	rp_db_free(&dbs[0]);
	rp_db_free(&dbs[1]);
	rp_localdb_free(&ldb);
	rp_policy_free(&pol);
	rp_conf_free(&conf);
}

static void
test_conflicts_replaces_and_cycles(void)
{
	struct rp_conf conf;
	struct rp_policy pol;
	struct rp_localdb ldb;
	struct rp_db db;
	struct rp_sl targets;
	struct rp_resolve_opts ro;
	struct rp_plan plan;
	struct rp_err e;

	rp_conf_init(&conf);
	make_policy(&pol);
	rp_localdb_init(&ldb, "/tmp/none");
	rp_db_init(&db, "core");

	/* Installed: oldpkg 1.0-1 (provides foo) */
	add_local_pkg(&ldb, "oldpkg", "1.0-1", 0, NULL, "foo", NULL, NULL);

	/* Conflict without replaces -> RP_E_RESOLVE. */
	add_sync_ent(&db, "badpkg", "1.0-1", "MIT", NULL, NULL, "foo", NULL,
	    NULL);
	rp_sl_init(&targets);
	rp_sl_add(&targets, "badpkg");
	rp_resolve_opts_init(&ro);
	CHECK_INT(rp_resolve_sync(&conf, &pol, 1, &ldb, &db, 1, &targets, &ro,
	    &plan, &e), RP_E_RESOLVE);
	rp_plan_free(&plan);

	/* Conflict WITH replaces -> removes oldpkg and installs newpkg. */
	add_sync_ent(&db, "newpkg", "2.0-1", "MIT", NULL, "foo", "foo",
	    "oldpkg", NULL);
	rp_sl_free(&targets);
	rp_sl_add(&targets, "newpkg");
	CHECK_INT(rp_resolve_sync(&conf, &pol, 1, &ldb, &db, 1, &targets, &ro,
	    &plan, &e), 0);
	CHECK_INT(plan.nremove, 1);
	CHECK_STR(plan.remove[0].name, "oldpkg");
	CHECK_STR(plan.remove[0].replaced_by, "newpkg");
	CHECK_INT(plan.ninstall, 1);
	CHECK_STR(plan.install[0].meta.name, "newpkg");
	rp_plan_free(&plan);

	/* -U does NOT process replaces, so installing newpkg via -U conflicts! */
	{
		struct rp_pkgfile pf;
		const char *path = "newpkg-2.0-1-x86_64.pkg.tar.zst";

		rp_pkgfile_init(&pf);
		pf.meta.name = rp_xstrdup("newpkg");
		pf.meta.base = rp_xstrdup("newpkg");
		pf.meta.version = rp_xstrdup("2.0-1");
		pf.meta.arch = rp_xstrdup("x86_64");
		rp_sl_add(&pf.meta.license, "MIT");
		rp_sl_add(&pf.meta.provides, "foo");
		rp_sl_add(&pf.meta.conflicts, "foo");
		rp_sl_add(&pf.meta.replaces, "oldpkg");
		CHECK_INT(rp_resolve_upgrade(&conf, &pol, 1, &ldb, &db, 1,
		    &pf, &path, 1, &ro, &plan, &e), RP_E_RESOLVE);
		rp_plan_free(&plan);
		rp_pkgfile_free(&pf);
	}

	/* Dependency cycle: cyc_a -> cyc_b -> cyc_a; cyc_b has 1 dep, cyc_a has 2 -> cyc_b first + warning. */
	add_sync_ent(&db, "baseleaf", "1.0-1", "MIT", NULL, NULL, NULL, NULL,
	    NULL);
	add_sync_ent(&db, "cyc_a", "1.0-1", "MIT", "cyc_b baseleaf", NULL, NULL,
	    NULL, NULL);
	add_sync_ent(&db, "cyc_b", "1.0-1", "MIT", "cyc_a", NULL, NULL, NULL,
	    NULL);
	rp_sl_free(&targets);
	rp_sl_add(&targets, "cyc_a");
	CHECK_INT(rp_resolve_sync(&conf, &pol, 1, &ldb, &db, 1, &targets, &ro,
	    &plan, &e), 0);
	CHECK_INT(plan.ninstall, 3);
	CHECK_STR(plan.install[0].meta.name, "baseleaf");
	CHECK_STR(plan.install[1].meta.name, "cyc_b");
	CHECK_STR(plan.install[2].meta.name, "cyc_a");
	CHECK(plan.warnings.n >= 1);
	rp_plan_free(&plan);

	rp_resolve_opts_free(&ro);
	rp_sl_free(&targets);
	rp_db_free(&db);
	rp_localdb_free(&ldb);
	rp_policy_free(&pol);
	rp_conf_free(&conf);
}

static void
test_sysupgrade_and_license_gate(void)
{
	struct rp_conf conf;
	struct rp_policy pol;
	struct rp_localdb ldb;
	struct rp_db dbs[2];
	struct rp_sl targets;
	struct rp_resolve_opts ro;
	struct rp_plan plan;
	struct rp_err e;

	rp_conf_init(&conf);
	make_policy(&pol);
	rp_localdb_init(&ldb, "/tmp/none");
	rp_db_init(&dbs[0], "core");
	rp_db_init(&dbs[1], "extra");

	add_local_pkg(&ldb, "upme", "1.0-1", 0, NULL, NULL, NULL, NULL);
	add_local_pkg(&ldb, "keepme", "2.0-1", 0, NULL, NULL, NULL, NULL);
	add_local_pkg(&ldb, "ignme", "1.0-1", 0, NULL, NULL, NULL, NULL);

	add_sync_ent(&dbs[0], "upme", "1.1-1", "MIT", NULL, NULL, NULL, NULL,
	    NULL);
	add_sync_ent(&dbs[0], "keepme", "1.5-1", "MIT", NULL, NULL, NULL, NULL,
	    NULL); /* lower version: must NOT downgrade on -Su */
	add_sync_ent(&dbs[0], "ignme", "2.0-1", "MIT", NULL, NULL, NULL, NULL,
	    NULL);
	add_sync_ent(&dbs[0], "badcore", "1.0-1", "GPL-3.0-or-later", NULL,
	    NULL, NULL, NULL, NULL);
	add_sync_ent(&dbs[1], "gawk", "5.3.2-1", "GPL-3.0-or-later", NULL,
	    NULL, NULL, NULL, NULL);

	rp_sl_add(&conf.ignorepkg, "ignme");
	rp_sl_init(&targets);
	rp_resolve_opts_init(&ro);
	ro.sysupgrade = 1;
	CHECK_INT(rp_resolve_sync(&conf, &pol, 1, &ldb, dbs, 2, &targets, &ro,
	    &plan, &e), 0);
	CHECK_INT(plan.ninstall, 1);
	CHECK_STR(plan.install[0].meta.name, "upme");
	CHECK_INT(plan.install[0].is_upgrade, 1);
	CHECK_STR(plan.install[0].old_version, "1.0-1");
	rp_plan_free(&plan);

	/* License gate: extra/gawk refused without AllowLicense. */
	ro.sysupgrade = 0;
	rp_sl_add(&targets, "gawk");
	CHECK_INT(rp_resolve_sync(&conf, &pol, 1, &ldb, dbs, 2, &targets, &ro,
	    &plan, &e), RP_E_POLICY);
	CHECK_INT(plan.license_failed, 1);
	rp_plan_free(&plan);

	/* With AllowLicense = GPL-3.0-or-later: extra/gawk accepted, core/badcore STILL refused! */
	rp_sl_add(&conf.allow, "GPL-3.0-or-later");
	CHECK_INT(rp_resolve_sync(&conf, &pol, 1, &ldb, dbs, 2, &targets, &ro,
	    &plan, &e), 0);
	CHECK_INT(plan.license_failed, 0);
	rp_plan_free(&plan);

	rp_sl_free(&targets);
	rp_sl_add(&targets, "badcore");
	CHECK_INT(rp_resolve_sync(&conf, &pol, 1, &ldb, dbs, 2, &targets, &ro,
	    &plan, &e), RP_E_POLICY);
	rp_plan_free(&plan);

	rp_resolve_opts_free(&ro);
	rp_sl_free(&targets);
	rp_db_free(&dbs[0]);
	rp_db_free(&dbs[1]);
	rp_localdb_free(&ldb);
	rp_policy_free(&pol);
	rp_conf_free(&conf);
}

static void
test_remove_modes(void)
{
	struct rp_conf conf;
	struct rp_localdb ldb;
	struct rp_sl targets;
	struct rp_resolve_opts ro;
	struct rp_plan plan;
	struct rp_err e;

	rp_conf_init(&conf);
	rp_sl_add(&conf.holdpkg, "corelib");
	rp_localdb_init(&ldb, "/tmp/none");

	/* corelib (explicit) <- midlib (dep) <- topapp (explicit) */
	add_local_pkg(&ldb, "corelib", "1.0-1", 0, NULL, NULL, NULL, NULL);
	add_local_pkg(&ldb, "midlib", "1.0-1", 1, "corelib", NULL, NULL, NULL);
	add_local_pkg(&ldb, "topapp", "1.0-1", 0, "midlib", NULL, NULL, NULL);

	/* Plain -R midlib refused (topapp needs it). */
	rp_sl_init(&targets);
	rp_sl_add(&targets, "midlib");
	rp_resolve_opts_init(&ro);
	CHECK_INT(rp_resolve_remove(&conf, &ldb, &targets, &ro, &plan, &e),
	    RP_E_RESOLVE);
	rp_plan_free(&plan);

	/* -Rd ignores dependents. */
	ro.nodeps = 1;
	CHECK_INT(rp_resolve_remove(&conf, &ldb, &targets, &ro, &plan, &e), 0);
	CHECK_INT(plan.nremove, 1);
	rp_plan_free(&plan);

	/* -Rc cascades to topapp, removing topapp BEFORE midlib. */
	ro.nodeps = 0;
	ro.cascade = 1;
	CHECK_INT(rp_resolve_remove(&conf, &ldb, &targets, &ro, &plan, &e), 0);
	CHECK_INT(plan.nremove, 2);
	CHECK_STR(plan.remove[0].name, "topapp");
	CHECK_STR(plan.remove[1].name, "midlib");
	rp_plan_free(&plan);

	/* -Rs topapp removes topapp and unused dep midlib, keeps explicit corelib. */
	ro.cascade = 0;
	ro.recursive = 1;
	rp_sl_free(&targets);
	rp_sl_add(&targets, "topapp");
	CHECK_INT(rp_resolve_remove(&conf, &ldb, &targets, &ro, &plan, &e), 0);
	CHECK_INT(plan.nremove, 2);
	CHECK_STR(plan.remove[0].name, "topapp");
	CHECK_STR(plan.remove[1].name, "midlib");
	rp_plan_free(&plan);

	/* -Ru midlib corelib skips both because topapp needs midlib -> corelib. */
	ro.recursive = 0;
	ro.unneeded = 1;
	rp_sl_free(&targets);
	rp_sl_add(&targets, "midlib");
	rp_sl_add(&targets, "corelib");
	CHECK_INT(rp_resolve_remove(&conf, &ldb, &targets, &ro, &plan, &e), 0);
	CHECK_INT(plan.nremove, 0);
	rp_plan_free(&plan);

	/* HoldPkg flag is marked on corelib. */
	ro.unneeded = 0;
	ro.cascade = 1;
	rp_sl_free(&targets);
	rp_sl_add(&targets, "corelib");
	CHECK_INT(rp_resolve_remove(&conf, &ldb, &targets, &ro, &plan, &e), 0);
	CHECK_INT(plan.nremove, 3);
	CHECK_STR(plan.remove[2].name, "corelib");
	CHECK_INT(plan.remove[2].is_holdpkg, 1);
	rp_plan_free(&plan);

	rp_resolve_opts_free(&ro);
	rp_sl_free(&targets);
	rp_localdb_free(&ldb);
	rp_conf_free(&conf);
}

int
main(void)
{
	T_BEGIN("resolve");
	test_deps_provides_order();
	test_conflicts_replaces_and_cycles();
	test_sysupgrade_and_license_gate();
	test_remove_modes();
	return t_done();
}
