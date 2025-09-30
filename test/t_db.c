/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "db.h"
#include "test.h"

static void
make_ent(struct rp_dbent *e, const char *name, const char *ver, int64_t bdate,
    const char *lic, const char *deps, const char *prov, const char *opt,
    int is_recipe)
{
	rp_dbent_init(e);
	e->meta.name = rp_xstrdup(name);
	e->meta.base = rp_xstrdup(name);
	e->meta.version = rp_xstrdup(ver);
	e->meta.desc = rp_xprintf("Package %s", name);
	e->meta.arch = rp_xstrdup("x86_64");
	e->meta.packager = rp_xstrdup("Test <t@example.org>");
	e->meta.builddate = bdate;
	e->meta.has_builddate = 1;
	e->meta.isize = 1234;
	e->meta.has_isize = !is_recipe;
	e->meta.repo = rp_xstrdup("core");
	rp_sl_add(&e->meta.license, lic);
	rp_sl_split_words(&e->meta.depends, deps);
	rp_sl_split_words(&e->meta.provides, prov);
	if (opt != NULL && opt[0] != '\0')
		rp_sl_add(&e->meta.optdepends, opt);
	e->filename = rp_xprintf("%s-%s%s", name, ver,
	    is_recipe ? ".src.tar.zst" : "-x86_64.pkg.tar.zst");
	e->csize = 567;
	e->has_csize = 1;
	memcpy(e->sha256sum,
	    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	    65);
	e->has_sha256 = 1;
	e->is_recipe = is_recipe;
	if (!is_recipe) {
		e->has_files = 1;
		rp_sl_add(&e->files, "usr/");
		rp_sl_add(&e->files, "usr/bin/");
		rp_sl_addown(&e->files, rp_xprintf("usr/bin/%s", name));
	}
}

static void
test_desc_and_files_text(void)
{
	struct rp_dbent e;
	struct rp_buf b;
	struct rp_err err;

	make_ent(&e, "zlib", "1:1.3-1", 1700000000, "Zlib", "glibc",
	    "libz.so=1-64", NULL, 0);
	e.md5sum = rp_xstrdup("deadbeef");
	e.pgpsig = rp_xstrdup("AAAA");
	rp_buf_init(&b);
	CHECK_INT(rp_db_desc_text(&e, &b, &err), 0);
	CHECK(strstr(b.p, "%FILENAME%\nzlib-1:1.3-1-x86_64.pkg.tar.zst\n\n") != NULL);
	CHECK(strstr(b.p, "%ISIZE%\n1234\n\n") != NULL);
	CHECK(strstr(b.p, "%SHA256SUM%\n0123456789abcdef") != NULL);
	CHECK(strstr(b.p, "%PROVIDES%\nlibz.so=1-64\n\n") != NULL);
	/* Never emit %MD5SUM% or %PGPSIG% */
	CHECK(strstr(b.p, "%MD5SUM%") == NULL);
	CHECK(strstr(b.p, "%PGPSIG%") == NULL);
	rp_buf_free(&b);

	rp_buf_init(&b);
	rp_db_files_text(&e, &b);
	CHECK_STR(b.p, "%FILES%\nusr/\nusr/bin/\nusr/bin/zlib\n\n");
	rp_buf_free(&b);
	rp_dbent_free(&e);

	/* Recipe archive omits %ISIZE% */
	make_ent(&e, "gawk", "5.3.2-1", 1700000000, "GPL-3.0-or-later",
	    "glibc", "", NULL, 1);
	rp_buf_init(&b);
	CHECK_INT(rp_db_desc_text(&e, &b, &err), 0);
	CHECK(strstr(b.p, "%ISIZE%") == NULL);
	CHECK(strstr(b.p, "%CSIZE%\n567\n\n") != NULL);
	rp_buf_free(&b);
	rp_dbent_free(&e);
}

static void
test_write_read_repro_rollback(void)
{
	char tmp[] = "/tmp/rp-t-db-XXXXXX";
	char *p1, *p2, *f1, *f2, *sl, *fp, *fl;
	char h1[65], h2[65];
	struct rp_db db, db2, old_db, new_db;
	struct rp_dbent e1, e2;
	struct rp_err err;

	CHECK(mkdtemp(tmp) != NULL);
	p1 = rp_xprintf("%s/core.db.tar.zst", tmp);
	p2 = rp_xprintf("%s/core2.db.tar.zst", tmp);
	f1 = rp_xprintf("%s/core.files.tar.zst", tmp);
	f2 = rp_xprintf("%s/core2.files.tar.zst", tmp);

	rp_db_derive_paths(p1, &sl, &fp, &fl);
	CHECK(rp_ends(sl, "/core.db"));
	CHECK(rp_ends(fp, "/core.files.tar.zst"));
	CHECK(rp_ends(fl, "/core.files"));
	free(sl);
	free(fp);
	free(fl);

	rp_db_init(&db, "core");
	make_ent(&e1, "zeta", "2.0-1", 1700000100, "MIT", "alpha", "", NULL, 0);
	make_ent(&e2, "alpha", "1.0-1", 1700000200, "0BSD", "", "liba.so=1-64",
	    NULL, 0);
	/* Insert out of order -> writer sorts deterministically */
	rp_db_upsert(&db, &e1, NULL);
	rp_db_upsert(&db, &e2, NULL);
	rp_dbent_free(&e1);
	rp_dbent_free(&e2);

	CHECK_INT(rp_db_write(&db, p1, 0, &err), 0);
	CHECK_INT(rp_db_write(&db, p2, 0, &err), 0);
	CHECK_INT(rp_sha256_file(p1, h1, &err), 0);
	CHECK_INT(rp_sha256_file(p2, h2, &err), 0);
	CHECK_STR(h1, h2); /* byte-identical sync DB */

	CHECK_INT(rp_db_write(&db, f1, 1, &err), 0);
	CHECK_INT(rp_db_write(&db, f2, 1, &err), 0);
	CHECK_INT(rp_sha256_file(f1, h1, &err), 0);
	CHECK_INT(rp_sha256_file(f2, h2, &err), 0);
	CHECK_STR(h1, h2); /* byte-identical file DB */

	/* Strict read back of sync DB */
	CHECK_INT(rp_db_read(p1, "core", RP_DB_STRICT, &db2, &err), 0);
	CHECK_INT(db2.n, 2);
	CHECK_STR(db2.e[0].meta.name, "alpha");
	CHECK_STR(db2.e[1].meta.name, "zeta");
	CHECK_INT(db2.has_newest, 1);
	CHECK_INT(db2.newest_builddate, 1700000200);
	rp_db_free(&db2);

	/* Strict read back of file DB */
	CHECK_INT(rp_db_read(f1, "core", RP_DB_STRICT, &db2, &err), 0);
	CHECK_INT(db2.n, 2);
	CHECK_INT(db2.e[0].has_files, 1);
	CHECK_INT(db2.e[0].files.n, 3);
	CHECK_STR(db2.e[0].files.v[2], "usr/bin/alpha");
	rp_db_free(&db2);

	/* Rollback check */
	rp_db_init(&old_db, "core");
	rp_db_init(&new_db, "core");
	make_ent(&e1, "a", "1-1", 1700000500, "MIT", "", "", NULL, 0);
	rp_db_upsert(&old_db, &e1, NULL);
	rp_dbent_free(&e1);

	make_ent(&e1, "a", "1-1", 1700000400, "MIT", "", "", NULL, 0);
	rp_db_upsert(&new_db, &e1, NULL);
	rp_dbent_free(&e1);
	CHECK_INT(rp_db_check_rollback(&old_db, &new_db, &err), RP_E_VERIFY);
	CHECK(strstr(err.msg, "rollback") != NULL);

	/* Equal timestamp allowed */
	make_ent(&e1, "a", "1-1", 1700000500, "MIT", "", "", NULL, 0);
	rp_db_upsert(&new_db, &e1, NULL);
	rp_dbent_free(&e1);
	CHECK_INT(rp_db_check_rollback(&old_db, &new_db, &err), 0);

	/* Newer timestamp allowed */
	make_ent(&e1, "a", "2-1", 1700000600, "MIT", "", "", NULL, 0);
	rp_db_upsert(&new_db, &e1, NULL);
	rp_dbent_free(&e1);
	CHECK_INT(rp_db_check_rollback(&old_db, &new_db, &err), 0);

	/* Remove and upsert-replace */
	{
		char *oldf = NULL;

		make_ent(&e1, "a", "3-1", 1700000700, "MIT", "", "", NULL, 0);
		rp_db_upsert(&new_db, &e1, &oldf);
		CHECK_STR(oldf, "a-2-1-x86_64.pkg.tar.zst");
		free(oldf);
		rp_dbent_free(&e1);

		CHECK_INT(rp_db_remove_name(&new_db, "a", &oldf), 1);
		CHECK_STR(oldf, "a-3-1-x86_64.pkg.tar.zst");
		free(oldf);
		CHECK_INT(rp_db_remove_name(&new_db, "missing", NULL), 0);
		/* Empty DB replacing timestamped DB is a rollback */
		CHECK_INT(rp_db_check_rollback(&old_db, &new_db, &err),
		    RP_E_VERIFY);
	}

	/* Symlink alias */
	{
		char *lnk = rp_xprintf("%s/core.db", tmp);
		char tgt[256];
		ssize_t rl;

		CHECK_INT(rp_db_link_alias(p1, lnk, &err), 0);
		rl = readlink(lnk, tgt, sizeof tgt - 1);
		CHECK(rl > 0);
		if (rl > 0) {
			tgt[rl] = '\0';
			CHECK_STR(tgt, "core.db.tar.zst");
		}
		free(lnk);
	}

	rp_db_free(&db);
	rp_db_free(&old_db);
	rp_db_free(&new_db);
	{
		char *cmd = rp_xprintf("rm -rf %s", tmp);

		CHECK(system(cmd) == 0);
		free(cmd);
	}
	free(p1);
	free(p2);
	free(f1);
	free(f2);
}

static void
test_verify_core(void)
{
	const char *polpath = getenv("REPOC_POLICY");
	struct rp_policy pol;
	struct rp_db core, extra;
	struct rp_dbent e;
	struct rp_sl rep;
	struct rp_err err;

	if (polpath == NULL)
		polpath = "data/license-policy.conf";
	CHECK_INT(rp_policy_load(polpath, &pol, &err), 0);

	/* Clean core DB passes */
	rp_db_init(&core, "core");
	make_ent(&e, "app", "1-1", 1700000000, "MIT", "libz.so=1-64", "",
	    "helper: optional", 0);
	rp_db_upsert(&core, &e, NULL);
	rp_dbent_free(&e);
	make_ent(&e, "zlib", "1-1", 1700000000, "Zlib", "", "libz.so=1-64",
	    NULL, 0);
	rp_db_upsert(&core, &e, NULL);
	rp_dbent_free(&e);
	make_ent(&e, "helper", "1-1", 1700000000, "ISC", "", "", NULL, 0);
	rp_db_upsert(&core, &e, NULL);
	rp_dbent_free(&e);

	rp_sl_init(&rep);
	CHECK_INT(rp_db_verify_core(&core, &pol, NULL, 0, &rep, &err), 0);
	CHECK_INT(rep.n, 0);
	rp_sl_free(&rep);

	/* Standalone copyleft package in core fails */
	make_ent(&e, "bad", "1-1", 1700000000, "GPL-3.0-or-later", "", "",
	    NULL, 0);
	rp_db_upsert(&core, &e, NULL);
	rp_dbent_free(&e);
	rp_sl_init(&rep);
	CHECK_INT(rp_db_verify_core(&core, &pol, NULL, 0, &rep, &err),
	    RP_E_POLICY);
	CHECK(rep.n > 0);
	rp_sl_free(&rep);
	rp_db_remove_name(&core, "bad", NULL);

	/* Core depending on extra via soname fails and names extra */
	rp_db_init(&extra, "extra");
	make_ent(&e, "readline", "8.2-1", 1700000000, "GPL-3.0-or-later", "",
	    "libreadline.so=8-64", NULL, 1);
	free(e.meta.repo);
	e.meta.repo = rp_xstrdup("extra");
	rp_db_upsert(&extra, &e, NULL);
	rp_dbent_free(&e);

	make_ent(&e, "shell", "1-1", 1700000000, "ISC", "libreadline.so=8-64",
	    "", NULL, 0);
	rp_db_upsert(&core, &e, NULL);
	rp_dbent_free(&e);
	rp_sl_init(&rep);
	CHECK_INT(rp_db_verify_core(&core, &pol, &extra, 1, &rep, &err),
	    RP_E_POLICY);
	CHECK(rep.n > 0 && strstr(rep.v[0], "extra:readline") != NULL);
	rp_sl_free(&rep);

	rp_db_free(&core);
	rp_db_free(&extra);
	rp_policy_free(&pol);
}

static void
test_real_arch_dbs(void)
{
	struct rp_db db;
	struct rp_err err;

	if (access("/w4/dl/pk/probe.db.tar.zst", R_OK) == 0) {
		CHECK_INT(rp_db_read("/w4/dl/pk/probe.db.tar.zst", "probe",
		    RP_DB_STRICT, &db, &err), 0);
		CHECK_INT(db.n, 2);
		rp_db_free(&db);
	}
	if (access("/w4/dl/pk/probe.files.tar.zst", R_OK) == 0) {
		CHECK_INT(rp_db_read("/w4/dl/pk/probe.files.tar.zst", "probe",
		    RP_DB_STRICT, &db, &err), 0);
		CHECK_INT(db.n, 2);
		CHECK(db.e[0].has_files && db.e[0].files.n > 0);
		rp_db_free(&db);
	}
	if (access("/w4/dl/core.db", R_OK) == 0 &&
	    access("/w4/dl/extra.db", R_OK) == 0) {
		size_t total = 0;

		CHECK_INT(rp_db_read("/w4/dl/core.db", "core", 0, &db, &err),
		    0);
		total += db.n;
		CHECK(db.n > 200);
		rp_db_free(&db);

		CHECK_INT(rp_db_read("/w4/dl/extra.db", "extra", 0, &db, &err),
		    0);
		total += db.n;
		CHECK(total > 15000);
		printf("# db oracle: parsed %lu real Arch core+extra entries\n",
		    (unsigned long)total);
		rp_db_free(&db);
	}
}

int
main(void)
{
	T_BEGIN("db");
	test_desc_and_files_text();
	test_write_read_repro_rollback();
	test_verify_core();
	test_real_arch_dbs();
	return t_done();
}
