/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "build.h"
#include "localdb.h"
#include "test.h"

static void
make_pkg(struct rp_local_pkg *p, const char *name, const char *ver, int reason)
{
	rp_local_pkg_init(p);
	p->meta.name = rp_xstrdup(name);
	p->meta.base = rp_xstrdup(name);
	p->meta.version = rp_xstrdup(ver);
	p->meta.desc = rp_xstrdup("Test package");
	p->meta.url = rp_xstrdup("https://example.org/");
	p->meta.arch = rp_xstrdup("x86_64");
	p->meta.packager = rp_xstrdup("Tester <t@example.org>");
	p->meta.builddate = 1700000000;
	p->meta.has_builddate = 1;
	p->meta.isize = 1234;
	p->meta.has_isize = 1;
	p->installdate = 1700000100;
	p->reason = reason;
	p->dir_name = rp_xprintf("%s-%s", name, ver);
	rp_sl_add(&p->meta.license, "MIT");
	rp_sl_add(&p->meta.xdata, "pkgtype=pkg");
	rp_sl_add(&p->validation, "sha256");
	rp_sl_add(&p->validation, "ed25519");
}

static void
test_write_read_roundtrip(const char *tmp)
{
	char *dbpath = rp_xprintf("%s/db1", tmp);
	struct rp_localdb ldb;
	struct rp_local_pkg p;
	struct rp_err e;
	struct rp_buf desc;
	char *vp, *vdata = NULL;
	size_t vlen = 0;

	rp_localdb_init(&ldb, dbpath);
	make_pkg(&p, "alpha", "1.0-1", 0);
	rp_sl_add(&p.meta.provides, "alpha-virt=1.0");
	rp_sl_add(&p.meta.depends, "beta>=1.0");
	rp_sl_add(&p.meta.makedepends, "should-not-be-stored");
	rp_sl_add(&p.files, "etc/");
	rp_sl_add(&p.files, "etc/alpha.conf");
	rp_sl_add(&p.files, "usr/");
	rp_sl_add(&p.files, "usr/bin/");
	rp_sl_add(&p.files, "usr/bin/alpha");
	p.backup = rp_xcalloc(1, sizeof *p.backup);
	p.nbackup = 1;
	p.backup[0].path = rp_xstrdup("etc/alpha.conf");
	rp_sha256_hex("hello\n", 6, p.backup[0].hash);
	p.backup[0].is_md5 = 0;

	/* Verify canonical desc section order and no MAKEDEPENDS or REASON=0. */
	rp_buf_init(&desc);
	CHECK_INT(rp_localdb_desc_text(&p, &desc, &e), 0);
	CHECK(strstr(desc.p, "%NAME%\nalpha\n\n%VERSION%\n1.0-1\n\n%BASE%\nalpha") != NULL);
	CHECK(strstr(desc.p, "%VALIDATION%\nsha256\ned25519\n") != NULL);
	CHECK(strstr(desc.p, "%XDATA%\npkgtype=pkg\n") != NULL);
	CHECK(strstr(desc.p, "%REASON%") == NULL);
	CHECK(strstr(desc.p, "%MAKEDEPENDS%") == NULL);
	rp_buf_free(&desc);

	CHECK_INT(rp_localdb_write_pkg(&ldb, dbpath, &p, NULL, 0,
	    "post_install() { echo hi; }\n", NULL, &e), 0);
	CHECK_INT(ldb.n, 1);
	rp_local_pkg_free(&p);

	/* Check ALPM_DB_VERSION is "9\n". */
	vp = rp_xprintf("%s/local/ALPM_DB_VERSION", dbpath);
	CHECK_INT(rp_read_file(vp, 64, &vdata, &vlen, &e), 0);
	CHECK_STR(vdata, "9\n");
	free(vdata);
	free(vp);

	/* Reload from disk and verify every field. */
	rp_localdb_free(&ldb);
	CHECK_INT(rp_localdb_load(dbpath, &ldb, &e), 0);
	CHECK_INT(ldb.n, 1);
	CHECK_STR(ldb.p[0].meta.name, "alpha");
	CHECK_STR(ldb.p[0].meta.version, "1.0-1");
	CHECK_INT(ldb.p[0].reason, 0);
	CHECK_INT(ldb.p[0].has_install, 1);
	CHECK_INT(ldb.p[0].files.n, 5);
	CHECK_INT(ldb.p[0].nbackup, 1);
	CHECK_STR(ldb.p[0].backup[0].path, "etc/alpha.conf");
	CHECK_INT(ldb.p[0].backup[0].is_md5, 0);
	CHECK_INT(rp_localdb_owner(&ldb, "usr/bin/alpha"), 0);
	CHECK_INT(rp_localdb_owner(&ldb, "/usr/bin/alpha"), 0);
	CHECK_INT(rp_localdb_owner(&ldb, "usr/bin/missing"), -1);

	/* Set reason to dependency (1) and reload. */
	CHECK_INT(rp_localdb_set_reason(&ldb, dbpath, "alpha", 1, &e), 0);
	rp_localdb_free(&ldb);
	CHECK_INT(rp_localdb_load(dbpath, &ldb, &e), 0);
	CHECK_INT(ldb.p[0].reason, 1);

	/* Upgrade alpha 1.0-1 -> 2.0-1 removes old dir atomically. */
	make_pkg(&p, "alpha", "2.0-1", 1);
	rp_sl_add(&p.files, "usr/bin/alpha2");
	CHECK_INT(rp_localdb_write_pkg(&ldb, dbpath, &p, NULL, 0, NULL,
	    "alpha-1.0-1", &e), 0);
	rp_local_pkg_free(&p);
	{
		char *oldd = rp_xprintf("%s/local/alpha-1.0-1", dbpath);
		char *newd = rp_xprintf("%s/local/alpha-2.0-1", dbpath);

		CHECK(access(oldd, F_OK) != 0);
		CHECK(access(newd, F_OK) == 0);
		free(oldd);
		free(newd);
	}

	/* Reinstall same version 2.0-1 atomically. */
	make_pkg(&p, "alpha", "2.0-1", 0);
	rp_sl_add(&p.files, "usr/bin/alpha2");
	CHECK_INT(rp_localdb_write_pkg(&ldb, dbpath, &p, NULL, 0, NULL,
	    "alpha-2.0-1", &e), 0);
	rp_local_pkg_free(&p);
	rp_localdb_free(&ldb);
	CHECK_INT(rp_localdb_load(dbpath, &ldb, &e), 0);
	CHECK_INT(ldb.n, 1);
	CHECK_INT(ldb.p[0].reason, 0);

	/* Remove package. */
	CHECK_INT(rp_localdb_remove_pkg(&ldb, dbpath, "alpha", &e), 0);
	CHECK_INT(ldb.n, 0);
	rp_localdb_free(&ldb);
	free(dbpath);
}

static void
test_consistency_and_md5_backup(const char *tmp)
{
	char *dbpath = rp_xprintf("%s/db2", tmp);
	char *pdir = rp_xprintf("%s/local/legacy-1.0-1", dbpath);
	char *fp;
	struct rp_localdb ldb;
	struct rp_local_pkg p;
	struct rp_sl errs;
	struct rp_err e;

	/* Hand-write a foreign Arch entry with 32-char MD5 %BACKUP%. */
	{
		static const char dtxt[] =
		    "%NAME%\nlegacy\n\n%VERSION%\n1.0-1\n\n%ARCH%\nx86_64\n\n"
		    "%DEPENDS%\nmissing-dep\n\n";
		static const char ftxt[] =
		    "%FILES%\netc/foo.conf\n\n%BACKUP%\netc/foo.conf\t"
		    "0123456789abcdef0123456789abcdef\n\n";

		CHECK_INT(rp_mkdir_p(pdir, 0755, &e), 0);
		fp = rp_xprintf("%s/desc", pdir);
		CHECK_INT(rp_write_atomic(fp, dtxt, sizeof dtxt - 1, 0644,
		    &e), 0);
		free(fp);
		fp = rp_xprintf("%s/files", pdir);
		CHECK_INT(rp_write_atomic(fp, ftxt, sizeof ftxt - 1, 0644,
		    &e), 0);
		free(fp);
	}

	CHECK_INT(rp_localdb_load(dbpath, &ldb, &e), 0);
	CHECK_INT(ldb.n, 1);
	CHECK_INT(ldb.p[0].nbackup, 1);
	CHECK_INT(ldb.p[0].backup[0].is_md5, 1);
	CHECK_STR(ldb.p[0].backup[0].hash, "0123456789abcdef0123456789abcdef");

	/* Add another package owning the same file etc/foo.conf -> consistency error. */
	make_pkg(&p, "dup", "1.0-1", 0);
	rp_sl_add(&p.files, "etc/foo.conf");
	CHECK_INT(rp_localdb_write_pkg(&ldb, dbpath, &p, NULL, 0, NULL, NULL,
	    &e), 0);
	rp_local_pkg_free(&p);

	rp_sl_init(&errs);
	CHECK_INT(rp_localdb_check_consistency(&ldb, &errs), RP_E_VERIFY);
	CHECK(errs.n >= 2); /* missing-dep + duplicate etc/foo.conf */
	rp_sl_free(&errs);
	rp_localdb_free(&ldb);
	free(pdir);
	free(dbpath);
}

static void
test_stale_lock(const char *tmp)
{
	char *lck = rp_xprintf("%s/db.lck", tmp);
	struct rp_err e;
	FILE *f;
	char bid[128];
	int stale = 0;
	long pid = 0;

	/* Live lock held by current PID is NOT stale. */
	CHECK_INT(rp_lock_take_client(lck, 0, &e), 0);
	CHECK_INT(rp_lock_take_client(lck, 1, &e), RP_E_LOCK);
	CHECK_INT(rp_lock_check_stale(lck, &stale, &pid), 0);
	CHECK_INT(stale, 0);
	rp_lock_release(lck);

	/* Stale lock with nonexistent PID and current boot_id. */
	bid[0] = '\0';
	f = fopen("/proc/sys/kernel/random/boot_id", "r");
	if (f != NULL) {
		if (fgets(bid, sizeof bid, f) != NULL)
			bid[strcspn(bid, "\n")] = '\0';
		fclose(f);
	}
	if (bid[0] == '\0')
		snprintf(bid, sizeof bid, "unknown");
	{
		char *content = rp_xprintf("99999999 %s\n", bid);

		CHECK_INT(rp_write_atomic(lck, content, strlen(content), 0644,
		    &e), 0);
		free(content);
	}
	CHECK_INT(rp_lock_check_stale(lck, &stale, &pid), 0);
	CHECK_INT(stale, 1);
	CHECK_INT(pid, 99999999);
	/* Refused without explicit option. */
	CHECK_INT(rp_lock_take_client(lck, 0, &e), RP_E_LOCK);
	CHECK(strstr(e.msg, "stale") != NULL);
	/* Removed and taken when explicit option is set. */
	CHECK_INT(rp_lock_take_client(lck, 1, &e), 0);
	rp_lock_release(lck);
	free(lck);
}

int
main(void)
{
	char tmpl[] = "/tmp/rp-t-localdb-XXXXXX";

	T_BEGIN("localdb");
	if (mkdtemp(tmpl) == NULL)
		return 1;
	test_write_read_roundtrip(tmpl);
	test_consistency_and_md5_backup(tmpl);
	test_stale_lock(tmpl);
	rp_build_rm_tree(tmpl);
	return t_done();
}
