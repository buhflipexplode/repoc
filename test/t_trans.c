/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "build.h"
#include "cli.h"
#include "localdb.h"
#include "pkg.h"
#include "query.h"
#include "resolve.h"
#include "trans.h"
#include "test.h"

static void
test_backup_matrix(void)
{
	/* First install, absent -> write */
	CHECK_INT(rp_backup_decide_install(0, 0, 0, 0, 0), RP_BK_WRITE);
	/* First install, present (reached via --overwrite) -> write */
	CHECK_INT(rp_backup_decide_install(0, 1, 0, 0, 0), RP_BK_WRITE);
	/* First install, present + NoUpgrade -> .repocnew */
	CHECK_INT(rp_backup_decide_install(0, 1, 0, 0, 1), RP_BK_REPOCNEW);
	/* Upgrade, unmodified (disk == old, new != old) -> write */
	CHECK_INT(rp_backup_decide_install(1, 1, 1, 0, 0), RP_BK_WRITE);
	/* Upgrade, unmodified (disk == old, new == old) -> write */
	CHECK_INT(rp_backup_decide_install(1, 1, 1, 1, 0), RP_BK_WRITE);
	/* Upgrade, only user changed it (disk != old, new == old) -> keep */
	CHECK_INT(rp_backup_decide_install(1, 1, 0, 1, 0), RP_BK_KEEP);
	/* Upgrade, both changed (disk != old, new != old) -> .repocnew */
	CHECK_INT(rp_backup_decide_install(1, 1, 0, 0, 0), RP_BK_REPOCNEW);
	/* Upgrade, file absent on disk (old known) -> .repocnew */
	CHECK_INT(rp_backup_decide_install(1, 0, 0, 0, 0), RP_BK_REPOCNEW);
	/* Upgrade, NoUpgrade match (treated as modified even when disk == old) */
	CHECK_INT(rp_backup_decide_install(1, 1, 1, 0, 1), RP_BK_REPOCNEW);
	CHECK_INT(rp_backup_decide_install(1, 1, 1, 1, 1), RP_BK_KEEP);

	/* Removal matrix */
	CHECK_INT(rp_backup_decide_remove(0, 0, 0, 0), RP_BK_NONE);
	CHECK_INT(rp_backup_decide_remove(0, 1, 1, 0), RP_BK_DELETE);
	CHECK_INT(rp_backup_decide_remove(0, 1, 0, 0), RP_BK_REPOCSAVE);
	CHECK_INT(rp_backup_decide_remove(1, 1, 0, 0), RP_BK_DELETE); /* -Rn */
	CHECK_INT(rp_backup_decide_remove(0, 1, 1, 1), RP_BK_REPOCSAVE); /* NoUpgrade */
}

static void
test_noextract_patterns(void)
{
	struct rp_sl pats;

	rp_sl_init(&pats);
	rp_sl_add(&pats, "usr/share/doc/*");
	rp_sl_add(&pats, "!usr/share/doc/keep/*");
	CHECK_INT(rp_noextract_match(&pats, "usr/share/doc/a.txt"), 1);
	CHECK_INT(rp_noextract_match(&pats, "usr/share/doc/keep/readme"), 0);
	CHECK_INT(rp_noextract_match(&pats, "usr/bin/prog"), 0);
	rp_sl_free(&pats);
}

/* Helper: write a real verified .pkg.tar.zst with one config file and one bin. */
static char *
build_test_pkg(const char *dir, const char *name, const char *ver,
    const char *conf_txt, const char *bin_txt, const char *extra_file)
{
	char *tree = rp_xprintf("%s/tree-%s-%s", dir, name, ver);
	char *p;
	struct rp_pkgspec spec;
	struct rp_err e;
	char *pkg_path = rp_xprintf("%s/%s-%s-x86_64.pkg.tar.zst", dir, name,
	    ver);

	p = rp_xprintf("%s/etc", tree);
	CHECK_INT(rp_mkdir_p(p, 0755, &e), 0);
	free(p);
	p = rp_xprintf("%s/usr/bin", tree);
	CHECK_INT(rp_mkdir_p(p, 0755, &e), 0);
	free(p);
	p = rp_xprintf("%s/usr/share/licenses/%s", tree, name);
	CHECK_INT(rp_mkdir_p(p, 0755, &e), 0);
	free(p);

	if (conf_txt != NULL) {
		p = rp_xprintf("%s/etc/%s.conf", tree, name);
		CHECK_INT(rp_write_atomic(p, conf_txt, strlen(conf_txt), 0644,
		    &e), 0);
		free(p);
	}
	if (bin_txt != NULL) {
		p = rp_xprintf("%s/usr/bin/%s", tree, name);
		CHECK_INT(rp_write_atomic(p, bin_txt, strlen(bin_txt), 0755,
		    &e), 0);
		free(p);
	}
	if (extra_file != NULL) {
		p = rp_xprintf("%s/%s", tree, extra_file);
		{
			char *d = rp_dirname(p);

			CHECK_INT(rp_mkdir_p(d, 0755, &e), 0);
			free(d);
		}
		CHECK_INT(rp_write_atomic(p, "extra\n", 6, 0644, &e), 0);
		free(p);
	}
	p = rp_xprintf("%s/usr/share/licenses/%s/LICENSE", tree, name);
	CHECK_INT(rp_write_atomic(p, "MIT\n", 4, 0644, &e), 0);
	free(p);

	rp_pkgspec_init(&spec);
	spec.meta.name = rp_xstrdup(name);
	spec.meta.base = rp_xstrdup(name);
	spec.meta.version = rp_xstrdup(ver);
	spec.meta.desc = rp_xstrdup("Trans test pkg");
	spec.meta.arch = rp_xstrdup("x86_64");
	spec.meta.packager = rp_xstrdup("Test <t@example.org>");
	spec.meta.builddate = 1700000000;
	spec.meta.has_builddate = 1;
	spec.sde = 1700000000;
	rp_sl_add(&spec.meta.license, "MIT");
	rp_sl_add(&spec.meta.xdata, "pkgtype=pkg");
	if (conf_txt != NULL)
		rp_sl_addown(&spec.meta.backup, rp_xprintf("etc/%s.conf", name));
	CHECK_INT(rp_tree_walk(tree, 0, &spec.ents, &e), 0);
	CHECK_INT(rp_pkg_write(&spec, pkg_path, &e), 0);
	rp_pkgspec_free(&spec);
	free(tree);
	return pkg_path;
}

static int
install_file(struct rp_conf *conf, struct rp_localdb *ldb, const char *root,
    const char *dbpath, const char *cachedir, const char *logfile,
    const char *pkg_path, const char *overwrite_pat,
    rp_trans_step_hook hook, void *hctx, struct rp_sl *warns, struct rp_err *e)
{
	struct rp_pkgfile pf;
	struct rp_resolve_opts ro;
	struct rp_plan plan;
	struct rp_trans_opts to;
	struct rp_truststore ts;
	int rc;

	rp_trust_init(&ts);
	rc = rp_pkg_read(pkg_path, 0, NULL, NULL, &pf, e);
	if (rc != 0)
		return rc;
	rp_resolve_opts_init(&ro);
	rc = rp_resolve_upgrade(conf, NULL, 0, ldb, NULL, 0, &pf, &pkg_path, 1,
	    &ro, &plan, e);
	rp_pkgfile_free(&pf);
	if (rc == 0) {
		rp_trans_opts_init(&to);
		to.root = root;
		to.dbpath = dbpath;
		to.cachedir = cachedir;
		to.logfile = logfile;
		to.arch = "x86_64";
		to.noconfirm = 1;
		to.noscriptlet = 1;
		to.step_hook = hook;
		to.step_ctx = hctx;
		if (overwrite_pat != NULL)
			rp_sl_add(&to.overwrite, overwrite_pat);
		rc = rp_trans_run(conf, NULL, 0, &ts, ldb, &plan, &to, warns, e);
		rp_trans_opts_free(&to);
	}
	rp_plan_free(&plan);
	rp_resolve_opts_free(&ro);
	rp_trust_free(&ts);
	return rc;
}

static void
test_install_upgrade_backup_remove(const char *tmp)
{
	char *root = rp_xprintf("%s/root1", tmp);
	char *dbp = rp_xprintf("%s/var/lib/repoc", root);
	char *cache = rp_xprintf("%s/var/cache/repoc/pkg", root);
	char *logf = rp_xprintf("%s/var/log/repoc.log", root);
	char *p1, *p2, *p3, *cf, *cfnew, *cfsave, *oldextra, *data = NULL;
	size_t dlen = 0;
	struct rp_conf conf;
	struct rp_localdb ldb;
	struct rp_sl warns;
	struct rp_err e;

	rp_conf_init(&conf);
	free(conf.localfilesiglevel);
	conf.localfilesiglevel = rp_xstrdup("Never");
	rp_localdb_init(&ldb, dbp);
	rp_sl_init(&warns);

	p1 = build_test_pkg(tmp, "demo", "1.0-1", "v1\n", "bin1\n",
	    "usr/share/demo/obsolete.txt");
	p2 = build_test_pkg(tmp, "demo", "1.1-1", "v1\n", "bin2\n", NULL);
	p3 = build_test_pkg(tmp, "demo", "2.0-1", "v2\n", "bin3\n", NULL);

	/* 1. First install v1.0-1 */
	CHECK_INT(install_file(&conf, &ldb, root, dbp, cache, logf, p1, NULL,
	    NULL, NULL, &warns, &e), 0);
	cf = rp_xprintf("%s/etc/demo.conf", root);
	cfnew = rp_xprintf("%s/etc/demo.conf.repocnew", root);
	cfsave = rp_xprintf("%s/etc/demo.conf.repocsave", root);
	oldextra = rp_xprintf("%s/usr/share/demo/obsolete.txt", root);
	CHECK_INT(rp_read_file(cf, 64, &data, &dlen, &e), 0);
	CHECK_STR(data, "v1\n");
	free(data);
	CHECK(access(oldextra, F_OK) == 0);

	/* 2. User edits backup file; upgrade to 1.1-1 (same conf v1) -> KEEP user file, obsolete file removed! */
	CHECK_INT(rp_write_atomic(cf, "user-edit\n", 10, 0644, &e), 0);
	CHECK_INT(install_file(&conf, &ldb, root, dbp, cache, logf, p2, NULL,
	    NULL, NULL, &warns, &e), 0);
	CHECK_INT(rp_read_file(cf, 64, &data, &dlen, &e), 0);
	CHECK_STR(data, "user-edit\n");
	free(data);
	CHECK(access(cfnew, F_OK) != 0);
	CHECK(access(oldextra, F_OK) != 0);

	/* 3. Upgrade to 2.0-1 (new conf v2 while user-edited) -> keep user-edit, write .repocnew! */
	CHECK_INT(install_file(&conf, &ldb, root, dbp, cache, logf, p3, NULL,
	    NULL, NULL, &warns, &e), 0);
	CHECK_INT(rp_read_file(cf, 64, &data, &dlen, &e), 0);
	CHECK_STR(data, "user-edit\n");
	free(data);
	CHECK_INT(rp_read_file(cfnew, 64, &data, &dlen, &e), 0);
	CHECK_STR(data, "v2\n");
	free(data);

	/* 4. Remove demo -> modified backup saved as .repocsave! */
	{
		struct rp_sl targets;
		struct rp_resolve_opts ro;
		struct rp_plan plan;
		struct rp_trans_opts to;
		struct rp_truststore ts;

		rp_sl_init(&targets);
		rp_sl_add(&targets, "demo");
		rp_resolve_opts_init(&ro);
		rp_trust_init(&ts);
		CHECK_INT(rp_resolve_remove(&conf, &ldb, &targets, &ro, &plan,
		    &e), 0);
		rp_trans_opts_init(&to);
		to.root = root;
		to.dbpath = dbp;
		to.cachedir = cache;
		to.logfile = logf;
		to.arch = "x86_64";
		to.noconfirm = 1;
		to.noscriptlet = 1;
		CHECK_INT(rp_trans_run(&conf, NULL, 0, &ts, &ldb, &plan, &to,
		    &warns, &e), 0);
		CHECK(access(cf, F_OK) != 0);
		CHECK_INT(rp_read_file(cfsave, 64, &data, &dlen, &e), 0);
		CHECK_STR(data, "user-edit\n");
		free(data);
		rp_trans_opts_free(&to);
		rp_plan_free(&plan);
		rp_resolve_opts_free(&ro);
		rp_sl_free(&targets);
		rp_trust_free(&ts);
	}

	/* 5. File conflict with unowned file, resolved with --overwrite. */
	{
		char *bindir = rp_xprintf("%s/usr/bin", root);
		char *unowned = rp_xprintf("%s/usr/bin/demo", root);

		CHECK_INT(rp_mkdir_p(bindir, 0755, &e), 0);
		CHECK_INT(rp_write_atomic(unowned, "unowned\n", 8, 0755, &e), 0);
		CHECK_INT(install_file(&conf, &ldb, root, dbp, cache, logf, p3,
		    NULL, NULL, NULL, &warns, &e), RP_E_SYSTEM);
		CHECK_INT(ldb.n, 0); /* aborted before changing anything */
		CHECK_INT(install_file(&conf, &ldb, root, dbp, cache, logf, p3,
		    "usr/bin/*", NULL, NULL, &warns, &e), 0);
		CHECK_INT(ldb.n, 1);
		free(unowned);
		free(bindir);
	}

	/* 6. Unowned directory symlink: refused by conflict check AND extraction traversal guard. */
	{
		char *root2 = rp_xprintf("%s/root2", tmp);
		char *dbp2 = rp_xprintf("%s/var/lib/repoc", root2);
		char *etcdir = rp_xprintf("%s/etc", root2);
		char *escape = rp_xprintf("%s/escape", tmp);
		struct rp_localdb ldb2;

		CHECK_INT(rp_mkdir_p(root2, 0755, &e), 0);
		CHECK_INT(rp_mkdir_p(escape, 0755, &e), 0);
		CHECK_INT(symlink(escape, etcdir), 0);
		rp_localdb_init(&ldb2, dbp2);
		/* Directory entry etc/ conflicts with unowned symlink etc -> escape. */
		CHECK_INT(install_file(&conf, &ldb2, root2, dbp2, cache, logf,
		    p3, "*", NULL, NULL, &warns, &e), RP_E_SYSTEM);
		{
			char *escaped_f = rp_xprintf("%s/demo.conf", escape);

			CHECK(access(escaped_f, F_OK) != 0);
			free(escaped_f);
		}
		rp_localdb_free(&ldb2);
		free(escape);
		free(etcdir);
		free(dbp2);
		free(root2);
	}

	rp_sl_free(&warns);
	rp_localdb_free(&ldb);
	rp_conf_free(&conf);
	free(oldextra);
	free(cfsave);
	free(cfnew);
	free(cf);
	free(p1);
	free(p2);
	free(p3);
	free(logf);
	free(cache);
	free(dbp);
	free(root);
}

static void
kill_at_step(const char *step, const char *pkg, void *ctx)
{
	const char *want = ctx;

	(void)pkg;
	if (strcmp(step, want) == 0)
		raise(SIGKILL);
}

static void
test_interruption(const char *tmp)
{
	char *root = rp_xprintf("%s/root-int", tmp);
	char *dbp = rp_xprintf("%s/var/lib/repoc", root);
	char *cache = rp_xprintf("%s/var/cache/repoc/pkg", root);
	char *logf = rp_xprintf("%s/var/log/repoc.log", root);
	char *lck = rp_xprintf("%s/db.lck", dbp);
	char *p1 = build_test_pkg(tmp, "intpkg", "1.0-1", NULL, "hi\n", NULL);
	pid_t pid;
	int st = 0;

	/* Child gets SIGKILL right before writing localdb (after extract). */
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		struct rp_conf conf;
		struct rp_localdb ldb;
		struct rp_err e;

		rp_conf_init(&conf);
		free(conf.localfilesiglevel);
		conf.localfilesiglevel = rp_xstrdup("Never");
		rp_localdb_init(&ldb, dbp);
		(void)install_file(&conf, &ldb, root, dbp, cache, logf, p1,
		    NULL, kill_at_step, (void *)"localdb", NULL, &e);
		_exit(0);
	}
	waitpid(pid, &st, 0);
	CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);

	/* Verify lock is detected as stale, unfinished pkg reported, localdb consistent (0 pkgs). */
	{
		struct rp_localdb ldb;
		struct rp_sl unfin;
		struct rp_err e;
		int stale = 0;

		CHECK_INT(rp_lock_check_stale(lck, &stale, NULL), 0);
		CHECK_INT(stale, 1);
		rp_sl_init(&unfin);
		rp_trans_check_unfinished(logf, &unfin);
		CHECK_INT(unfin.n, 1);
		CHECK_STR(unfin.v[0], "intpkg");
		rp_sl_free(&unfin);
		CHECK_INT(rp_localdb_load(dbp, &ldb, &e), 0);
		CHECK_INT(ldb.n, 0);
		rp_localdb_free(&ldb);
	}

	/* Clean up stale lock and reinstall with --overwrite succeeds. */
	{
		struct rp_conf conf;
		struct rp_localdb ldb;
		struct rp_pkgfile pf;
		struct rp_resolve_opts ro;
		struct rp_plan plan;
		struct rp_trans_opts to;
		struct rp_truststore ts;
		struct rp_sl warns;
		struct rp_err e;

		rp_conf_init(&conf);
		free(conf.localfilesiglevel);
		conf.localfilesiglevel = rp_xstrdup("Never");
		rp_localdb_init(&ldb, dbp);
		rp_trust_init(&ts);
		rp_sl_init(&warns);
		CHECK_INT(rp_pkg_read(p1, 0, NULL, NULL, &pf, &e), 0);
		rp_resolve_opts_init(&ro);
		CHECK_INT(rp_resolve_upgrade(&conf, NULL, 0, &ldb, NULL, 0,
		    &pf, (const char *const *)&p1, 1, &ro, &plan, &e), 0);
		rp_pkgfile_free(&pf);
		rp_trans_opts_init(&to);
		to.root = root;
		to.dbpath = dbp;
		to.cachedir = cache;
		to.logfile = logf;
		to.arch = "x86_64";
		to.noconfirm = 1;
		to.noscriptlet = 1;
		to.remove_stale_lock = 1;
		rp_sl_add(&to.overwrite, "*");
		CHECK_INT(rp_trans_run(&conf, NULL, 0, &ts, &ldb, &plan, &to,
		    &warns, &e), 0);
		CHECK_INT(ldb.n, 1);
		/* Warnings reported the previous unfinished package! */
		CHECK(warns.n >= 1);
		rp_trans_opts_free(&to);
		rp_plan_free(&plan);
		rp_resolve_opts_free(&ro);
		rp_sl_free(&warns);
		rp_trust_free(&ts);
		rp_localdb_free(&ldb);
		rp_conf_free(&conf);
	}

	free(p1);
	free(lck);
	free(logf);
	free(cache);
	free(dbp);
	free(root);
}

struct prog_capture {
	FILE *plain;
	FILE *colored;
	size_t calls;
};

static void
capture_progress(size_t idx, size_t total, int action, const char *name,
    const char *old_ver, const char *ver, void *ctx)
{
	struct prog_capture *pc = ctx;

	pc->calls++;
	rp_query_print_trans_step(pc->plain, 0, idx, total, action, name,
	    old_ver, ver);
	rp_query_print_trans_step(pc->colored, 1, idx, total, action, name,
	    old_ver, ver);
}

static char *
slurp_tmpfile(FILE *f)
{
	long sz;
	char *buf;

	fflush(f);
	sz = ftell(f);
	CHECK(sz >= 0);
	rewind(f);
	buf = rp_xmalloc((size_t)sz + 1);
	if (sz > 0)
		CHECK_INT((long)fread(buf, 1, (size_t)sz, f), sz);
	buf[sz] = '\0';
	return buf;
}

static void
test_indicators(const char *tmp)
{
	char *root = rp_xprintf("%s/root-ind", tmp);
	char *dbp = rp_xprintf("%s/var/lib/repoc", root);
	char *cache = rp_xprintf("%s/var/cache/repoc/pkg", root);
	char *logf = rp_xprintf("%s/var/log/repoc.log", root);
	char *pa1, *pa2, *pb1, *pc1;
	struct rp_conf conf;
	struct rp_localdb ldb;
	struct rp_truststore ts;
	struct rp_err e;

	rp_conf_init(&conf);
	free(conf.localfilesiglevel);
	conf.localfilesiglevel = rp_xstrdup("Never");
	rp_localdb_init(&ldb, dbp);
	rp_trust_init(&ts);

	pa1 = build_test_pkg(tmp, "alpha", "1.0-1", NULL, "a1\n", NULL);
	pa2 = build_test_pkg(tmp, "alpha", "2.0-1", NULL, "a2\n", NULL);
	pb1 = build_test_pkg(tmp, "beta", "1.0-1", NULL, "b1\n", NULL);
	pc1 = build_test_pkg(tmp, "gamma", "1.0-1", NULL, "c1\n", NULL);

	/* 1. Empty summary prints zero bytes. */
	{
		struct rp_trans_summary empty;
		FILE *f = tmpfile();
		char *s;

		rp_trans_summary_init(&empty);
		rp_query_print_trans_summary(f, 0, &empty);
		rp_query_print_trans_summary(f, 1, &empty);
		s = slurp_tmpfile(f);
		CHECK_STR(s, "");
		free(s);
		fclose(f);
		rp_trans_summary_free(&empty);
	}

	/* 2. Single package install: plain ASCII vs colored TTY output. */
	{
		struct rp_pkgfile pf;
		struct rp_resolve_opts ro;
		struct rp_plan plan;
		struct rp_trans_opts to;
		struct rp_trans_summary sum;
		struct prog_capture pc;
		char *plain_txt, *color_txt;

		pc.plain = tmpfile();
		pc.colored = tmpfile();
		pc.calls = 0;
		CHECK_INT(rp_pkg_read(pa1, 0, NULL, NULL, &pf, &e), 0);
		rp_resolve_opts_init(&ro);
		CHECK_INT(rp_resolve_upgrade(&conf, NULL, 0, &ldb, NULL, 0,
		    &pf, (const char *const *)&pa1, 1, &ro, &plan, &e), 0);
		rp_pkgfile_free(&pf);

		rp_trans_summary_init(&sum);
		rp_trans_opts_init(&to);
		to.root = root;
		to.dbpath = dbp;
		to.cachedir = cache;
		to.logfile = logf;
		to.arch = "x86_64";
		to.noconfirm = 1;
		to.noscriptlet = 1;
		to.progress = capture_progress;
		to.progress_ctx = &pc;
		to.summary = &sum;
		CHECK_INT(rp_trans_run(&conf, NULL, 0, &ts, &ldb, &plan, &to,
		    NULL, &e), 0);
		CHECK_INT(pc.calls, 1);
		CHECK_INT(sum.ninstalled, 1);
		CHECK_INT(sum.npkgs, 1);
		rp_query_print_trans_summary(pc.plain, 0, &sum);
		rp_query_print_trans_summary(pc.colored, 1, &sum);

		plain_txt = slurp_tmpfile(pc.plain);
		color_txt = slurp_tmpfile(pc.colored);
		CHECK_STR(plain_txt,
		    "(1/1) installing alpha (1.0-1)\n"
		    "==> [OK] Installed 1 package: alpha (1.0-1)\n");
		CHECK(strchr(plain_txt, '\033') == NULL);
		CHECK(strstr(color_txt, RP_CLR_CORAL "(1/1)" RP_CLR_RESET
		    " installing alpha (1.0-1)\n") != NULL);
		CHECK(strstr(color_txt, RP_CLR_CORAL "==>" RP_CLR_RESET " "
		    RP_CLR_GREEN "[OK]" RP_CLR_RESET " "
		    RP_CLR_BOLD "Installed 1 package:" RP_CLR_RESET
		    " alpha (1.0-1)\n") != NULL);

		free(plain_txt);
		free(color_txt);
		fclose(pc.plain);
		fclose(pc.colored);
		rp_trans_summary_free(&sum);
		rp_trans_opts_free(&to);
		rp_plan_free(&plan);
		rp_resolve_opts_free(&ro);
	}

	/* 3. Install beta (quiet=1 suppresses progress callback). */
	{
		struct rp_pkgfile pf;
		struct rp_resolve_opts ro;
		struct rp_plan plan;
		struct rp_trans_opts to;
		struct rp_trans_summary sum;
		struct prog_capture pc;

		pc.plain = tmpfile();
		pc.colored = tmpfile();
		pc.calls = 0;
		CHECK_INT(rp_pkg_read(pb1, 0, NULL, NULL, &pf, &e), 0);
		rp_resolve_opts_init(&ro);
		CHECK_INT(rp_resolve_upgrade(&conf, NULL, 0, &ldb, NULL, 0,
		    &pf, (const char *const *)&pb1, 1, &ro, &plan, &e), 0);
		rp_pkgfile_free(&pf);

		rp_trans_summary_init(&sum);
		rp_trans_opts_init(&to);
		to.root = root;
		to.dbpath = dbp;
		to.cachedir = cache;
		to.logfile = logf;
		to.arch = "x86_64";
		to.noconfirm = 1;
		to.noscriptlet = 1;
		to.quiet = 1;
		to.progress = capture_progress;
		to.progress_ctx = &pc;
		to.summary = &sum;
		CHECK_INT(rp_trans_run(&conf, NULL, 0, &ts, &ldb, &plan, &to,
		    NULL, &e), 0);
		CHECK_INT(pc.calls, 0);

		fclose(pc.plain);
		fclose(pc.colored);
		rp_trans_summary_free(&sum);
		rp_trans_opts_free(&to);
		rp_plan_free(&plan);
		rp_resolve_opts_free(&ro);
	}

	/* 4. Multi-package upgrade + reinstall + fresh install + replaced removal! */
	{
		struct rp_pkgfile pfs[2];
		const char *paths[2];
		struct rp_resolve_opts ro;
		struct rp_plan plan;
		struct rp_trans_opts to;
		struct rp_trans_summary sum;
		struct prog_capture pc;
		char *plain_txt;

		paths[0] = pa2; /* upgrade alpha 1.0-1 -> 2.0-1 */
		paths[1] = pc1; /* fresh install gamma 1.0-1 */
		CHECK_INT(rp_pkg_read(pa2, 0, NULL, NULL, &pfs[0], &e), 0);
		CHECK_INT(rp_pkg_read(pc1, 0, NULL, NULL, &pfs[1], &e), 0);
		rp_resolve_opts_init(&ro);
		CHECK_INT(rp_resolve_upgrade(&conf, NULL, 0, &ldb, NULL, 0,
		    pfs, paths, 2, &ro, &plan, &e), 0);
		rp_pkgfile_free(&pfs[0]);
		rp_pkgfile_free(&pfs[1]);

		/* Inject removal of beta 1.0-1 into plan to test mixed transaction. */
		plan.remove = rp_xcalloc(1, sizeof *plan.remove);
		plan.nremove = 1;
		plan.remove[0].name = rp_xstrdup("beta");
		plan.remove[0].version = rp_xstrdup("1.0-1");
		plan.remove[0].replaced_by = rp_xstrdup("gamma");

		pc.plain = tmpfile();
		pc.colored = tmpfile();
		pc.calls = 0;
		rp_trans_summary_init(&sum);
		rp_trans_opts_init(&to);
		to.root = root;
		to.dbpath = dbp;
		to.cachedir = cache;
		to.logfile = logf;
		to.arch = "x86_64";
		to.noconfirm = 1;
		to.noscriptlet = 1;
		to.progress = capture_progress;
		to.progress_ctx = &pc;
		to.summary = &sum;
		CHECK_INT(rp_trans_run(&conf, NULL, 0, &ts, &ldb, &plan, &to,
		    NULL, &e), 0);
		CHECK_INT(pc.calls, 3);
		CHECK_INT(sum.ninstalled, 1);
		CHECK_INT(sum.nupgraded, 1);
		CHECK_INT(sum.nremoved, 1);
		rp_query_print_trans_summary(pc.plain, 0, &sum);

		plain_txt = slurp_tmpfile(pc.plain);
		CHECK_STR(plain_txt,
		    "(1/3) removing beta (1.0-1)\n"
		    "(2/3) upgrading alpha (1.0-1 -> 2.0-1)\n"
		    "(3/3) installing gamma (1.0-1)\n"
		    "==> [OK] Installed 1 package: gamma (1.0-1)\n"
		    "==> [OK] Upgraded 1 package: alpha (1.0-1 -> 2.0-1)\n"
		    "==> [OK] Removed 1 package: beta (1.0-1)\n");

		free(plain_txt);
		fclose(pc.plain);
		fclose(pc.colored);
		rp_trans_summary_free(&sum);
		rp_trans_opts_free(&to);
		rp_plan_free(&plan);
		rp_resolve_opts_free(&ro);
	}

	/* 5. Reinstall gamma 1.0-1 + downgrade alpha 2.0-1 -> 1.0-1, then remove both. */
	{
		struct rp_pkgfile pfs[2];
		const char *paths[2];
		struct rp_resolve_opts ro;
		struct rp_plan plan;
		struct rp_trans_opts to;
		struct rp_trans_summary sum;
		struct prog_capture pc;
		char *plain_txt;

		paths[0] = pc1;
		paths[1] = pa1;
		CHECK_INT(rp_pkg_read(pc1, 0, NULL, NULL, &pfs[0], &e), 0);
		CHECK_INT(rp_pkg_read(pa1, 0, NULL, NULL, &pfs[1], &e), 0);
		rp_resolve_opts_init(&ro);
		CHECK_INT(rp_resolve_upgrade(&conf, NULL, 0, &ldb, NULL, 0,
		    pfs, paths, 2, &ro, &plan, &e), 0);
		rp_pkgfile_free(&pfs[0]);
		rp_pkgfile_free(&pfs[1]);

		pc.plain = tmpfile();
		pc.colored = tmpfile();
		pc.calls = 0;
		rp_trans_summary_init(&sum);
		rp_trans_opts_init(&to);
		to.root = root;
		to.dbpath = dbp;
		to.cachedir = cache;
		to.logfile = logf;
		to.arch = "x86_64";
		to.noconfirm = 1;
		to.noscriptlet = 1;
		to.progress = capture_progress;
		to.progress_ctx = &pc;
		to.summary = &sum;
		CHECK_INT(rp_trans_run(&conf, NULL, 0, &ts, &ldb, &plan, &to,
		    NULL, &e), 0);
		rp_query_print_trans_summary(pc.plain, 0, &sum);
		plain_txt = slurp_tmpfile(pc.plain);
		CHECK_STR(plain_txt,
		    "(1/2) reinstalling gamma (1.0-1)\n"
		    "(2/2) downgrading alpha (2.0-1 -> 1.0-1)\n"
		    "==> [OK] Reinstalled 1 package: gamma (1.0-1)\n"
		    "==> [OK] Downgraded 1 package: alpha (2.0-1 -> 1.0-1)\n");
		free(plain_txt);
		fclose(pc.plain);
		fclose(pc.colored);
		rp_trans_summary_free(&sum);
		rp_trans_opts_free(&to);
		rp_plan_free(&plan);
		rp_resolve_opts_free(&ro);
	}

	/* 6. Multi-package removal indicator. */
	{
		struct rp_sl targets;
		struct rp_resolve_opts ro;
		struct rp_plan plan;
		struct rp_trans_opts to;
		struct rp_trans_summary sum;
		struct prog_capture pc;
		char *plain_txt;

		rp_sl_init(&targets);
		rp_sl_add(&targets, "alpha");
		rp_sl_add(&targets, "gamma");
		rp_resolve_opts_init(&ro);
		CHECK_INT(rp_resolve_remove(&conf, &ldb, &targets, &ro, &plan,
		    &e), 0);

		pc.plain = tmpfile();
		pc.colored = tmpfile();
		pc.calls = 0;
		rp_trans_summary_init(&sum);
		rp_trans_opts_init(&to);
		to.root = root;
		to.dbpath = dbp;
		to.cachedir = cache;
		to.logfile = logf;
		to.arch = "x86_64";
		to.noconfirm = 1;
		to.noscriptlet = 1;
		to.progress = capture_progress;
		to.progress_ctx = &pc;
		to.summary = &sum;
		CHECK_INT(rp_trans_run(&conf, NULL, 0, &ts, &ldb, &plan, &to,
		    NULL, &e), 0);
		rp_query_print_trans_summary(pc.plain, 0, &sum);
		plain_txt = slurp_tmpfile(pc.plain);
		CHECK_STR(plain_txt,
		    "(1/2) removing alpha (1.0-1)\n"
		    "(2/2) removing gamma (1.0-1)\n"
		    "==> [OK] Removed 2 packages: alpha (1.0-1), gamma (1.0-1)\n");
		free(plain_txt);
		fclose(pc.plain);
		fclose(pc.colored);
		rp_trans_summary_free(&sum);
		rp_trans_opts_free(&to);
		rp_plan_free(&plan);
		rp_resolve_opts_free(&ro);
		rp_sl_free(&targets);
	}

	rp_trust_free(&ts);
	rp_localdb_free(&ldb);
	rp_conf_free(&conf);
	free(pa1);
	free(pa2);
	free(pb1);
	free(pc1);
	free(logf);
	free(cache);
	free(dbp);
	free(root);
}

int
main(void)
{
	char tmpl[] = "/tmp/rp-t-trans-XXXXXX";

	T_BEGIN("trans");
	if (mkdtemp(tmpl) == NULL)
		return 1;
	test_backup_matrix();
	test_noextract_patterns();
	test_install_upgrade_backup_remove(tmpl);
	test_interruption(tmpl);
	test_indicators(tmpl);
	rp_build_rm_tree(tmpl);
	return t_done();
}
