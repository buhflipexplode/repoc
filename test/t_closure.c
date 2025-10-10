/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <string.h>

#include "closure.h"
#include "dbread.h"
#include "test.h"

static struct rp_policy pol;
static struct rp_dbset set;

/*
 * pkg(repo, "name", "license", "depends", "makedepends", "provides",
 * "optdepends"): items separated by blanks, optdepends by '|'.
 */
static void
pkg(const char *repo, const char *name, const char *lic, const char *deps,
    const char *mdeps, const char *prov, const char *opt)
{
	struct rp_pmeta m;

	rp_pmeta_init(&m);
	m.name = rp_xstrdup(name);
	m.base = rp_xstrdup(name);
	m.version = rp_xstrdup("1.0-1");
	m.arch = rp_xstrdup("x86_64");
	m.repo = rp_xstrdup(repo);
	rp_sl_add(&m.license, lic);
	rp_sl_split_words(&m.depends, deps);
	rp_sl_split_words(&m.makedepends, mdeps);
	rp_sl_split_words(&m.provides, prov);
	if (opt[0] != '\0') {
		char *o = rp_xstrdup(opt), *p, *q;

		for (p = o; p != NULL; p = q) {
			q = strchr(p, '|');
			if (q != NULL)
				*q++ = '\0';
			rp_sl_add(&m.optdepends, p);
		}
		free(o);
	}
	rp_dbset_add(&set, &m);
	rp_pmeta_free(&m);
}

static void
reset(void)
{
	rp_dbset_free(&set);
}

static size_t
check(const struct rp_sl *start, struct rp_sl *rep)
{
	struct rp_err e;
	int rc;

	rp_sl_init(rep);
	rc = rp_closure_check(set.pk, set.n, &pol, "core", start, rep, &e);
	CHECK((rc == 0) == (rep->n == 0));
	if (getenv("REPOC_VERBOSE") != NULL) {
		size_t i;

		for (i = 0; i < rep->n; i++)
			printf("# violation: %s\n", rep->v[i]);
	}
	return rep->n;
}

static int
mentions(const struct rp_sl *rep, const char *s)
{
	size_t i;

	for (i = 0; i < rep->n; i++)
		if (strstr(rep->v[i], s) != NULL)
			return 1;
	return 0;
}

static void
test_clean(void)
{
	struct rp_sl rep;

	reset();
	pkg("core", "a", "MIT", "b c", "", "", "");
	pkg("core", "b", "ISC", "c", "", "", "");
	pkg("core", "c", "0BSD", "", "", "", "");
	CHECK_INT(check(NULL, &rep), 0);
	rp_sl_free(&rep);
	/* a cycle terminates */
	reset();
	pkg("core", "a", "MIT", "b", "", "", "");
	pkg("core", "b", "MIT", "a", "", "", "");
	CHECK_INT(check(NULL, &rep), 0);
	rp_sl_free(&rep);
}

static void
test_depth(void)
{
	/* an offender at each depth of a chain */
	int depth;

	for (depth = 1; depth <= 6; depth++) {
		char name[40], next[16];
		struct rp_sl rep;
		int i;

		reset();
		for (i = 0; i <= 6; i++) {
			snprintf(name, sizeof name, "p%d", i);
			snprintf(next, sizeof next, "p%d", i + 1);
			pkg("core", name, i == depth ? "GPL-3.0-or-later" : "MIT",
			    i < 6 ? next : "", "", "", "");
		}
		CHECK_INT(check(NULL, &rep), 1);
		snprintf(name, sizeof name, "p%d is copyleft", depth);
		CHECK(mentions(&rep, name));
		/* the path from the start package is in the line */
		CHECK(mentions(&rep, "p0 -> p1"));
		rp_sl_free(&rep);
	}
}

static void
test_edges(void)
{
	struct rp_sl rep;

	/* makedepends and the soname provides */
	reset();
	pkg("core", "a", "MIT", "", "tool", "", "");
	pkg("core", "tool", "GPL-3.0-or-later", "", "", "", "");
	CHECK_INT(check(NULL, &rep), 1);
	CHECK(mentions(&rep, "tool"));
	rp_sl_free(&rep);
	/* provides: a virtual name resolves to its package */
	reset();
	pkg("core", "a", "MIT", "virt", "", "", "");
	pkg("core", "real", "GPL-2.0-only", "", "", "virt=1.0", "");
	CHECK_INT(check(NULL, &rep), 1);
	CHECK(mentions(&rep, "real is copyleft"));
	rp_sl_free(&rep);
	/* versions: virt>=2 is not satisfied by virt=1.0 */
	reset();
	pkg("core", "a", "MIT", "virt>=2", "", "", "");
	pkg("core", "real", "MIT", "", "", "virt=1.0", "");
	CHECK_INT(check(NULL, &rep), 1);
	CHECK(mentions(&rep, "no provider"));
	rp_sl_free(&rep);
	/* an unversioned provision does not satisfy a versioned relation */
	reset();
	pkg("core", "a", "MIT", "virt=1", "", "", "");
	pkg("core", "real", "MIT", "", "", "virt", "");
	CHECK_INT(check(NULL, &rep), 1);
	rp_sl_free(&rep);
	/* soname relations are ordinary relations */
	reset();
	pkg("core", "a", "MIT", "libz.so=1-64", "", "", "");
	pkg("core", "zlib", "Zlib", "", "", "libz.so=1-64", "");
	CHECK_INT(check(NULL, &rep), 0);
	rp_sl_free(&rep);
	reset();
	pkg("core", "a", "MIT", "libreadline.so=8-64", "", "", "");
	pkg("extra", "readline", "GPL-3.0-or-later", "", "", "libreadline.so=8-64", "");
	CHECK_INT(check(NULL, &rep), 1);
	CHECK(mentions(&rep, "provided only by extra:readline"));
	rp_sl_free(&rep);
	/* a core package that depends on an extra package */
	reset();
	pkg("core", "a", "MIT", "gawk", "", "", "");
	pkg("extra", "gawk", "GPL-3.0-or-later", "", "", "", "");
	CHECK_INT(check(NULL, &rep), 1);
	CHECK(mentions(&rep, "provided only by extra:gawk"));
	rp_sl_free(&rep);
	/* through provides in extra */
	reset();
	pkg("core", "a", "MIT", "awk", "", "", "");
	pkg("extra", "gawk", "GPL-3.0-or-later", "", "", "awk", "");
	CHECK_INT(check(NULL, &rep), 1);
	CHECK(mentions(&rep, "provided only by extra:gawk"));
	rp_sl_free(&rep);
	/* checkdepends: not in the helper, set it by hand */
	reset();
	pkg("core", "a", "MIT", "", "", "", "");
	rep.n = 0;
	free(set.pk[0].checkdepends.v);
	set.pk[0].checkdepends.v = NULL;
	set.pk[0].checkdepends.n = set.pk[0].checkdepends.cap = 0;
	rp_sl_add(&set.pk[0].checkdepends, "ghost");
	CHECK_INT(check(NULL, &rep), 1);
	CHECK(mentions(&rep, "checkdepends ghost has no provider"));
	rp_sl_free(&rep);
}

static void
test_optdepends(void)
{
	struct rp_sl rep;

	reset();
	pkg("core", "a", "MIT", "", "", "", "b: for b support|c");
	pkg("core", "b", "MIT", "", "", "", "");
	pkg("core", "c", "MIT", "", "", "", "");
	CHECK_INT(check(NULL, &rep), 0);
	rp_sl_free(&rep);
	reset();
	pkg("core", "a", "MIT", "", "", "", "gawk: awk");
	pkg("extra", "gawk", "GPL-3.0-or-later", "", "", "", "");
	CHECK_INT(check(NULL, &rep), 1);
	CHECK(mentions(&rep, "optdepends gawk"));
	CHECK(mentions(&rep, "must be a core package or be removed"));
	rp_sl_free(&rep);
	reset();
	pkg("core", "a", "MIT", "", "", "", "nothing: x");
	CHECK_INT(check(NULL, &rep), 1);
	CHECK(mentions(&rep, "no provider"));
	rp_sl_free(&rep);
	/* optdepends of an extra package are not restricted */
	reset();
	pkg("extra", "x", "GPL-3.0-or-later", "", "", "", "missing: y");
	CHECK_INT(check(NULL, &rep), 0);
	rp_sl_free(&rep);
}

static void
test_scope(void)
{
	struct rp_sl rep;

	/* a build tool in core: fine as makedepends, refused as depends */
	reset();
	pkg("core", "a", "MIT", "", "python", "", "");
	pkg("core", "python", "PSF-2.0", "glibc", "", "", "");
	pkg("core", "glibc", "MIT", "", "", "", "");
	CHECK_INT(check(NULL, &rep), 0);
	rp_sl_free(&rep);
	reset();
	pkg("core", "a", "MIT", "python", "", "", "");
	pkg("core", "python", "PSF-2.0", "", "", "", "");
	CHECK_INT(check(NULL, &rep), 1);
	CHECK(mentions(&rep, "python is unknown in a shipped context"));
	rp_sl_free(&rep);
	/* the build tool's own runtime dependencies are build-time too */
	reset();
	pkg("core", "a", "MIT", "", "python", "", "");
	pkg("core", "python", "PSF-2.0", "perl", "", "", "");
	pkg("core", "perl", "Artistic-1.0-Perl OR GPL-1.0-or-later", "", "", "", "");
	CHECK_INT(check(NULL, &rep), 0);
	rp_sl_free(&rep);
	/* reached both ways: walked again for the runtime edge */
	reset();
	pkg("core", "a", "MIT", "b", "python", "", "");
	pkg("core", "b", "MIT", "python", "", "", "");
	pkg("core", "python", "PSF-2.0", "", "", "", "");
	CHECK_INT(check(NULL, &rep), 1);
	rp_sl_free(&rep);
	/* the start package itself: a copyleft package in core fails */
	reset();
	pkg("core", "a", "GPL-2.0-only", "", "", "", "");
	{
		struct rp_sl st;

		rp_sl_init(&st);
		rp_sl_add(&st, "a");
		CHECK_INT(check(&st, &rep), 1);
		CHECK(mentions(&rep, "the license is copyleft"));
		rp_sl_free(&rep);
		/* a whole-database run reports edges only */
		CHECK_INT(check(NULL, &rep), 0);
		rp_sl_free(&rep);
		rp_sl_free(&st);
	}
	/* permissive build tool (meson) reached only via makedepends -> python OK */
	reset();
	pkg("core", "plugd", "ISC", "", "meson ninja", "", "");
	pkg("core", "meson", "Apache-2.0", "python ninja", "", "", "");
	pkg("core", "samurai", "ISC", "", "", "ninja", "");
	pkg("core", "python", "PSF-2.0", "", "", "", "");
	CHECK_INT(check(NULL, &rep), 0);
	rp_sl_free(&rep);
	/* permissive build tool reached via shipped runtime depends -> python FAIL */
	reset();
	pkg("core", "plugd", "ISC", "", "meson", "", "");
	pkg("core", "app", "MIT", "meson", "", "", "");
	pkg("core", "meson", "Apache-2.0", "python", "", "", "");
	pkg("core", "python", "PSF-2.0", "", "", "", "");
	CHECK_INT(check(NULL, &rep), 1);
	CHECK(mentions(&rep, "python is unknown in a shipped context"));
	rp_sl_free(&rep);
	/* a kernel with its exception is fine */
	reset();
	pkg("core", "linux", "GPL-2.0-only", "", "", "", "");
	CHECK_INT(check(NULL, &rep), 0);
	rp_sl_free(&rep);
}

static void
test_start_set(void)
{
	struct rp_sl rep, start;

	reset();
	pkg("core", "ok", "MIT", "", "", "", "");
	pkg("core", "bad", "MIT", "gone", "", "", "");
	rp_sl_init(&start);
	rp_sl_add(&start, "ok");
	CHECK_INT(check(&start, &rep), 0);
	rp_sl_free(&rep);
	rp_sl_add(&start, "bad");
	CHECK_INT(check(&start, &rep), 1);
	rp_sl_free(&rep);
	rp_sl_free(&start);
	/* a candidate in two databases: the walk uses core only */
	reset();
	pkg("core", "a", "MIT", "lib", "", "", "");
	pkg("core", "lib", "MIT", "", "", "", "");
	pkg("extra", "lib", "GPL-3.0-or-later", "", "", "", "");
	CHECK_INT(check(NULL, &rep), 0);
	rp_sl_free(&rep);
	/* a recipe (start set) against a core database */
	reset();
	pkg("core", "lib", "MIT", "", "", "", "");
	pkg("core", "newpkg", "MIT", "lib", "gcc", "", "");
	rp_sl_init(&start);
	rp_sl_add(&start, "newpkg");
	CHECK_INT(check(&start, &rep), 1);
	CHECK(mentions(&rep, "makedepends gcc has no provider"));
	rp_sl_free(&rep);
	rp_sl_free(&start);
}

/* The real databases: the Arch closure fails the policy (it is GPL), and the
 * walk is fast. */
static void
test_real(const char *oracle)
{
	char *core = rp_xprintf("%s/../../w4/dl/core.db", oracle);
	struct rp_dbset real;
	struct rp_err e;
	struct rp_sl rep;
	char *extra = rp_xprintf("%s/../../w4/dl/extra.db", oracle);
	int rc;

	rp_dbset_init(&real);
	rc = rp_dbset_read(&real, "/w4/dl/core.db", "core", &e);
	if (rc != 0) {
		free(core);
		free(extra);
		printf("# no real databases here (%s)\n", e.msg);
		return;
	}
	CHECK_INT(rp_dbset_read(&real, "/w4/dl/extra.db", "extra", &e), 0);
	printf("# real databases: %lu entries\n", (unsigned long)real.n);
	CHECK(real.n > 15000);
	rp_sl_init(&rep);
	rc = rp_closure_check(real.pk, real.n, &pol, "core", NULL, &rep, &e);
	/* every Arch core package that needs glibc and friends is copyleft here */
	CHECK_INT(rc, RP_E_POLICY);
	CHECK(rep.n > 0);
	printf("# closure of the real Arch core: %lu violations (expected: it is "
	    "a GPL system)\n", (unsigned long)rep.n);
	rp_sl_free(&rep);
	rp_dbset_free(&real);
	free(core);
	free(extra);
}

int
main(void)
{
	const char *path = getenv("REPOC_POLICY"), *oracle = getenv("REPOC_ORACLE");

	T_BEGIN("closure");
	if (path == NULL)
		path = "data/license-policy.conf";
	if (rp_policy_load(path, &pol, NULL) != 0) {
		printf("not ok - the policy file cannot be loaded\n");
		return 1;
	}
	rp_dbset_init(&set);
	test_clean();
	test_depth();
	test_edges();
	test_optdepends();
	test_scope();
	test_start_set();
	reset();
	if (oracle != NULL && oracle[0] != '\0')
		test_real(oracle);
	rp_policy_free(&pol);
	return t_done();
}
