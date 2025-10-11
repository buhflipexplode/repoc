/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <string.h>

#include "policy.h"
#include "test.h"

static struct rp_policy pol;

static int
rank(const char *pkg, int scope, const struct rp_sl *allow, const char *lines)
{
	struct rp_sl l;
	struct rp_verdict v;
	struct rp_pctx c;
	struct rp_err e;
	int rc, r;

	rp_sl_init(&l);
	rp_sl_split_lines(&l, lines);
	c.pkg = pkg;
	c.scope = scope;
	c.allow = allow;
	rc = rp_policy_lines_verdict(&pol, &c, &l, RP_SPDX_FOREIGN, &v, &e);
	r = rc == 0 ? v.rank : -1;
	if (rc == 0)
		rp_verdict_free(&v);
	rp_sl_free(&l);
	return r;
}

static int
parse_fails(const char *text)
{
	struct rp_policy p;
	struct rp_err e;
	int rc = rp_policy_parse(text, strlen(text), "t", &p, &e);

	if (rc == 0)
		rp_policy_free(&p);
	return rc == RP_E_CONFIG;
}

static void
test_parse(const char *path)
{
	struct rp_err e;

	CHECK_INT(rp_policy_load(path, &pol, &e), 0);
	CHECK_INT(pol.permitted.n, 37);
	CHECK_INT(pol.prohibited.n, 9);
	CHECK_INT(pol.nexc, 9);
	CHECK_INT(pol.nnotice, 5);
	CHECK_INT(pol.nrepo, 3);
	CHECK_INT(rp_policy_repo_kind(&pol, "core"), RP_REPO_BINARY);
	CHECK_INT(rp_policy_repo_kind(&pol, "extra"), RP_REPO_RECIPES);
	CHECK_INT(rp_policy_repo_kind(&pol, "rev"), RP_REPO_RECIPES);
	CHECK_INT(rp_policy_repo_kind(&pol, "mine"), RP_REPO_BINARY);
	CHECK(rp_policy_repo_listed(&pol, "core"));
	CHECK(!rp_policy_repo_listed(&pol, "mine"));
	CHECK_STR(pol.notice[0].marker, "Caldera International");
	CHECK_STR(pol.notice[2].path, "usr/share/licenses/credere-awk/awk.LICENSE");
	CHECK_STR(pol.notice[3].path, "usr/share/licenses/libcurl/COPYING");
	CHECK_STR(pol.notice[3].marker, "Daniel Stenberg");
	CHECK_STR(pol.notice[4].path, "usr/share/licenses/ca-certificates/MPL-2.0.txt");
	CHECK_STR(pol.notice[4].marker, "Mozilla Public License");

	CHECK(parse_fails("bogus x\n"));
	CHECK(parse_fails("permitted\n"));
	CHECK(parse_fails("permitted MIT AND ISC\n"));      /* an atom only */
	CHECK(parse_fails("permitted (MIT)x\n"));
	CHECK(parse_fails("prohibited GPL *\n"));
	CHECK(parse_fails("exception pkg shipped\n"));
	CHECK(parse_fails("exception pkg sometimes MIT\n"));
	CHECK(parse_fails("exception pkg shipped MIT OR ISC\n"));
	CHECK(parse_fails("notice pkg\n"));
	CHECK(parse_fails("notice pkg /abs/path\n"));
	CHECK(parse_fails("notice pkg a/../b\n"));
	CHECK(parse_fails("notice pkg a/b marker\n"));
	CHECK(parse_fails("notice pkg a/b mark x\n"));
	CHECK(parse_fails("repository x weird\n"));
	CHECK(parse_fails("repository x\n"));
	CHECK(parse_fails("repository x binary\nrepository x recipes\n"));
	CHECK(parse_fails("permitted MIT\xff\n"));
	CHECK(!parse_fails(""));
	CHECK(!parse_fails("# only a comment\n\n  \n"));
	CHECK(!parse_fails("permitted MIT # trailing comment\n"));
	{
		struct rp_policy p;
		struct rp_err e2;

		CHECK_INT(rp_policy_parse("permitted GPL-2.0+\n", 19, "t", &p, &e2), 0);
		CHECK_STR(p.permitted.v[0], "GPL-2.0-or-later");   /* normalized */
		rp_policy_free(&p);
		CHECK_INT(rp_policy_parse("permitted MIT\nbad\n", 18, "t", &p, &e2),
		    RP_E_CONFIG);
		CHECK_INT(e2.line, 2);
	}
	CHECK_INT(rp_policy_load("/nonexistent/policy", &pol, &e), RP_E_CONFIG);
}

static void
test_verdicts(void)
{
	struct rp_sl allow;

	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "MIT"), RP_RANK_PERMITTED);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "mit"), RP_RANK_PERMITTED);
	CHECK_INT(rank("ncurses", RP_SCOPE_SHIPPED, NULL, "X11"), RP_RANK_PERMITTED);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "MIT AND ISC"), 0);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "MIT\nBSD-3-Clause"), 0);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "GPL-3.0-or-later"),
	    RP_RANK_COPYLEFT);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "GPL-3.0+"), RP_RANK_COPYLEFT);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "LGPL-2.1"), RP_RANK_COPYLEFT);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "MIT AND GPL-2.0-only"),
	    RP_RANK_COPYLEFT);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "MIT OR GPL-2.0-only"), 0);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "GPL-2.0-only OR MPL-2.0"),
	    RP_RANK_COPYLEFT);
	/* a line is combined with AND: one bad line decides */
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "MIT\nGPL-2.0-only"),
	    RP_RANK_COPYLEFT);
	/* unknown: named by no rule */
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "Foo-1.0"), RP_RANK_UNKNOWN);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "GPL"), RP_RANK_UNKNOWN);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "custom:BSD"), RP_RANK_UNKNOWN);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "LicenseRef-Other"),
	    RP_RANK_UNKNOWN);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "LicenseRef-Public-Domain"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("libcurl", RP_SCOPE_SHIPPED, NULL, "curl"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("freetype", RP_SCOPE_SHIPPED, NULL, "FTL"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("libpng", RP_SCOPE_SHIPPED, NULL, "Libpng"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("fonts", RP_SCOPE_SHIPPED, NULL, "OFL-1.1"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("fonts", RP_SCOPE_SHIPPED, NULL, "OFL-1.1-RFN"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("fonts", RP_SCOPE_SHIPPED, NULL, "OFL-1.1-no-RFN"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("dejavu-fonts", RP_SCOPE_SHIPPED, NULL, "Bitstream-Vera"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("fontconfig", RP_SCOPE_SHIPPED, NULL, "HPND-sell-variant"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "HPND"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "MIT-modern-variant"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "MIT-open-group"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("mesa", RP_SCOPE_SHIPPED, NULL, "SGI-B-2.0"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("mesa", RP_SCOPE_SHIPPED, NULL, "Khronos"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("icu", RP_SCOPE_SHIPPED, NULL, "ICU"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("openssh", RP_SCOPE_SHIPPED, NULL,
	    "SSH-OpenSSH AND BSD-2-Clause AND BSD-3-Clause AND MIT"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("openssh", RP_SCOPE_SHIPPED, NULL, "SSH-short"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("sqlite", RP_SCOPE_SHIPPED, NULL, "blessing"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "BSD-2-Clause-Views"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "BSD-4-Clause-UC"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("zip", RP_SCOPE_SHIPPED, NULL, "Info-ZIP"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("unzip", RP_SCOPE_SHIPPED, NULL, "Info-ZIP"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("ly", RP_SCOPE_SHIPPED, NULL, "WTFPL"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("dbus", RP_SCOPE_SHIPPED, NULL, "AFL-2.1"),
	    RP_RANK_PERMITTED);
	/* the exception makes the atom a different atom */
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "Apache-2.0 WITH LLVM-exception"),
	    RP_RANK_PERMITTED);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL, "Apache-2.0 WITH Other-exception"),
	    RP_RANK_UNKNOWN);
	CHECK_INT(rank("a", RP_SCOPE_SHIPPED, NULL,
	    "GPL-3.0-or-later WITH Autoconf-exception-3.0"), RP_RANK_COPYLEFT);
	/* exceptions: per package and scope */
	CHECK_INT(rank("linux", RP_SCOPE_SHIPPED, NULL, "GPL-2.0-only"),
	    RP_RANK_EXCEPTED);
	CHECK_INT(rank("other", RP_SCOPE_SHIPPED, NULL, "GPL-2.0-only"),
	    RP_RANK_COPYLEFT);
	CHECK_INT(rank("linux-api-headers", RP_SCOPE_SHIPPED, NULL,
	    "GPL-2.0-only WITH Linux-syscall-note"), RP_RANK_EXCEPTED);
	CHECK_INT(rank("linux-api-headers", RP_SCOPE_SHIPPED, NULL, "GPL-2.0-only"),
	    RP_RANK_COPYLEFT);
	CHECK_INT(rank("python", RP_SCOPE_SHIPPED, NULL, "PSF-2.0"),
	    RP_RANK_UNKNOWN);
	CHECK_INT(rank("python", RP_SCOPE_BUILD, NULL, "PSF-2.0"), RP_RANK_EXCEPTED);
	CHECK_INT(rank("python", RP_SCOPE_TEST, NULL, "PSF-2.0"), RP_RANK_EXCEPTED);
	CHECK_INT(rank("perl", RP_SCOPE_BUILD, NULL,
	    "Artistic-1.0-Perl OR GPL-1.0-or-later"), RP_RANK_EXCEPTED);
	CHECK_INT(rank("perl", RP_SCOPE_SHIPPED, NULL,
	    "Artistic-1.0-Perl OR GPL-1.0-or-later"), RP_RANK_UNKNOWN);
	CHECK_INT(rank("credere-diff", RP_SCOPE_SHIPPED, NULL,
	    "BSD-3-Clause AND BSD-1-Clause AND " "Caldera-no-preamble"),
	    RP_RANK_EXCEPTED);
	CHECK_INT(rank("credere", RP_SCOPE_SHIPPED, NULL, "BSD-1-Clause"),
	    RP_RANK_UNKNOWN);
	CHECK_INT(rank("credere-awk", RP_SCOPE_SHIPPED, NULL, "LicenseRef-Lucent-awk"),
	    RP_RANK_EXCEPTED);
	CHECK_INT(rank("ca-certificates", RP_SCOPE_SHIPPED, NULL, "MPL-2.0"),
	    RP_RANK_EXCEPTED);
	CHECK_INT(rank("other", RP_SCOPE_SHIPPED, NULL, "MPL-2.0"),
	    RP_RANK_COPYLEFT);
	CHECK_INT(rank(NULL, RP_SCOPE_SHIPPED, NULL, "GPL-2.0-only"),
	    RP_RANK_COPYLEFT);
	/* the allow-list */
	rp_sl_init(&allow);
	rp_sl_add(&allow, "GPL-3.0-or-later");
	CHECK_INT(rank("gawk", RP_SCOPE_SHIPPED, &allow, "GPL-3.0-or-later"),
	    RP_RANK_ALLOWED);
	CHECK_INT(rank("gawk", RP_SCOPE_SHIPPED, &allow, "gpl-3.0+"),
	    RP_RANK_ALLOWED);                /* case and normalization */
	CHECK_INT(rank("gawk", RP_SCOPE_SHIPPED, &allow, "GPL-2.0-only"),
	    RP_RANK_COPYLEFT);
	CHECK_INT(rank("gawk", RP_SCOPE_SHIPPED, &allow,
	    "GPL-3.0-or-later WITH Autoconf-exception-3.0"), RP_RANK_ALLOWED);
	CHECK_INT(rank("gawk", RP_SCOPE_SHIPPED, &allow, "GPL-3.0-or-later AND MIT"),
	    RP_RANK_ALLOWED);
	CHECK_INT(rank("gawk", RP_SCOPE_SHIPPED, &allow,
	    "GPL-3.0-or-later AND GPL-2.0-only"), RP_RANK_COPYLEFT);
	CHECK_INT(rank("x", RP_SCOPE_SHIPPED, NULL, "GPL-3.0-or-later"),
	    RP_RANK_COPYLEFT);
	rp_sl_add(&allow, "LGPL-*");
	CHECK_INT(rank("x", RP_SCOPE_SHIPPED, &allow, "LGPL-2.1-or-later"),
	    RP_RANK_ALLOWED);
	CHECK_INT(rank("x", RP_SCOPE_SHIPPED, &allow, "LGPL-2.1"), RP_RANK_ALLOWED);
	CHECK_INT(rank("x", RP_SCOPE_SHIPPED, &allow, "AGPL-3.0-only"),
	    RP_RANK_COPYLEFT);
	CHECK_INT(rank("x", RP_SCOPE_SHIPPED, &allow, "Foo-1.0"), RP_RANK_UNKNOWN);
	rp_sl_add(&allow, "*");
	CHECK_INT(rank("x", RP_SCOPE_SHIPPED, &allow, "Foo-1.0"), RP_RANK_ALLOWED);
	CHECK_INT(rank("x", RP_SCOPE_SHIPPED, &allow, "AGPL-3.0-only"),
	    RP_RANK_ALLOWED);
	CHECK_INT(rank("x", RP_SCOPE_SHIPPED, &allow, "LicenseRef-Z"),
	    RP_RANK_ALLOWED);
	/* a permitted atom is never reported as copyleft: order of the ranks */
	CHECK_INT(rank("x", RP_SCOPE_SHIPPED, &allow, "MIT"), RP_RANK_PERMITTED);
	rp_sl_free(&allow);
}

static void
test_acceptance(void)
{
	struct rp_sl lines, allow;
	struct rp_verdict v;
	struct rp_err e;
	int scope = 0;

	rp_sl_init(&lines);
	rp_sl_init(&allow);
	rp_sl_add(&lines, "MIT");
	CHECK_INT(rp_policy_check_licenses(&pol, "p", &lines, NULL, 1, 0, &v,
	    &scope, &e), 0);
	CHECK_INT(scope, RP_SCOPE_SHIPPED);
	rp_verdict_free(&v);
	rp_sl_free(&lines);
	rp_sl_init(&lines);
	rp_sl_add(&lines, "PSF-2.0");
	/* a build tool in core: accepted in the build-time context */
	CHECK_INT(rp_policy_check_licenses(&pol, "python", &lines, NULL, 1, 0, &v,
	    &scope, &e), 0);
	CHECK_INT(scope, RP_SCOPE_BUILD);
	rp_verdict_free(&v);
	/* not for another package */
	CHECK_INT(rp_policy_check_licenses(&pol, "other", &lines, NULL, 1, 0, &v,
	    &scope, &e), RP_E_POLICY);
	CHECK(strstr(e.msg, "unknown") != NULL);
	rp_verdict_free(&v);
	rp_sl_free(&lines);
	/* extra: copyleft only with the allow-list; core ignores the allow-list */
	rp_sl_init(&lines);
	rp_sl_add(&lines, "GPL-3.0-or-later");
	rp_sl_add(&allow, "GPL-3.0-or-later");
	CHECK_INT(rp_policy_check_licenses(&pol, "gawk", &lines, NULL, 0, 0, &v,
	    &scope, &e), RP_E_POLICY);
	CHECK(strstr(e.msg, "copyleft") != NULL);
	rp_verdict_free(&v);
	CHECK_INT(rp_policy_check_licenses(&pol, "gawk", &lines, &allow, 0, 0, &v,
	    &scope, &e), 0);
	CHECK_INT(v.rank, RP_RANK_ALLOWED);
	rp_verdict_free(&v);
	CHECK_INT(rp_policy_check_licenses(&pol, "gawk", &lines, &allow, 1, 0, &v,
	    &scope, &e), RP_E_POLICY);
	rp_verdict_free(&v);
	/* syntax: strict fails, foreign counts as unknown */
	rp_sl_free(&lines);
	rp_sl_init(&lines);
	rp_sl_add(&lines, "custom:BSD");
	CHECK_INT(rp_policy_check_licenses(&pol, "p", &lines, NULL, 1, 0, &v,
	    &scope, &e), RP_E_VERIFY);
	CHECK_INT(rp_policy_check_licenses(&pol, "p", &lines, NULL, 0,
	    RP_SPDX_FOREIGN, &v, &scope, &e), RP_E_POLICY);
	rp_verdict_free(&v);
	/* no license at all */
	rp_sl_free(&lines);
	rp_sl_init(&lines);
	CHECK_INT(rp_policy_check_licenses(&pol, "p", &lines, NULL, 1, 0, &v,
	    &scope, &e), RP_E_POLICY);
	rp_sl_free(&lines);
	rp_sl_free(&allow);
}

static void
test_why(void)
{
	struct rp_sl l;
	struct rp_verdict v;
	struct rp_pctx c;
	struct rp_err e;

	rp_sl_init(&l);
	rp_sl_add(&l, "MIT AND GPL-2.0-only");
	c.pkg = "x";
	c.scope = RP_SCOPE_SHIPPED;
	c.allow = NULL;
	CHECK_INT(rp_policy_lines_verdict(&pol, &c, &l, 0, &v, &e), 0);
	CHECK_INT(v.rank, RP_RANK_COPYLEFT);
	CHECK_INT(v.atoms.n, 1);
	CHECK_STR(v.atoms.v[0], "GPL-2.0-only");
	CHECK(strstr(v.why, "GPL-2.0-only: copyleft (GPL-*)") != NULL);
	rp_verdict_free(&v);
	rp_sl_free(&l);
	CHECK_STR(rp_rank_name(0), "permitted");
	CHECK_STR(rp_rank_name(4), "copyleft");
	CHECK_STR(rp_scope_name(RP_SCOPE_BUILD), "build-time");
}

int
main(void)
{
	const char *path = getenv("REPOC_POLICY");

	T_BEGIN("policy");
	if (path == NULL)
		path = "data/license-policy.conf";
	test_parse(path);
	if (rp_policy_load(path, &pol, NULL) != 0)
		return 1;
	test_verdicts();
	test_acceptance();
	test_why();
	rp_policy_free(&pol);
	return t_done();
}
