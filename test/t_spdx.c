/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <string.h>

#include "spdx.h"
#include "test.h"

static char *
canon(const char *s)
{
	struct rp_spdx_node *n;
	struct rp_buf b;
	struct rp_err e;

	if (rp_spdx_parse(s, 0, &n, &e) != 0)
		return NULL;
	rp_buf_init(&b);
	rp_spdx_print(n, &b);
	rp_spdx_free(n);
	return rp_buf_steal(&b);
}

static void
ok(const char *in, const char *out)
{
	char *c = canon(in);

	if (c == NULL || strcmp(c, out) != 0)
		printf("# %s -> %s (want %s)\n", in, c != NULL ? c : "(error)", out);
	CHECK_STR(c, out);
	free(c);
}

static int
bad(const char *in)
{
	struct rp_spdx_node *n;
	struct rp_err e;
	int rc = rp_spdx_parse(in, 0, &n, &e);

	if (rc == 0)
		rp_spdx_free(n);
	return rc == RP_E_VERIFY;
}

static void
test_grammar(void)
{
	ok("MIT", "MIT");
	ok("  MIT  ", "MIT");
	ok("MIT AND ISC", "MIT AND ISC");
	ok("MIT OR ISC", "MIT OR ISC");
	ok("MIT   OR   ISC", "MIT OR ISC");
	ok("Apache-2.0 WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception");
	ok("GPL-2.0+", "GPL-2.0+");
	ok("GPL-2.0-or-later WITH Classpath-exception-2.0",
	    "GPL-2.0-or-later WITH Classpath-exception-2.0");
	ok("LicenseRef-Public-Domain", "LicenseRef-Public-Domain");
	ok("(MIT)", "MIT");
	ok("((MIT))", "MIT");
	ok("(MIT AND ISC) OR 0BSD", "MIT AND ISC OR 0BSD");
	ok("MIT AND (ISC OR 0BSD)", "MIT AND (ISC OR 0BSD)");
	ok("MIT AND ISC OR 0BSD AND Zlib", "MIT AND ISC OR 0BSD AND Zlib");
	ok("(MIT OR ISC) AND (0BSD OR Zlib)", "(MIT OR ISC) AND (0BSD OR Zlib)");
	ok("MIT AND ISC AND Zlib", "MIT AND ISC AND Zlib");
	ok("(MIT OR ISC) OR 0BSD", "MIT OR ISC OR 0BSD");
	ok("MIT OR (ISC OR 0BSD)", "MIT OR ISC OR 0BSD");
	ok("MIT OR(ISC)", "MIT OR ISC");
	ok("GPL-2.0-only WITH GCC-exception-2.0 OR MIT",
	    "GPL-2.0-only WITH GCC-exception-2.0 OR MIT");

	CHECK(bad(""));
	CHECK(bad("   "));
	CHECK(bad("MIT AND"));
	CHECK(bad("AND MIT"));
	CHECK(bad("MIT AND AND ISC"));
	CHECK(bad("MIT ISC"));
	CHECK(bad("MIT and ISC"));              /* lower-case operator */
	CHECK(bad("MIT Or ISC"));
	CHECK(bad("MIT with Foo"));
	CHECK(bad("MIT WITH"));
	CHECK(bad("MIT WITH AND"));
	CHECK(bad("(MIT"));
	CHECK(bad("MIT)"));
	CHECK(bad("()"));
	CHECK(bad("custom:BSD"));
	CHECK(bad("MIT_X"));
	CHECK(bad("M IT+"));
	CHECK(bad("+"));
	CHECK(bad("MIT++"));
	CHECK(bad("LicenseRef-"));
	CHECK(bad("LicenseRef-X+"));
	CHECK(bad("DocumentRef-spdx-tool:LicenseRef-X"));
	CHECK(bad("MIT, ISC"));
	CHECK(bad("MIT/ISC"));
	CHECK(bad("\xff"));
}

static void
test_limits(void)
{
	char *s;
	size_t i;
	struct rp_buf b;

	/* length */
	s = rp_xmalloc(RP_SPDX_MAXLEN + 10);
	memset(s, 'a', RP_SPDX_MAXLEN + 9);
	s[RP_SPDX_MAXLEN + 9] = '\0';
	CHECK(bad(s));
	s[RP_SPDX_MAXLEN] = '\0';
	{
		char *c = canon(s);

		CHECK(c != NULL);
		free(c);
	}
	free(s);
	/* nesting */
	rp_buf_init(&b);
	for (i = 0; i < 32; i++)
		rp_buf_addc(&b, '(');
	rp_buf_adds(&b, "MIT");
	for (i = 0; i < 32; i++)
		rp_buf_addc(&b, ')');
	CHECK(!bad(b.p));
	rp_buf_reset(&b);
	for (i = 0; i < 33; i++)
		rp_buf_addc(&b, '(');
	rp_buf_adds(&b, "MIT");
	for (i = 0; i < 33; i++)
		rp_buf_addc(&b, ')');
	CHECK(bad(b.p));
	/* nodes: 512 atoms make 1023 nodes; 513 make 1025 */
	rp_buf_reset(&b);
	for (i = 0; i < 512; i++)
		rp_buf_adds(&b, i == 0 ? "A" : " OR A");
	CHECK(!bad(b.p));
	rp_buf_adds(&b, " OR A");
	CHECK(bad(b.p));
	rp_buf_free(&b);
}

static void
test_normalize(void)
{
	struct rp_spdx_node *n;
	char *a;
	const char *x = NULL;

	CHECK_STR(rp_spdx_normalize("GPL-2.0", &x), "GPL-2.0-only");
	CHECK_STR(rp_spdx_normalize("gpl-2.0+", &x), "GPL-2.0-or-later");
	CHECK_STR(rp_spdx_normalize("LGPL-2.1+", &x), "LGPL-2.1-or-later");
	CHECK_STR(rp_spdx_normalize("AGPL-3.0", &x), "AGPL-3.0-only");
	CHECK_STR(rp_spdx_normalize("GFDL-1.3", &x), "GFDL-1.3-only");
	CHECK(rp_spdx_normalize("MIT", &x) == NULL);
	CHECK_STR(rp_spdx_normalize("GPL-2.0-with-classpath-exception", &x),
	    "GPL-2.0-only");
	CHECK_STR(x, "Classpath-exception-2.0");

	CHECK_INT(rp_spdx_parse("GPL-2.0+", 0, &n, NULL), 0);
	a = rp_spdx_atom_str(n);
	CHECK_STR(a, "GPL-2.0-or-later");
	free(a);
	rp_spdx_free(n);
	CHECK_INT(rp_spdx_parse("GPL-3.0-with-GCC-exception", 0, &n, NULL), 0);
	a = rp_spdx_atom_str(n);
	CHECK_STR(a, "GPL-3.0-only WITH GCC-exception-3.1");
	free(a);
	rp_spdx_free(n);
	CHECK_INT(rp_spdx_parse("MIT+", 0, &n, NULL), 0);
	a = rp_spdx_atom_str(n);
	CHECK_STR(a, "MIT");               /* X+ is classified as X */
	free(a);
	rp_spdx_free(n);
	CHECK_INT(rp_spdx_parse("Apache-2.0 WITH LLVM-exception", 0, &n, NULL), 0);
	a = rp_spdx_atom_str(n);
	CHECK_STR(a, "Apache-2.0 WITH LLVM-exception");
	free(a);
	rp_spdx_free(n);
	{
		struct rp_spdx_node *m;

		CHECK_INT(rp_spdx_parse("GPL-2.0+ OR MIT", 0, &n, NULL), 0);
		CHECK_INT(rp_spdx_parse("GPL-2.0-or-later OR MIT", 0, &m, NULL), 0);
		CHECK(rp_spdx_equal(n, m));
		rp_spdx_free(m);
		CHECK_INT(rp_spdx_parse("gpl-2.0-OR-LATER OR mit", 0, &m, NULL), 0);
		CHECK(rp_spdx_equal(n, m));
		rp_spdx_free(m);
		CHECK_INT(rp_spdx_parse("GPL-2.0-or-later AND MIT", 0, &m, NULL), 0);
		CHECK(!rp_spdx_equal(n, m));
		rp_spdx_free(m);
		CHECK_INT(rp_spdx_count(n), 2);
		rp_spdx_free(n);
	}
}

static int
rank_by_name(void *ctx, const struct rp_spdx_node *a)
{
	const char *tbl = ctx;      /* "MIT=0,GPL-3.0-only=4,..." */
	char *k = rp_xprintf("%s=", a->nid), *p = strstr(tbl, k);
	int r = 3;

	if (p != NULL)
		r = p[strlen(k)] - '0';
	free(k);
	return r;
}

static int
rank_of(const char *expr, const char *tbl, struct rp_sl *dec)
{
	struct rp_spdx_node *n;
	int r;

	CHECK_INT(rp_spdx_parse(expr, 0, &n, NULL), 0);
	r = rp_spdx_rank(n, rank_by_name, (void *)tbl, dec);
	rp_spdx_free(n);
	return r;
}

static void
test_rank(void)
{
	const char *tbl = "MIT=0,ISC=0,GPL-3.0-only=4,X=3,Y=1,";
	struct rp_sl d;

	CHECK_INT(rank_of("MIT", tbl, NULL), 0);
	CHECK_INT(rank_of("GPL-3.0", tbl, NULL), 4);
	CHECK_INT(rank_of("MIT AND ISC", tbl, NULL), 0);
	CHECK_INT(rank_of("MIT AND GPL-3.0", tbl, NULL), 4);
	CHECK_INT(rank_of("MIT OR GPL-3.0", tbl, NULL), 0);
	CHECK_INT(rank_of("GPL-3.0 OR X", tbl, NULL), 3);
	CHECK_INT(rank_of("GPL-3.0 AND X", tbl, NULL), 4);
	CHECK_INT(rank_of("(GPL-3.0 OR Y) AND X", tbl, NULL), 3);
	CHECK_INT(rank_of("GPL-3.0 OR (Y AND X)", tbl, NULL), 3);
	CHECK_INT(rank_of("MIT AND ISC AND Y", tbl, NULL), 1);
	/* the atoms that decided */
	rp_sl_init(&d);
	rank_of("MIT AND GPL-3.0", tbl, &d);
	CHECK_INT(d.n, 1);
	CHECK_STR(d.v[0], "GPL-3.0-only");
	rp_sl_free(&d);
	rp_sl_init(&d);
	rank_of("MIT OR GPL-3.0", tbl, &d);
	CHECK_INT(d.n, 1);
	CHECK_STR(d.v[0], "MIT");
	rp_sl_free(&d);
	rp_sl_init(&d);
	rank_of("MIT AND ISC", tbl, &d);
	CHECK_INT(d.n, 2);
	rp_sl_free(&d);
	rp_sl_init(&d);
	rank_of("GPL-3.0 OR X", tbl, &d);
	CHECK_INT(d.n, 1);
	CHECK_STR(d.v[0], "X");
	rp_sl_free(&d);
}

static void
test_foreign(void)
{
	struct rp_spdx_node *n;
	struct rp_err e;

	CHECK_INT(rp_spdx_parse("custom:BSD", RP_SPDX_FOREIGN, &n, &e), 0);
	CHECK(n->unparsed);
	CHECK_STR(n->nid, "<unparsed>");
	rp_spdx_free(n);
	CHECK_INT(rp_spdx_parse("GPL", RP_SPDX_FOREIGN, &n, &e), 0);
	CHECK(!n->unparsed);          /* parses as an identifier no policy names */
	CHECK_STR(n->nid, "GPL");
	rp_spdx_free(n);
	CHECK_INT(rp_spdx_parse("custom:BSD", 0, &n, &e), RP_E_VERIFY);
	CHECK(n == NULL);
	CHECK(strstr(e.msg, "") != NULL);
}

/* The 730 distinct license values of the real core and extra databases. */
static void
test_arch_values(const char *path)
{
	FILE *f = fopen(path, "r");
	char line[8192];
	int total = 0, valid = 0, invalid = 0, custom = 0, stable = 0, ops = 0;
	int other_invalid = 0;

	if (f == NULL) {
		printf("not ok - cannot open %s\n", path);
		t_failed++;
		return;
	}
	while (fgets(line, sizeof line, f) != NULL) {
		struct rp_spdx_node *n, *m;
		struct rp_err e;
		struct rp_buf b;

		line[strcspn(line, "\n")] = '\0';
		if (line[0] == '\0')
			continue;
		total++;
		if (rp_spdx_parse(line, 0, &n, &e) == 0) {
			char *again;

			valid++;
			rp_buf_init(&b);
			rp_spdx_print(n, &b);
			if (n->kind != RP_SPDX_ATOM)
				ops++;
			/* print, then parse again: the same tree, the same text */
			CHECK_INT(rp_spdx_parse(b.p, 0, &m, &e), 0);
			if (m != NULL) {
				CHECK(rp_spdx_equal(n, m));
				again = rp_buf_steal(&b);
				{
					struct rp_buf b2;

					rp_buf_init(&b2);
					rp_spdx_print(m, &b2);
					CHECK_STR(again, b2.p);
					rp_buf_free(&b2);
				}
				if (strcmp(again, line) == 0)
					stable++;
				free(again);
				rp_spdx_free(m);
			} else {
				rp_buf_free(&b);
			}
			rp_spdx_free(n);
		} else {
			invalid++;
			if (strncmp(line, "custom:", 7) == 0 || strchr(line, ':') != NULL)
				custom++;
			else {
				other_invalid++;
				printf("# not a valid expression: \"%s\" (%s)\n", line,
				    e.msg);
			}
			/* foreign mode never fails */
			CHECK_INT(rp_spdx_parse(line, RP_SPDX_FOREIGN, &n, &e), 0);
			CHECK(n->unparsed);
			rp_spdx_free(n);
		}
	}
	fclose(f);
	printf("# arch values: %d total, %d valid (%d with operators, %d print "
	    "back unchanged), %d invalid (%d legacy with a colon, %d other)\n",
	    total, valid, ops, stable, invalid, custom, other_invalid);
	CHECK_INT(total, 730);
	CHECK(valid > 600);
	CHECK(stable > 500);
}

int
main(void)
{
	const char *oracle = getenv("REPOC_ORACLE");

	T_BEGIN("spdx");
	test_grammar();
	test_limits();
	test_normalize();
	test_rank();
	test_foreign();
	if (oracle != NULL && oracle[0] != '\0') {
		char *p = rp_xprintf("%s/arch-licenses.txt", oracle);

		test_arch_values(p);
		free(p);
	}
	return t_done();
}
