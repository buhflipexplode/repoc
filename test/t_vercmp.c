/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <string.h>

#include "test.h"
#include "vercmp.h"

struct pair {
	const char *a, *b;
	int r;
};

/* The pairs of the design note ("Version comparison"), from the oracle. */
static const struct pair pairs[] = {
	{ "1.0", "1.0.0", -1 },
	{ "1.0a", "1.0", -1 },
	{ "1.0rc1", "1.0", -1 },
	{ "1.0alpha", "1.0beta", -1 },
	{ "1.0", "1.0alpha", 1 },
	{ "1.0+r5", "1.0", 1 },
	{ "1.10", "1.9", 1 },
	{ "01", "1", 0 },
	{ "1_2", "1.2", 0 },
	{ "1:1.0", "2.0", 1 },
	{ "0:1", "1", 0 },
	{ "1.0", "1.0-1", 0 },
	{ "1.0-1", "1.0-1.1", -1 },
	{ "1.0-1.1", "1.0-1", 1 },
	{ "1.0.a", "1.0.1", -1 },
	{ "2.0.rc1", "2.0", 1 },
	{ "20240101", "2024.1.1", 1 },
	{ "r100.g1234", "r99.g1234", 1 },
	/* more oracle results (probe exp-handmade.sh) */
	{ "1.0-1", "1.0-1.0", -1 },
	{ "1.0", "1.0-0", 0 },
	{ "1.0.0.1", "1.0.0.2", -1 },
	{ "2.0rc1", "2.0", -1 },
	{ "1.0_1", "1.0.1", 0 },
	{ "1.a", "1.1", -1 },
	{ "1.1", "1.a", 1 },
	{ "1.0", "1.0a1", 1 },
	{ "1a", "1b", -1 },
	{ "1.0alpha1", "1.0beta1", -1 },
	/* delimiters */
	{ "1..0", "1.0", 1 },
	{ "1.0.", "1.0....", 0 },
	{ "1.0.", "1.0alpha0", 1 },
	{ "1.0.", "1.0.0", -1 },
	{ "1.alpha0.0", "1.alpha.0", -1 },
	{ "1.alpha0", "1.alpha", 1 },
	{ "1.0alpha12.0", "1.0", -1 },
	{ "1.0001.1", "1.1.1", 0 },
	/* arbitrary length numbers */
	{ "123456789012345678901234567890", "123456789012345678901234567891", -1 },
	{ "0000000000000000000000000001", "1", 0 },
	{ "99999999999999999999", "100000000000000000000", -1 },
	{ "1:0", "0:99", 1 },
	{ "10:0", "9:0", 1 },
	{ "", "", 0 },
	{ "1", "", 1 },
};

static void
test_pairs(void)
{
	size_t i;

	for (i = 0; i < sizeof pairs / sizeof pairs[0]; i++) {
		int r = rp_vercmp(pairs[i].a, pairs[i].b);

		if (r != pairs[i].r)
			printf("# pair %s %s: got %d want %d\n", pairs[i].a,
			    pairs[i].b, r, pairs[i].r);
		CHECK_INT(r, pairs[i].r);
		CHECK_INT(rp_vercmp(pairs[i].b, pairs[i].a), -pairs[i].r);
	}
}

static void
test_split(void)
{
	struct rp_ver v;

	rp_ver_split("2:1.2.3-4", &v);
	CHECK_STR(v.epoch, "2");
	CHECK_STR(v.ver, "1.2.3");
	CHECK_STR(v.rel, "4");
	rp_ver_free(&v);
	rp_ver_split("1.2", &v);
	CHECK_STR(v.epoch, "0");
	CHECK_STR(v.ver, "1.2");
	CHECK(v.rel == NULL);
	rp_ver_free(&v);
	rp_ver_split("a:1-2-3", &v);
	CHECK_STR(v.epoch, "0");
	CHECK_STR(v.ver, "a:1-2");
	CHECK_STR(v.rel, "3");
	rp_ver_free(&v);
}

static void
test_check(void)
{
	struct rp_err e;

	CHECK_INT(rp_ver_check("1.2.3-4", 1, &e), 0);
	CHECK_INT(rp_ver_check("2:1.2.3-4.1", 1, &e), 0);
	CHECK_INT(rp_ver_check("1.2.3", 0, &e), 0);
	CHECK_INT(rp_ver_check("1.2.3", 1, &e), RP_E_VERIFY);
	CHECK_INT(rp_ver_check("x:1.2-1", 1, &e), RP_E_VERIFY);
	CHECK_INT(rp_ver_check("1.2-x", 1, &e), RP_E_VERIFY);
	CHECK_INT(rp_ver_check("1.2-1.", 1, &e), RP_E_VERIFY);
	CHECK_INT(rp_ver_check("-1", 1, &e), RP_E_VERIFY);
	CHECK_INT(rp_ver_check("1 2-1", 1, &e), RP_E_VERIFY);
	CHECK_INT(rp_ver_check("1/2-1", 1, &e), RP_E_VERIFY);
	CHECK_INT(rp_ver_check("1<2-1", 1, &e), RP_E_VERIFY);
	CHECK_INT(rp_ver_check("1+r5.g12_a~b-3", 1, &e), 0);
	CHECK_INT(rp_pkgname_check("zlib", &e), 0);
	CHECK_INT(rp_pkgname_check("libstdc++", &e), 0);
	CHECK_INT(rp_pkgname_check("a-b.c_d@e+", &e), 0);
	CHECK_INT(rp_pkgname_check("_x", &e), 0);
	CHECK_INT(rp_pkgname_check("-x", &e), RP_E_VERIFY);
	CHECK_INT(rp_pkgname_check(".x", &e), RP_E_VERIFY);
	CHECK_INT(rp_pkgname_check("Zlib", &e), RP_E_VERIFY);
	CHECK_INT(rp_pkgname_check("a b", &e), RP_E_VERIFY);
	CHECK_INT(rp_pkgname_check("", &e), RP_E_VERIFY);
}

static int
sat(const char *rel, const char *name, const char *ver)
{
	struct rp_rel r;
	int m;

	if (rp_rel_parse(rel, &r, NULL) != 0)
		return -1;
	m = rp_rel_matches(&r, name, ver);
	rp_rel_free(&r);
	return m;
}

static void
test_rel(void)
{
	struct rp_rel r;
	struct rp_err e;
	char *n;

	CHECK_INT(rp_rel_parse("glibc>=2.30", &r, &e), 0);
	CHECK_STR(r.name, "glibc");
	CHECK_INT(r.op, RP_OP_GE);
	CHECK_STR(r.ver, "2.30");
	rp_rel_free(&r);
	CHECK_INT(rp_rel_parse("a<=1", &r, &e), 0);
	CHECK_INT(r.op, RP_OP_LE);
	rp_rel_free(&r);
	CHECK_INT(rp_rel_parse("a<1", &r, &e), 0);
	CHECK_INT(r.op, RP_OP_LT);
	rp_rel_free(&r);
	CHECK_INT(rp_rel_parse("a>1", &r, &e), 0);
	CHECK_INT(r.op, RP_OP_GT);
	rp_rel_free(&r);
	CHECK_INT(rp_rel_parse("libz.so=1-64", &r, &e), 0);
	CHECK_INT(r.op, RP_OP_EQ);
	CHECK_STR(r.ver, "1-64");
	rp_rel_free(&r);
	CHECK_INT(rp_rel_parse("sh", &r, &e), 0);
	CHECK_INT(r.op, RP_OP_NONE);
	CHECK(r.ver == NULL);
	rp_rel_free(&r);
	CHECK_INT(rp_rel_parse(">=1", &r, &e), RP_E_VERIFY);
	CHECK_INT(rp_rel_parse("a>=", &r, &e), RP_E_VERIFY);
	CHECK_INT(rp_rel_parse("a=>1", &r, &e), RP_E_VERIFY);
	CHECK_INT(rp_rel_parse("a>=1=2", &r, &e), RP_E_VERIFY);

	/* matrix: unversioned provisions satisfy only unversioned relations */
	CHECK_INT(sat("sh", "sh", NULL), 1);
	CHECK_INT(sat("sh", "sh", "5.2-1"), 1);
	CHECK_INT(sat("sh>=1", "sh", NULL), 0);
	CHECK_INT(sat("sh=5", "sh", NULL), 0);
	CHECK_INT(sat("sh>=1", "sh", "5.2-1"), 1);
	CHECK_INT(sat("sh=5", "sh", "5"), 1);
	CHECK_INT(sat("sh<5", "sh", "5"), 0);
	CHECK_INT(sat("sh<=5", "sh", "5"), 1);
	CHECK_INT(sat("sh>5", "sh", "5.0"), 1);
	CHECK_INT(sat("sh>5", "sh", "5-1"), 0);   /* absent release ignored */
	CHECK_INT(sat("a=1", "b", "1"), 0);
	CHECK_INT(sat("libz.so=1-64", "libz.so", "1-64"), 1);
	CHECK_INT(sat("libz.so=1-64", "libz.so", "1-32"), 0);
	CHECK_INT(sat("a=1.0", "a", "1:1.0-1"), 0);
	CHECK_INT(sat("a<2", "a", "1:1.0-1"), 0);
	CHECK_INT(sat("a>=1:1", "a", "1:1.0-1"), 1);
	n = rp_rel_name("a>=1");
	CHECK_STR(n, "a");
	free(n);
	n = rp_rel_name("plain");
	CHECK_STR(n, "plain");
	free(n);
}

/* Compares against lines "a b r" written by the oracle (vercmp). */
static void
test_corpus(const char *path)
{
	FILE *f = fopen(path, "r");
	char line[512];
	long n = 0, bad = 0;

	if (f == NULL) {
		printf("not ok - cannot open corpus %s\n", path);
		t_failed++;
		return;
	}
	while (fgets(line, sizeof line, f) != NULL) {
		char *a = line, *b, *c;
		int want, got;

		line[strcspn(line, "\n")] = '\0';
		b = strchr(a, ' ');
		if (b == NULL)
			continue;
		*b++ = '\0';
		c = strchr(b, ' ');
		if (c == NULL)
			continue;
		*c++ = '\0';
		want = atoi(c);
		got = rp_vercmp(a, b);
		n++;
		if (got != want) {
			if (bad++ < 20)
				printf("# corpus mismatch: %s %s got %d want %d\n",
				    a, b, got, want);
		}
	}
	fclose(f);
	t_count++;
	printf("# oracle corpus %s: %ld pairs, %ld mismatches\n", path, n, bad);
	if (n == 0 || bad != 0) {
		t_failed++;
		printf("not ok - oracle corpus\n");
	}
}

int
main(void)
{
	const char *corpus = getenv("REPOC_VERCMP_CORPUS");

	T_BEGIN("vercmp");
	test_pairs();
	test_split();
	test_check();
	test_rel();
	if (corpus != NULL && corpus[0] != '\0')
		test_corpus(corpus);
	return t_done();
}
