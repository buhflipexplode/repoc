/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <string.h>

#include "kv.h"
#include "test.h"

static void
test_kv(void)
{
	struct rp_kv kv;
	struct rp_err e;
	struct rp_sl l;
	struct rp_buf b;
	const char *t = "# comment\n\npkgname = foo\nlicense = MIT AND ISC\n"
	    "license = LicenseRef-X\ndepend = a>=1\nxdata = pkgtype=pkg\n";

	CHECK_INT(rp_kv_parse(t, strlen(t), "t", &kv, &e), 0);
	CHECK_INT(kv.n, 5);
	CHECK_STR(rp_kv_get(&kv, "pkgname"), "foo");
	CHECK_STR(rp_kv_get(&kv, "xdata"), "pkgtype=pkg");
	CHECK(rp_kv_get(&kv, "nokey") == NULL);
	rp_sl_init(&l);
	rp_kv_getall(&kv, "license", &l);
	CHECK_INT(l.n, 2);
	CHECK_STR(l.v[1], "LicenseRef-X");
	rp_sl_free(&l);
	rp_buf_init(&b);
	rp_kv_write(&kv, &b);
	CHECK_STR(b.p, "pkgname = foo\nlicense = MIT AND ISC\n"
	    "license = LicenseRef-X\ndepend = a>=1\nxdata = pkgtype=pkg\n");
	rp_buf_free(&b);
	rp_kv_free(&kv);

	/* the value may hold "=" and blanks; blanks around "=" are free */
	t = "a=b=c\nb   =   two words  \n";
	CHECK_INT(rp_kv_parse(t, strlen(t), "t", &kv, &e), 0);
	CHECK_STR(rp_kv_get(&kv, "a"), "b=c");
	CHECK_STR(rp_kv_get(&kv, "b"), "two words");
	rp_kv_free(&kv);
}

static void
test_kv_errors(void)
{
	struct rp_kv kv;
	struct rp_err e;
	char big[RP_KV_MAXLINE + 100];
	const char *bad[] = {
		"novalue\n", "key =\n", "= value\n", "ke y = v\n",
		"a = b\0c\n", "a = \xff\n", NULL
	};
	size_t i;

	CHECK_INT(rp_kv_parse("a = b\n", 6, "t", &kv, &e), 0);
	rp_kv_free(&kv);
	CHECK_INT(rp_kv_parse("novalue\n", 8, "t", &kv, &e), RP_E_VERIFY);
	CHECK_INT(e.line, 1);
	CHECK_INT(rp_kv_parse("a = b\nkey =\n", 12, "t", &kv, &e), RP_E_VERIFY);
	CHECK_INT(e.line, 2);
	CHECK_INT(rp_kv_parse("= value\n", 8, "t", &kv, &e), RP_E_VERIFY);
	CHECK_INT(rp_kv_parse("ke y = v\n", 9, "t", &kv, &e), RP_E_VERIFY);
	CHECK_INT(rp_kv_parse("a = b\0c\n", 8, "t", &kv, &e), RP_E_VERIFY);
	CHECK(strstr(e.msg, "NUL") != NULL);
	CHECK_INT(rp_kv_parse("a = \xff\n", 6, "t", &kv, &e), RP_E_VERIFY);
	CHECK(strstr(e.msg, "UTF-8") != NULL);
	(void)bad;
	(void)i;
	memset(big, 'x', sizeof big);
	memcpy(big, "a = ", 4);
	big[sizeof big - 2] = '\n';
	CHECK_INT(rp_kv_parse(big, sizeof big - 1, "t", &kv, &e), RP_E_VERIFY);
	CHECK(strstr(e.msg, "longer") != NULL);
	/* empty input is an empty list */
	CHECK_INT(rp_kv_parse("", 0, "t", &kv, &e), 0);
	CHECK_INT(kv.n, 0);
	rp_kv_free(&kv);
}

static void
test_secs(void)
{
	struct rp_secs s;
	struct rp_err e;
	const struct rp_sec *x;
	struct rp_buf b;
	const char *t = "%FILENAME%\nfoo-1-1-x86_64.pkg.tar.zst\n\n%NAME%\nfoo\n\n"
	    "%DEPENDS%\na\nb>=2\n\n%UNKNOWN%\nzz\n\n";

	CHECK_INT(rp_secs_parse(t, strlen(t), "desc", &s, &e), 0);
	CHECK_INT(s.n, 4);
	x = rp_secs_get(&s, "DEPENDS");
	CHECK(x != NULL && x->lines.n == 2);
	CHECK_STR(x->lines.v[1], "b>=2");
	CHECK(rp_secs_get(&s, "NONE") == NULL);
	rp_buf_init(&b);
	rp_secs_write(&s, &b);
	CHECK_STR(b.p, t);
	rp_buf_free(&b);
	rp_secs_free(&s);

	/* a missing final blank line is tolerated */
	t = "%NAME%\nfoo\n";
	CHECK_INT(rp_secs_parse(t, strlen(t), "desc", &s, &e), 0);
	rp_secs_free(&s);
	/* duplicate, empty, stray text, bad header */
	t = "%NAME%\na\n\n%NAME%\nb\n\n";
	CHECK_INT(rp_secs_parse(t, strlen(t), "desc", &s, &e), RP_E_VERIFY);
	CHECK(strstr(e.msg, "twice") != NULL);
	t = "%NAME%\n\n%DESC%\nx\n";
	CHECK_INT(rp_secs_parse(t, strlen(t), "desc", &s, &e), RP_E_VERIFY);
	CHECK(strstr(e.msg, "empty") != NULL);
	t = "%NAME%\n";
	CHECK_INT(rp_secs_parse(t, strlen(t), "desc", &s, &e), RP_E_VERIFY);
	t = "stray\n%NAME%\na\n\n";
	CHECK_INT(rp_secs_parse(t, strlen(t), "desc", &s, &e), RP_E_VERIFY);
	t = "%name%\na\n\n";
	CHECK_INT(rp_secs_parse(t, strlen(t), "desc", &s, &e), RP_E_VERIFY);
	CHECK_INT(rp_secs_parse("%A%\nx\0y\n\n", 9, "desc", &s, &e), RP_E_VERIFY);
	CHECK_INT(rp_secs_parse("", 0, "desc", &s, &e), 0);
	CHECK_INT(s.n, 0);
	rp_secs_free(&s);
}

/* The real .PKGINFO files of the probe packages parse and write back. */
static void
test_probe_pkginfo(const char *dir, const char *sub)
{
	char cmd[512], path[512], *data;
	FILE *f;
	char name[256];
	int n = 0;

	snprintf(cmd, sizeof cmd, "ls %s/%s", dir, sub);
	f = popen(cmd, "r");
	if (f == NULL)
		return;
	while (fgets(name, sizeof name, f) != NULL) {
		struct rp_kv kv;
		struct rp_err e;
		struct rp_buf b;
		size_t len;
		char *p, *q, *want;
		struct rp_buf stripped;

		name[strcspn(name, "\n")] = '\0';
		snprintf(path, sizeof path, "%s/%s/%s", dir, sub, name);
		if (rp_read_file(path, 1 << 20, &data, &len, &e) != 0) {
			CHECK(0);
			continue;
		}
		CHECK_INT(rp_kv_parse(data, len, name, &kv, &e), 0);
		rp_buf_init(&b);
		rp_kv_write(&kv, &b);
		/* the text without comment lines, "key = value" spacing aside */
		rp_buf_init(&stripped);
		for (p = data; *p != '\0'; p = q) {
			q = strchr(p, '\n');
			q = q != NULL ? q + 1 : p + strlen(p);
			if (*p != '#' && *p != '\n')
				rp_buf_addn(&stripped, p, (size_t)(q - p));
		}
		want = stripped.p != NULL ? stripped.p : "";
		if (strcmp(b.p != NULL ? b.p : "", want) != 0)
			printf("# round trip differs: %s\n", name);
		CHECK_STR(b.p != NULL ? b.p : "", want);
		n++;
		rp_buf_free(&b);
		rp_buf_free(&stripped);
		rp_kv_free(&kv);
		free(data);
	}
	pclose(f);
	printf("# %d probe %s files round-tripped\n", n, sub);
	CHECK(n > 0);
}

int
main(void)
{
	const char *oracle = getenv("REPOC_ORACLE");

	T_BEGIN("kv");
	test_kv();
	test_kv_errors();
	test_secs();
	if (oracle != NULL && oracle[0] != '\0') {
		test_probe_pkginfo(oracle, "pkginfo");
		test_probe_pkginfo(oracle, "buildinfo");
	}
	return t_done();
}
