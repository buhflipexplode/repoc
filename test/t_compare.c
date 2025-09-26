/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "compare.h"
#include "pkg.h"
#include "test.h"

static char tmp[] = "/tmp/rp-t-cmp-XXXXXX";

static void
shf(const char *fmt, ...)
{
	char cmd[1024];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof cmd, fmt, ap);
	va_end(ap);
	if (system(cmd) != 0)
		printf("# command failed: %s\n", cmd);
}

static void
pack(const char *root, const char *out, int64_t sde, const char *conf)
{
	struct rp_pkgspec s;
	struct rp_err e;

	rp_pkgspec_init(&s);
	if (rp_tree_walk(root, 0, &s.ents, &e) != 0) {
		CHECK(0);
		return;
	}
	s.meta.name = rp_xstrdup("pk");
	s.meta.base = rp_xstrdup("pk");
	s.meta.version = rp_xstrdup("1.0-1");
	s.meta.arch = rp_xstrdup("x86_64");
	rp_sl_add(&s.meta.license, "MIT");
	rp_sl_add(&s.meta.xdata, "pkgtype=pkg");
	if (conf != NULL)
		rp_sl_add(&s.meta.depends, conf);
	s.sde = sde;
	s.buildinfo = rp_xstrdup("format = 2\n");
	CHECK_INT(rp_pkg_write(&s, out, &e), 0);
	rp_pkgspec_free(&s);
}

static int
cmp(const char *a, const char *b, const struct rp_sl *vary, char **rep)
{
	struct rp_buf r;
	struct rp_err e;
	int rc;

	rp_buf_init(&r);
	rc = rp_compare(a, b, vary, &r, &e);
	*rep = rp_buf_steal(&r);
	return rc;
}

int
main(void)
{
	char *rep, a[300], b[300], r1[300], r2[300], c[300];
	struct rp_sl vary;

	T_BEGIN("compare");
	if (mkdtemp(tmp) == NULL)
		return 1;
	snprintf(r1, sizeof r1, "%s/r1", tmp);
	snprintf(r2, sizeof r2, "%s/r2", tmp);
	snprintf(a, sizeof a, "%s/a/pk-1.0-1-x86_64.pkg.tar.zst", tmp);
	snprintf(b, sizeof b, "%s/b/pk-1.0-1-x86_64.pkg.tar.zst", tmp);
	snprintf(c, sizeof c, "%s/c/pk-1.0-1-x86_64.pkg.tar.zst", tmp);
	shf("mkdir -p %s/a %s/b %s/c", tmp, tmp, tmp);
	shf("mkdir -p %s/etc %s/usr/bin", r1, r1);
	shf("printf one > %s/etc/f && printf '#!/bin/sh\\n' > %s/usr/bin/p && "
	    "chmod 755 %s/usr/bin/p", r1, r1, r1);
	shf("mkdir -p %s && cp -R %s/. %s", r2, r1, r2);
	pack(r1, a, 1700000000, NULL);
	pack(r2, b, 1700000000, NULL);
	CHECK_INT(cmp(a, b, NULL, &rep), RP_CMP_EQUAL);
	CHECK_STR(rep, "");
	free(rep);
	CHECK_INT(cmp(a, a, NULL, &rep), RP_CMP_EQUAL);
	free(rep);

	/* content */
	shf("printf two > %s/etc/f", r2);
	pack(r2, b, 1700000000, NULL);
	CHECK_INT(cmp(a, b, NULL, &rep), RP_CMP_DIFFER);
	CHECK(strstr(rep, "content differs: etc/f") != NULL);
	free(rep);
	/* a file known to vary is skipped and listed */
	rp_sl_init(&vary);
	rp_sl_add(&vary, "etc/f");
	CHECK_INT(cmp(a, b, &vary, &rep), RP_CMP_EQUAL);
	CHECK(strstr(rep, "ignored (known to vary): etc/f") != NULL);
	free(rep);
	rp_sl_free(&vary);
	shf("printf one > %s/etc/f", r2);
	/* mode */
	shf("chmod 700 %s/usr/bin/p", r2);
	pack(r2, b, 1700000000, NULL);
	CHECK_INT(cmp(a, b, NULL, &rep), RP_CMP_DIFFER);
	CHECK(strstr(rep, "type, mode or owner differs: usr/bin/p") != NULL);
	free(rep);
	shf("chmod 755 %s/usr/bin/p", r2);
	/* an entry that exists in one only */
	shf("touch %s/etc/extra", r2);
	pack(r2, b, 1700000000, NULL);
	CHECK_INT(cmp(a, b, NULL, &rep), RP_CMP_DIFFER);
	CHECK(strstr(rep, "entry names differ") != NULL ||
	    strstr(rep, "number of entries") != NULL);
	free(rep);
	shf("rm %s/etc/extra", r2);
	/* metadata */
	pack(r2, b, 1700000000, "libz.so=1-64");
	CHECK_INT(cmp(a, b, NULL, &rep), RP_CMP_DIFFER);
	CHECK(strstr(rep, ".PKGINFO") != NULL);
	free(rep);
	/* builddate is reported on its own */
	pack(r2, b, 1700000001, NULL);
	CHECK_INT(cmp(a, b, NULL, &rep), RP_CMP_DIFFER);
	CHECK(strstr(rep, "builddate differs") != NULL);
	free(rep);
	/* the same content in another compression: only the bytes differ */
	shf("cd %s && bsdtar -cf %s --zstd --options zstd:compression-level=3 "
	    "'@%s'", r1, c, a);
	{
		char ha[65], hc[65];
		struct rp_err e;

		CHECK_INT(rp_sha256_file(a, ha, &e), 0);
		CHECK_INT(rp_sha256_file(c, hc, &e), 0);
		CHECK(strcmp(ha, hc) != 0);
	}
	CHECK_INT(cmp(a, c, NULL, &rep), RP_CMP_BYTES_ONLY);
	CHECK(strstr(rep, "bytes only") != NULL);
	free(rep);
	/* a package that cannot be read */
	{
		struct rp_buf r;
		struct rp_err e;

		rp_buf_init(&r);
		CHECK(rp_compare(a, "/nonexistent.pkg.tar.zst", NULL, &r, &e) < 0);
		rp_buf_free(&r);
	}
	shf("rm -rf %s", tmp);
	return t_done();
}
