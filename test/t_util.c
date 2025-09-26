/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "test.h"
#include "util.h"

static void
test_buf(void)
{
	struct rp_buf b;
	char *p;

	rp_buf_init(&b);
	rp_buf_adds(&b, "ab");
	rp_buf_addc(&b, 'c');
	rp_buf_printf(&b, "-%d-%s", 42, "x");
	CHECK_STR(b.p, "abc-42-x");
	CHECK_INT(b.len, 8);
	rp_buf_reset(&b);
	CHECK_INT(b.len, 0);
	rp_buf_addn(&b, "a\0b", 3);
	CHECK_INT(b.len, 3);
	p = rp_buf_steal(&b);
	CHECK(p[2] == 'b' && p[3] == '\0');
	free(p);
	rp_buf_free(&b);
}

static void
test_sl(void)
{
	struct rp_sl l;

	rp_sl_init(&l);
	rp_sl_split_words(&l, "  a b\tc\nd  ");
	CHECK_INT(l.n, 4);
	CHECK_STR(l.v[3], "d");
	rp_sl_free(&l);
	rp_sl_split_lines(&l, "  one two \n\n three\r\nfour");
	CHECK_INT(l.n, 3);
	CHECK_STR(l.v[0], "one two");
	CHECK_STR(l.v[1], "three");
	CHECK_STR(l.v[2], "four");
	rp_sl_sort(&l);
	CHECK_STR(l.v[0], "four");
	CHECK(rp_sl_has(&l, "three"));
	CHECK(!rp_sl_has(&l, "thre"));
	rp_sl_free(&l);
}

static void
test_str(void)
{
	char s[] = "  hi there \n";
	uint64_t v;

	CHECK_STR(rp_trim(s), "hi there");
	CHECK(rp_starts("abc", "ab") && !rp_starts("ab", "abc"));
	CHECK(rp_ends("abc", "bc") && !rp_ends("c", "bc"));
	CHECK(rp_ieq("GPL-2.0", "gpl-2.0") && !rp_ieq("a", "ab"));
	CHECK(rp_parse_u64("18446744073709551615", &v) == 0 &&
	    v == UINT64_MAX);
	CHECK(rp_parse_u64("18446744073709551616", &v) != 0);
	CHECK(rp_parse_u64("", &v) != 0 && rp_parse_u64("-1", &v) != 0 &&
	    rp_parse_u64("1x", &v) != 0 && rp_parse_u64("+1", &v) != 0);
	CHECK(rp_glob("GPL-*", "gpl-3.0-only", 1));
	CHECK(!rp_glob("GPL-*", "LGPL-3.0", 1));
	CHECK(rp_glob("*", "", 0) && rp_glob("a*b*c", "aXXbYYc", 0));
	CHECK(!rp_glob("a*b", "acb2", 0) && rp_glob("*-only", "x-only", 0));
	CHECK(rp_glob("**x", "x", 0));
}

static void
test_utf8(void)
{
	CHECK(rp_utf8_valid("abc", 3));
	CHECK(rp_utf8_valid("caf\xc3\xa9", 5));
	CHECK(rp_utf8_valid("\xe2\x82\xac", 3));
	CHECK(rp_utf8_valid("\xf0\x9f\x98\x80", 4));
	CHECK(!rp_utf8_valid("\xc3", 1));
	CHECK(!rp_utf8_valid("\xc0\x80", 2));        /* overlong */
	CHECK(!rp_utf8_valid("\xe0\x80\x80", 3));    /* overlong */
	CHECK(!rp_utf8_valid("\xed\xa0\x80", 3));    /* surrogate */
	CHECK(!rp_utf8_valid("\xf4\x90\x80\x80", 4)); /* above U+10FFFF */
	CHECK(!rp_utf8_valid("\xff", 1));
	CHECK(!rp_utf8_valid("\x80", 1));
}

static void
test_path(void)
{
	struct rp_err e;

	CHECK_INT(rp_path_check("usr/bin/x", &e), 0);
	CHECK_INT(rp_path_check("usr/bin/", &e), 0);
	CHECK_INT(rp_path_check(".PKGINFO", &e), 0);
	CHECK_INT(rp_path_check("", &e), RP_E_VERIFY);
	CHECK_INT(rp_path_check("/usr", &e), RP_E_VERIFY);
	CHECK_INT(rp_path_check("usr//bin", &e), RP_E_VERIFY);
	CHECK_INT(rp_path_check("usr/./bin", &e), RP_E_VERIFY);
	CHECK_INT(rp_path_check("usr/../bin", &e), RP_E_VERIFY);
	CHECK_INT(rp_path_check("..", &e), RP_E_VERIFY);
	CHECK_INT(rp_path_check("a/..", &e), RP_E_VERIFY);
	CHECK_INT(rp_path_check("a\xff", &e), RP_E_VERIFY);
	CHECK(strstr(e.msg, "UTF-8") != NULL);
	{
		char big[5000];

		memset(big, 'a', sizeof big - 1);
		big[sizeof big - 1] = '\0';
		CHECK_INT(rp_path_check(big, &e), RP_E_VERIFY);
		big[4096] = '\0';
		CHECK_INT(rp_path_check(big, &e), 0);
	}
	CHECK(rp_path_cmp("usr/bin", "usr/bin/") == 0);
	CHECK(rp_path_cmp("usr/bin/", "usr/bin/x") < 0);
	CHECK(rp_path_cmp("usr/bin-x", "usr/bin/x") < 0);
	CHECK(rp_path_cmp("b", "a") > 0);
	CHECK(rp_path_cmp("\xc3\xa9", "z") > 0);      /* unsigned bytes */
}

static void
test_hash(void)
{
	char h[65];
	struct rp_sha256 *c;

	rp_sha256_hex("abc", 3, h);
	CHECK_STR(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	rp_sha256_hex("", 0, h);
	CHECK_STR(h, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
	c = rp_sha256_new();
	rp_sha256_update(c, "a", 1);
	rp_sha256_update(c, "bc", 2);
	rp_sha256_final_hex(c, h);
	CHECK_STR(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

static void
test_files(void)
{
	struct rp_err e;
	char dir[] = "/tmp/rp-t-util-XXXXXX", path[256], *data;
	size_t len;
	char h[65];
	struct stat st;

	CHECK(mkdtemp(dir) != NULL);
	snprintf(path, sizeof path, "%s/a/b/c", dir);
	CHECK_INT(rp_mkdir_p(path, 0755, &e), 0);
	CHECK_INT(rp_mkdir_p(path, 0755, &e), 0);
	snprintf(path, sizeof path, "%s/a/b/c/f", dir);
	CHECK_INT(rp_write_atomic(path, "hello", 5, 0640, &e), 0);
	CHECK_INT(rp_read_file(path, 100, &data, &len, &e), 0);
	CHECK_INT(len, 5);
	CHECK_STR(data, "hello");
	free(data);
	CHECK_INT(rp_read_file(path, 4, &data, &len, &e), RP_E_VERIFY);
	CHECK_INT(rp_sha256_file(path, h, &e), 0);
	CHECK_STR(h, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
	CHECK(stat(path, &st) == 0 && (st.st_mode & 07777) == 0640);
	CHECK_INT(rp_read_file("/nonexistent/x", 10, &data, &len, &e),
	    RP_E_SYSTEM);
	CHECK(strstr(e.msg, "No such file") != NULL);
	/* atomic write leaves no temporary file */
	{
		char cmd[300];

		snprintf(path, sizeof path, "%s/a/b/c", dir);
		snprintf(cmd, sizeof cmd, "ls -a %s | grep -c repoc-tmp "
		    ">/dev/null", path);
		CHECK(system(cmd) != 0);
	}
	CHECK_STR(rp_basename("/a/b/c"), "c");
	{
		char *d = rp_dirname("/a/b/c");

		CHECK_STR(d, "/a/b");
		free(d);
		d = rp_dirname("c");
		CHECK_STR(d, ".");
		free(d);
	}
	{
		char cmd[300];

		snprintf(cmd, sizeof cmd, "rm -rf %s", dir);
		CHECK(system(cmd) == 0);
	}
}

static void
test_lock_log(void)
{
	struct rp_err e;
	char dir[] = "/tmp/rp-t-lock-XXXXXX", lk[256], lg[256], *data;
	size_t len;

	CHECK(mkdtemp(dir) != NULL);
	snprintf(lk, sizeof lk, "%s/db.lck", dir);
	snprintf(lg, sizeof lg, "%s/log", dir);
	CHECK_INT(rp_lock_take(lk, &e), 0);
	CHECK_INT(rp_lock_take(lk, &e), RP_E_LOCK);
	rp_lock_release(lk);
	CHECK_INT(rp_lock_take(lk, &e), 0);
	rp_lock_release(lk);
	CHECK_INT(rp_log_append(lg, "begin %s", "x"), 0);
	CHECK_INT(rp_log_append(lg, "end %s", "x"), 0);
	CHECK_INT(rp_read_file(lg, 4096, &data, &len, &e), 0);
	CHECK(strstr(data, "] begin x\n") != NULL);
	CHECK(strstr(data, "] end x\n") != NULL);
	free(data);
	{
		char cmd[300];

		snprintf(cmd, sizeof cmd, "rm -rf %s", dir);
		CHECK(system(cmd) == 0);
	}
}

static void
test_err(void)
{
	struct rp_err e;
	char *p;

	CHECK_INT(rp_err_set(&e, RP_E_POLICY, "obj", "bad %d", 7), RP_E_POLICY);
	CHECK_STR(e.msg, "bad 7");
	CHECK_STR(e.obj, "obj");
	CHECK_INT(e.code, RP_E_POLICY);
	CHECK_INT(rp_err_set(NULL, RP_E_FAIL, NULL, "x"), RP_E_FAIL);
	rp_err_clear(&e);
	CHECK_INT(e.code, 0);
	p = rp_xprintf("%s-%03d", "a", 5);
	CHECK_STR(p, "a-005");
	free(p);
}

int
main(void)
{
	T_BEGIN("util");
	test_buf();
	test_sl();
	test_str();
	test_utf8();
	test_path();
	test_hash();
	test_files();
	test_lock_log();
	test_err();
	return t_done();
}
