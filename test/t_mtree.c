/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <string.h>

#include "mtree.h"
#include "test.h"

static void
test_escape(void)
{
	struct rp_buf b;
	int c;
	/* the bytes that the libarchive writer escapes (probe B:9) */
	for (c = 1; c < 256; c++) {
		char s[2] = { (char)c, '\0' };
		int esc = c < 0x20 || c == ' ' || c == '#' || c == '*' ||
		    c == '=' || c == '?' || c == '[' || c == '\\' || c >= 0x7f;
		struct rp_buf r;

		rp_buf_init(&b);
		rp_mtree_escape(s, &b);
		if (esc) {
			char want[8];

			snprintf(want, sizeof want, "\\%03o", (unsigned)c);
			CHECK_STR(b.p, want);
		} else {
			CHECK_STR(b.p, s);
		}
		rp_buf_init(&r);
		CHECK_INT(rp_mtree_unescape(b.p, b.len, &r, NULL), 0);
		CHECK_INT(r.len, 1);
		CHECK(r.p[0] == (char)c);
		rp_buf_free(&r);
		rp_buf_free(&b);
	}
	rp_buf_init(&b);
	CHECK_INT(rp_mtree_unescape("a\\sb\\tc\\#d\\\\e\\ng\\rh", 19, &b, NULL), 0);
	CHECK_STR(b.p, "a b\tc#d\\e\ng\rh");
	rp_buf_free(&b);
	rp_buf_init(&b);
	CHECK_INT(rp_mtree_unescape("a\\", 2, &b, NULL), RP_E_VERIFY);
	CHECK_INT(rp_mtree_unescape("a\\x", 3, &b, NULL), RP_E_VERIFY);
	CHECK_INT(rp_mtree_unescape("a\\12", 4, &b, NULL), RP_E_VERIFY);
	CHECK_INT(rp_mtree_unescape("a\\000", 5, &b, NULL), RP_E_VERIFY);
	CHECK_INT(rp_mtree_unescape("a\\8bc", 5, &b, NULL), RP_E_VERIFY);
	CHECK_INT(rp_mtree_unescape("a\\4a1", 5, &b, NULL), RP_E_VERIFY);
	rp_buf_free(&b);
}

static const char *sample =
    "#mtree\n/set type=file uid=0 gid=0 mode=644\n"
    "./.PKGINFO time=1700000000.0 size=12 sha256digest="
    "0000000000000000000000000000000000000000000000000000000000000001\n"
    "./usr time=1700000000.0 mode=755 type=dir\n"
    "./usr/bin time=1700000000.0 mode=755 type=dir\n"
    "./usr/bin/prog time=1700000000.0 mode=4755 size=21 sha256digest="
    "0000000000000000000000000000000000000000000000000000000000000002\n"
    "./usr/bin/p2 time=1700000000.0 mode=777 type=link link=prog\n"
    "./usr/share/odd\\040dir/a\\040b\\043c.txt time=1700000000.0 uid=5 gid=6 "
    "size=2 sha256digest="
    "0000000000000000000000000000000000000000000000000000000000000003\n";

static void
test_parse_write(void)
{
	struct rp_mtree mt;
	struct rp_err e;
	struct rp_buf b;
	const struct rp_mt_ent *x;

	CHECK_INT(rp_mtree_parse(sample, strlen(sample), "t", &mt, &e), 0);
	CHECK_INT(mt.n, 6);
	x = rp_mtree_find(&mt, "usr/bin/prog");
	CHECK(x != NULL);
	CHECK_INT(x->type, RP_MT_FILE);
	CHECK_INT(x->mode, 04755);
	CHECK_INT(x->size, 21);
	x = rp_mtree_find(&mt, "usr/bin/p2");
	CHECK(x != NULL && x->type == RP_MT_LINK);
	CHECK_STR(x->link, "prog");
	CHECK_INT(x->mode, 0777);
	x = rp_mtree_find(&mt, "usr/share/odd dir/a b#c.txt");
	CHECK(x != NULL);
	CHECK_INT(x->uid, 5);
	CHECK_INT(x->gid, 6);
	x = rp_mtree_find(&mt, "usr");
	CHECK(x != NULL && x->type == RP_MT_DIR && x->mode == 0755);
	CHECK_INT(x->time, 1700000000);
	rp_buf_init(&b);
	rp_mtree_write(&mt, &b);
	/* the writer's text parses back to the same meaning */
	{
		struct rp_mtree m2;
		size_t i;

		CHECK_INT(rp_mtree_parse(b.p, b.len, "w", &m2, &e), 0);
		CHECK_INT(m2.n, mt.n);
		for (i = 0; i < mt.n && i < m2.n; i++) {
			CHECK_STR(m2.e[i].path, mt.e[i].path);
			CHECK_INT(m2.e[i].type, mt.e[i].type);
			CHECK_INT(m2.e[i].mode, mt.e[i].mode);
			CHECK_INT(m2.e[i].uid, mt.e[i].uid);
			CHECK_INT(m2.e[i].gid, mt.e[i].gid);
			CHECK_INT(m2.e[i].size, mt.e[i].size);
			CHECK_INT(m2.e[i].time, mt.e[i].time);
			CHECK_STR(m2.e[i].link, mt.e[i].link);
			CHECK_STR(m2.e[i].has_sha256 ? m2.e[i].sha256 : "",
			    mt.e[i].has_sha256 ? mt.e[i].sha256 : "");
		}
		rp_mtree_free(&m2);
	}
	/* defaults are omitted: a 644 file with owner 0 has only time, size, digest */
	CHECK(strstr(b.p, "./.PKGINFO time=1700000000.0 size=12 sha256digest=") != NULL);
	CHECK(strstr(b.p, "./usr time=1700000000.0 mode=755 type=dir\n") != NULL);
	CHECK(strstr(b.p, "./usr/bin/p2 time=1700000000.0 mode=777 type=link "
	    "link=prog\n") != NULL);
	CHECK(strstr(b.p, "\\040dir/a\\040b\\043c.txt time=1700000000.0 uid=5 gid=6 "
	    "size=2") != NULL);
	CHECK(strncmp(b.p, "#mtree\n/set type=file uid=0 gid=0 mode=644\n", 42) == 0);
	rp_buf_free(&b);
	rp_mtree_free(&mt);
}

static void
test_set_unset(void)
{
	struct rp_mtree mt;
	struct rp_err e;
	const char *t = "#mtree\n/set type=file uid=0 gid=0 mode=755\n"
	    "./a time=1.0\n"
	    "/set mode=644 uid=7\n./b time=2.5\n"
	    "/unset uid\n./c time=3.0\n"
	    "/set type=dir mode=700\n./d\n"
	    "/unset all\n./e type=file mode=600\n";

	CHECK_INT(rp_mtree_parse(t, strlen(t), "t", &mt, &e), 0);
	CHECK_INT(mt.n, 5);
	CHECK_INT(mt.e[0].mode, 0755);
	CHECK_INT(mt.e[1].mode, 0644);
	CHECK_INT(mt.e[1].uid, 7);
	CHECK_INT(mt.e[1].time, 2);
	CHECK_INT(mt.e[2].uid, 0);
	CHECK_INT(mt.e[3].type, RP_MT_DIR);
	CHECK_INT(mt.e[3].mode, 0700);
	CHECK_INT(mt.e[4].mode, 0600);
	rp_mtree_free(&mt);
}

static int
fails(const char *t)
{
	struct rp_mtree mt;
	struct rp_err e;
	int rc = rp_mtree_parse(t, strlen(t), "t", &mt, &e);

	if (rc == 0)
		rp_mtree_free(&mt);
	return rc == RP_E_VERIFY;
}

static void
test_errors(void)
{
	const char *h = "#mtree\n/set type=file uid=0 gid=0 mode=644\n";
	char t[512];

	CHECK(!fails("#mtree\n"));
	CHECK(!fails(""));
	snprintf(t, sizeof t, "%s./a time=1.0 foo=bar\n", h);
	CHECK(fails(t));                    /* unknown keyword */
	snprintf(t, sizeof t, "%s./a nlink=2\n", h);
	CHECK(fails(t));
	snprintf(t, sizeof t, "%s./a mode=999\n", h);
	CHECK(fails(t));
	snprintf(t, sizeof t, "%s./a mode=64\n", h);
	CHECK(fails(t));                    /* too short */
	snprintf(t, sizeof t, "%s./a mode=100644\n", h);
	CHECK(fails(t));                    /* too long */
	snprintf(t, sizeof t, "%s./a type=fifo\n", h);
	CHECK(fails(t));
	snprintf(t, sizeof t, "%s./a size=x\n", h);
	CHECK(fails(t));
	snprintf(t, sizeof t, "%s./a sha256digest=abc\n", h);
	CHECK(fails(t));
	snprintf(t, sizeof t, "%s./a time=1.0\n./a time=2.0\n", h);
	CHECK(fails(t));                    /* repeated path */
	snprintf(t, sizeof t, "%sa time=1.0\n", h);
	CHECK(fails(t));                    /* no "./" */
	snprintf(t, sizeof t, "%s./a type=link\n", h);
	CHECK(fails(t));                    /* link without target */
	snprintf(t, sizeof t, "%s./a time\n", h);
	CHECK(fails(t));                    /* not keyword=value */
	snprintf(t, sizeof t, "%s/bogus x=y\n", h);
	CHECK(fails(t));
	snprintf(t, sizeof t, "/set type=file\n./a time=1.0\n");
	CHECK(fails(t));                    /* no mode anywhere */
	snprintf(t, sizeof t, "/set mode=644\n./a time=1.0\n");
	CHECK(fails(t));                    /* no type */
	snprintf(t, sizeof t, "%s./a\\0\n", h);
	CHECK(fails(t));
	snprintf(t, sizeof t, "%s./a\\00 time=1\n", h);
	CHECK(fails(t));
	snprintf(t, sizeof t, "%s/set link=x\n", h);
	CHECK(fails(t));
	snprintf(t, sizeof t, "%s. type=dir mode=755\n./a time=1.0\n", h);
	CHECK(!fails(t));                   /* "." is skipped */
}

static void
test_gzip(void)
{
	struct rp_buf z, u;
	const char *text = "#mtree\nhello hello hello hello\n";
	unsigned char *p;
	char *big;
	size_t i;
	struct rp_err e;

	rp_buf_init(&z);
	CHECK_INT(rp_gzip(text, strlen(text), &z, &e), 0);
	p = (unsigned char *)z.p;
	/* header of the probe packages: no name, time 0, OS byte 3 */
	CHECK(z.len > 18 && p[0] == 0x1f && p[1] == 0x8b && p[2] == 8 && p[3] == 0 &&
	    p[4] == 0 && p[5] == 0 && p[6] == 0 && p[7] == 0 && p[8] == 0 &&
	    p[9] == 3);
	rp_buf_init(&u);
	CHECK_INT(rp_gunzip(z.p, z.len, 1 << 20, &u, &e), 0);
	CHECK_STR(u.p, text);
	rp_buf_free(&u);
	/* deterministic */
	{
		struct rp_buf z2;

		rp_buf_init(&z2);
		CHECK_INT(rp_gzip(text, strlen(text), &z2, &e), 0);
		CHECK(z2.len == z.len && memcmp(z.p, z2.p, z.len) == 0);
		rp_buf_free(&z2);
	}
	/* damage */
	z.p[z.len - 5] ^= 0x40;
	rp_buf_init(&u);
	CHECK_INT(rp_gunzip(z.p, z.len, 1 << 20, &u, &e), RP_E_VERIFY);
	rp_buf_free(&u);
	rp_buf_free(&z);
	/* truncated */
	rp_buf_init(&z);
	CHECK_INT(rp_gzip(text, strlen(text), &z, &e), 0);
	rp_buf_init(&u);
	CHECK_INT(rp_gunzip(z.p, z.len - 6, 1 << 20, &u, &e), RP_E_VERIFY);
	rp_buf_free(&u);
	rp_buf_free(&z);
	/* a bomb: the limit holds */
	big = rp_xmalloc(1 << 20);
	memset(big, 'a', 1 << 20);
	rp_buf_init(&z);
	CHECK_INT(rp_gzip(big, 1 << 20, &z, &e), 0);
	rp_buf_init(&u);
	CHECK_INT(rp_gunzip(z.p, z.len, 1000, &u, &e), RP_E_VERIFY);
	CHECK(strstr(e.msg, "expands") != NULL);
	rp_buf_free(&u);
	rp_buf_init(&u);
	CHECK_INT(rp_gunzip(z.p, z.len, 1 << 20, &u, &e), 0);
	CHECK_INT(u.len, 1 << 20);
	rp_buf_free(&u);
	rp_buf_free(&z);
	free(big);
	(void)i;
	/* not gzip at all */
	rp_buf_init(&u);
	CHECK_INT(rp_gunzip("not gzip data here", 18, 100, &u, &e), RP_E_VERIFY);
	rp_buf_free(&u);
}

/* the 24 probe .MTREE files: read, write, compare the meaning */
static void
test_probe(const char *dir)
{
	char cmd[512], path[600], *data;
	FILE *f;
	char name[256];
	int n = 0;

	snprintf(cmd, sizeof cmd, "ls %s/mtree", dir);
	f = popen(cmd, "r");
	if (f == NULL)
		return;
	while (fgets(name, sizeof name, f) != NULL) {
		struct rp_mtree a, b;
		struct rp_err e;
		struct rp_buf w;
		size_t len, i;
		int same = 1;

		name[strcspn(name, "\n")] = '\0';
		snprintf(path, sizeof path, "%s/mtree/%s", dir, name);
		if (rp_read_file(path, 256u << 20, &data, &len, &e) != 0) {
			CHECK(0);
			continue;
		}
		if (rp_mtree_parse(data, len, name, &a, &e) != 0) {
			printf("# %s: %s (line %ld)\n", name, e.msg, e.line);
			CHECK(0);
			free(data);
			continue;
		}
		rp_buf_init(&w);
		rp_mtree_write(&a, &w);
		CHECK_INT(rp_mtree_parse(w.p, w.len, name, &b, &e), 0);
		CHECK_INT(a.n, b.n);
		for (i = 0; i < a.n && i < b.n; i++) {
			if (strcmp(a.e[i].path, b.e[i].path) != 0 ||
			    a.e[i].type != b.e[i].type || a.e[i].mode != b.e[i].mode ||
			    a.e[i].uid != b.e[i].uid || a.e[i].gid != b.e[i].gid ||
			    a.e[i].size != b.e[i].size ||
			    a.e[i].time != b.e[i].time ||
			    (a.e[i].link == NULL) != (b.e[i].link == NULL) ||
			    (a.e[i].link != NULL && strcmp(a.e[i].link, b.e[i].link) != 0) ||
			    (a.e[i].has_sha256 && strcmp(a.e[i].sha256, b.e[i].sha256) != 0))
				same = 0;
		}
		CHECK(same);
		n++;
		rp_buf_free(&w);
		rp_mtree_free(&a);
		rp_mtree_free(&b);
		free(data);
	}
	pclose(f);
	printf("# %d probe .MTREE files round-tripped\n", n);
	CHECK(n > 0);
}

int
main(void)
{
	const char *oracle = getenv("REPOC_ORACLE");

	T_BEGIN("mtree");
	test_escape();
	test_parse_write();
	test_set_unset();
	test_errors();
	test_gzip();
	if (oracle != NULL && oracle[0] != '\0')
		test_probe(oracle);
	return t_done();
}
