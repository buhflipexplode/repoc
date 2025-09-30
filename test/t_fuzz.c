/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Mutation fuzzing of the parsers, with a fixed generator so that a failure
 * can be repeated.  It finds crashes, leaks of bounds and hangs when built
 * with the sanitizers (make check CFLAGS='-fsanitize=address,undefined').  A
 * coverage-guided fuzzer (design: "Robustness") is a later step; this is the
 * cheap one that runs in every test run.
 *
 *   FUZZ_ITERS   mutations per target (default 3000)
 *   FUZZ_SEED    generator seed (default 1)
 */
#include "posix.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <archive.h>
#include <archive_entry.h>

#include "conf.h"
#include "db.h"
#include "elf.h"
#include "kv.h"
#include "mtree.h"
#include "pkg.h"
#include "policy.h"
#include "recipe.h"
#include "sig.h"
#include "spdx.h"
#include "test.h"
#include "vercmp.h"

static unsigned long long rs = 1;

static unsigned
rnd(unsigned n)
{
	rs = rs * 6364136223846793005ULL + 1442695040888963407ULL;
	return n != 0 ? (unsigned)((rs >> 33) % n) : 0;
}

/* Returns a mutated copy of in (malloc'ed, *outlen set). */
static char *
mutate(const char *in, size_t len, size_t *outlen)
{
	size_t cap = len + 64, n = len, i;
	char *b = rp_xmalloc(cap);
	unsigned rounds = 1 + rnd(4);
	static const char interesting[] = "\n\0=%/\\ .-:()#*[]\xff\x80\r\t'\"$";

	memcpy(b, in, len);
	for (i = 0; i < rounds; i++) {
		size_t pos = n != 0 ? rnd((unsigned)n) : 0, k;

		switch (rnd(7)) {
		case 0:
			if (n > 0)
				b[pos] ^= (char)(1u << rnd(8));
			break;
		case 1:
			if (n > 0)
				b[pos] = interesting[rnd(sizeof interesting - 1)];
			break;
		case 2:         /* delete a range */
			if (n > 0) {
				k = 1 + rnd(16);
				if (pos + k > n)
					k = n - pos;
				memmove(b + pos, b + pos + k, n - pos - k);
				n -= k;
			}
			break;
		case 3:         /* insert bytes */
			k = 1 + rnd(8);
			if (n + k > cap) {
				cap = n + k + 64;
				b = rp_xrealloc(b, cap);
			}
			memmove(b + pos + k, b + pos, n - pos);
			{
				size_t j;

				for (j = 0; j < k; j++)
					b[pos + j] = rnd(2) ?
					    interesting[rnd(sizeof interesting - 1)] :
					    (char)rnd(256);
			}
			n += k;
			break;
		case 4:         /* duplicate a range */
			if (n > 0) {
				k = 1 + rnd(32);
				if (pos + k > n)
					k = n - pos;
				if (n + k > cap) {
					cap = n + k + 64;
					b = rp_xrealloc(b, cap);
				}
				memmove(b + pos + k, b + pos, n - pos);
				memcpy(b + pos, b + pos + k, k);
				n += k;
			}
			break;
		case 5:         /* truncate */
			if (n > 0)
				n = pos;
			break;
		default:        /* repeat one byte many times */
			if (n > 0) {
				k = 1 + rnd(200);
				if (n + k > cap) {
					cap = n + k + 64;
					b = rp_xrealloc(b, cap);
				}
				memmove(b + pos + k, b + pos, n - pos);
				memset(b + pos, b[pos + k], k);
				n += k;
			}
			break;
		}
	}
	*outlen = n;
	return b;
}

struct target {
	const char *name;
	const char *seed;
	size_t seedlen;
	void (*run)(const char *buf, size_t len);
};

static void
run_kv(const char *b, size_t n)
{
	struct rp_kv kv;
	struct rp_buf o;

	if (rp_kv_parse(b, n, "f", &kv, NULL) == 0) {
		rp_buf_init(&o);
		rp_kv_write(&kv, &o);
		rp_buf_free(&o);
		rp_kv_free(&kv);
	}
}

static void
run_secs(const char *b, size_t n)
{
	struct rp_secs s;
	struct rp_buf o;

	if (rp_secs_parse(b, n, "f", &s, NULL) == 0) {
		rp_buf_init(&o);
		rp_secs_write(&s, &o);
		rp_buf_free(&o);
		rp_secs_free(&s);
	}
}

static void
run_mtree(const char *b, size_t n)
{
	struct rp_mtree mt, m2;
	struct rp_buf o;

	if (rp_mtree_parse(b, n, "f", &mt, NULL) == 0) {
		rp_buf_init(&o);
		rp_mtree_write(&mt, &o);
		/* what the writer prints must parse again */
		if (o.p != NULL && rp_mtree_parse(o.p, o.len, "w", &m2, NULL) == 0) {
			if (m2.n != mt.n)
				abort();
			rp_mtree_free(&m2);
		} else if (mt.n > 0) {
			abort();
		}
		rp_buf_free(&o);
		rp_mtree_free(&mt);
	}
}

static void
run_spdx(const char *b, size_t n)
{
	char *s = rp_xstrndup(b, n);
	struct rp_spdx_node *t, *u;
	struct rp_buf o;

	if (strlen(s) == n && rp_spdx_parse(s, 0, &t, NULL) == 0) {
		rp_buf_init(&o);
		rp_spdx_print(t, &o);
		/* print, parse: the same tree */
		if (rp_spdx_parse(o.p, 0, &u, NULL) != 0)
			abort();
		if (!rp_spdx_equal(t, u))
			abort();
		rp_spdx_free(u);
		rp_buf_free(&o);
		rp_spdx_free(t);
	}
	if (strlen(s) == n && rp_spdx_parse(s, RP_SPDX_FOREIGN, &t, NULL) == 0)
		rp_spdx_free(t);
	free(s);
}

static void
run_policy(const char *b, size_t n)
{
	struct rp_policy p;

	if (rp_policy_parse(b, n, "f", &p, NULL) == 0) {
		struct rp_sl l;
		struct rp_verdict v;
		struct rp_pctx c;

		rp_sl_init(&l);
		rp_sl_add(&l, "MIT AND GPL-2.0-only");
		c.pkg = "x";
		c.scope = RP_SCOPE_SHIPPED;
		c.allow = NULL;
		if (rp_policy_lines_verdict(&p, &c, &l, RP_SPDX_FOREIGN, &v, NULL) == 0)
			rp_verdict_free(&v);
		rp_sl_free(&l);
		rp_policy_free(&p);
	}
}

static void
run_conf(const char *b, size_t n)
{
	struct rp_conf c;

	rp_conf_init(&c);
	rp_conf_parse(b, n, "f", &c, NULL);
	rp_conf_free(&c);
}

static void
run_records(const char *b, size_t n)
{
	struct rp_recipe r;
	static const char *file = "pkgname=pk\npkgver=1\npkgrel=1\n";

	rp_recipe_init(&r);
	rp_recipe_from_records("/nonexistent", file, strlen(file), b, n, &r, NULL);
	rp_recipe_free(&r);
}

static void
run_own(const char *b, size_t n)
{
	char *s = rp_xstrndup(b, n);
	struct rp_own o;

	if (strlen(s) == n && rp_own_parse(s, &o, NULL) == 0)
		rp_own_free(&o);
	free(s);
}

static void
run_ver(const char *b, size_t n)
{
	char *s = rp_xstrndup(b, n), *sp;
	struct rp_rel r;

	if (strlen(s) == n) {
		sp = strchr(s, ' ');
		if (sp != NULL) {
			*sp++ = '\0';
			(void)rp_vercmp(s, sp);
			(void)rp_pkgver_cmp(s, sp);
		}
		if (rp_rel_parse(s, &r, NULL) == 0) {
			(void)rp_rel_matches(&r, r.name, "1.0-1");
			rp_rel_free(&r);
		}
		rp_ver_check(s, 1, NULL);
		rp_pkgname_check(s, NULL);
	}
	free(s);
}

static void
run_gz(const char *b, size_t n)
{
	struct rp_buf o;

	rp_buf_init(&o);
	rp_gunzip(b, n, 1 << 20, &o, NULL);
	rp_buf_free(&o);
}

/* A plain tar of a small valid package: mutations reach the parsers. */
static char *
plain_tar(size_t *len)
{
	struct archive *a = archive_write_new();
	struct rp_buf pi, mtt, gz;
	struct rp_mtree mt;
	struct rp_mt_ent *m;
	size_t cap = 1 << 16, used = 0;
	char *mem = rp_xmalloc(cap);
	const char *bi = "format = 2\npkgname = pk\n";
	const char *names[] = { ".BUILDINFO", ".MTREE", ".PKGINFO", "etc/",
	    "etc/conf", "usr/", "usr/bin/", "usr/bin/p2" };
	size_t i;

	rp_buf_init(&pi);
	rp_buf_adds(&pi, "pkgname = pk\npkgbase = pk\nxdata = pkgtype=pkg\n"
	    "pkgver = 1.0-1\nbuilddate = 1700000000\npackager = t\nsize = 6\n"
	    "arch = x86_64\nlicense = MIT\n");
	rp_mtree_init(&mt);
	m = rp_mtree_add(&mt, ".BUILDINFO");
	m->type = RP_MT_FILE;
	m->mode = 0644;
	m->has_time = 1;
	m->time = 1700000000;
	m->has_size = 1;
	m->size = strlen(bi);
	m->has_sha256 = 1;
	rp_sha256_hex(bi, strlen(bi), m->sha256);
	m = rp_mtree_add(&mt, ".PKGINFO");
	m->type = RP_MT_FILE;
	m->mode = 0644;
	m->has_time = 1;
	m->time = 1700000000;
	m->has_size = 1;
	m->size = pi.len;
	m->has_sha256 = 1;
	rp_sha256_hex(pi.p, pi.len, m->sha256);
	m = rp_mtree_add(&mt, "etc");
	m->type = RP_MT_DIR;
	m->mode = 0755;
	m->has_time = 1;
	m->time = 1700000000;
	m = rp_mtree_add(&mt, "etc/conf");
	m->type = RP_MT_FILE;
	m->mode = 0644;
	m->has_time = 1;
	m->time = 1700000000;
	m->has_size = 1;
	m->size = 6;
	m->has_sha256 = 1;
	rp_sha256_hex("hello\n", 6, m->sha256);
	m = rp_mtree_add(&mt, "usr");
	m->type = RP_MT_DIR;
	m->mode = 0755;
	m->has_time = 1;
	m->time = 1700000000;
	m = rp_mtree_add(&mt, "usr/bin");
	m->type = RP_MT_DIR;
	m->mode = 0755;
	m->has_time = 1;
	m->time = 1700000000;
	m = rp_mtree_add(&mt, "usr/bin/p2");
	m->type = RP_MT_LINK;
	m->mode = 0777;
	m->has_time = 1;
	m->time = 1700000000;
	m->link = rp_xstrdup("p1");
	rp_buf_init(&mtt);
	rp_mtree_write(&mt, &mtt);
	rp_buf_init(&gz);
	rp_gzip(mtt.p, mtt.len, &gz, NULL);

	archive_write_set_format_pax_restricted(a);
	archive_write_add_filter_none(a);
	archive_write_open_memory(a, mem, cap, &used);
	for (i = 0; i < sizeof names / sizeof names[0]; i++) {
		struct archive_entry *en = archive_entry_new();
		const char *nm = names[i];
		int dir = nm[strlen(nm) - 1] == '/';
		const char *data = NULL;
		size_t dl = 0;

		archive_entry_update_pathname_utf8(en, nm);
		archive_entry_set_mtime(en, 1700000000, 0);
		if (strcmp(nm, ".BUILDINFO") == 0) {
			data = bi;
			dl = strlen(bi);
		} else if (strcmp(nm, ".MTREE") == 0) {
			data = gz.p;
			dl = gz.len;
		} else if (strcmp(nm, ".PKGINFO") == 0) {
			data = pi.p;
			dl = pi.len;
		} else if (strcmp(nm, "etc/conf") == 0) {
			data = "hello\n";
			dl = 6;
		}
		if (dir) {
			archive_entry_set_filetype(en, AE_IFDIR);
			archive_entry_set_perm(en, 0755);
		} else if (strcmp(nm, "usr/bin/p2") == 0) {
			archive_entry_set_filetype(en, AE_IFLNK);
			archive_entry_set_perm(en, 0777);
			archive_entry_update_symlink_utf8(en, "p1");
		} else {
			archive_entry_set_filetype(en, AE_IFREG);
			archive_entry_set_perm(en, 0644);
			archive_entry_set_size(en, (la_int64_t)dl);
		}
		archive_write_header(a, en);
		if (dl > 0)
			archive_write_data(a, data, dl);
		archive_entry_free(en);
	}
	archive_write_close(a);
	archive_write_free(a);
	rp_buf_free(&pi);
	rp_buf_free(&mtt);
	rp_buf_free(&gz);
	rp_mtree_free(&mt);
	*len = used;
	return mem;
}

static char fuzz_path[64];

static void
run_pkg(const char *b, size_t n)
{
	struct rp_pkgfile p;
	FILE *f = fopen(fuzz_path, "wb");
	unsigned flags;

	if (f == NULL)
		return;
	fwrite(b, 1, n, f);
	fclose(f);
	for (flags = 0; flags < 2; flags++)
		if (rp_pkg_read(fuzz_path, flags, NULL, NULL, &p, NULL) == 0)
			rp_pkgfile_free(&p);
}

static void
run_elf(const char *b, size_t n)
{
	struct rp_elf el;

	if (rp_elf_parse(b, n, "f", &el, NULL) == RP_ELF_OK)
		rp_elf_free(&el);
}

static void
run_sig_wire(const char *b, size_t n)
{
	unsigned char kid[8], sig[64];

	(void)rp_sig_decode(b, n, "f", kid, sig, NULL);
}

static void
run_trust_pub(const char *b, size_t n)
{
	struct rp_truststore ts;

	rp_trust_init(&ts);
	(void)rp_trust_parse_pub(b, n, "f", &ts, NULL);
	rp_trust_free(&ts);
}

static void
run_trust_trusted(const char *b, size_t n)
{
	struct rp_truststore ts;

	rp_trust_init(&ts);
	(void)rp_trust_parse_trusted(b, n, "f", &ts, NULL);
	rp_trust_free(&ts);
}

static void
run_trust_revoked(const char *b, size_t n)
{
	struct rp_truststore ts;

	rp_trust_init(&ts);
	(void)rp_trust_parse_revoked(b, n, "f", &ts, NULL);
	rp_trust_free(&ts);
}

static void
run_db(const char *b, size_t n)
{
	struct rp_db db;
	FILE *f = fopen(fuzz_path, "wb");

	if (f == NULL)
		return;
	fwrite(b, 1, n, f);
	fclose(f);
	if (rp_db_read(fuzz_path, "core", 0, &db, NULL) == 0)
		rp_db_free(&db);
}

static void
fuzz(const char *name, const char *seed, size_t seedlen,
    void (*run)(const char *, size_t), unsigned iters)
{
	unsigned i;

	/* the seed itself, then the mutations */
	run(seed, seedlen);
	for (i = 0; i < iters; i++) {
		size_t n;
		char *m = mutate(seed, seedlen, &n);

		run(m, n);
		free(m);
	}
	t_count++;
	printf("ok - fuzz %s: %u mutations\n", name, iters);
}

int
main(void)
{
	const char *e = getenv("FUZZ_ITERS"), *sd = getenv("FUZZ_SEED");
	unsigned iters = e != NULL ? (unsigned)atoi(e) : 3000;
	size_t tl;
	char *tar;
	const char *mtree =
	    "#mtree\n/set type=file uid=0 gid=0 mode=644\n"
	    "./.PKGINFO time=1700000000.0 size=12 sha256digest="
	    "0000000000000000000000000000000000000000000000000000000000000001\n"
	    "./usr time=1700000000.0 mode=755 type=dir\n"
	    "./usr/bin/p2 time=1700000000.0 mode=777 type=link link=prog\n"
	    "./usr/share/odd\\040dir/a\\040b.txt time=1.0 uid=5 gid=6 size=2\n"
	    "/set mode=600\n/unset uid\n./x\\0101 time=2.5\n";
	const char *kvs = "# c\npkgname = foo\nlicense = MIT AND ISC\n"
	    "depend = a>=1\nxdata = pkgtype=pkg\nk=v=w\n";
	const char *secs = "%FILENAME%\nfoo-1-1-x86_64.pkg.tar.zst\n\n%NAME%\nfoo\n"
	    "\n%DEPENDS%\na\nb>=2\n\n";
	const char *lic = "(MIT OR ISC) AND Apache-2.0 WITH LLVM-exception OR "
	    "GPL-2.0+ AND LicenseRef-X";
	const char *pol = "permitted MIT\npermitted Apache-2.0 WITH LLVM-exception\n"
	    "prohibited GPL-*\nexception linux shipped GPL-2.0-only\n"
	    "notice credere usr/share/licenses/credere/x* marker Some Text\n"
	    "repository core binary\n";
	const char *conf = "[options]\nRootDir = /r\nHoldPkg = a b\n"
	    "SigLevel = Required DatabaseOptional\nColor\n[build]\nCFLAGS = -O2\n"
	    "[core]\nServer = https://x/$repo\n";
	static const char rec[] = "V\0pkgname\0pk\0V\0pkgver\0" "1.0\0V\0pkgrel\0" "1\0"
	    "V\0arch\0x86_64\0V\0license\0MIT\0V\0depends\0a b>=1\0"
	    "F\0package\0F\0build\0E\0";
	const char *own = "usr/lib/foo 5:6\nvar/* 0:10 750\n# c\n";
	const char *ver = "1:1.2.3-4 1.2.3~rc1-1.1";
	const char *rel = "libz.so>=1-64";
	struct rp_buf gzs;

	T_BEGIN("fuzz");
	if (sd != NULL)
		rs = (unsigned long long)atoll(sd);
	snprintf(fuzz_path, sizeof fuzz_path, "/tmp/rp-fuzz-%ld.tar", (long)getpid());
	fuzz("kv", kvs, strlen(kvs), run_kv, iters);
	fuzz("sections", secs, strlen(secs), run_secs, iters);
	fuzz("mtree", mtree, strlen(mtree), run_mtree, iters);
	fuzz("spdx", lic, strlen(lic), run_spdx, iters);
	fuzz("policy", pol, strlen(pol), run_policy, iters);
	fuzz("conf", conf, strlen(conf), run_conf, iters);
	fuzz("harness records", rec, sizeof rec - 1, run_records, iters);
	fuzz("ownership table", own, strlen(own), run_own, iters);
	fuzz("versions", ver, strlen(ver), run_ver, iters);
	fuzz("relations", rel, strlen(rel), run_ver, iters);
	rp_buf_init(&gzs);
	rp_gzip(mtree, strlen(mtree), &gzs, NULL);
	fuzz("gzip", gzs.p, gzs.len, run_gz, iters);
	rp_buf_free(&gzs);
	tar = plain_tar(&tl);
	CHECK(tl > 1024);
	{
		/* the seed is a package that reads: the mutations start from it */
		struct rp_pkgfile sp;
		struct rp_err se;
		FILE *sf = fopen(fuzz_path, "wb");

		if (sf != NULL) {
			fwrite(tar, 1, tl, sf);
			fclose(sf);
		}
		CHECK_INT(rp_pkg_read(fuzz_path, 0, NULL, NULL, &sp, &se), 0);
		if (se.code != 0 && sp.meta.name == NULL)
			printf("# seed: %s\n", se.msg);
		rp_pkgfile_free(&sp);
	}
	fuzz("package reader", tar, tl, run_pkg, iters / 3 > 0 ? iters / 3 : 1);
	free(tar);
	{
		unsigned char eseed[256];
		unsigned char sseed[RP_SIG_SIZE];
		const char *pubseed =
		    "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo= test\n";
		const char *trseed = "0123456789abcdef core,extra 2027-01-01\n";
		const char *rvseed = "fedcba9876543210 revoked\n";

		memset(eseed, 0, sizeof eseed);
		eseed[0] = 0x7f; eseed[1] = 'E'; eseed[2] = 'L'; eseed[3] = 'F';
		eseed[4] = 2; eseed[5] = 1; eseed[6] = 1; eseed[16] = 3;
		eseed[32] = 64; eseed[54] = 56; eseed[56] = 1;
		eseed[64] = 1; eseed[64 + 32] = 128; eseed[64 + 40] = 128;
		fuzz("elf reader", (const char *)eseed, sizeof eseed, run_elf,
		    iters);

		memset(sseed, 0x42, sizeof sseed);
		sseed[0] = 'C'; sseed[1] = 'S';
		fuzz("sig wire", (const char *)sseed, sizeof sseed,
		    run_sig_wire, iters);
		fuzz("trust pub", pubseed, strlen(pubseed), run_trust_pub,
		    iters);
		fuzz("trust trusted", trseed, strlen(trseed),
		    run_trust_trusted, iters);
		fuzz("trust revoked", rvseed, strlen(rvseed),
		    run_trust_revoked, iters);
	}
	{
		/* Seed a minimal database tar for fuzzing rp_db_read. */
		struct archive *da = archive_write_new();
		struct archive_entry *de = archive_entry_new();
		size_t dcap = 16384, dused = 0;
		char *dmem = rp_xmalloc(dcap);
		const char *dtxt =
		    "%FILENAME%\nfoo-1-1-x86_64.pkg.tar.zst\n\n%NAME%\nfoo\n\n"
		    "%VERSION%\n1-1\n\n%ARCH%\nx86_64\n\n%LICENSE%\nMIT\n\n";

		archive_write_set_format_pax_restricted(da);
		archive_write_add_filter_none(da);
		archive_write_open_memory(da, dmem, dcap, &dused);
		archive_entry_update_pathname_utf8(de, "foo-1-1/desc");
		archive_entry_set_filetype(de, AE_IFREG);
		archive_entry_set_perm(de, 0644);
		archive_entry_set_size(de, (la_int64_t)strlen(dtxt));
		archive_write_header(da, de);
		archive_write_data(da, dtxt, strlen(dtxt));
		archive_entry_free(de);
		archive_write_close(da);
		archive_write_free(da);
		fuzz("db reader", dmem, dused, run_db,
		    iters / 3 > 0 ? iters / 3 : 1);
		free(dmem);
	}
	unlink(fuzz_path);
	return t_done();
}
