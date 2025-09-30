/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "elf.h"
#include "finalize.h"
#include "lint.h"
#include "pkg.h"
#include "recipe.h"
#include "test.h"

static void
put_u16le(unsigned char *p, uint16_t v)
{
	p[0] = (unsigned char)(v & 0xffu);
	p[1] = (unsigned char)((v >> 8) & 0xffu);
}

static void
put_u32le(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)(v & 0xffu);
	p[1] = (unsigned char)((v >> 8) & 0xffu);
	p[2] = (unsigned char)((v >> 16) & 0xffu);
	p[3] = (unsigned char)((v >> 24) & 0xffu);
}

static void
put_u64le(unsigned char *p, uint64_t v)
{
	put_u32le(p, (uint32_t)(v & 0xffffffffu));
	put_u32le(p + 4, (uint32_t)(v >> 32));
}

/* Builds a minimal valid 64-bit little-endian ELF (dynamic or static). */
static size_t
make_elf64(unsigned char *buf, size_t cap, uint16_t etype, int with_dyn,
    const char *interp, const char *soname, const char *need1,
    const char *need2, const char *runpath)
{
	/*
	 * Layout:
	 *   0x000: ELF64 header (64 bytes)
	 *   0x040: Program headers (3 * 56 = 168 bytes -> ends at 0x0e8)
	 *   0x100: PT_INTERP string (up to 64 bytes)
	 *   0x140: PT_DYNAMIC entries (up to 16 * 16 = 256 bytes -> ends 0x240)
	 *   0x240: DT_STRTAB strings
	 */
	size_t phnum = 1;
	size_t str_off = 0x240, str_pos = 1;
	size_t off_so = 0, off_n1 = 0, off_n2 = 0, off_rp = 0;
	size_t dyn_idx = 0;
	unsigned char *ph;

	memset(buf, 0, cap);
	buf[0] = 0x7f;
	buf[1] = 'E';
	buf[2] = 'L';
	buf[3] = 'F';
	buf[4] = 2; /* ELFCLASS64 */
	buf[5] = 1; /* ELFDATA2LSB */
	buf[6] = 1; /* EV_CURRENT */
	put_u16le(buf + 16, etype);
	put_u16le(buf + 18, 62); /* EM_X86_64 */
	put_u32le(buf + 20, 1);
	put_u64le(buf + 32, 0x40); /* e_phoff */
	put_u16le(buf + 52, 64);   /* e_ehsize */
	put_u16le(buf + 54, 56);   /* e_phentsize */

	if (with_dyn)
		phnum++;
	if (interp != NULL)
		phnum++;
	put_u16le(buf + 56, (uint16_t)phnum);

	/* String table at 0x240 */
	buf[str_off] = '\0';
	if (soname != NULL) {
		off_so = str_pos;
		memcpy(buf + str_off + str_pos, soname, strlen(soname) + 1);
		str_pos += strlen(soname) + 1;
	}
	if (need1 != NULL) {
		off_n1 = str_pos;
		memcpy(buf + str_off + str_pos, need1, strlen(need1) + 1);
		str_pos += strlen(need1) + 1;
	}
	if (need2 != NULL) {
		off_n2 = str_pos;
		memcpy(buf + str_off + str_pos, need2, strlen(need2) + 1);
		str_pos += strlen(need2) + 1;
	}
	if (runpath != NULL) {
		off_rp = str_pos;
		memcpy(buf + str_off + str_pos, runpath, strlen(runpath) + 1);
		str_pos += strlen(runpath) + 1;
	}

	/* PT_LOAD covering the whole file at vaddr 0x400000 */
	ph = buf + 0x40;
	put_u32le(ph + 0, 1); /* PT_LOAD */
	put_u32le(ph + 4, 5);
	put_u64le(ph + 8, 0);
	put_u64le(ph + 16, 0x400000);
	put_u64le(ph + 24, 0x400000);
	put_u64le(ph + 32, str_off + str_pos);
	put_u64le(ph + 40, str_off + str_pos);
	ph += 56;

	if (interp != NULL) {
		size_t il = strlen(interp) + 1;

		memcpy(buf + 0x100, interp, il);
		put_u32le(ph + 0, 3); /* PT_INTERP */
		put_u64le(ph + 8, 0x100);
		put_u64le(ph + 16, 0x400100);
		put_u64le(ph + 32, il);
		put_u64le(ph + 40, il);
		ph += 56;
	}

	if (with_dyn) {
		unsigned char *de = buf + 0x140;

		put_u64le(de + dyn_idx * 16, 5); /* DT_STRTAB */
		put_u64le(de + dyn_idx * 16 + 8, 0x400000 + str_off);
		dyn_idx++;
		put_u64le(de + dyn_idx * 16, 10); /* DT_STRSZ */
		put_u64le(de + dyn_idx * 16 + 8, str_pos);
		dyn_idx++;
		if (soname != NULL) {
			put_u64le(de + dyn_idx * 16, 14); /* DT_SONAME */
			put_u64le(de + dyn_idx * 16 + 8, off_so);
			dyn_idx++;
		}
		if (need1 != NULL) {
			put_u64le(de + dyn_idx * 16, 1); /* DT_NEEDED */
			put_u64le(de + dyn_idx * 16 + 8, off_n1);
			dyn_idx++;
		}
		if (need2 != NULL) {
			put_u64le(de + dyn_idx * 16, 1); /* DT_NEEDED */
			put_u64le(de + dyn_idx * 16 + 8, off_n2);
			dyn_idx++;
		}
		if (runpath != NULL) {
			put_u64le(de + dyn_idx * 16, 29); /* DT_RUNPATH */
			put_u64le(de + dyn_idx * 16 + 8, off_rp);
			dyn_idx++;
		}
		put_u64le(de + dyn_idx * 16, 0); /* DT_NULL */
		put_u64le(de + dyn_idx * 16 + 8, 0);
		dyn_idx++;

		put_u32le(ph + 0, 2); /* PT_DYNAMIC */
		put_u64le(ph + 8, 0x140);
		put_u64le(ph + 16, 0x400140);
		put_u64le(ph + 32, dyn_idx * 16);
		put_u64le(ph + 40, dyn_idx * 16);
	}
	return str_off + str_pos;
}

/* Builds a minimal valid 32-bit little-endian ELF with DT_SONAME + DT_NEEDED. */
static size_t
make_elf32(unsigned char *buf, size_t cap, const char *soname, const char *need)
{
	size_t str_off = 0x140, str_pos = 1;
	size_t off_so = 0, off_n = 0, dyn_idx = 0;
	unsigned char *ph, *de;

	memset(buf, 0, cap);
	buf[0] = 0x7f;
	buf[1] = 'E';
	buf[2] = 'L';
	buf[3] = 'F';
	buf[4] = 1; /* ELFCLASS32 */
	buf[5] = 1; /* ELFDATA2LSB */
	buf[6] = 1; /* EV_CURRENT */
	put_u16le(buf + 16, 3);    /* ET_DYN */
	put_u32le(buf + 28, 0x40); /* e_phoff */
	put_u16le(buf + 42, 32);   /* e_phentsize */
	put_u16le(buf + 44, 2);    /* e_phnum */

	if (soname != NULL) {
		off_so = str_pos;
		memcpy(buf + str_off + str_pos, soname, strlen(soname) + 1);
		str_pos += strlen(soname) + 1;
	}
	if (need != NULL) {
		off_n = str_pos;
		memcpy(buf + str_off + str_pos, need, strlen(need) + 1);
		str_pos += strlen(need) + 1;
	}

	ph = buf + 0x40;
	put_u32le(ph + 0, 1); /* PT_LOAD */
	put_u32le(ph + 4, 0);
	put_u32le(ph + 8, 0);
	put_u32le(ph + 16, (uint32_t)(str_off + str_pos));
	put_u32le(ph + 20, (uint32_t)(str_off + str_pos));

	de = buf + 0x100;
	put_u32le(de + dyn_idx * 8, 5);
	put_u32le(de + dyn_idx * 8 + 4, (uint32_t)str_off);
	dyn_idx++;
	put_u32le(de + dyn_idx * 8, 10);
	put_u32le(de + dyn_idx * 8 + 4, (uint32_t)str_pos);
	dyn_idx++;
	if (soname != NULL) {
		put_u32le(de + dyn_idx * 8, 14);
		put_u32le(de + dyn_idx * 8 + 4, (uint32_t)off_so);
		dyn_idx++;
	}
	if (need != NULL) {
		put_u32le(de + dyn_idx * 8, 1);
		put_u32le(de + dyn_idx * 8 + 4, (uint32_t)off_n);
		dyn_idx++;
	}
	put_u32le(de + dyn_idx * 8, 0);
	put_u32le(de + dyn_idx * 8 + 4, 0);
	dyn_idx++;

	ph += 32;
	put_u32le(ph + 0, 2); /* PT_DYNAMIC */
	put_u32le(ph + 4, 0x100);
	put_u32le(ph + 8, 0x100);
	put_u32le(ph + 16, (uint32_t)(dyn_idx * 8));
	put_u32le(ph + 20, (uint32_t)(dyn_idx * 8));
	return str_off + str_pos;
}

static void
test_soname_rel(void)
{
	char *r;

	r = rp_soname_to_rel("libz.so.1", 64);
	CHECK_STR(r, "libz.so=1-64");
	free(r);

	r = rp_soname_to_rel("libasan.so.8", 32);
	CHECK_STR(r, "libasan.so=8-32");
	free(r);

	r = rp_soname_to_rel("libfoo.so.1.2.3", 64);
	CHECK_STR(r, "libfoo.so=1.2.3-64");
	free(r);

	r = rp_soname_to_rel("libwlroots-0.20.so", 64);
	CHECK_STR(r, "libwlroots-0.20.so=libwlroots-0.20.so-64");
	free(r);

	r = rp_soname_to_rel("libsolid.so.5", 64);
	CHECK_STR(r, "libsolid.so=5-64");
	free(r);

	r = rp_soname_to_rel("ld-linux-x86-64.so.2", 64);
	CHECK_STR(r, "ld-linux-x86-64.so=2-64");
	free(r);

	{
		struct rp_sl dirs;

		rp_sl_init(&dirs);
		rp_sl_add(&dirs, "lib:usr/lib");
		rp_sl_add(&dirs, "/opt/lib/");
		CHECK(rp_elf_in_libdirs("usr/lib/libz.so.1", &dirs));
		CHECK(rp_elf_in_libdirs("usr/lib/sub/libx.so", &dirs));
		CHECK(rp_elf_in_libdirs("opt/lib/liby.so", &dirs));
		CHECK(!rp_elf_in_libdirs("usr/libexec/libz.so.1", &dirs));
		CHECK(!rp_elf_in_libdirs("usr/bin/prog", &dirs));
		rp_sl_free(&dirs);
	}
}

static void
test_synthetic(void)
{
	unsigned char buf[1024];
	size_t n;
	struct rp_elf el;
	struct rp_err e;

	/* Not ELF */
	CHECK_INT(rp_elf_parse("hello world", 11, "txt", &el, &e), RP_ELF_NOT_ELF);
	CHECK_INT(rp_elf_parse("\x7f""EL", 3, "short", &el, &e), RP_ELF_NOT_ELF);

	/* Dynamic ELF64 */
	n = make_elf64(buf, sizeof buf, 3, 1, "/lib64/ld-linux-x86-64.so.2",
	    "libdemo.so.1", "libz.so.1", "libc.so.6", "$ORIGIN");
	CHECK_INT(rp_elf_parse(buf, n, "demo64", &el, &e), RP_ELF_OK);
	CHECK_INT(el.bits, 64);
	CHECK_INT(el.type, 3);
	CHECK_INT(el.is_static, 0);
	CHECK_STR(el.interp, "/lib64/ld-linux-x86-64.so.2");
	CHECK_STR(el.soname, "libdemo.so.1");
	CHECK_STR(el.runpath, "$ORIGIN");
	CHECK_INT(el.needed.n, 2);
	CHECK_STR(el.needed.v[0], "libz.so.1");
	CHECK_STR(el.needed.v[1], "libc.so.6");
	rp_elf_free(&el);

	/* Static ELF64 (no PT_DYNAMIC) */
	n = make_elf64(buf, sizeof buf, 2, 0, NULL, NULL, NULL, NULL, NULL);
	CHECK_INT(rp_elf_parse(buf, n, "static64", &el, &e), RP_ELF_OK);
	CHECK_INT(el.bits, 64);
	CHECK_INT(el.is_static, 1);
	CHECK(el.soname == NULL);
	CHECK_INT(el.needed.n, 0);
	rp_elf_free(&el);

	/* Ignored ET_REL */
	n = make_elf64(buf, sizeof buf, 1, 0, NULL, NULL, NULL, NULL, NULL);
	CHECK_INT(rp_elf_parse(buf, n, "obj.o", &el, &e), RP_ELF_IGNORED);
	rp_elf_free(&el);

	/* Dynamic ELF32 */
	n = make_elf32(buf, sizeof buf, "lib32.so.2", "libc.so.6");
	CHECK_INT(rp_elf_parse(buf, n, "demo32", &el, &e), RP_ELF_OK);
	CHECK_INT(el.bits, 32);
	CHECK_STR(el.soname, "lib32.so.2");
	CHECK_INT(el.needed.n, 1);
	CHECK_STR(el.needed.v[0], "libc.so.6");
	rp_elf_free(&el);
}

static void
test_malformed(void)
{
	unsigned char buf[1024];
	size_t n;
	struct rp_elf el;
	struct rp_err e;

	n = make_elf64(buf, sizeof buf, 3, 1, NULL, "liba.so.1", "libb.so.1",
	    NULL, NULL);

	/* Truncated inside header */
	CHECK_INT(rp_elf_parse(buf, 10, "t", &el, &e), RP_E_VERIFY);
	CHECK_INT(rp_elf_parse(buf, 40, "t", &el, &e), RP_E_VERIFY);
	/* Truncated inside dynamic/strtab */
	CHECK_INT(rp_elf_parse(buf, n - 5, "t", &el, &e), RP_E_VERIFY);

	/* Big-endian rejected */
	buf[5] = 2;
	CHECK_INT(rp_elf_parse(buf, n, "be", &el, &e), RP_E_VERIFY);
	buf[5] = 1;

	/* Bad class rejected */
	buf[4] = 3;
	CHECK_INT(rp_elf_parse(buf, n, "cls", &el, &e), RP_E_VERIFY);
	buf[4] = 2;

	/* Too many phdrs (> 512) */
	put_u16le(buf + 56, 600);
	CHECK_INT(rp_elf_parse(buf, n, "phnum", &el, &e), RP_E_VERIFY);

	/* Unterminated string in DT_STRTAB */
	n = make_elf64(buf, sizeof buf, 3, 1, NULL, "liba.so.1", NULL, NULL,
	    NULL);
	buf[n - 1] = 'X';
	CHECK_INT(rp_elf_parse(buf, n, "nonul", &el, &e), RP_E_VERIFY);

	/* DT_STRTAB outside PT_LOAD */
	n = make_elf64(buf, sizeof buf, 3, 1, NULL, "liba.so.1", NULL, NULL,
	    NULL);
	put_u64le(buf + 0x140 + 8, 0x99999999ULL);
	CHECK_INT(rp_elf_parse(buf, n, "badstrtab", &el, &e), RP_E_VERIFY);
}

static void
test_finalize_soname_scan(void)
{
	char tmp[] = "/tmp/rp-t-elf-XXXXXX";
	char *rdir, *tree, *out, *dbp, *p;
	unsigned char buf[1024];
	size_t n;
	struct rp_recipe r;
	struct rp_policy pol;
	struct rp_build_params bp;
	struct rp_sl outfiles, warns, prov;
	struct rp_err e;
	const char *polpath = getenv("REPOC_POLICY");

	if (polpath == NULL)
		polpath = "data/license-policy.conf";
	CHECK(mkdtemp(tmp) != NULL);
	CHECK_INT(rp_policy_load(polpath, &pol, &e), 0);

	rdir = rp_xprintf("%s/core/elfpkg", tmp);
	tree = rp_xprintf("%s/tree", tmp);
	out = rp_xprintf("%s/out", tmp);
	dbp = rp_xprintf("%s/db", tmp);
	CHECK_INT(rp_mkdir_p(rdir, 0755, &e), 0);
	p = rp_xprintf("%s/elfpkg/usr/lib", tree);
	CHECK_INT(rp_mkdir_p(p, 0755, &e), 0);
	free(p);
	p = rp_xprintf("%s/elfpkg/usr/bin", tree);
	CHECK_INT(rp_mkdir_p(p, 0755, &e), 0);
	free(p);
	p = rp_xprintf("%s/elfpkg/usr/share/licenses/elfpkg", tree);
	CHECK_INT(rp_mkdir_p(p, 0755, &e), 0);
	free(p);
	CHECK_INT(rp_mkdir_p(out, 0755, &e), 0);

	/* Recipe */
	{
		const char *pkgbuild =
		    "pkgname=elfpkg\npkgver=1.0\npkgrel=1\narch=x86_64\n"
		    "license=MIT\noptions='!strip'\npackage() { :; }\n";

		p = rp_xprintf("%s/PKGBUILD", rdir);
		CHECK_INT(rp_write_atomic(p, pkgbuild, strlen(pkgbuild), 0644,
		    &e), 0);
		free(p);
	}

	/* License file */
	p = rp_xprintf("%s/elfpkg/usr/share/licenses/elfpkg/LICENSE", tree);
	CHECK_INT(rp_write_atomic(p, "MIT\n", 4, 0644, &e), 0);
	free(p);

	/* Shared library in usr/lib with DT_SONAME=libdemo.so.1 */
	n = make_elf64(buf, sizeof buf, 3, 1, NULL, "libdemo.so.1",
	    "libz.so.1", NULL, NULL);
	p = rp_xprintf("%s/elfpkg/usr/lib/libdemo.so.1", tree);
	CHECK_INT(rp_write_atomic(p, buf, n, 0755, &e), 0);
	free(p);

	/* Binary in usr/bin linking internal libdemo.so.1 and external libz.so.1 */
	n = make_elf64(buf, sizeof buf, 3, 1, NULL, NULL, "libdemo.so.1",
	    "libz.so.1", NULL);
	p = rp_xprintf("%s/elfpkg/usr/bin/demo", tree);
	CHECK_INT(rp_write_atomic(p, buf, n, 0755, &e), 0);
	free(p);

	/* Mock local DB providing libz.so=1-64 */
	p = rp_xprintf("%s/local/zlib-1.3-1", dbp);
	CHECK_INT(rp_mkdir_p(p, 0755, &e), 0);
	free(p);
	{
		const char *desc =
		    "%NAME%\nzlib\n\n%VERSION%\n1.3-1\n\n%ARCH%\nx86_64\n\n"
		    "%PROVIDES%\nlibz.so=1-64\n\n";

		p = rp_xprintf("%s/local/zlib-1.3-1/desc", dbp);
		CHECK_INT(rp_write_atomic(p, desc, strlen(desc), 0644, &e), 0);
		free(p);
	}

	CHECK_INT(rp_recipe_eval(rdir, NULL, &r, &e), 0);

	/* Case 1: without provider for libz.so=1-64 -> fails RP_E_POLICY */
	memset(&bp, 0, sizeof bp);
	bp.sde = 1700000000;
	bp.pol = &pol;
	bp.repo = "core";
	bp.is_core = 1;
	rp_sl_init(&outfiles);
	rp_sl_init(&warns);
	CHECK_INT(rp_build_all(&r, tree, out, &bp, &outfiles, &warns, &e),
	    RP_E_POLICY);
	CHECK(strstr(e.msg, "libz.so=1-64") != NULL);
	rp_sl_free(&outfiles);
	rp_sl_free(&warns);

	/* Case 2: with local DB providing libz.so=1-64 -> succeeds, fills provides/depends */
	bp.dbpath = dbp;
	rp_sl_init(&outfiles);
	rp_sl_init(&warns);
	CHECK_INT(rp_build_all(&r, tree, out, &bp, &outfiles, &warns, &e), 0);
	CHECK_INT(outfiles.n, 1);
	if (outfiles.n == 1) {
		struct rp_pkgfile pf;

		CHECK_INT(rp_pkg_read(outfiles.v[0],
		    RP_PKG_STRICT | RP_PKG_SCAN_ELF, NULL, NULL, &pf, &e), 0);
		CHECK(rp_sl_has(&pf.meta.provides, "libdemo.so=1-64"));
		CHECK(rp_sl_has(&pf.meta.depends, "libz.so=1-64"));
		/* Internal soname must NOT appear in depends */
		CHECK(!rp_sl_has(&pf.meta.depends, "libdemo.so=1-64"));
		/* Soname lint passes */
		{
			struct rp_sl errs, lw;

			rp_sl_init(&errs);
			rp_sl_init(&lw);
			CHECK_INT(rp_lint_sonames(&pf.meta, &pf.elfs, 1, &errs,
			    &lw), 0);
			CHECK_INT(errs.n, 0);
			/* Simulate missing depend in metadata -> error in core, warn outside */
			rp_sl_free(&pf.meta.depends);
			CHECK_INT(rp_lint_sonames(&pf.meta, &pf.elfs, 1, &errs,
			    &lw), RP_E_POLICY);
			CHECK(errs.n > 0);
			rp_sl_free(&errs);
			rp_sl_free(&lw);
			CHECK_INT(rp_lint_sonames(&pf.meta, &pf.elfs, 0, &errs,
			    &lw), 0);
			CHECK(lw.n > 0);
			rp_sl_free(&errs);
			rp_sl_free(&lw);
		}
		rp_pkgfile_free(&pf);
	}
	rp_sl_free(&outfiles);
	rp_sl_free(&warns);

	/* Case 3: undeclared libreadline.so.8 (R9) -> fails RP_E_POLICY */
	n = make_elf64(buf, sizeof buf, 3, 1, NULL, NULL, "libreadline.so.8",
	    NULL, NULL);
	p = rp_xprintf("%s/elfpkg/usr/bin/demo", tree);
	CHECK_INT(rp_write_atomic(p, buf, n, 0755, &e), 0);
	free(p);
	rp_sl_init(&prov);
	rp_sl_init(&outfiles);
	rp_sl_init(&warns);
	CHECK_INT(rp_build_all(&r, tree, out, &bp, &outfiles, &warns, &e),
	    RP_E_POLICY);
	CHECK(strstr(e.msg, "libreadline.so=8-64") != NULL);
	rp_sl_free(&prov);
	rp_sl_free(&outfiles);
	rp_sl_free(&warns);

	rp_recipe_free(&r);
	rp_policy_free(&pol);
	{
		char *cmd = rp_xprintf("rm -rf %s", tmp);

		CHECK(system(cmd) == 0);
		free(cmd);
	}
	free(rdir);
	free(tree);
	free(out);
	free(dbp);
}

/* Oracle check: compare rp_elf_read_file against readelf -d on real image ELFs. */
static void
compare_with_readelf(const char *path, size_t *checked)
{
	struct rp_elf el;
	struct rp_err e;
	int rc;
	char *cmd;
	FILE *fp;
	char line[1024];
	struct rp_sl re_needed;
	char *re_soname = NULL;
	size_t i;

	rc = rp_elf_read_file(path, RP_ELF_MAXSIZE, &el, &e);
	if (rc != RP_ELF_OK) {
		rp_elf_free(&el);
		return;
	}
	cmd = rp_xprintf("readelf -d '%s' 2>/dev/null", path);
	fp = popen(cmd, "r");
	free(cmd);
	if (fp == NULL) {
		rp_elf_free(&el);
		return;
	}
	rp_sl_init(&re_needed);
	while (fgets(line, sizeof line, fp) != NULL) {
		char *lb, *rb;

		if (strstr(line, "(NEEDED)") != NULL) {
			lb = strchr(line, '[');
			rb = lb != NULL ? strchr(lb + 1, ']') : NULL;
			if (lb != NULL && rb != NULL)
				rp_sl_addn(&re_needed, lb + 1,
				    (size_t)(rb - lb - 1));
		} else if (strstr(line, "(SONAME)") != NULL) {
			lb = strchr(line, '[');
			rb = lb != NULL ? strchr(lb + 1, ']') : NULL;
			if (lb != NULL && rb != NULL) {
				free(re_soname);
				re_soname = rp_xstrndup(lb + 1,
				    (size_t)(rb - lb - 1));
			}
		}
	}
	pclose(fp);

	CHECK_INT(el.needed.n, re_needed.n);
	for (i = 0; i < el.needed.n && i < re_needed.n; i++)
		CHECK_STR(el.needed.v[i], re_needed.v[i]);
	if (re_soname != NULL || el.soname != NULL)
		CHECK_STR(el.soname, re_soname);
	(*checked)++;

	free(re_soname);
	rp_sl_free(&re_needed);
	rp_elf_free(&el);
}

static void
test_real_image_elfs(void)
{
	static const char *const dirs[] = { "/usr/bin", "/usr/lib", NULL };
	size_t d, checked = 0;

	if (access("/usr/bin/readelf", X_OK) != 0)
		return;
	for (d = 0; dirs[d] != NULL; d++) {
		DIR *dp = opendir(dirs[d]);
		struct dirent *de;

		if (dp == NULL)
			continue;
		while ((de = readdir(dp)) != NULL) {
			char *full;
			struct stat st;

			if (de->d_name[0] == '.' ||
			    strchr(de->d_name, '\'') != NULL)
				continue;
			full = rp_xprintf("%s/%s", dirs[d], de->d_name);
			if (lstat(full, &st) == 0 && S_ISREG(st.st_mode))
				compare_with_readelf(full, &checked);
			free(full);
		}
		closedir(dp);
	}
	printf("# elf oracle: compared %lu real ELF files against readelf -d\n",
	    (unsigned long)checked);
	CHECK(checked > 50);
}

int
main(void)
{
	T_BEGIN("elf");
	test_soname_rel();
	test_synthetic();
	test_malformed();
	test_finalize_soname_scan();
	test_real_image_elfs();
	return t_done();
}
