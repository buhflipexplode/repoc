/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "pending.h"
#include "recipe.h"
#include "test.h"

static char tmp[] = "/tmp/rp-t-recipe-XXXXXX";
static int ndir;

static void
shf(const char *fmt, ...)
{
	char cmd[2048];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof cmd, fmt, ap);
	va_end(ap);
	if (system(cmd) != 0)
		printf("# command failed: %s\n", cmd);
}

/* A recipe directory with the given PKGBUILD text and a patch and a scriptlet. */
static char *
mkrecipe(const char *text)
{
	char *dir = rp_xprintf("%s/r%d", tmp, ndir++);
	char *file = rp_xprintf("%s/PKGBUILD", dir);
	struct rp_err e;

	shf("mkdir -p %s && printf 'x' > %s/fix.patch && printf "
	    "'post_install() { :; }\\n' > %s/pk.install", dir, dir, dir);
	CHECK_INT(rp_write_atomic(file, text, strlen(text), 0644, &e), 0);
	free(file);
	return dir;
}

static const char *good =
    "pkgname=pk\n"
    "pkgver=1.2.3\n"
    "pkgrel=1\n"
    "pkgdesc='A test'\n"
    "url='https://example.org/'\n"
    "arch='x86_64'\n"
    "license='MIT'\n"
    "depends='glibc'\n"
    "source='https://example.org/pk-1.2.3.tar.xz fix.patch'\n"
    "sha256sums='"
    "1111111111111111111111111111111111111111111111111111111111111111 "
    "2222222222222222222222222222222222222222222222222222222222222222'\n"
    "build() { :; }\n"
    "package() { :; }\n";

static int
eval(const char *text, struct rp_recipe *r, struct rp_err *e)
{
	char *dir = mkrecipe(text);
	int rc = rp_recipe_eval(dir, NULL, r, e);

	free(dir);
	return rc;
}

static int
has_err(const struct rp_recipe *r, const char *needle)
{
	size_t i;

	for (i = 0; i < r->errors.n; i++)
		if (strstr(r->errors.v[i], needle) != NULL)
			return 1;
	return 0;
}

static void
test_good(void)
{
	struct rp_recipe r;
	struct rp_err e;

	CHECK_INT(eval(good, &r, &e), 0);
	CHECK_INT(r.errors.n, 0);
	CHECK_INT(r.npkgs, 1);
	CHECK(!r.split);
	CHECK_STR(r.pkgbase, "pk");
	CHECK_STR(r.fullver, "1.2.3-1");
	CHECK_STR(r.pkgs[0].meta.name, "pk");
	CHECK_STR(r.pkgs[0].meta.version, "1.2.3-1");
	CHECK_STR(r.pkgs[0].meta.desc, "A test");
	CHECK_STR(r.pkgs[0].meta.url, "https://example.org/");
	CHECK_STR(r.pkgs[0].meta.arch, "x86_64");
	CHECK_INT(r.pkgs[0].meta.license.n, 1);
	CHECK_INT(r.pkgs[0].meta.depends.n, 1);
	CHECK_INT(r.source.n, 2);
	CHECK_INT(r.sha256sums.n, 2);
	CHECK(r.has_build && r.has_package && !r.has_check && !r.has_prepare);
	CHECK_INT(strlen(r.file_sha256), 64);
	rp_recipe_free(&r);
}

static void
test_types(void)
{
	struct rp_recipe r;
	struct rp_err e;
	const char *t =
	    "pkgname=pk\n"
	    "pkgver=1:2.0\n"            /* never an epoch inside pkgver: lint error */
	    "pkgrel=1\n";

	(void)t;
	CHECK_INT(eval(
	    "pkgname=pk\npkgver=2.0\npkgrel=3.1\nepoch=2\n"
	    "pkgdesc='A probe with \"quotes\" and $dollar'\n"
	    "arch='x86_64 any'\n"
	    "license='MIT AND ISC\nLicenseRef-Foo'\n"
	    "depends='glibc>=2.30 libz.so=1-64\nsh'\n"
	    "optdepends='foo: for foo support\nbar'\n"
	    "provides='virt=1.0'\nconflicts='old<1.0'\nreplaces='older'\n"
	    "groups='g1 g2'\nbackup='etc/pk.conf'\noptions='!strip !docs'\n"
	    "makedepends='cmake'\ncheckdepends='check'\n"
	    "install=pk.install\n"
	    "package() { :; }\n", &r, &e), 0);
	CHECK_STR(r.fullver, "2:2.0-3.1");
	CHECK_STR(r.pkgs[0].meta.desc, "A probe with \"quotes\" and $dollar");
	CHECK_INT(r.pkgs[0].meta.license.n, 2);
	CHECK_STR(r.pkgs[0].meta.license.v[1], "LicenseRef-Foo");
	CHECK_INT(r.pkgs[0].meta.depends.n, 3);
	CHECK_STR(r.pkgs[0].meta.depends.v[1], "libz.so=1-64");
	CHECK_INT(r.pkgs[0].meta.optdepends.n, 2);
	CHECK_STR(r.pkgs[0].meta.optdepends.v[0], "foo: for foo support");
	CHECK_INT(r.pkgs[0].meta.groups.n, 2);
	CHECK_INT(r.options.n, 2);
	CHECK_STR(r.install, "pk.install");
	CHECK_STR(r.pkgs[0].install, "pk.install");
	CHECK_STR(rp_recipe_pkgarch(&r, "x86_64"), "x86_64");
	CHECK_STR(rp_recipe_pkgarch(&r, "any"), "any");
	CHECK_STR(rp_recipe_pkgarch(&r, NULL), "x86_64");
	rp_recipe_free(&r);
	/* an empty list variable is set and empty */
	CHECK_INT(eval("pkgname=pk\npkgver=1\npkgrel=1\narch=any\nlicense=MIT\n"
	    "makedepends=''\ndepends=\npackage() { :; }\n", &r, &e), 0);
	CHECK_INT(r.pkgs[0].meta.depends.n, 0);
	CHECK_STR(rp_recipe_pkgarch(&r, "x86_64"), "any");
	rp_recipe_free(&r);
	/* function names */
	{
		char *f = rp_recipe_fnname("credere-diff");

		CHECK_STR(f, "package_credere_diff");
		free(f);
		f = rp_recipe_fnname("a.b+c@d");
		CHECK_STR(f, "package_a_b_c_d");
		free(f);
	}
}

static const char *probe =
    "pkgname='probe probe-extra'\n"
    "pkgbase=probe\n"
    "pkgver=1.2.3\npkgrel=4\nepoch=2\n"
    "pkgdesc='Probe package'\n"
    "arch=x86_64\n"
    "url='https://example.org/'\n"
    "license='MIT AND ISC\nLicenseRef-Foo'\n"
    "groups='grp1 grp2'\n"
    "depends='glibc>=2.30 libz.so=1-64 sh'\n"
    "makedepends=cmake\ncheckdepends=check\n"
    "optdepends='foo: for foo support\nbar'\n"
    "provides='probe-virt=1.0 libprobe.so=1-64'\n"
    "conflicts='probe-old<1.0'\nreplaces=probe-older\n"
    "backup=etc/probe.conf\n"
    "options='!strip !debug !docs'\n"
    "install=pk.install\n"
    PN_VAR_OVERRIDE_PREFIX "pkgdesc_probe_extra='Probe extra split'\n"
    PN_VAR_OVERRIDE_PREFIX "depends_probe_extra=probe\n"
    PN_VAR_OVERRIDE_PREFIX "license_probe_extra=BSD-2-Clause\n"
    "build() { :; }\n"
    "package_probe() { :; }\n"
    "package_probe_extra() { :; }\n";

/* The output of makepkg --printsrcinfo for the same recipe (oracle, probe B:4). */
static const char *probe_srcinfo =
    "pkgbase = probe\n"
    "\tpkgdesc = Probe package\n"
    "\tpkgver = 1.2.3\n"
    "\tpkgrel = 4\n"
    "\tepoch = 2\n"
    "\turl = https://example.org/\n"
    "\tinstall = pk.install\n"
    "\tarch = x86_64\n"
    "\tgroups = grp1\n"
    "\tgroups = grp2\n"
    "\tlicense = MIT AND ISC\n"
    "\tlicense = LicenseRef-Foo\n"
    "\tcheckdepends = check\n"
    "\tmakedepends = cmake\n"
    "\tdepends = glibc>=2.30\n"
    "\tdepends = libz.so=1-64\n"
    "\tdepends = sh\n"
    "\toptdepends = foo: for foo support\n"
    "\toptdepends = bar\n"
    "\tprovides = probe-virt=1.0\n"
    "\tprovides = libprobe.so=1-64\n"
    "\tconflicts = probe-old<1.0\n"
    "\treplaces = probe-older\n"
    "\toptions = !strip\n"
    "\toptions = !debug\n"
    "\toptions = !docs\n"
    "\tbackup = etc/probe.conf\n"
    "\n"
    "pkgname = probe\n"
    "\n"
    "pkgname = probe-extra\n"
    "\tpkgdesc = Probe extra split\n"
    "\tlicense = BSD-2-Clause\n"
    "\tdepends = probe\n";

static void
test_split_srcinfo(void)
{
	struct rp_recipe r;
	struct rp_err e;
	struct rp_buf b;

	/* the install file of the probe is pk.install here, as in the oracle */
	CHECK_INT(eval(probe, &r, &e), 0);
	if (r.errors.n > 0)
		printf("# %s\n", r.errors.v[0]);
	CHECK(r.split);
	CHECK_INT(r.npkgs, 2);
	CHECK_STR(r.pkgbase, "probe");
	CHECK_STR(r.pkgs[1].fn, "package_probe_extra");
	CHECK_STR(r.pkgs[1].meta.desc, "Probe extra split");
	CHECK_STR(r.pkgs[0].meta.desc, "Probe package");
	CHECK_INT(r.pkgs[1].meta.license.n, 1);
	CHECK_STR(r.pkgs[1].meta.license.v[0], "BSD-2-Clause");
	CHECK_INT(r.pkgs[0].meta.license.n, 2);
	CHECK_INT(r.pkgs[1].meta.depends.n, 1);
	CHECK_STR(r.pkgs[1].meta.depends.v[0], "probe");
	CHECK_INT(r.pkgs[1].meta.makedepends.n, 1);   /* the base value */
	CHECK_INT(r.pkgs[1].overrides, RP_OV_DESC | RP_OV_LICENSE | RP_OV_DEPENDS);
	CHECK_INT(r.pkgs[0].overrides, 0);
	CHECK_STR(r.pkgs[1].meta.version, "2:1.2.3-4");
	rp_buf_init(&b);
	rp_recipe_printsrcinfo(&r, &b);
	if (strcmp(b.p, probe_srcinfo) != 0)
		printf("# printsrcinfo differs:\n%s\n", b.p);
	CHECK_STR(b.p, probe_srcinfo);
	rp_buf_free(&b);
	rp_recipe_free(&r);
}

static void
lint(const char *name, const char *text, const char *needle)
{
	struct rp_recipe r;
	struct rp_err e;
	int rc = eval(text, &r, &e);
	int found = rc != 0 && (has_err(&r, needle) || strstr(e.msg, needle) != NULL);

	if (!found)
		printf("# lint %s: rc %d, msg \"%s\", first error \"%s\"\n", name, rc,
		    e.msg, r.errors.n > 0 ? r.errors.v[0] : "");
	CHECK(rc != 0);
	CHECK(found);
	rp_recipe_free(&r);
}

static char *
with(const char *from, const char *to)
{
	char *s = rp_xstrdup(good), *p = strstr(s, from), *out;

	if (p == NULL) {
		printf("# bad test: \"%s\" not in the good recipe\n", from);
		return s;
	}
	out = rp_xprintf("%.*s%s%s", (int)(p - s), s, to, p + strlen(from));
	free(s);
	return out;
}

static void
lint_with(const char *name, const char *from, const char *to, const char *needle)
{
	char *t = with(from, to);

	lint(name, t, needle);
	free(t);
}

static void
test_lint(void)
{
	char *t;

	lint_with("no pkgname", "pkgname=pk\n", "", "pkgname: not set");
	lint_with("bad pkgname", "pkgname=pk\n", "pkgname='Pk'\n", "pkgname");
	lint_with("no pkgver", "pkgver=1.2.3\n", "", "pkgver: not set");
	lint_with("pkgver with colon", "pkgver=1.2.3", "pkgver=1:2", "pkgver");
	lint_with("pkgver with hyphen", "pkgver=1.2.3", "pkgver=1.2-3", "pkgver");
	lint_with("pkgrel zero", "pkgrel=1\n", "pkgrel=0\n", "pkgrel");
	lint_with("pkgrel text", "pkgrel=1\n", "pkgrel=x\n", "pkgrel");
	lint_with("epoch text", "pkgrel=1\n", "pkgrel=1\nepoch=a\n", "epoch");
	lint_with("no arch", "arch='x86_64'\n", "", "arch: not set");
	lint_with("bad arch", "arch='x86_64'", "arch='aarch64'", "aarch64");
	lint_with("no license", "license='MIT'\n", "", "license: not set");
	lint_with("legacy license", "license='MIT'", "license='custom:BSD'",
	    "SPDX");
	lint_with("bad license syntax", "license='MIT'", "license='MIT and ISC'",
	    "SPDX");
	lint_with("array", "depends='glibc'", "depends=(glibc)", "evaluating");
	lint_with("array in a string", "depends='glibc'", "depends=' (glibc)'",
	    "array");
	lint_with("bad relation", "depends='glibc'", "depends='glibc>='", "relation");
	lint_with("fewer sums", "source='https://example.org/pk-1.2.3.tar.xz fix.patch'",
	    "source='https://example.org/pk-1.2.3.tar.xz'", "more sums");
	lint_with("SKIP", "sha256sums='1111111111111111111111111111111111111111111"
	    "111111111111111111111 2", "sha256sums='SKIP 2", "SKIP");
	lint_with("md5sums", "build()", "md5sums='x'\nbuild()", "md5sums");
	lint_with("ftp", "https://example.org/pk-1.2.3.tar.xz",
	    "ftp://example.org/pk-1.2.3.tar.xz", "only https");
	lint_with("missing local source", "fix.patch'", "gone.patch'",
	    "gone.patch");
	lint_with("path in source", "fix.patch'", "../fix.patch'", "recipe directory");
	lint_with("name without url", "fix.patch'", "x::fix.patch'", "no URL");
	lint_with("unknown option", "build()", "options='nosuch'\nbuild()",
	    "nosuch");
	lint_with("debug option", "build()", "options='debug'\nbuild()", "debug");
	lint_with("install missing", "build()", "install=nosuch.install\nbuild()",
	    "nosuch.install");
	lint_with("fakeroot", "build() { :; }", "build() { fakeroot true; }",
	    "fakeroot");
	lint_with("autoreconf", "build() { :; }", "build() {\n  autoreconf -fi\n}",
	    "autoreconf");
	lint_with("pkgver()", "build()", "pkgver() { :; }\nbuild()", "pkgver()");
	lint_with("other function", "build()", "helper() { :; }\nbuild()", "helper");
	lint_with("no package function", "package() { :; }\n", "", "package");
	lint_with("ownership", "build()", PN_VAR_OWNERSHIP "='bad line here x y'\n"
	    "build()", PN_VAR_OWNERSHIP);
	lint_with("varying path", "build()", PN_VAR_VARYING "='/abs'\nbuild()",
	    PN_VAR_VARYING);
	lint_with("long desc", "pkgdesc='A test'",
	    "pkgdesc='0123456789012345678901234567890123456789012345678901234567890"
	    "123456789012345678901234567890123456789012345678901234567890123456789"
	    "012345678901234567890123456789012345678901234567890123456789012345678"
	    "9xx'", "200 bytes");
	lint_with("multi-line desc", "pkgdesc='A test'", "pkgdesc='A\ntest'",
	    "more than one line");
	lint_with("top-level command", "build()", "date >/dev/null\nbuild()",
	    "evaluating");
	lint_with("command substitution", "build()", "x=$(date)\nbuild()",
	    "evaluating");
	lint_with("syntax error", "build()", "if then\nbuild()", "evaluating");
	lint_with("exit at top level", "build()", "exit 0\nbuild()", "finish");
	lint_with("backup slash", "build()", "backup='/etc/x'\nbuild()", "slash");
	/* a comment that names a banned word is not an error */
	t = with("build()", "# never run autoreconf or fakeroot\nbuild()");
	{
		struct rp_recipe r;
		struct rp_err e;

		CHECK_INT(eval(t, &r, &e), 0);
		rp_recipe_free(&r);
	}
	free(t);
	/* a banned word that is part of a longer word is not the word */
	t = with("build() { :; }", "build() { echo fakeroot-ng-is-not-used; }");
	{
		struct rp_recipe r;
		struct rp_err e;

		CHECK_INT(eval(t, &r, &e), 0);
		rp_recipe_free(&r);
	}
	free(t);
	/* split recipes */
	lint("split without functions",
	    "pkgname='a b'\npkgver=1\npkgrel=1\narch=any\nlicense=MIT\n"
	    "package_a() { :; }\n", "package_b: the function is missing");
	lint("same function name",
	    "pkgname='a-b a_b'\npkgver=1\npkgrel=1\narch=any\nlicense=MIT\n"
	    "package_a_b() { :; }\n", "same function name");
	lint("repeated pkgname",
	    "pkgname='a a'\npkgver=1\npkgrel=1\narch=any\nlicense=MIT\n"
	    "package_a() { :; }\n", "listed twice");
	lint("override with a bad license",
	    "pkgname='a b'\npkgver=1\npkgrel=1\narch=any\nlicense=MIT\n"
	    PN_VAR_OVERRIDE_PREFIX "license_b='custom:X'\n"
	    "package_a() { :; }\npackage_b() { :; }\n", "SPDX");
}

static void
test_timeout_and_shell(void)
{
	struct rp_recipe r;
	struct rp_err e;
	struct rp_eval_opts o;
	char *dir = mkrecipe("while :; do :; done\n");

	memset(&o, 0, sizeof o);
	o.timeout = 2;
	CHECK_INT(rp_recipe_eval(dir, &o, &r, &e), RP_E_BUILD);
	CHECK(strstr(e.msg, "longer than 2 seconds") != NULL);
	rp_recipe_free(&r);
	free(dir);
	dir = mkrecipe(good);
	o.timeout = 0;
	o.shell = "/nonexistent/sh";
	CHECK_INT(rp_recipe_eval(dir, &o, &r, &e), RP_E_BUILD);
	CHECK(strstr(e.msg, "cannot run the shell") != NULL);
	rp_recipe_free(&r);
	free(dir);
	/* no PKGBUILD */
	CHECK_INT(rp_recipe_eval("/nonexistent/dir", NULL, &r, &e), RP_E_SYSTEM);
	rp_recipe_free(&r);
	/* output of the recipe on stdout does not disturb the records */
	CHECK_INT(eval("echo noise; echo more >&2\npkgname=pk\npkgver=1\npkgrel=1\n"
	    "arch=any\nlicense=MIT\npackage() { :; }\n", &r, &e), 0);
	rp_recipe_free(&r);
	/* the harness gives the recipe a clean environment */
	CHECK_INT(eval("pkgname=pk\npkgver=1\npkgrel=1\narch=any\nlicense=MIT\n"
	    "pkgdesc=\"${HOME}:${LC_ALL}:${TZ}:${USER}\"\npackage() { :; }\n",
	    &r, &e), 0);
	CHECK_STR(r.pkgs[0].meta.desc, "/nonexistent:C.UTF-8:UTC:");
	rp_recipe_free(&r);
	/* a recipe that needs a long record does not hit the limits */
	{
		struct rp_buf b;
		size_t i;

		rp_buf_init(&b);
		rp_buf_adds(&b, "pkgname=pk\npkgver=1\npkgrel=1\narch=any\n"
		    "license=MIT\ndepends='");
		for (i = 0; i < 5000; i++)
			rp_buf_printf(&b, "dep%lu ", (unsigned long)i);
		rp_buf_adds(&b, "'\npackage() { :; }\n");
		CHECK_INT(eval(b.p, &r, &e), 0);
		CHECK_INT(r.pkgs[0].meta.depends.n, 5000);
		rp_recipe_free(&r);
		rp_buf_free(&b);
	}
}

static void
test_records(void)
{
	struct rp_recipe r;
	struct rp_err e;
	const char *file = "pkgname=x\n";
	/* hand-made records: a malformed stream is refused */
	rp_recipe_init(&r);
	CHECK_INT(rp_recipe_from_records("/d", file, strlen(file), "V", 1, &r, &e),
	    RP_E_VERIFY);
	rp_recipe_free(&r);
	rp_recipe_init(&r);
	CHECK_INT(rp_recipe_from_records("/d", file, strlen(file), "X\0", 2, &r, &e),
	    RP_E_VERIFY);
	rp_recipe_free(&r);
	rp_recipe_init(&r);
	CHECK_INT(rp_recipe_from_records("/d", file, strlen(file),
	    "V\0pkgname\0x\0", 12, &r, &e), RP_E_VERIFY);   /* no end record */
	CHECK(strstr(e.msg, "finish") != NULL);
	rp_recipe_free(&r);
	rp_recipe_init(&r);
	CHECK_INT(rp_recipe_from_records("/d", file, strlen(file),
	    "V\0pkgname\0x", 11, &r, &e), RP_E_VERIFY);     /* cut in a value */
	rp_recipe_free(&r);
}

int
main(void)
{
	T_BEGIN("recipe");
	if (mkdtemp(tmp) == NULL)
		return 1;
	test_good();
	test_types();
	test_split_srcinfo();
	test_lint();
	test_timeout_and_shell();
	test_records();
	shf("rm -rf %s", tmp);
	return t_done();
}
