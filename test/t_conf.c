/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "conf.h"
#include "test.h"

static int
parse(const char *text, struct rp_conf *c, struct rp_err *e)
{
	rp_conf_init(c);
	return rp_conf_parse(text, strlen(text), "t", c, e);
}

static int
fails(const char *text)
{
	struct rp_conf c;
	struct rp_err e;
	int rc = parse(text, &c, &e);

	rp_conf_free(&c);
	return rc == RP_E_CONFIG;
}

static void
test_defaults(void)
{
	struct rp_conf c;

	rp_conf_init(&c);
	CHECK_STR(c.rootdir, "/");
	CHECK_STR(c.dbpath, "/var/lib/repoc/");
	CHECK_STR(c.cachedir, "/var/cache/repoc/pkg/");
	CHECK_STR(c.logfile, "/var/log/repoc.log");
	CHECK_STR(c.architecture, "auto");
	CHECK_STR(c.siglevel, "Never");
	CHECK_STR(c.localfilesiglevel, "Optional");
	CHECK_INT(c.parallel_downloads, 1);
	CHECK_INT(c.nrepos, 0);
	CHECK_INT(c.allow.n, 0);
	rp_conf_free(&c);
}

static void
test_syntax(void)
{
	struct rp_conf c;
	struct rp_err e;
	const char *t =
	    "# comment\n"
	    "[options]\n"
	    "RootDir = /mnt\n"
	    "   DBPath=/mnt/db  \n"
	    "HoldPkg = a b\n"
	    "HoldPkg = c\n"
	    "NoExtract = usr/share/doc/*\n"
	    "ParallelDownloads = 5\n"
	    "SigLevel = Required DatabaseOptional\n"
	    "CleanMethod = KeepCurrent\n"
	    "Color\n"
	    "CheckSpace\n"
	    "AllowLicense" " = GPL-3.0-or-later LGPL-*\n"
	    "AllowLicense" " = Apache-2.0\n"
	    "PolicyFile" " = /x/policy\n"
	    "Sandbox" " = " "current" "\n"
	    "BuildImage" " = img\n"
	    "BuildCpus" " = 8\n"
	    "BuildMemory" " = 12g\n"
	    "BuildPids" " = 256\n"
	    "BuildTimeout" " = 600\n"
	    "\n"
	    "[build]\n"
	    "CARCH = x86_64\n"
	    "CFLAGS = -O2 -pipe\n"
	    "BUILDENV = !distcc color\n"
	    "PACKAGER = A Packager <a@example.org>\n"
	    "PKGEXT = .pkg.tar.zst\n"
	    "\n"
	    "[core]\n"
	    "Server = https://example.org/$repo/os/$arch\n"
	    "Server = https://mirror.example.org/$repo\n"
	    "SigLevel = Never\n"
	    "[extra]\n"
	    "Server = https://example.org/extra\n";
	struct rp_sl w;

	CHECK_INT(parse(t, &c, &e), 0);
	CHECK_STR(c.rootdir, "/mnt");
	CHECK_STR(c.dbpath, "/mnt/db");
	CHECK_INT(c.holdpkg.n, 3);
	CHECK_STR(c.holdpkg.v[2], "c");
	CHECK_STR(c.noextract.v[0], "usr/share/doc/*");
	CHECK_INT(c.parallel_downloads, 5);
	CHECK_STR(c.siglevel, "Required DatabaseOptional");
	CHECK_STR(c.cleanmethod, "KeepCurrent");
	CHECK_INT(c.allow.n, 3);
	CHECK_STR(c.allow.v[1], "LGPL-*");
	CHECK_STR(c.policy_file, "/x/policy");
	CHECK_STR(c.sandbox, "current");
	CHECK_STR(c.image, "img");
	CHECK_STR(c.cpus, "8");
	CHECK_STR(c.memory, "12g");
	CHECK_STR(c.pids, "256");
	CHECK_STR(c.timeout, "600");
	CHECK_STR(rp_conf_build(&c, "CFLAGS"), "-O2 -pipe");
	CHECK_STR(rp_conf_build(&c, "PACKAGER"), "A Packager <a@example.org>");
	CHECK(rp_conf_build(&c, "LDFLAGS") == NULL);
	rp_sl_init(&w);
	rp_conf_build_words(&c, "BUILDENV", &w);
	CHECK_INT(w.n, 2);
	CHECK_STR(w.v[0], "!distcc");
	rp_sl_free(&w);
	CHECK_INT(c.nrepos, 2);
	CHECK_STR(c.repos[0].name, "core");
	CHECK_INT(c.repos[0].servers.n, 2);
	CHECK_STR(c.repos[0].siglevel, "Never");
	CHECK(c.repos[1].siglevel == NULL);
	CHECK(rp_conf_repo(&c, "extra") != NULL);
	CHECK(rp_conf_repo(&c, "rev") == NULL);
	rp_conf_free(&c);
}

static void
test_errors(void)
{
	char big[RP_CONF_MAXLINE + 100];
	struct rp_conf c;
	struct rp_err e;

	CHECK(fails("RootDir = /x\n"));                   /* outside a section */
	CHECK(fails("[options]\nBogus = 1\n"));
	CHECK(fails("[options]\nBogusFlag\n"));
	CHECK(fails("[options]\nRootDir =\n"));
	CHECK(fails("[options]\nServer = https://x\n"));
	CHECK(fails("[options]\nParallelDownloads = 0\n"));
	CHECK(fails("[options]\nParallelDownloads = 65\n"));
	CHECK(fails("[options]\nParallelDownloads = x\n"));
	CHECK(fails("[options]\nSigLevel = TrustAll\n"));
	CHECK(fails("[options]\nSigLevel = Required TrustedOnly\n"));
	CHECK(fails("[options]\nSigLevel =\n"));
	CHECK(fails("[options]\nCleanMethod = Always\n"));
	CHECK(fails("[build]\nBOGUS = 1\n"));
	CHECK(fails("[build]\nPKGEXT = .pkg.tar.xz\n"));
	CHECK(fails("[build]\nSRCEXT = .src.tar.gz\n"));
	CHECK(fails("[core]\nBogus = 1\n"));
	CHECK(fails("[core]\nSigLevel = Maybe\n"));
	CHECK(fails("[Core]\n"));
	CHECK(fails("[core\n"));
	CHECK(fails("[]\n"));
	CHECK(fails("[core]\n[core]\n"));
	CHECK(fails("[options]\nInclude = /nonexistent/file\n"));
	CHECK(fails("[options]\nInclude\n"));
	CHECK(fails("[options]\nBuildImage = -flag\n"));
	CHECK(fails("[options]\nBuildImage = a b\n"));
	CHECK(fails("[options]\nBuildCpus = 0\n"));
	CHECK(fails("[options]\nBuildCpus = 0.0\n"));
	CHECK(fails("[options]\nBuildCpus = -2\n"));
	CHECK(fails("[options]\nBuildCpus = abc\n"));
	CHECK(fails("[options]\nBuildCpus = 1.2.3\n"));
	CHECK(fails("[options]\nBuildCpus = .5\n"));
	CHECK(fails("[options]\nBuildMemory = 0\n"));
	CHECK(fails("[options]\nBuildMemory = 0g\n"));
	CHECK(fails("[options]\nBuildMemory = 12x\n"));
	CHECK(fails("[options]\nBuildMemory = g\n"));
	CHECK(fails("[options]\nBuildPids = 0\n"));
	CHECK(fails("[options]\nBuildPids = -1\n"));
	CHECK(fails("[options]\nBuildPids = abc\n"));
	CHECK(fails("[options]\nBuildTimeout = 0\n"));
	CHECK(fails("[options]\nBuildTimeout = 10s\n"));
	CHECK(!fails("[options]\nSandbox = podman\nBuildCpus = 0.5\n"
	    "BuildMemory = 512m\nBuildPids = 128\nBuildTimeout = 60\n"));
	CHECK(!fails("[core]\nServer = x\n[extra]\n"));
	CHECK(!fails("[options]\n# only comments\n\n"));
	CHECK(!fails(""));
	memset(big, 'a', sizeof big - 1);
	big[sizeof big - 1] = '\0';
	memcpy(big, "[options]\nRootDir = ", 20);
	CHECK(fails(big));
	CHECK_INT(parse("[options]\nParallelDownloads = x\n", &c, &e), RP_E_CONFIG);
	CHECK_INT(e.line, 2);
	rp_conf_free(&c);
	CHECK_INT(parse("[options]\nRootDir = a\0b\n", &c, &e), 0);   /* stops at NUL */
	rp_conf_free(&c);
}

static void
test_include(void)
{
	char dir[] = "/tmp/rp-t-conf-XXXXXX", p1[256], p2[256], text[1200];
	struct rp_conf c;
	struct rp_err e;

	CHECK(mkdtemp(dir) != NULL);
	snprintf(p1, sizeof p1, "%s/mirrors", dir);
	snprintf(p2, sizeof p2, "%s/main.conf", dir);
	CHECK_INT(rp_write_atomic(p1, "Server = https://one.example/$repo\n"
	    "Server = https://two.example/$repo\n", 70, 0644, &e), 0);
	snprintf(text, sizeof text, "[options]\nRootDir = /r\n[core]\nInclude = %s\n"
	    "[extra]\nInclude = %s\nServer = https://three.example\n", p1, p1);
	CHECK_INT(rp_write_atomic(p2, text, strlen(text), 0644, &e), 0);
	rp_conf_init(&c);
	CHECK_INT(rp_conf_load(p2, &c, &e), 0);
	CHECK_INT(c.nrepos, 2);
	CHECK_INT(c.repos[0].servers.n, 2);
	CHECK_INT(c.repos[1].servers.n, 3);
	CHECK_STR(c.repos[1].servers.v[2], "https://three.example");
	rp_conf_free(&c);
	/* a file that includes itself stops at the depth limit */
	snprintf(text, sizeof text, "[options]\nInclude = %s\n", p2);
	CHECK_INT(rp_write_atomic(p2, text, strlen(text), 0644, &e), 0);
	rp_conf_init(&c);
	CHECK_INT(rp_conf_load(p2, &c, &e), RP_E_CONFIG);
	CHECK(strstr(e.msg, "nests") != NULL);
	rp_conf_free(&c);
	CHECK_INT(rp_conf_load("/nonexistent/repoc.conf", &c, &e), RP_E_CONFIG);
	rp_conf_free(&c);
	snprintf(text, sizeof text, "rm -rf %s", dir);
	CHECK(system(text) == 0);
}

int
main(void)
{
	T_BEGIN("conf");
	test_defaults();
	test_syntax();
	test_errors();
	test_include();
	return t_done();
}
