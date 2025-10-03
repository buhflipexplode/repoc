/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <archive.h>
#include <archive_entry.h>

#include "build.h"
#include "compare.h"
#include "conf.h"
#include "fetch.h"
#include "pkg.h"
#include "policy.h"
#include "test.h"

static void
make_tar_gz(const char *path, const char *entname, const char *content)
{
	struct archive *a = archive_write_new();
	struct archive_entry *ent = archive_entry_new();

	CHECK(a != NULL && ent != NULL);
	CHECK_INT(archive_write_add_filter_gzip(a), ARCHIVE_OK);
	CHECK_INT(archive_write_set_format_pax_restricted(a), ARCHIVE_OK);
	CHECK_INT(archive_write_open_filename(a, path), ARCHIVE_OK);
	archive_entry_set_pathname(ent, entname);
	archive_entry_set_size(ent, (la_int64_t)strlen(content));
	archive_entry_set_filetype(ent, AE_IFREG);
	archive_entry_set_perm(ent, 0644);
	CHECK_INT(archive_write_header(a, ent), ARCHIVE_OK);
	CHECK(archive_write_data(a, content, strlen(content)) ==
	    (la_ssize_t)strlen(content));
	archive_entry_free(ent);
	CHECK_INT(archive_write_close(a), ARCHIVE_OK);
	archive_write_free(a);
}

static void
test_source_parse(void)
{
	char *fn = NULL, *url = NULL;
	struct rp_err e;

	CHECK_INT(rp_source_parse("fix.patch", &fn, &url, &e), 0);
	CHECK_STR(fn, "fix.patch");
	CHECK(url == NULL);
	free(fn);

	CHECK_INT(rp_source_parse("file:///tmp/app-1.0.tar.gz", &fn, &url, &e),
	    0);
	CHECK_STR(fn, "app-1.0.tar.gz");
	CHECK_STR(url, "file:///tmp/app-1.0.tar.gz");
	free(fn);
	free(url);

	CHECK_INT(rp_source_parse("https://example.org/d/a.tar.xz?x=1#top",
	    &fn, &url, &e), 0);
	CHECK_STR(fn, "a.tar.xz");
	CHECK_STR(url, "https://example.org/d/a.tar.xz?x=1#top");
	free(fn);
	free(url);

	CHECK_INT(rp_source_parse("renamed.tar::https://example.org/raw",
	    &fn, &url, &e), 0);
	CHECK_STR(fn, "renamed.tar");
	CHECK_STR(url, "https://example.org/raw");
	free(fn);
	free(url);

	CHECK_INT(rp_source_parse("", &fn, &url, &e), RP_E_VERIFY);
	CHECK_INT(rp_source_parse("..", &fn, &url, &e), RP_E_VERIFY);
	CHECK_INT(rp_source_parse("a/b", &fn, &url, &e), RP_E_VERIFY);
	CHECK_INT(rp_source_parse("a/b::https://x/y", &fn, &url, &e),
	    RP_E_VERIFY);
	CHECK_INT(rp_source_parse("a::local", &fn, &url, &e), RP_E_VERIFY);
}

static void
test_sources_and_unpack(void)
{
	char dir[] = "/tmp/rp-t-bld-XXXXXX";
	char *rdir, *sdir, *srcdir, *srcdest, *tarpath, *patchpath, *badtar;
	char *cached, *dst, *data = NULL;
	char sum_tar[65], sum_patch[65], sum_cached[65];
	size_t len = 0;
	struct rp_recipe r;
	struct rp_conf conf;
	struct rp_buf gi;
	struct rp_err e;

	CHECK(mkdtemp(dir) != NULL);
	rdir = rp_xprintf("%s/recipe", dir);
	sdir = rp_xprintf("%s/sources", dir);
	srcdir = rp_xprintf("%s/src", dir);
	srcdest = rp_xprintf("%s/srcdest", dir);
	tarpath = rp_xprintf("%s/hello-1.0.tar.gz", dir);
	badtar = rp_xprintf("%s/bad.tar.gz", dir);
	patchpath = rp_xprintf("%s/local.patch", rdir);
	CHECK_INT(rp_mkdir_p(rdir, 0755, &e), 0);
	CHECK_INT(rp_mkdir_p(srcdest, 0755, &e), 0);

	make_tar_gz(tarpath, "hello-1.0/msg.txt", "hello from tarball\n");
	CHECK_INT(rp_write_atomic(patchpath, "patch data\n", 11, 0644, &e), 0);
	CHECK_INT(rp_sha256_file(tarpath, sum_tar, &e), 0);
	CHECK_INT(rp_sha256_file(patchpath, sum_patch, &e), 0);

	/* Pre-cached https source in SRCDEST named by its SHA-256 sum. */
	rp_sha256_hex("cached bytes\n", 13, sum_cached);
	cached = rp_xprintf("%s/%s", srcdest, sum_cached);
	CHECK_INT(rp_write_atomic(cached, "cached bytes\n", 13, 0644, &e), 0);

	rp_conf_init(&conf);
	rp_kv_add(&conf.build, "SRCDEST", srcdest);

	rp_recipe_init(&r);
	r.dir = rp_xstrdup(rdir);
	rp_sl_addown(&r.source, rp_xprintf("file://%s", tarpath));
	rp_sl_add(&r.source, "local.patch");
	rp_sl_add(&r.source, "https://example.org/files/cached.txt");
	rp_sl_add(&r.sha256sums, sum_tar);
	rp_sl_add(&r.sha256sums, sum_patch);
	rp_sl_add(&r.sha256sums, sum_cached);

	/* Prepare & verify succeeds. */
	CHECK_INT(rp_build_prepare_sources(&r, &conf, sdir, 0, &e), 0);

	/* --geninteg matches sums. */
	rp_buf_init(&gi);
	CHECK_INT(rp_build_geninteg(&r, &conf, &gi, &e), 0);
	CHECK(strstr(gi.p, sum_tar) != NULL);
	CHECK(strstr(gi.p, sum_patch) != NULL);
	CHECK(strstr(gi.p, sum_cached) != NULL);
	rp_buf_free(&gi);

	/* Unpack tarball, copy non-archive files unchanged. */
	CHECK_INT(rp_build_unpack_sources(&r, sdir, srcdir, &e), 0);
	dst = rp_xprintf("%s/hello-1.0/msg.txt", srcdir);
	CHECK_INT(rp_read_file(dst, 1024, &data, &len, &e), 0);
	CHECK_STR(data, "hello from tarball\n");
	free(data);
	free(dst);
	dst = rp_xprintf("%s/local.patch", srcdir);
	CHECK_INT(rp_read_file(dst, 1024, &data, &len, &e), 0);
	CHECK_STR(data, "patch data\n");
	free(data);
	free(dst);
	dst = rp_xprintf("%s/cached.txt", srcdir);
	CHECK_INT(rp_read_file(dst, 1024, &data, &len, &e), 0);
	CHECK_STR(data, "cached bytes\n");
	free(data);
	free(dst);

	/* noextract keeps tarball unextracted. */
	rp_build_rm_tree(srcdir);
	rp_sl_add(&r.noextract, "hello-1.0.tar.gz");
	CHECK_INT(rp_build_unpack_sources(&r, sdir, srcdir, &e), 0);
	dst = rp_xprintf("%s/hello-1.0.tar.gz", srcdir);
	CHECK(access(dst, R_OK) == 0);
	free(dst);
	dst = rp_xprintf("%s/hello-1.0/msg.txt", srcdir);
	CHECK(access(dst, F_OK) != 0);
	free(dst);

	/* Checksum mismatch deletes file and returns RP_E_VERIFY. */
	free(r.sha256sums.v[1]);
	r.sha256sums.v[1] = rp_xstrdup(
	    "0000000000000000000000000000000000000000000000000000000000000000");
	CHECK_INT(rp_build_prepare_sources(&r, &conf, sdir, 0, &e),
	    RP_E_VERIFY);
	CHECK(strstr(e.msg, sum_patch) != NULL);
	dst = rp_xprintf("%s/local.patch", sdir);
	CHECK(access(dst, F_OK) != 0);
	free(dst);
	/* skipchecksums succeeds despite mismatch. */
	CHECK_INT(rp_build_prepare_sources(&r, &conf, sdir, 1, &e), 0);

	/* Restore valid sum for index 1; uncached https source returns RP_E_NETWORK. */
	free(r.sha256sums.v[1]);
	r.sha256sums.v[1] = rp_xstrdup(sum_patch);
	rp_sl_add(&r.source, "https://example.org/missing.tar.xz");
	rp_sl_add(&r.sha256sums, sum_tar);
	CHECK_INT(rp_build_prepare_sources(&r, &conf, sdir, 0, &e),
	    RP_E_NETWORK);

	/* Malicious archive with .. path is rejected. */
	make_tar_gz(badtar, "../escaped.txt", "nope\n");
	rp_recipe_free(&r);
	r.dir = rp_xstrdup(rdir);
	rp_sl_addown(&r.source, rp_xprintf("file://%s", badtar));
	rp_build_rm_tree(sdir);
	rp_build_rm_tree(srcdir);
	CHECK_INT(rp_build_prepare_sources(&r, &conf, sdir, 1, &e), 0);
	CHECK_INT(rp_build_unpack_sources(&r, sdir, srcdir, &e), RP_E_VERIFY);

	rp_recipe_free(&r);
	rp_conf_free(&conf);
	free(rdir);
	free(sdir);
	free(srcdir);
	free(srcdest);
	free(tarpath);
	free(badtar);
	free(patchpath);
	free(cached);
	rp_build_rm_tree(dir);
}

static void
test_phase_and_driver_current(void)
{
	char dir[] = "/tmp/rp-t-drv-XXXXXX";
	char *rdir, *tarpath, *b1, *b2, *out1, *out2, *pkb;
	char *data = NULL, *logp;
	char sum_tar[65];
	size_t len = 0;
	struct rp_conf conf;
	struct rp_driver_opts d;
	struct rp_sl files1, files2, warns;
	struct rp_buf rep;
	struct rp_pkgfile pf;
	struct rp_err e;
	char *recipe_txt;

	CHECK(mkdtemp(dir) != NULL);
	rdir = rp_xprintf("%s/core/demo", dir);
	tarpath = rp_xprintf("%s/demo-1.0.tar.gz", dir);
	b1 = rp_xprintf("%s/b1", dir);
	b2 = rp_xprintf("%s/b2", dir);
	out1 = rp_xprintf("%s/out1", dir);
	out2 = rp_xprintf("%s/out2", dir);
	CHECK_INT(rp_mkdir_p(rdir, 0755, &e), 0);

	make_tar_gz(tarpath, "demo-1.0/in.txt", "built-content\n");
	CHECK_INT(rp_sha256_file(tarpath, sum_tar, &e), 0);

	/* Leak canary: must not enter phase environment. */
	setenv("REPOC_LEAK_CANARY", "must-not-leak", 1);

	recipe_txt = rp_xprintf(
	    "pkgname=demo\n"
	    "pkgver=1.0\n"
	    "pkgrel=1\n"
	    "pkgdesc='Demo build'\n"
	    "arch=x86_64\n"
	    "license=MIT\n"
	    "options='!strip'\n"
	    "source='file://%s'\n"
	    "sha256sums='%s'\n"
	    "prepare() {\n"
	    "  echo \"prep-ok\"\n"
	    "  [ -z \"${REPOC_LEAK_CANARY:-}\" ] || exit 42\n"
	    "  [ \"$LC_ALL\" = \"C.UTF-8\" ] || exit 43\n"
	    "  [ \"$TZ\" = \"UTC\" ] || exit 44\n"
	    "  [ \"$CFLAGS\" = \"-O2 -Wall\" ] || exit 45\n"
	    "}\n"
	    "build() {\n"
	    "  cp demo-1.0/in.txt demo-1.0/out.txt\n"
	    "}\n"
	    "check() {\n"
	    "  test -f demo-1.0/out.txt\n"
	    "}\n"
	    "package() {\n"
	    "  mkdir -p \"$pkgdir/usr/share/demo\" \"$pkgdir/usr/share/licenses/demo\"\n"
	    "  cp demo-1.0/out.txt \"$pkgdir/usr/share/demo/out.txt\"\n"
	    "  echo MIT > \"$pkgdir/usr/share/licenses/demo/LICENSE\"\n"
	    "}\n", tarpath, sum_tar);
	pkb = rp_xprintf("%s/PKGBUILD", rdir);
	CHECK_INT(rp_write_atomic(pkb, recipe_txt, strlen(recipe_txt), 0644,
	    &e), 0);
	free(recipe_txt);
	free(pkb);

	/* Build 1 */
	rp_conf_init(&conf);
	conf.sandbox = rp_xstrdup("current");
	rp_kv_add(&conf.build, "BUILDDIR", b1);
	rp_kv_add(&conf.build, "PKGDEST", out1);
	rp_kv_add(&conf.build, "CFLAGS", "-O2 -Wall");
	rp_kv_add(&conf.build, "PACKAGER", "Test <t@example.org>");

	memset(&d, 0, sizeof d);
	d.recipe_dir = rdir;
	d.sde = 1700000000;
	d.quiet = 1;
	rp_sl_init(&files1);
	rp_sl_init(&warns);
	CHECK_INT(rp_build_driver(&conf, NULL, 0, &d, &files1, &warns, &e), 0);
	CHECK_INT(files1.n, 1);

	/* Phase log exists in work/out/prepare.log */
	logp = rp_xprintf("%s/demo/out/prepare.log", b1);
	CHECK_INT(rp_read_file(logp, 4096, &data, &len, &e), 0);
	CHECK(strstr(data, "prep-ok") != NULL);
	free(data);
	free(logp);

	/* Built package passes strict -Qk read. */
	CHECK_INT(rp_pkg_read(files1.v[0], RP_PKG_STRICT, NULL, NULL, &pf, &e),
	    0);
	CHECK_STR(pf.meta.name, "demo");
	rp_pkgfile_free(&pf);

	/* Build 2 in another BUILDDIR with -c (cleans work dir). */
	rp_conf_free(&conf);
	rp_conf_init(&conf);
	conf.sandbox = rp_xstrdup("current");
	rp_kv_add(&conf.build, "BUILDDIR", b2);
	rp_kv_add(&conf.build, "PKGDEST", out2);
	rp_kv_add(&conf.build, "CFLAGS", "-O2 -Wall");
	rp_kv_add(&conf.build, "PACKAGER", "Test <t@example.org>");
	d.clean = 1;
	rp_sl_init(&files2);
	CHECK_INT(rp_build_driver(&conf, NULL, 0, &d, &files2, &warns, &e), 0);
	CHECK_INT(files2.n, 1);

	/* Work dir b2/demo was cleaned by -c. */
	logp = rp_xprintf("%s/demo", b2);
	CHECK(access(logp, F_OK) != 0);
	free(logp);

	/* Reproducibility: Build 1 and Build 2 are byte-identical! */
	rp_buf_init(&rep);
	CHECK_INT(rp_compare(files1.v[0], files2.v[0], NULL, &rep, &e),
	    RP_CMP_EQUAL);
	rp_buf_free(&rep);

	/* Failing phase returns RP_E_BUILD and names the phase. */
	pkb = rp_xprintf("%s/PKGBUILD", rdir);
	recipe_txt =
	    "pkgname=demo\npkgver=1.0\npkgrel=1\narch=x86_64\nlicense=MIT\n"
	    "build() { exit 17; }\npackage() { :; }\n";
	CHECK_INT(rp_write_atomic(pkb, recipe_txt, strlen(recipe_txt), 0644,
	    &e), 0);
	free(pkb);
	d.force = 1;
	d.clean = 0;
	rp_sl_free(&files2);
	CHECK_INT(rp_build_driver(&conf, NULL, 0, &d, &files2, &warns, &e),
	    RP_E_BUILD);
	CHECK(strstr(e.msg, "build()") != NULL);
	/* Failure leaves work dir for inspection when -c not given. */
	logp = rp_xprintf("%s/demo", b2);
	CHECK(access(logp, F_OK) == 0);
	free(logp);

	unsetenv("REPOC_LEAK_CANARY");
	rp_sl_free(&files1);
	rp_sl_free(&files2);
	rp_sl_free(&warns);
	rp_conf_free(&conf);
	free(rdir);
	free(tarpath);
	free(b1);
	free(b2);
	free(out1);
	free(out2);
	rp_build_rm_tree(dir);
}

static void
test_podman_eval_and_driver(void)
{
	char dir[] = "/tmp/rp-t-pdrv-XXXXXX";
	char *mock, *rdir, *pkb, *bdir, *outd;
	struct rp_conf conf;
	struct rp_recipe r;
	struct rp_driver_opts d;
	struct rp_sl files, warns;
	struct rp_err e;
	/*
	 * Mock podman that executes /build/recipe and /build/out locally by
	 * rewriting /build/<mount> paths to the host mount paths in -v flags.
	 */
	const char *script =
	    "#!/bin/sh\n"
	    "case $1 in\n"
	    "image)\n"
	    "  echo 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n"
	    "  exit 0\n"
	    "  ;;\n"
	    "rm)\n"
	    "  exit 0\n"
	    "  ;;\n"
	    "run)\n"
	    "  shift\n"
	    "  cidf=; m_rec=; m_out=\n"
	    "  while [ $# -gt 0 ]; do\n"
	    "    case $1 in\n"
	    "    --cidfile) cidf=$2; shift 2 ;;\n"
	    "    -v)\n"
	    "      h=${2%%:*}; rest=${2#*:}; c=${rest%%:*}\n"
	    "      [ \"$c\" = \"/build/recipe\" ] && m_rec=$h\n"
	    "      [ \"$c\" = \"/build/out\" ] && m_out=$h\n"
	    "      shift 2 ;;\n"
	    "    --tmpfs) shift 2 ;;\n"
	    "    -*) shift ;;\n"
	    "    *) shift; break ;;\n"
	    "    esac\n"
	    "  done\n"
	    "  echo 55667788 > \"$cidf\"\n"
	    "  # Find the embedded harness script (last arg) for eval mode\n"
	    "  for a in \"$@\"; do last=$a; done\n"
	    "  if printf '%s' \"$*\" | grep -q 'repoc-eval'; then\n"
	    "    exec /bin/sh -c \"$last\" repoc-harness \"$m_rec/PKGBUILD\" override_ ownership varying >/dev/null 3>\"$m_out/eval.rec\"\n"
	    "  fi\n"
	    "  # Simulate a rogue worker writing a corrupt package\n"
	    "  printf 'rogue-1-1-x86_64.pkg.tar.zst\\n' > \"$m_out/result\"\n"
	    "  printf 'not a valid tar archive' > \"$m_out/rogue-1-1-x86_64.pkg.tar.zst\"\n"
	    "  exit 0\n"
	    "  ;;\n"
	    "esac\n"
	    "exit 1\n";

	CHECK(mkdtemp(dir) != NULL);
	mock = rp_xprintf("%s/mock-podman", dir);
	rdir = rp_xprintf("%s/core/rogue", dir);
	bdir = rp_xprintf("%s/build", dir);
	outd = rp_xprintf("%s/pkgdest", dir);
	CHECK_INT(rp_mkdir_p(rdir, 0755, &e), 0);
	CHECK_INT(rp_write_atomic(mock, script, strlen(script), 0755, &e), 0);
	pkb = rp_xprintf("%s/PKGBUILD", rdir);
	{
		const char *rt =
		    "pkgname=rogue\npkgver=1\npkgrel=1\narch=x86_64\n"
		    "license=MIT\npackage() { :; }\n";

		CHECK_INT(rp_write_atomic(pkb, rt, strlen(rt), 0644, &e), 0);
	}
	free(pkb);

	rp_conf_init(&conf);
	conf.sandbox = rp_xstrdup("podman");
	conf.image = rp_xstrdup("curve/base:phase4");
	conf.cpus = rp_xstrdup("4");
	conf.memory = rp_xstrdup("4g");
	rp_kv_add(&conf.build, "BUILDDIR", bdir);
	rp_kv_add(&conf.build, "PKGDEST", outd);

	/* Sandboxed recipe evaluation via podman succeeds. */
	CHECK_INT(rp_build_eval_podman(&conf, rdir, mock, &r, &e), 0);
	CHECK_STR(r.pkgbase, "rogue");
	CHECK_INT(r.npkgs, 1);
	rp_recipe_free(&r);

	/* Driver rejects corrupt package produced by rogue worker. */
	memset(&d, 0, sizeof d);
	d.recipe_dir = rdir;
	d.podman_bin = mock;
	d.sde = 1700000000;
	d.quiet = 1;
	rp_sl_init(&files);
	rp_sl_init(&warns);
	CHECK_INT(rp_build_driver(&conf, NULL, 0, &d, &files, &warns, &e),
	    RP_E_VERIFY);
	CHECK_INT(files.n, 0);
	pkb = rp_xprintf("%s/rogue-1-1-x86_64.pkg.tar.zst", outd);
	CHECK(access(pkb, F_OK) != 0);
	free(pkb);

	rp_sl_free(&files);
	rp_sl_free(&warns);
	rp_conf_free(&conf);
	free(mock);
	free(rdir);
	free(bdir);
	free(outd);
	rp_build_rm_tree(dir);
}

static int
dir_has_entries(const char *path)
{
	DIR *d = opendir(path);
	struct dirent *de;
	int found = 0;

	if (d == NULL)
		return 0;
	while ((de = readdir(d)) != NULL) {
		if (strcmp(de->d_name, ".") != 0 &&
		    strcmp(de->d_name, "..") != 0) {
			found = 1;
			break;
		}
	}
	closedir(d);
	return found;
}

static void
test_fetch_loopback_limits(void)
{
	char dir[] = "/tmp/rp-t-fetch-XXXXXX";
	char *srcdest, *sdir, *url, *tmp = NULL, *cached;
	struct sockaddr_in sin;
	socklen_t slen = sizeof sin;
	int lfd, port, st;
	pid_t pid;
	struct rp_fetch_opts fo;
	struct rp_recipe r;
	struct rp_conf conf;
	struct rp_err e;
	char sha[65], expect_sha[65];
	char payload[2048];
	const char *hdr =
	    "HTTP/1.0 200 OK\r\nContent-Length: 2048\r\n\r\n";

	CHECK(mkdtemp(dir) != NULL);
	srcdest = rp_xprintf("%s/srcdest", dir);
	sdir = rp_xprintf("%s/sources", dir);
	CHECK_INT(rp_mkdir_p(srcdest, 0755, &e), 0);
	memset(payload, 'A', sizeof payload);
	rp_sha256_hex(payload, sizeof payload, expect_sha);

	lfd = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(lfd >= 0);
	memset(&sin, 0, sizeof sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = 0;
	CHECK_INT(bind(lfd, (struct sockaddr *)&sin, sizeof sin), 0);
	CHECK_INT(listen(lfd, 4), 0);
	CHECK_INT(getsockname(lfd, (struct sockaddr *)&sin, &slen), 0);
	port = ntohs(sin.sin_port);

	/* Serve two requests: (1) size-limit check, (2) SKIP fetch check. */
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		int k;

		for (k = 0; k < 2; k++) {
			int cfd = accept(lfd, NULL, NULL);
			char req[512];
			ssize_t rlen;

			if (cfd < 0)
				_exit(1);
			rlen = read(cfd, req, sizeof req);
			(void)rlen;
			if (write(cfd, hdr, strlen(hdr)) < 0 ||
			    write(cfd, payload, sizeof payload) < 0) {
				close(cfd);
				continue;
			}
			close(cfd);
		}
		close(lfd);
		_exit(0);
	}
	close(lfd);

	url = rp_xprintf("http://127.0.0.1:%d/big.bin", port);

	/* Size limit exceeded -> RP_E_VERIFY and no temp file left behind. */
	memset(&fo, 0, sizeof fo);
	fo.max_bytes = 512;
	CHECK_INT(rp_fetch_to_temp(url, srcdest, &fo, &tmp, NULL, sha, NULL,
	    &e), RP_E_VERIFY);
	CHECK(tmp == NULL);
	CHECK(strstr(e.msg, "size limit") != NULL);
	CHECK(!dir_has_entries(srcdest));

	/* SKIP in sha256sums fetches, caches under computed SHA-256, succeeds. */
	rp_conf_init(&conf);
	rp_kv_add(&conf.build, "SRCDEST", srcdest);
	rp_recipe_init(&r);
	r.dir = rp_xstrdup(dir);
	rp_sl_add(&r.source, url);
	rp_sl_add(&r.sha256sums, "SKIP");
	CHECK_INT(rp_build_prepare_sources(&r, &conf, sdir, 0, &e), 0);
	cached = rp_xprintf("%s/%s", srcdest, expect_sha);
	CHECK(access(cached, R_OK) == 0);
	free(cached);

	waitpid(pid, &st, 0);
	rp_recipe_free(&r);
	rp_conf_free(&conf);
	free(url);
	free(srcdest);
	free(sdir);
	rp_build_rm_tree(dir);
}

int
main(void)
{
	T_BEGIN("build");
	test_source_parse();
	test_sources_and_unpack();
	test_fetch_loopback_limits();
	test_phase_and_driver_current();
	test_podman_eval_and_driver();
	return t_done();
}
