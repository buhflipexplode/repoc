/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "build.h"
#include "conf.h"
#include "sandbox_podman.h"
#include "test.h"

static int
has_pair(const struct rp_sl *l, const char *a, const char *b)
{
	size_t i;

	for (i = 0; i + 1 < l->n; i++)
		if (strcmp(l->v[i], a) == 0 && strcmp(l->v[i + 1], b) == 0)
			return 1;
	return 0;
}

static void
test_validators(void)
{
	uint64_t u = 0;

	CHECK(rp_sandbox_image_ok("curve/base:phase4"));
	CHECK(rp_sandbox_image_ok("localhost/curve/base@sha256:abcd"));
	CHECK(!rp_sandbox_image_ok(NULL));
	CHECK(!rp_sandbox_image_ok(""));
	CHECK(!rp_sandbox_image_ok("-bad"));
	CHECK(!rp_sandbox_image_ok("a b"));

	CHECK(rp_sandbox_cpus_ok("8"));
	CHECK(rp_sandbox_cpus_ok("0.5"));
	CHECK(rp_sandbox_cpus_ok("2.5"));
	CHECK(!rp_sandbox_cpus_ok(NULL));
	CHECK(!rp_sandbox_cpus_ok(""));
	CHECK(!rp_sandbox_cpus_ok("0"));
	CHECK(!rp_sandbox_cpus_ok("0.0"));
	CHECK(!rp_sandbox_cpus_ok("-1"));
	CHECK(!rp_sandbox_cpus_ok(".5"));
	CHECK(!rp_sandbox_cpus_ok("1."));
	CHECK(!rp_sandbox_cpus_ok("1.2.3"));
	CHECK(!rp_sandbox_cpus_ok("4c"));

	CHECK(rp_sandbox_memory_ok("12g"));
	CHECK(rp_sandbox_memory_ok("512M"));
	CHECK(rp_sandbox_memory_ok("1024k"));
	CHECK(rp_sandbox_memory_ok("4096b"));
	CHECK(rp_sandbox_memory_ok("1048576"));
	CHECK(!rp_sandbox_memory_ok(NULL));
	CHECK(!rp_sandbox_memory_ok(""));
	CHECK(!rp_sandbox_memory_ok("0"));
	CHECK(!rp_sandbox_memory_ok("0g"));
	CHECK(!rp_sandbox_memory_ok("g"));
	CHECK(!rp_sandbox_memory_ok("12x"));
	CHECK(!rp_sandbox_memory_ok("-1g"));

	CHECK(rp_sandbox_posint_ok("256", &u));
	CHECK_INT((long)u, 256);
	CHECK(!rp_sandbox_posint_ok(NULL, NULL));
	CHECK(!rp_sandbox_posint_ok("0", NULL));
	CHECK(!rp_sandbox_posint_ok("-1", NULL));
	CHECK(!rp_sandbox_posint_ok("12s", NULL));
}

static void
test_argv_full(void)
{
	struct rp_podman_cfg cfg;
	struct rp_sandbox_mounts m;
	struct rp_sandbox_env env;
	struct rp_sl cmd, argv;
	struct rp_err e;
	size_t i;

	memset(&cfg, 0, sizeof cfg);
	cfg.image = "curve/base:phase4";
	cfg.cpus = "8";
	cfg.memory = "12g";
	cfg.pids = "256";
	cfg.timeout = "600";
	cfg.selinux = 0;

	memset(&m, 0, sizeof m);
	m.cidfile = "/work/cid";
	m.recipe = "/work/recipe";
	m.sources = "/work/sources";
	m.src = "/work/src";
	m.out = "/work/out";
	m.pkgcache = "/var/cache/repoc/pkg";

	memset(&env, 0, sizeof env);
	env.has_sde = 1;
	env.sde = 1700000000;
	env.carch = "x86_64";
	env.cflags = "-O2 -pipe";
	env.cxxflags = "-O2";
	env.ldflags = "-Wl,-O1";
	env.makeflags = "-j8";

	rp_sl_init(&cmd);
	rp_sl_add(&cmd, "repoc-build");
	rp_sl_add(&cmd, "--worker");
	rp_sl_add(&cmd, "/build/pkg");

	rp_sl_init(&argv);
	CHECK_INT(rp_podman_build_argv(&cfg, &m, &env, &cmd, &argv, &e), 0);
	CHECK_STR(argv.v[0], "podman");
	CHECK_STR(argv.v[1], "run");
	CHECK(rp_sl_has(&argv, "--rm"));
	CHECK(has_pair(&argv, "--cidfile", "/work/cid"));
	CHECK(rp_sl_has(&argv, "--pull=never"));
	CHECK(rp_sl_has(&argv, "--network=none"));
	CHECK(rp_sl_has(&argv, "--cpus=8"));
	CHECK(rp_sl_has(&argv, "--memory=12g"));
	CHECK(rp_sl_has(&argv, "--memory-swap=12g"));
	CHECK(rp_sl_has(&argv, "--pids-limit=256"));
	CHECK(rp_sl_has(&argv, "--timeout=600"));
	CHECK(rp_sl_has(&argv, "--security-opt=no-new-privileges"));
	CHECK(rp_sl_has(&argv, "--hostname=build"));
	CHECK(rp_sl_has(&argv, "--tz=UTC"));
	CHECK(rp_sl_has(&argv, "--umask=022"));
	CHECK(rp_sl_has(&argv, "--no-hosts"));
	CHECK(rp_sl_has(&argv, "--workdir=/build"));
	CHECK(has_pair(&argv, "--tmpfs", "/tmp:rw,nosuid,nodev,size=12g"));
	CHECK(has_pair(&argv, "-v", "/work/recipe:/build/recipe:ro"));
	CHECK(has_pair(&argv, "-v", "/work/sources:/build/sources:ro"));
	CHECK(has_pair(&argv, "-v", "/work/src:/build/src:rw"));
	CHECK(has_pair(&argv, "-v", "/work/out:/build/out:rw"));
	CHECK(has_pair(&argv, "-v", "/var/cache/repoc/pkg:/build/pkgcache:ro"));
	CHECK(rp_sl_has(&argv, "curve/base:phase4"));
	CHECK(rp_sl_has(&argv, "HOME=/build/home"));
	CHECK(rp_sl_has(&argv, "LC_ALL=C.UTF-8"));
	CHECK(rp_sl_has(&argv, "TZ=UTC"));
	CHECK(rp_sl_has(&argv, "TERM=dumb"));
	CHECK(rp_sl_has(&argv, "SOURCE_DATE_EPOCH=1700000000"));
	CHECK(rp_sl_has(&argv, "srcdir=/build/src"));
	CHECK(rp_sl_has(&argv, "pkgdir=/build/pkg"));
	CHECK(rp_sl_has(&argv, "startdir=/build/recipe"));
	CHECK(rp_sl_has(&argv, "CARCH=x86_64"));
	CHECK(rp_sl_has(&argv, "CFLAGS=-O2 -pipe"));
	CHECK(rp_sl_has(&argv, "CXXFLAGS=-O2"));
	CHECK(rp_sl_has(&argv, "LDFLAGS=-Wl,-O1"));
	CHECK(rp_sl_has(&argv, "MAKEFLAGS=-j8"));
	CHECK_STR(argv.v[argv.n - 3], "repoc-build");
	CHECK_STR(argv.v[argv.n - 2], "--worker");
	CHECK_STR(argv.v[argv.n - 1], "/build/pkg");
	/* Never --name, never --userns=keep-id. */
	for (i = 0; i < argv.n; i++) {
		CHECK(!rp_starts(argv.v[i], "--name"));
		CHECK(strcmp(argv.v[i], "--userns=keep-id") != 0);
	}
	rp_sl_free(&argv);

	/* SELinux enforcing adds ,Z to every mount. */
	cfg.selinux = 1;
	cfg.cpus = NULL;
	cfg.memory = NULL;
	cfg.pids = NULL;
	cfg.timeout = NULL;
	m.sources = NULL;
	m.src = NULL;
	m.pkgcache = NULL;
	rp_sl_init(&argv);
	CHECK_INT(rp_podman_build_argv(&cfg, &m, NULL, &cmd, &argv, &e), 0);
	CHECK(has_pair(&argv, "--tmpfs", "/tmp:rw,nosuid,nodev,size=512m"));
	CHECK(has_pair(&argv, "-v", "/work/recipe:/build/recipe:ro,Z"));
	CHECK(has_pair(&argv, "-v", "/work/out:/build/out:rw,Z"));
	CHECK(!rp_sl_has(&argv, "--cpus=8"));
	CHECK(!rp_sl_has(&argv, "--memory=12g"));
	rp_sl_free(&argv);

	/* Error cases. */
	cfg.image = NULL;
	rp_sl_init(&argv);
	CHECK_INT(rp_podman_build_argv(&cfg, &m, NULL, &cmd, &argv, &e),
	    RP_E_BUILD);
	rp_sl_free(&argv);

	cfg.image = "curve/base:phase4";
	m.recipe = "relative/path";
	rp_sl_init(&argv);
	CHECK_INT(rp_podman_build_argv(&cfg, &m, NULL, &cmd, &argv, &e),
	    RP_E_BUILD);
	rp_sl_free(&argv);

	m.recipe = "/bad:colon/recipe";
	rp_sl_init(&argv);
	CHECK_INT(rp_podman_build_argv(&cfg, &m, NULL, &cmd, &argv, &e),
	    RP_E_BUILD);
	rp_sl_free(&argv);

	rp_sl_free(&cmd);
}

static void
test_mock_podman(void)
{
	char dir[] = "/tmp/rp-t-sb-XXXXXX";
	char *mock, *log, *cid, *recipe, *out, *data = NULL;
	size_t len = 0;
	struct rp_podman_cfg cfg;
	struct rp_sandbox_mounts m;
	struct rp_sl cmd;
	struct rp_err e;
	char digest[128];
	int st = 0;
	const char *script =
	    "#!/bin/sh\n"
	    "LOG=$(dirname \"$0\")/calls.log\n"
	    "printf '%s\\n' \"$*\" >> \"$LOG\"\n"
	    "case $1 in\n"
	    "image)\n"
	    "  if [ \"$5\" = \"missing:img\" ]; then\n"
	    "    echo 'Error: image not known' >&2\n"
	    "    exit 125\n"
	    "  fi\n"
	    "  echo 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'\n"
	    "  exit 0\n"
	    "  ;;\n"
	    "rm)\n"
	    "  exit 0\n"
	    "  ;;\n"
	    "run)\n"
	    "  shift\n"
	    "  cidf=\n"
	    "  while [ $# -gt 0 ]; do\n"
	    "    if [ \"$1\" = \"--cidfile\" ]; then cidf=$2; shift 2; continue; fi\n"
	    "    case $1 in\n"
	    "    oom:img) echo deadbeef1234 > \"$cidf\"; exit 137 ;;\n"
	    "    timeout:img) echo cafebabe5678 > \"$cidf\"; exit 124 ;;\n"
	    "    missing:img) echo 'Error: image not known' >&2; exit 125 ;;\n"
	    "    policy:img) echo 99887766 > \"$cidf\"; echo 'license refused' >&2; exit 6 ;;\n"
	    "    ok:img) echo 11223344aabb > \"$cidf\"; echo hello; exit 0 ;;\n"
	    "    esac\n"
	    "    shift\n"
	    "  done\n"
	    "  exit 0\n"
	    "  ;;\n"
	    "esac\n"
	    "exit 1\n";

	CHECK(mkdtemp(dir) != NULL);
	mock = rp_xprintf("%s/mock-podman", dir);
	log = rp_xprintf("%s/calls.log", dir);
	cid = rp_xprintf("%s/cid", dir);
	recipe = rp_xprintf("%s/recipe", dir);
	out = rp_xprintf("%s/out", dir);
	CHECK_INT(rp_mkdir_p(recipe, 0755, &e), 0);
	CHECK_INT(rp_mkdir_p(out, 0755, &e), 0);
	CHECK_INT(rp_write_atomic(mock, script, strlen(script), 0755, &e), 0);

	memset(&cfg, 0, sizeof cfg);
	cfg.podman = mock;
	cfg.image = "ok:img";
	cfg.timeout = "60";
	cfg.selinux = 0;
	memset(&m, 0, sizeof m);
	m.cidfile = cid;
	m.recipe = recipe;
	m.out = out;
	rp_sl_init(&cmd);
	rp_sl_add(&cmd, "/bin/true");

	/* image inspect success & missing image */
	CHECK_INT(rp_podman_image_digest(&cfg, digest, sizeof digest, &e), 0);
	CHECK_STR(digest,
	    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");

	cfg.image = "missing:img";
	CHECK_INT(rp_podman_image_digest(&cfg, digest, sizeof digest, &e),
	    RP_E_BUILD);
	CHECK(strstr(e.msg, "missing:img") != NULL);

	/* run success + cidfile cleanup */
	cfg.image = "ok:img";
	CHECK_INT(rp_podman_run(&cfg, &m, NULL, &cmd, 0, NULL, &st, &e), 0);
	CHECK_INT(st, 0);
	CHECK(access(cid, F_OK) != 0);
	CHECK_INT(rp_read_file(log, 65536, &data, &len, &e), 0);
	CHECK(strstr(data, "rm -f 11223344aabb") != NULL);
	free(data);
	data = NULL;

	/* exit 137 -> memory limit message + cidfile cleanup */
	cfg.image = "oom:img";
	CHECK_INT(rp_podman_run(&cfg, &m, NULL, &cmd, 0, NULL, &st, &e),
	    RP_E_BUILD);
	CHECK_INT(st, 137);
	CHECK(strstr(e.msg, "memory limit") != NULL);
	CHECK(access(cid, F_OK) != 0);

	/* exit 124 -> timeout message + cidfile cleanup */
	cfg.image = "timeout:img";
	CHECK_INT(rp_podman_run(&cfg, &m, NULL, &cmd, 0, NULL, &st, &e),
	    RP_E_BUILD);
	CHECK_INT(st, 124);
	CHECK(strstr(e.msg, "timed out") != NULL);
	CHECK(access(cid, F_OK) != 0);

	/* exit 125 missing image -> names image */
	cfg.image = "missing:img";
	CHECK_INT(rp_podman_run(&cfg, &m, NULL, &cmd, 0, NULL, &st, &e),
	    RP_E_BUILD);
	CHECK(strstr(e.msg, "missing:img") != NULL);

	/* worker exit 6 -> RP_E_POLICY */
	cfg.image = "policy:img";
	CHECK_INT(rp_podman_run(&cfg, &m, NULL, &cmd, 0, NULL, &st, &e),
	    RP_E_POLICY);
	CHECK(strstr(e.msg, "license refused") != NULL);

	/* nonexistent podman binary -> RP_E_BUILD */
	cfg.podman = "/nonexistent/podman-bin";
	cfg.image = "ok:img";
	CHECK_INT(rp_podman_run(&cfg, &m, NULL, &cmd, 0, NULL, &st, &e),
	    RP_E_BUILD);

	rp_sl_free(&cmd);
	free(mock);
	free(log);
	free(cid);
	free(recipe);
	free(out);
	rp_build_rm_tree(dir);
}

int
main(void)
{
	T_BEGIN("sandbox");
	test_validators();
	test_argv_full();
	test_mock_podman();
	return t_done();
}
