/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * repoc-build: in work item W5 it evaluates a recipe (--printsrcinfo,
 * --packagelist) and runs the finalize step of the worker (--worker TREE)
 * on a tree that the package functions have filled.  The build driver and the
 * sandbox belong to work item W6; the options that need them are refused.
 */
#include "posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "cli.h"
#include "cmdcommon.h"
#include "finalize.h"
#include "version.h"

enum {
	B_DIR = 1, B_PRINTSRCINFO, B_PACKAGELIST, B_WORKER, B_CONFIG,
	B_POLICY, B_DBPATH, B_FORCE, B_VERSION, B_HELP, B_QUIET, B_OWNER,
	B_QUIET_IGNORED, B_NEEDS_DRIVER
};

struct opts {
	const char *dir;
	const char *worker;
	const char *config;
	const char *policy;
	const char *dbpath;
	int printsrcinfo, packagelist, force, version, help, fs_owner;
	char *driver_opt;
};

/* The options of makepkg that need the build driver (work item W6). */
static const struct rp_opt defs[] = {
	{ "dir", 'D', 1, B_DIR },
	{ "printsrcinfo", 0, 0, B_PRINTSRCINFO },
	{ "packagelist", 0, 0, B_PACKAGELIST },
	{ "worker", 0, 1, B_WORKER },
	{ "config", 0, 1, B_CONFIG },
	{ "policy", 0, 1, B_POLICY },
	{ "dbpath", 'b', 1, B_DBPATH },
	{ "force", 'f', 0, B_FORCE },
	{ "version", 'V', 0, B_VERSION },
	{ "help", 'h', 0, B_HELP },
	{ "fs-owner", 0, 0, B_OWNER },
	{ "nocolor", 0, 0, B_QUIET_IGNORED },
	{ "noprogressbar", 0, 0, B_QUIET_IGNORED },
	{ "noconfirm", 0, 0, B_QUIET_IGNORED },
	{ "clean", 'c', 0, B_NEEDS_DRIVER },
	{ "cleanbuild", 'C', 0, B_NEEDS_DRIVER },
	{ "nodeps", 'd', 0, B_NEEDS_DRIVER },
	{ "noextract", 'e', 0, B_NEEDS_DRIVER },
	{ "install", 'i', 0, B_NEEDS_DRIVER },
	{ "log", 'L', 0, B_NEEDS_DRIVER },
	{ "nobuild", 'o', 0, B_NEEDS_DRIVER },
	{ "rmdeps", 'r', 0, B_NEEDS_DRIVER },
	{ "repackage", 'R', 0, B_NEEDS_DRIVER },
	{ "syncdeps", 's', 0, B_NEEDS_DRIVER },
	{ "ignorearch", 'A', 0, B_NEEDS_DRIVER },
	{ "source", 'S', 0, B_NEEDS_DRIVER },
	{ "allsource", 0, 0, B_NEEDS_DRIVER },
	{ "check", 0, 0, B_NEEDS_DRIVER },
	{ "nocheck", 0, 0, B_NEEDS_DRIVER },
	{ "noprepare", 0, 0, B_NEEDS_DRIVER },
	{ "noarchive", 0, 0, B_NEEDS_DRIVER },
	{ "skipchecksums", 0, 0, B_NEEDS_DRIVER },
	{ "verifysource", 0, 0, B_NEEDS_DRIVER },
	{ "sign", 0, 0, B_NEEDS_DRIVER },
	{ "nosign", 0, 0, B_NEEDS_DRIVER },
	{ "key", 0, 1, B_NEEDS_DRIVER },
	{ "needed", 0, 0, B_NEEDS_DRIVER },
	{ "asdeps", 0, 0, B_NEEDS_DRIVER },
	{ "geninteg", 'g', 0, B_NEEDS_DRIVER },
	{ NULL, 0, 0, 0 }
};

static int
on_opt(int id, const char *arg, void *ctx, struct rp_err *e)
{
	struct opts *o = ctx;

	switch (id) {
	case B_DIR:
		o->dir = arg;
		break;
	case B_PRINTSRCINFO:
		o->printsrcinfo = 1;
		break;
	case B_PACKAGELIST:
		o->packagelist = 1;
		break;
	case B_WORKER:
		o->worker = arg;
		break;
	case B_CONFIG:
		o->config = arg;
		break;
	case B_POLICY:
		o->policy = arg;
		break;
	case B_DBPATH:
		o->dbpath = arg;
		break;
	case B_FORCE:
		o->force = 1;
		break;
	case B_VERSION:
		o->version = 1;
		break;
	case B_HELP:
		o->help = 1;
		break;
	case B_OWNER:
		o->fs_owner = 1;
		break;
	case B_NEEDS_DRIVER:
		return rp_err_set(e, RP_E_FAIL, NULL,
		    "this option needs the build driver of work item W6, which "
		    "this version does not have");
	default:
		break;
	}
	return 0;
}

static void
usage(FILE *f)
{
	fprintf(f,
	    "usage: repoc-build [-D dir] --printsrcinfo | --packagelist\n"
	    "       repoc-build [-D dir] --worker TREE [-f] [--config FILE] "
	    "[--policy FILE] [-b DBPATH]\n"
	    "TREE holds one directory per package of the recipe, named after the "
	    "package.\nSOURCE_DATE_EPOCH sets the time of the package.\n");
}

int
main(int argc, char **argv)
{
	struct opts o;
	struct rp_sl ops, outfiles, warns, installed;
	struct rp_err e;
	struct rp_conf conf;
	struct rp_policy pol;
	struct rp_recipe r;
	struct rp_build_params bp;
	const char *dir, *env, *outdir, *pk;
	char *repo = NULL;
	int rc, status = 0, loaded = 0;
	size_t i;

	rp_prog = "repoc-build";
	memset(&o, 0, sizeof o);
	rp_sl_init(&ops);
	rc = rp_cli_parse(argc, argv, defs, on_opt, &o, &ops, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		usage(stderr);
		return rp_cli_status(rc);
	}
	if (o.version) {
		printf("repoc-build %s\n", REPOC_VERSION);
		return 0;
	}
	if (o.help) {
		usage(stdout);
		return 0;
	}
	if (ops.n > 0) {
		rp_cli_errorf("unexpected argument \"%s\"", ops.v[0]);
		return 2;
	}
	if (!o.printsrcinfo && !o.packagelist && o.worker == NULL) {
		usage(stderr);
		return 2;
	}
	dir = o.dir != NULL ? o.dir : ".";
	if (rp_cmd_load_conf(o.config, &conf, &e) != 0) {
		rp_cli_error(&e);
		return rp_cli_status(e.code);
	}
	rc = rp_cmd_eval_recipe(&conf, dir, &r, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		rp_recipe_free(&r);
		rp_conf_free(&conf);
		return rp_cli_status(rc);
	}
	if (o.printsrcinfo) {
		struct rp_buf b;

		rp_buf_init(&b);
		rp_recipe_printsrcinfo(&r, &b);
		if (b.p != NULL)
			fputs(b.p, stdout);
		rp_buf_free(&b);
		rp_recipe_free(&r);
		rp_conf_free(&conf);
		return 0;
	}
	if (o.packagelist) {
		for (i = 0; i < r.npkgs; i++) {
			char *f = rp_pmeta_filename(&r.pkgs[i].meta);

			printf("%s\n", f);
			free(f);
		}
		rp_recipe_free(&r);
		rp_conf_free(&conf);
		return 0;
	}

	/* the finalize step of the worker, on a prepared tree */
	rp_policy_init(&pol);
	if (rp_cmd_load_policy(&conf, o.policy, &pol, &loaded, &e) != 0) {
		rp_cli_error(&e);
		status = rp_cli_status(e.code);
		goto out;
	}
	memset(&bp, 0, sizeof bp);
	env = getenv("SOURCE_DATE_EPOCH");
	if (env != NULL && env[0] != '\0') {
		uint64_t u;

		if (rp_parse_u64(env, &u) != 0 || u > (uint64_t)INT64_MAX) {
			rp_cli_errorf("SOURCE_DATE_EPOCH is not a decimal number");
			status = 2;
			goto out;
		}
		bp.sde = (int64_t)u;
	} else {
		rp_cli_warn("SOURCE_DATE_EPOCH is not set: the package is not "
		    "reproducible");
		bp.sde = (int64_t)time(NULL);
	}
	pk = rp_conf_build(&conf, "PACKAGER");
	if (pk == NULL)
		pk = getenv("PACKAGER");
	bp.packager = pk;
	bp.carch = rp_conf_build(&conf, "CARCH");
	bp.conf = &conf;
	bp.walk_flags = o.fs_owner ? RP_WALK_FS_OWNER : 0;
	rp_sl_init(&installed);
	if (o.dbpath != NULL) {
		if (rp_cmd_installed(o.dbpath, &installed, &e) != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(e.code);
			goto out;
		}
		bp.installed = &installed;
	}
	repo = rp_cmd_repo_of_dir(dir);
	if (loaded) {
		bp.pol = &pol;
		bp.repo = repo;
		bp.is_core = repo != NULL && strcmp(repo, "core") == 0;
		bp.allow = conf.allow.n > 0 ? &conf.allow : NULL;
	}
	outdir = rp_conf_build(&conf, "PKGDEST");
	if (outdir == NULL)
		outdir = ".";
	if (rp_mkdir_p(outdir, 0755, &e) != 0) {
		rp_cli_error(&e);
		status = rp_cli_status(e.code);
		goto out;
	}
	if (!o.force) {
		for (i = 0; i < r.npkgs; i++) {
			char *f = rp_pmeta_filename(&r.pkgs[i].meta);
			char *p = rp_xprintf("%s/%s", outdir, f);

			if (access(p, F_OK) == 0) {
				rp_cli_errorf("%s: the package exists; use -f", p);
				status = 1;
			}
			free(f);
			free(p);
		}
		if (status != 0)
			goto out;
	}
	rp_sl_init(&outfiles);
	rp_sl_init(&warns);
	rc = rp_build_all(&r, o.worker, outdir, &bp, &outfiles, &warns, &e);
	for (i = 0; i < warns.n; i++)
		rp_cli_warn("%s", warns.v[i]);
	if (rc != 0) {
		rp_cli_error(&e);
		status = rp_cli_status(rc);
	} else {
		for (i = 0; i < outfiles.n; i++)
			printf("%s\n", outfiles.v[i]);
	}
	rp_sl_free(&outfiles);
	rp_sl_free(&warns);
out:
	free(repo);
	rp_policy_free(&pol);
	rp_recipe_free(&r);
	rp_conf_free(&conf);
	return status;
}
