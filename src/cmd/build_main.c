/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * repoc-build: evaluates recipes (--printsrcinfo, --packagelist, -g), runs
 * the build driver (podman or current sandbox), and runs the in-sandbox
 * worker (--worker TREE).
 */
#include "posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "build.h"
#include "cli.h"
#include "cmdcommon.h"
#include "finalize.h"
#include "version.h"

enum {
	B_DIR = 1, B_PRINTSRCINFO, B_PACKAGELIST, B_WORKER, B_CONFIG,
	B_POLICY, B_DBPATH, B_FORCE, B_VERSION, B_HELP, B_QUIET, B_OWNER,
	B_CLEAN, B_CLEANBUILD, B_NODEPS, B_NOEXTRACT, B_LOG, B_NOBUILD,
	B_REPACKAGE, B_IGNOREARCH, B_CHECK, B_NOCHECK, B_NOPREPARE,
	B_NOARCHIVE, B_SKIPCHECKSUMS, B_VERIFYSOURCE, B_GENINTEG,
	B_QUIET_IGNORED, B_NEEDS_W7, B_NEEDS_W8
};

struct opts {
	const char *dir;
	const char *worker;
	const char *config;
	const char *policy;
	const char *dbpath;
	int printsrcinfo, packagelist, geninteg, force, version, help, fs_owner;
	int clean, cleanbuild, noextract, log, nobuild, repackage, ignorearch;
	int nocheck, noprepare, noarchive, skipchecksums, verifysource;
	int quiet, has_build_opt;
};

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
	{ "quiet", 'q', 0, B_QUIET },
	{ "fs-owner", 0, 0, B_OWNER },
	{ "clean", 'c', 0, B_CLEAN },
	{ "cleanbuild", 'C', 0, B_CLEANBUILD },
	{ "nodeps", 'd', 0, B_NODEPS },
	{ "noextract", 'e', 0, B_NOEXTRACT },
	{ "log", 'L', 0, B_LOG },
	{ "nobuild", 'o', 0, B_NOBUILD },
	{ "repackage", 'R', 0, B_REPACKAGE },
	{ "ignorearch", 'A', 0, B_IGNOREARCH },
	{ "check", 0, 0, B_CHECK },
	{ "nocheck", 0, 0, B_NOCHECK },
	{ "noprepare", 0, 0, B_NOPREPARE },
	{ "noarchive", 0, 0, B_NOARCHIVE },
	{ "skipchecksums", 0, 0, B_SKIPCHECKSUMS },
	{ "verifysource", 0, 0, B_VERIFYSOURCE },
	{ "geninteg", 'g', 0, B_GENINTEG },
	{ "nocolor", 0, 0, B_QUIET_IGNORED },
	{ "noprogressbar", 0, 0, B_QUIET_IGNORED },
	{ "noconfirm", 0, 0, B_QUIET_IGNORED },
	{ "nosign", 0, 0, B_QUIET_IGNORED },
	{ "source", 'S', 0, B_NEEDS_W7 },
	{ "allsource", 0, 0, B_NEEDS_W7 },
	{ "sign", 0, 0, B_NEEDS_W7 },
	{ "key", 0, 1, B_NEEDS_W7 },
	{ "syncdeps", 's', 0, B_NEEDS_W8 },
	{ "rmdeps", 'r', 0, B_NEEDS_W8 },
	{ "install", 'i', 0, B_NEEDS_W8 },
	{ "needed", 0, 0, B_NEEDS_W8 },
	{ "asdeps", 0, 0, B_NEEDS_W8 },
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
	case B_GENINTEG:
		o->geninteg = 1;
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
		o->has_build_opt = 1;
		break;
	case B_VERSION:
		o->version = 1;
		break;
	case B_HELP:
		o->help = 1;
		break;
	case B_QUIET:
		o->quiet = 1;
		rp_quiet = 1;
		break;
	case B_OWNER:
		o->fs_owner = 1;
		break;
	case B_CLEAN:
		o->clean = 1;
		o->has_build_opt = 1;
		break;
	case B_CLEANBUILD:
		o->cleanbuild = 1;
		o->has_build_opt = 1;
		break;
	case B_NODEPS:
		o->has_build_opt = 1;
		break;
	case B_NOEXTRACT:
		o->noextract = 1;
		o->has_build_opt = 1;
		break;
	case B_LOG:
		o->log = 1;
		o->has_build_opt = 1;
		break;
	case B_NOBUILD:
		o->nobuild = 1;
		o->has_build_opt = 1;
		break;
	case B_REPACKAGE:
		o->repackage = 1;
		o->has_build_opt = 1;
		break;
	case B_IGNOREARCH:
		o->ignorearch = 1;
		o->has_build_opt = 1;
		break;
	case B_CHECK:
		o->nocheck = 0;
		o->has_build_opt = 1;
		break;
	case B_NOCHECK:
		o->nocheck = 1;
		o->has_build_opt = 1;
		break;
	case B_NOPREPARE:
		o->noprepare = 1;
		o->has_build_opt = 1;
		break;
	case B_NOARCHIVE:
		o->noarchive = 1;
		o->has_build_opt = 1;
		break;
	case B_SKIPCHECKSUMS:
		o->skipchecksums = 1;
		o->has_build_opt = 1;
		break;
	case B_VERIFYSOURCE:
		o->verifysource = 1;
		o->has_build_opt = 1;
		break;
	case B_NEEDS_W7:
		return rp_err_set(e, RP_E_FAIL, NULL,
		    "this option belongs to work item W7, which this version "
		    "does not have");
	case B_NEEDS_W8:
		return rp_err_set(e, RP_E_FAIL, NULL,
		    "this option needs the resolver and client of work item "
		    "W8 (not available in W6)");
	default:
		break;
	}
	return 0;
}

static void
usage(FILE *f)
{
	fprintf(f,
	    "usage: repoc-build [-D dir] [options]\n"
	    "       repoc-build [-D dir] --printsrcinfo | --packagelist | -g\n"
	    "       repoc-build [-D dir] --worker TREE [-f] [--config FILE] "
	    "[--policy FILE] [-b DBPATH]\n"
	    "Options: -c --clean, -C --cleanbuild, -d --nodeps, -e --noextract,\n"
	    "         -f --force, -L --log, -o --nobuild, -R --repackage,\n"
	    "         -A --ignorearch, --check, --nocheck, --noprepare,\n"
	    "         --noarchive, --skipchecksums, --verifysource,\n"
	    "         --config FILE, --policy FILE, -b DBPATH, -V, -h.\n"
	    "SOURCE_DATE_EPOCH sets the time of the package.\n");
}

static int
parse_sde(int64_t *out)
{
	const char *env = getenv("SOURCE_DATE_EPOCH");

	if (env != NULL && env[0] != '\0') {
		uint64_t u;

		if (rp_parse_u64(env, &u) != 0 || u > (uint64_t)INT64_MAX) {
			rp_cli_errorf("SOURCE_DATE_EPOCH is not a decimal number");
			return 2;
		}
		*out = (int64_t)u;
	} else {
		rp_cli_warn("SOURCE_DATE_EPOCH is not set: the package is not "
		    "reproducible");
		*out = (int64_t)time(NULL);
	}
	return 0;
}

static int
run_worker_mode(const struct opts *o, const struct rp_conf *conf,
    const struct rp_policy *pol, int loaded, const struct rp_recipe *r,
    const char *dir)
{
	struct rp_err e;
	struct rp_sl outfiles, warns, installed;
	struct rp_build_params bp;
	int64_t sde = 0;
	const char *outdir, *pk;
	char *repo = NULL, *jobpath = NULL;
	int rc, status = 0;
	size_t i;

	status = parse_sde(&sde);
	if (status != 0)
		return status;

	/*
	 * When invoked by the driver inside a sandbox, a .worker.job file sits
	 * next to --config and directs the worker to run source unpacking,
	 * build phases and finalize.  Without it, --worker TREE runs the
	 * finalize step only on the prepared tree TREE.
	 */
	if (o->config != NULL) {
		char *cdir = rp_dirname(o->config);

		jobpath = rp_xprintf("%s/.worker.job", cdir);
		free(cdir);
		if (access(jobpath, R_OK) != 0) {
			free(jobpath);
			jobpath = NULL;
		}
	}
	if (jobpath != NULL) {
		struct rp_worker_job job;

		rp_sl_init(&outfiles);
		rp_sl_init(&warns);
		rc = rp_worker_job_read(jobpath, &job, &e);
		free(jobpath);
		if (rc == 0) {
			job.opts.recipe_dir = dir;
			job.opts.pkgroot = o->worker;
			job.opts.sde = sde;
			rc = rp_build_worker(conf, pol, loaded, r, &job.opts,
			    &outfiles, &warns, &e);
		}
		for (i = 0; i < warns.n; i++)
			rp_cli_warn("%s", warns.v[i]);
		if (rc != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
		}
		rp_worker_job_free(&job);
		rp_sl_free(&outfiles);
		rp_sl_free(&warns);
		return status;
	}

	/* Finalize-only mode on a prepared tree TREE. */
	memset(&bp, 0, sizeof bp);
	bp.sde = sde;
	pk = rp_conf_build(conf, "PACKAGER");
	if (pk == NULL)
		pk = getenv("PACKAGER");
	bp.packager = pk;
	bp.carch = rp_conf_build(conf, "CARCH");
	bp.conf = conf;
	bp.walk_flags = o->fs_owner ? RP_WALK_FS_OWNER : 0;
	rp_sl_init(&installed);
	if (o->dbpath != NULL) {
		if (rp_cmd_installed(o->dbpath, &installed, &e) != 0) {
			rp_cli_error(&e);
			rp_sl_free(&installed);
			return rp_cli_status(e.code);
		}
		bp.installed = &installed;
	}
	repo = rp_cmd_repo_of_dir(dir);
	if (loaded) {
		bp.pol = pol;
		bp.repo = repo;
		bp.is_core = repo != NULL && strcmp(repo, "core") == 0;
		bp.allow = conf->allow.n > 0 ? &conf->allow : NULL;
	}
	outdir = rp_conf_build(conf, "PKGDEST");
	if (outdir == NULL)
		outdir = ".";
	if (rp_mkdir_p(outdir, 0755, &e) != 0) {
		rp_cli_error(&e);
		status = rp_cli_status(e.code);
		goto out;
	}
	if (!o->force) {
		for (i = 0; i < r->npkgs; i++) {
			char *f = rp_pmeta_filename(&r->pkgs[i].meta);
			char *p = rp_xprintf("%s/%s", outdir, f);

			if (access(p, F_OK) == 0) {
				rp_cli_errorf("%s: the package exists; use -f",
				    p);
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
	rc = rp_build_all(r, o->worker, outdir, &bp, &outfiles, &warns, &e);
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
	rp_sl_free(&installed);
	free(repo);
	return status;
}

int
main(int argc, char **argv)
{
	struct opts o;
	struct rp_sl ops, outfiles, warns;
	struct rp_err e;
	struct rp_conf conf;
	struct rp_policy pol;
	struct rp_recipe r;
	const char *dir;
	int rc, status = 0, loaded = 0;
	size_t i;

	rp_prog = "repoc-build";
	memset(&o, 0, sizeof o);
	rp_sl_init(&ops);
	rc = rp_cli_parse(argc, argv, defs, on_opt, &o, &ops, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		usage(stderr);
		rp_sl_free(&ops);
		return rp_cli_status(rc);
	}
	if (o.version) {
		printf("repoc-build %s\n", REPOC_VERSION);
		rp_sl_free(&ops);
		return 0;
	}
	if (o.help) {
		usage(stdout);
		rp_sl_free(&ops);
		return 0;
	}
	if (ops.n > 0) {
		rp_cli_errorf("unexpected argument \"%s\"", ops.v[0]);
		rp_sl_free(&ops);
		return 2;
	}
	rp_sl_free(&ops);

	dir = o.dir != NULL ? o.dir : ".";
	if (!o.printsrcinfo && !o.packagelist && !o.geninteg &&
	    o.worker == NULL && o.dir == NULL && !o.has_build_opt &&
	    access("PKGBUILD", F_OK) != 0) {
		usage(stderr);
		return 2;
	}

	if (rp_cmd_load_conf(o.config, &conf, &e) != 0) {
		rp_cli_error(&e);
		return rp_cli_status(e.code);
	}

	if (o.printsrcinfo || o.packagelist || o.geninteg) {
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
		} else if (o.packagelist) {
			for (i = 0; i < r.npkgs; i++) {
				char *f = rp_pmeta_filename(&r.pkgs[i].meta);

				printf("%s\n", f);
				free(f);
			}
		} else {
			struct rp_buf b;

			rp_buf_init(&b);
			rc = rp_build_geninteg(&r, &conf, &b, &e);
			if (rc != 0) {
				rp_cli_error(&e);
				status = rp_cli_status(rc);
			} else if (b.p != NULL) {
				fputs(b.p, stdout);
			}
			rp_buf_free(&b);
		}
		rp_recipe_free(&r);
		rp_conf_free(&conf);
		return status;
	}

	rp_policy_init(&pol);
	if (rp_cmd_load_policy(&conf, o.policy, &pol, &loaded, &e) != 0) {
		rp_cli_error(&e);
		rp_policy_free(&pol);
		rp_conf_free(&conf);
		return rp_cli_status(e.code);
	}

	if (o.worker != NULL) {
		rc = rp_cmd_eval_recipe(&conf, dir, &r, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			rp_recipe_free(&r);
			rp_policy_free(&pol);
			rp_conf_free(&conf);
			return rp_cli_status(rc);
		}
		status = run_worker_mode(&o, &conf, &pol, loaded, &r, dir);
		rp_recipe_free(&r);
		rp_policy_free(&pol);
		rp_conf_free(&conf);
		return status;
	}

	/* Build driver mode. */
	{
		struct rp_driver_opts d;

		memset(&d, 0, sizeof d);
		status = parse_sde(&d.sde);
		if (status != 0) {
			rp_policy_free(&pol);
			rp_conf_free(&conf);
			return status;
		}
		d.recipe_dir = dir;
		d.policy_path = o.policy;
		d.dbpath = o.dbpath;
		d.force = o.force;
		d.clean = o.clean;
		d.cleanbuild = o.cleanbuild;
		d.noextract = o.noextract;
		d.noprepare = o.noprepare;
		d.nobuild = o.nobuild;
		d.nocheck = o.nocheck;
		d.repackage = o.repackage;
		d.noarchive = o.noarchive;
		d.ignorearch = o.ignorearch;
		d.skipchecksums = o.skipchecksums;
		d.verifysource = o.verifysource;
		d.log = o.log;
		d.fs_owner = o.fs_owner;
		d.quiet = o.quiet;

		rp_sl_init(&outfiles);
		rp_sl_init(&warns);
		rc = rp_build_driver(&conf, &pol, loaded, &d, &outfiles,
		    &warns, &e);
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
	}

	rp_policy_free(&pol);
	rp_conf_free(&conf);
	return status;
}
