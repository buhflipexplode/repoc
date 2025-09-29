/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * repoc: -Qk (package/recipe verification with ELF soname and signature
 * checks), -Dk (database verification with signature and core closure checks),
 * -V and -h.  The client operations (-S, -U, -R, -F, -T, -Q queries) belong
 * to work item W8.
 */
#include "posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli.h"
#include "cmdcommon.h"
#include "db.h"
#include "lint.h"
#include "pkg.h"
#include "sig.h"
#include "version.h"

enum {
	O_SYNC = 1, O_UPGRADE, O_REMOVE, O_QUERY, O_FILES, O_DATABASE, O_DEPTEST,
	O_VERSION, O_HELP, O_CHECK, O_CONFIG, O_REPO, O_POLICY, O_ROOT,
	O_QUIET, O_DEBUG, O_VERBOSE, O_IGNORED
};

struct opts {
	int op;
	int check;
	const char *config;
	const char *policy;
	const char *repo;
	const char *root;
};

static const struct rp_opt defs[] = {
	{ "sync", 'S', 0, O_SYNC },
	{ "upgrade", 'U', 0, O_UPGRADE },
	{ "remove", 'R', 0, O_REMOVE },
	{ "query", 'Q', 0, O_QUERY },
	{ "files", 'F', 0, O_FILES },
	{ "database", 'D', 0, O_DATABASE },
	{ "deptest", 'T', 0, O_DEPTEST },
	{ "version", 'V', 0, O_VERSION },
	{ "help", 'h', 0, O_HELP },
	{ "check", 'k', 0, O_CHECK },
	{ "config", 0, 1, O_CONFIG },
	{ "repo", 0, 1, O_REPO },
	{ "policy", 0, 1, O_POLICY },
	{ "root", 'r', 1, O_ROOT },
	{ "quiet", 'q', 0, O_QUIET },
	{ "debug", 0, 0, O_DEBUG },
	{ "verbose", 'v', 0, O_VERBOSE },
	{ "noconfirm", 0, 0, O_IGNORED },
	{ "noprogressbar", 0, 0, O_IGNORED },
	{ "color", 0, 1, O_IGNORED },
	{ NULL, 0, 0, 0 }
};

static int
on_opt(int id, const char *arg, void *ctx, struct rp_err *e)
{
	struct opts *o = ctx;

	switch (id) {
	case O_SYNC:
	case O_UPGRADE:
	case O_REMOVE:
	case O_QUERY:
	case O_FILES:
	case O_DATABASE:
	case O_DEPTEST:
	case O_VERSION:
	case O_HELP:
		if (o->op != 0 && o->op != id)
			return rp_err_set(e, RP_E_USAGE, NULL,
			    "only one operation may be given");
		o->op = id;
		break;
	case O_CHECK:
		o->check++;
		break;
	case O_CONFIG:
		o->config = arg;
		break;
	case O_REPO:
		o->repo = arg;
		break;
	case O_POLICY:
		o->policy = arg;
		break;
	case O_ROOT:
		o->root = arg;
		break;
	case O_QUIET:
		rp_quiet = 1;
		break;
	case O_DEBUG:
		rp_debug = 1;
		break;
	default:
		break;
	}
	return 0;
}

static void
usage(FILE *f)
{
	fprintf(f,
	    "usage: repoc -Qk [--repo NAME] [--policy FILE] [--config FILE] "
	    "[-r ROOT] <file>...\n"
	    "       repoc -Dk [--repo NAME] [--policy FILE] [--config FILE] "
	    "[-r ROOT] <db-file>...\n"
	    "       repoc -V | -h\n"
	    "The operations -S -U -R -F -T and the queries of -Q belong to "
	    "work item W8.\n");
}

static void
print_warnings(const char *file, const struct rp_pkgfile *p)
{
	size_t i;

	for (i = 0; i < p->warnings.n; i++)
		rp_cli_warn("%s: %s", file, p->warnings.v[i]);
}

static int
effective_siglevel(const struct rp_conf *conf, const char *repo, int kind,
    int is_local)
{
	const char *spec = NULL;

	if (is_local) {
		spec = conf->localfilesiglevel;
	} else {
		if (repo != NULL) {
			const struct rp_repo_conf *rc = rp_conf_repo(conf, repo);

			if (rc != NULL && rc->siglevel != NULL)
				spec = rc->siglevel;
		}
		if (spec == NULL)
			spec = conf->siglevel;
	}
	return rp_siglevel_for(spec, kind);
}

static int
cmd_check_pkg(const struct opts *o, const struct rp_sl *files)
{
	size_t i;
	int status = 0;
	struct rp_conf conf;
	struct rp_policy pol;
	struct rp_truststore ts;
	struct rp_err e;
	const char *root;
	char *tdir;
	int loaded = 0;

	if (files->n == 0) {
		rp_cli_errorf("no package file was given");
		return 2;
	}
	if (rp_cmd_load_conf(o->config, &conf, &e) != 0) {
		rp_cli_error(&e);
		return rp_cli_status(e.code);
	}
	rp_policy_init(&pol);
	if (o->repo != NULL &&
	    rp_cmd_load_policy(&conf, o->policy, &pol, &loaded, &e) != 0) {
		rp_cli_error(&e);
		rp_conf_free(&conf);
		return rp_cli_status(e.code);
	}
	root = o->root != NULL ? o->root : conf.rootdir;
	tdir = rp_trust_default_dir(root);
	if (rp_trust_load_dir(tdir, &ts, &e) != 0) {
		rp_cli_error(&e);
		free(tdir);
		if (loaded)
			rp_policy_free(&pol);
		rp_conf_free(&conf);
		return rp_cli_status(e.code);
	}
	free(tdir);

	for (i = 0; i < files->n; i++) {
		struct rp_pkgfile p;
		int siglvl = effective_siglevel(&conf, o->repo, RP_SIG_PACKAGE,
		    o->repo == NULL);
		int sigst = RP_SIG_SKIPPED;
		int rc;

		/*
		 * For Optional local files when no Curve trust store has keys
		 * (e.g. foreign Arch packages with OpenPGP .sig files), skip
		 * signature verification; Required always checks and fails.
		 */
		if (siglvl == RP_SIG_REQUIRED ||
		    (siglvl == RP_SIG_OPTIONAL && ts.nkeys > 0)) {
			rc = rp_sig_check_file(&ts, siglvl, files->v[i], NULL,
			    o->repo, 0, &sigst, &e);
			if (rc != 0) {
				rp_cli_error(&e);
				if (status == 0)
					status = rp_cli_status(rc);
				continue;
			}
		}

		rc = rp_pkg_read(files->v[i],
		    loaded ? RP_PKG_SCAN_ELF : 0,
		    loaded ? rp_cmd_keep_cb : NULL,
		    loaded ? &pol : NULL, &p, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			if (status == 0)
				status = rp_cli_status(rc);
			continue;
		}
		print_warnings(files->v[i], &p);
		if (loaded) {
			struct rp_sl errs, warns;
			struct rp_verdict v;
			size_t k;
			int is_core = strcmp(o->repo, "core") == 0;

			rp_sl_init(&errs);
			rp_sl_init(&warns);
			rp_verdict_init(&v);
			rp_lint_package(&pol, &p.meta, &p.ents, rp_cmd_head_pkg,
			    &p, conf.allow.n > 0 ? &conf.allow : NULL, is_core,
			    &errs, &warns, &v);
			rp_lint_sonames(&p.meta, &p.elfs, is_core, &errs,
			    &warns);
			for (k = 0; k < warns.n; k++)
				rp_cli_warn("%s: %s", files->v[i], warns.v[k]);
			for (k = 0; k < errs.n; k++)
				rp_cli_errorf("%s: %s", files->v[i], errs.v[k]);
			if (errs.n > 0 && status == 0)
				status = rp_cli_status(RP_E_POLICY);
			rp_sl_free(&errs);
			rp_sl_free(&warns);
			rp_verdict_free(&v);
		}
		if (!rp_quiet)
			printf("%s: ok (%s %s, %lu entries%s)\n", files->v[i],
			    p.meta.name, p.meta.version,
			    (unsigned long)p.ents.n,
			    sigst == RP_SIG_VERIFIED ? ", ed25519" : "");
		rp_pkgfile_free(&p);
	}
	rp_trust_free(&ts);
	if (loaded)
		rp_policy_free(&pol);
	rp_conf_free(&conf);
	return status;
}

static int
cmd_check_db(const struct opts *o, const struct rp_sl *files)
{
	size_t i;
	int status = 0;
	struct rp_conf conf;
	struct rp_policy pol;
	struct rp_truststore ts;
	struct rp_err e;
	const char *root;
	char *tdir;
	int loaded = 0;

	if (files->n == 0) {
		rp_cli_errorf("no database file was given");
		return 2;
	}
	if (rp_cmd_load_conf(o->config, &conf, &e) != 0) {
		rp_cli_error(&e);
		return rp_cli_status(e.code);
	}
	rp_policy_init(&pol);
	if (rp_cmd_load_policy(&conf, o->policy, &pol, &loaded, &e) != 0) {
		rp_cli_error(&e);
		rp_conf_free(&conf);
		return rp_cli_status(e.code);
	}
	root = o->root != NULL ? o->root : conf.rootdir;
	tdir = rp_trust_default_dir(root);
	if (rp_trust_load_dir(tdir, &ts, &e) != 0) {
		rp_cli_error(&e);
		free(tdir);
		if (loaded)
			rp_policy_free(&pol);
		rp_conf_free(&conf);
		return rp_cli_status(e.code);
	}
	free(tdir);

	for (i = 0; i < files->n; i++) {
		struct rp_db db;
		char repobuf[128];
		const char *repo = o->repo != NULL ? o->repo :
		    rp_cmd_repo_from_db(files->v[i], repobuf, sizeof repobuf);
		int siglvl = effective_siglevel(&conf, repo, RP_SIG_DATABASE, 0);
		int sigst = RP_SIG_SKIPPED;
		int rc;

		if (siglvl != RP_SIG_NEVER) {
			rc = rp_sig_check_file(&ts, siglvl, files->v[i], NULL,
			    repo, 0, &sigst, &e);
			if (rc != 0) {
				rp_cli_error(&e);
				if (status == 0)
					status = rp_cli_status(rc);
				continue;
			}
		}

		rc = rp_db_read(files->v[i], repo, 0, &db, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			if (status == 0)
				status = rp_cli_status(rc);
			continue;
		}

		if (loaded && strcmp(repo, "core") == 0) {
			struct rp_sl report;
			size_t k;

			rp_sl_init(&report);
			rc = rp_db_verify_core(&db, &pol, NULL, 0, &report, &e);
			for (k = 0; k < report.n; k++)
				rp_cli_errorf("%s: %s", files->v[i],
				    report.v[k]);
			rp_sl_free(&report);
			if (rc != 0) {
				rp_cli_error(&e);
				if (status == 0)
					status = rp_cli_status(rc);
				rp_db_free(&db);
				continue;
			}
		}

		if (!rp_quiet)
			printf("%s: ok (%s, %lu packages%s)\n", files->v[i],
			    repo, (unsigned long)db.n,
			    sigst == RP_SIG_VERIFIED ? ", ed25519" : "");
		rp_db_free(&db);
	}
	rp_trust_free(&ts);
	if (loaded)
		rp_policy_free(&pol);
	rp_conf_free(&conf);
	return status;
}

int
main(int argc, char **argv)
{
	struct opts o;
	struct rp_sl ops;
	struct rp_err e;
	int rc, status;

	memset(&o, 0, sizeof o);
	rp_sl_init(&ops);
	rc = rp_cli_parse(argc, argv, defs, on_opt, &o, &ops, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		usage(stderr);
		rp_sl_free(&ops);
		return rp_cli_status(rc);
	}
	if (o.op == O_VERSION) {
		printf("repoc %s\n", REPOC_VERSION);
		status = 0;
	} else if (o.op == O_HELP || o.op == 0) {
		usage(o.op == 0 ? stderr : stdout);
		status = o.op == 0 ? 2 : 0;
	} else if (o.op == O_QUERY && o.check > 0) {
		status = cmd_check_pkg(&o, &ops);
	} else if (o.op == O_DATABASE && o.check > 0) {
		status = cmd_check_db(&o, &ops);
	} else {
		rp_cli_errorf("this operation is not available in this version "
		    "(work item W8)");
		status = 1;
	}
	rp_sl_free(&ops);
	return status;
}
