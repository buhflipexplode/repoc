/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * repoc-add: adds package files or recipe archives to a repository sync
 * database (<repo>.db.tar.zst) and companion file database
 * (<repo>.files.tar.zst).  docs/repoc-design.rst, "The database commands"
 * and "Updating a database".
 */
#include "posix.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include "cli.h"
#include "cmdcommon.h"
#include "db.h"
#include "lint.h"
#include "pkg.h"
#include "sig.h"
#include "vercmp.h"
#include "version.h"

enum {
	A_NEW = 1, A_PREVENT, A_INCSIGS, A_QUIET, A_NOCOLOR, A_SIGN,
	A_KEY, A_VERIFY, A_REMOVE, A_WAIT, A_CONFIG, A_POLICY, A_REPO,
	A_ROOT, A_DEBUG, A_VERSION, A_HELP
};

struct opts {
	int only_new;
	int prevent_downgrade;
	int include_sigs;
	int sign;
	const char *key;
	int verify;
	int remove_old;
	int wait_lock;
	const char *config;
	const char *policy;
	const char *repo;
	const char *root;
	int version, help;
};

static const struct rp_opt defs[] = {
	{ "new", 'n', 0, A_NEW },
	{ "prevent-downgrade", 'p', 0, A_PREVENT },
	{ "include-sigs", 0, 0, A_INCSIGS },
	{ "quiet", 'q', 0, A_QUIET },
	{ "nocolor", 0, 0, A_NOCOLOR },
	{ "sign", 's', 0, A_SIGN },
	{ "key", 'k', 1, A_KEY },
	{ "verify", 'v', 0, A_VERIFY },
	{ "remove", 'R', 0, A_REMOVE },
	{ "wait-for-lock", 'w', 0, A_WAIT },
	{ "config", 0, 1, A_CONFIG },
	{ "policy", 0, 1, A_POLICY },
	{ "repo", 0, 1, A_REPO },
	{ "root", 'r', 1, A_ROOT },
	{ "debug", 0, 0, A_DEBUG },
	{ "version", 'V', 0, A_VERSION },
	{ "help", 'h', 0, A_HELP },
	{ NULL, 0, 0, 0 }
};

static int
on_opt(int id, const char *arg, void *ctx, struct rp_err *e)
{
	struct opts *o = ctx;

	(void)e;
	switch (id) {
	case A_NEW:
		o->only_new = 1;
		break;
	case A_PREVENT:
		o->prevent_downgrade = 1;
		break;
	case A_INCSIGS:
		o->include_sigs = 1;
		break;
	case A_QUIET:
		rp_quiet = 1;
		break;
	case A_SIGN:
		o->sign = 1;
		break;
	case A_KEY:
		o->key = arg;
		break;
	case A_VERIFY:
		o->verify = 1;
		break;
	case A_REMOVE:
		o->remove_old = 1;
		break;
	case A_WAIT:
		o->wait_lock = 1;
		break;
	case A_CONFIG:
		o->config = arg;
		break;
	case A_POLICY:
		o->policy = arg;
		break;
	case A_REPO:
		o->repo = arg;
		break;
	case A_ROOT:
		o->root = arg;
		break;
	case A_DEBUG:
		rp_debug = 1;
		break;
	case A_VERSION:
		o->version = 1;
		break;
	case A_HELP:
		o->help = 1;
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
	    "usage: repoc-add [options] <db-file> <package-or-recipe-archive>...\n"
	    "Options: -n --new, -p --prevent-downgrade, --include-sigs,\n"
	    "         -s --sign, -k --key FILE, -v --verify, -R --remove,\n"
	    "         -w --wait-for-lock, --repo NAME, --config FILE,\n"
	    "         --policy FILE, -r --root DIR, -q --quiet, -V, -h.\n");
}

static int
read_passphrase(char *out, size_t sz, struct rp_err *e)
{
	size_t n = 0;

	if (!isatty(0)) {
		while (n + 1 < sz) {
			char c;
			ssize_t r = read(0, &c, 1);

			if (r <= 0 || c == '\n')
				break;
			out[n++] = c;
		}
		while (n > 0 && out[n - 1] == '\r')
			n--;
		out[n] = '\0';
		if (n == 0)
			return rp_err_set(e, RP_E_USAGE, NULL,
			    "empty passphrase on standard input");
		return 0;
	}
	{
		int fd = open("/dev/tty", O_RDWR | O_CLOEXEC);
		struct termios oldt, newt;
		const char *p = "Key passphrase: ";

		if (fd < 0 || tcgetattr(fd, &oldt) != 0) {
			if (fd >= 0)
				close(fd);
			return rp_err_sys(e, RP_E_SYSTEM, "/dev/tty",
			    "cannot read passphrase from terminal");
		}
		newt = oldt;
		newt.c_lflag &= ~(tcflag_t)ECHO;
		tcsetattr(fd, TCSANOW, &newt);
		if (write(fd, p, strlen(p)) >= 0) {
			while (n + 1 < sz) {
				char c;
				ssize_t r = read(fd, &c, 1);

				if (r <= 0 || c == '\n')
					break;
				out[n++] = c;
			}
			if (write(fd, "\n", 1) < 0)
				n = 0;
		}
		tcsetattr(fd, TCSANOW, &oldt);
		close(fd);
		out[n] = '\0';
		if (n == 0)
			return rp_err_set(e, RP_E_USAGE, NULL,
			    "empty passphrase");
		return 0;
	}
}

static void
unlink_old_pkg(const char *db_dir, const char *filename)
{
	char *p = rp_xprintf("%s/%s", db_dir, filename);
	char *s = rp_xprintf("%s.sig", p);

	unlink(p);
	unlink(s);
	free(p);
	free(s);
}

int
main(int argc, char **argv)
{
	struct opts o;
	struct rp_sl ops, to_remove, added_files;
	struct rp_conf conf;
	struct rp_policy pol;
	struct rp_truststore ts;
	struct rp_db db;
	struct rp_err e;
	const char *db_path, *repo, *root;
	char repobuf[128];
	char *lock_path = NULL, *sync_link = NULL, *files_path = NULL;
	char *files_link = NULL, *tdir = NULL, *db_dir = NULL;
	char pass[512];
	int loaded_pol = 0, is_recipes = 0, is_core = 0, have_lock = 0;
	int rc, status = 0;
	size_t i;

	rp_prog = "repoc-add";
	memset(&o, 0, sizeof o);
	memset(pass, 0, sizeof pass);
	rp_sl_init(&ops);
	rp_sl_init(&to_remove);
	rp_sl_init(&added_files);
	rc = rp_cli_parse(argc, argv, defs, on_opt, &o, &ops, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		usage(stderr);
		rp_sl_free(&ops);
		return rp_cli_status(rc);
	}
	if (o.version) {
		printf("repoc-add %s\n", REPOC_VERSION);
		rp_sl_free(&ops);
		return 0;
	}
	if (o.help) {
		usage(stdout);
		rp_sl_free(&ops);
		return 0;
	}
	if (ops.n < 2) {
		rp_cli_errorf("expected <db-file> and at least one package or "
		    "recipe archive");
		usage(stderr);
		rp_sl_free(&ops);
		return 2;
	}
	if (o.sign && o.key == NULL) {
		rp_cli_errorf("--sign requires -k / --key <secret-key>");
		rp_sl_free(&ops);
		return 2;
	}
	if (o.sign) {
		rc = read_passphrase(pass, sizeof pass, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			rp_sl_free(&ops);
			return rp_cli_status(rc);
		}
	}

	if (rp_cmd_load_conf(o.config, &conf, &e) != 0) {
		rp_cli_error(&e);
		status = rp_cli_status(e.code);
		goto done_early;
	}
	rp_policy_init(&pol);
	if (rp_cmd_load_policy(&conf, o.policy, &pol, &loaded_pol, &e) != 0) {
		rp_cli_error(&e);
		status = rp_cli_status(e.code);
		goto done_conf;
	}
	root = o.root != NULL ? o.root : conf.rootdir;
	tdir = rp_trust_default_dir(root);
	if (rp_trust_load_dir(tdir, &ts, &e) != 0) {
		rp_cli_error(&e);
		status = rp_cli_status(e.code);
		goto done_pol;
	}

	db_path = ops.v[0];
	repo = o.repo != NULL ? o.repo :
	    rp_cmd_repo_from_db(db_path, repobuf, sizeof repobuf);
	is_core = strcmp(repo, "core") == 0;
	if (loaded_pol && rp_policy_repo_kind(&pol, repo) == RP_REPO_RECIPES)
		is_recipes = 1;

	rp_db_derive_paths(db_path, &sync_link, &files_path, &files_link);
	db_dir = rp_dirname(db_path);
	if (rp_mkdir_p(db_dir, 0755, &e) != 0) {
		rp_cli_error(&e);
		status = rp_cli_status(e.code);
		goto done_ts;
	}

	lock_path = rp_xprintf("%s.lck", db_path);
	rc = rp_db_lock_take(lock_path, o.wait_lock, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		status = rp_cli_status(rc);
		goto done_ts;
	}
	have_lock = 1;

	rp_db_init(&db, repo);
	if (access(db_path, F_OK) == 0) {
		const char *read_from = db_path;

		if (o.verify) {
			rc = rp_sig_verify_file(&ts, db_path, NULL, repo, 0,
			    NULL, &e);
			if (rc != 0) {
				rp_cli_error(&e);
				status = rp_cli_status(rc);
				goto done_db;
			}
		}
		if (!is_recipes && files_path != NULL &&
		    access(files_path, R_OK) == 0)
			read_from = files_path;
		rp_db_free(&db);
		rc = rp_db_read(read_from, repo, 0, &db, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
			goto done_db;
		}
	}

	for (i = 1; i < ops.n; i++) {
		const char *f = ops.v[i];
		struct rp_pkgfile pf;
		struct rp_dbent ent;
		char *sigp = rp_xprintf("%s.sig", f);
		char *pt = NULL, *orig = NULL, *replaced = NULL;
		int is_src = 0;
		long prev;

		if (o.include_sigs && access(sigp, R_OK) != 0) {
			rp_cli_errorf("%s: --include-sigs set, but %s is missing",
			    f, sigp);
			free(sigp);
			status = rp_cli_status(RP_E_VERIFY);
			goto done_db;
		}
		if (access(sigp, F_OK) == 0 && ts.nkeys > 0) {
			rc = rp_sig_verify_file(&ts, f, sigp, repo, 0, NULL, &e);
			if (rc != 0) {
				rp_cli_error(&e);
				free(sigp);
				status = rp_cli_status(rc);
				goto done_db;
			}
		}
		free(sigp);

		rc = rp_pkg_read(f, RP_PKG_SCAN_ELF,
		    loaded_pol ? rp_cmd_keep_cb : NULL,
		    loaded_pol ? &pol : NULL, &pf, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
			goto done_db;
		}

		pt = rp_pmeta_xdata(&pf.meta, "pkgtype");
		is_src = pt != NULL && strcmp(pt, "src") == 0;
		orig = rp_pmeta_xdata(&pf.meta, "origin");
		free(pt);

		if (is_recipes && !is_src) {
			rp_cli_errorf("%s: repository \"%s\" accepts recipe "
			    "archives only, not binary packages", f, repo);
			free(orig);
			rp_pkgfile_free(&pf);
			status = rp_cli_status(RP_E_POLICY);
			goto done_db;
		}
		if (!is_recipes && is_src) {
			rp_cli_errorf("%s: repository \"%s\" is binary and "
			    "refuses recipe archives", f, repo);
			free(orig);
			rp_pkgfile_free(&pf);
			status = rp_cli_status(RP_E_POLICY);
			goto done_db;
		}
		if (!is_recipes && orig != NULL && strcmp(orig, "recipes") == 0) {
			rp_cli_errorf("%s: package originated from a "
			    "recipes-only repository and cannot enter \"%s\"",
			    f, repo);
			free(orig);
			rp_pkgfile_free(&pf);
			status = rp_cli_status(RP_E_POLICY);
			goto done_db;
		}
		free(orig);

		if (is_core && loaded_pol) {
			struct rp_sl errs, warns;
			struct rp_verdict v;
			size_t k;

			rp_sl_init(&errs);
			rp_sl_init(&warns);
			rp_verdict_init(&v);
			rp_lint_package(&pol, &pf.meta, &pf.ents,
			    rp_cmd_head_pkg, &pf, NULL, 1, &errs, &warns, &v);
			rp_lint_sonames(&pf.meta, &pf.elfs, 1, &errs, &warns);
			for (k = 0; k < warns.n; k++)
				rp_cli_warn("%s: %s", f, warns.v[k]);
			for (k = 0; k < errs.n; k++)
				rp_cli_errorf("%s: %s", f, errs.v[k]);
			rp_verdict_free(&v);
			rp_sl_free(&warns);
			if (errs.n > 0) {
				rp_sl_free(&errs);
				rp_pkgfile_free(&pf);
				status = rp_cli_status(RP_E_POLICY);
				goto done_db;
			}
			rp_sl_free(&errs);
		}

		prev = rp_db_find(&db, pf.meta.name);
		if (prev >= 0) {
			if (o.only_new) {
				if (!rp_quiet)
					printf("skipping %s (already present)\n",
					    pf.meta.name);
				rp_pkgfile_free(&pf);
				continue;
			}
			if (o.prevent_downgrade &&
			    rp_vercmp(pf.meta.version,
			    db.e[prev].meta.version) < 0) {
				rp_cli_errorf("%s: refusing downgrade of %s "
				    "from %s to %s", f, pf.meta.name,
				    db.e[prev].meta.version, pf.meta.version);
				rp_pkgfile_free(&pf);
				status = rp_cli_status(RP_E_VERIFY);
				goto done_db;
			}
		}

		rc = rp_db_ent_from_pkg(&pf, f, repo, &ent, &e);
		rp_pkgfile_free(&pf);
		if (rc != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
			goto done_db;
		}
		rp_sl_add(&added_files, ent.filename);
		rp_db_upsert(&db, &ent, &replaced);
		if (o.remove_old && replaced != NULL &&
		    strcmp(replaced, ent.filename) != 0)
			rp_sl_addown(&to_remove, replaced);
		else
			free(replaced);
		if (!rp_quiet)
			printf("added %s %s\n", ent.meta.name, ent.meta.version);
		rp_dbent_free(&ent);
	}

	/* Closure check for core before writing the database. */
	if (is_core && loaded_pol) {
		struct rp_sl report;
		size_t k;

		rp_sl_init(&report);
		rc = rp_db_verify_core(&db, &pol, NULL, 0, &report, &e);
		for (k = 0; k < report.n; k++)
			rp_cli_errorf("closure: %s", report.v[k]);
		rp_sl_free(&report);
		if (rc != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
			goto done_db;
		}
	}

	rc = rp_db_write(&db, db_path, 0, &e);
	if (rc == 0 && sync_link != NULL)
		rc = rp_db_link_alias(db_path, sync_link, &e);
	if (rc == 0 && !is_recipes && files_path != NULL) {
		rc = rp_db_write(&db, files_path, 1, &e);
		if (rc == 0 && files_link != NULL)
			rc = rp_db_link_alias(files_path, files_link, &e);
	}
	if (rc == 0 && o.sign) {
		rc = rp_sig_sign_file(db_path, NULL, o.key, pass, NULL, &e);
		if (rc == 0 && sync_link != NULL) {
			char *s_tgt = rp_xprintf("%s.sig", db_path);
			char *s_lnk = rp_xprintf("%s.sig", sync_link);

			rc = rp_db_link_alias(s_tgt, s_lnk, &e);
			free(s_tgt);
			free(s_lnk);
		}
		if (rc == 0 && !is_recipes && files_path != NULL) {
			rc = rp_sig_sign_file(files_path, NULL, o.key, pass,
			    NULL, &e);
			if (rc == 0 && files_link != NULL) {
				char *s_tgt = rp_xprintf("%s.sig", files_path);
				char *s_lnk = rp_xprintf("%s.sig", files_link);

				rc = rp_db_link_alias(s_tgt, s_lnk, &e);
				free(s_tgt);
				free(s_lnk);
			}
		}
	}
	if (rc != 0) {
		rp_cli_error(&e);
		status = rp_cli_status(rc);
		goto done_db;
	}

	if (o.remove_old) {
		for (i = 0; i < to_remove.n; i++)
			if (!rp_sl_has(&added_files, to_remove.v[i]))
				unlink_old_pkg(db_dir, to_remove.v[i]);
	}

done_db:
	rp_db_free(&db);
	if (have_lock)
		rp_lock_release(lock_path);
done_ts:
	rp_trust_free(&ts);
done_pol:
	rp_policy_free(&pol);
done_conf:
	rp_conf_free(&conf);
done_early:
	memset(pass, 0, sizeof pass);
	free(lock_path);
	free(sync_link);
	free(files_path);
	free(files_link);
	free(tdir);
	free(db_dir);
	rp_sl_free(&ops);
	rp_sl_free(&to_remove);
	rp_sl_free(&added_files);
	return status;
}
