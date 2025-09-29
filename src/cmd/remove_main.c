/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * repoc-remove: removes entries by package name from a repository sync
 * database and its companion file database.
 * docs/repoc-design.rst, "The database commands" and "Updating a database".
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
#include "sig.h"
#include "version.h"

enum {
	R_QUIET = 1, R_NOCOLOR, R_SIGN, R_KEY, R_VERIFY, R_REMOVE, R_WAIT,
	R_CONFIG, R_POLICY, R_REPO, R_ROOT, R_DEBUG, R_VERSION, R_HELP
};

struct opts {
	int sign;
	const char *key;
	int verify;
	int remove_files;
	int wait_lock;
	const char *config;
	const char *policy;
	const char *repo;
	const char *root;
	int version, help;
};

static const struct rp_opt defs[] = {
	{ "quiet", 'q', 0, R_QUIET },
	{ "nocolor", 0, 0, R_NOCOLOR },
	{ "sign", 's', 0, R_SIGN },
	{ "key", 'k', 1, R_KEY },
	{ "verify", 'v', 0, R_VERIFY },
	{ "remove", 'R', 0, R_REMOVE },
	{ "wait-for-lock", 'w', 0, R_WAIT },
	{ "config", 0, 1, R_CONFIG },
	{ "policy", 0, 1, R_POLICY },
	{ "repo", 0, 1, R_REPO },
	{ "root", 'r', 1, R_ROOT },
	{ "debug", 0, 0, R_DEBUG },
	{ "version", 'V', 0, R_VERSION },
	{ "help", 'h', 0, R_HELP },
	{ NULL, 0, 0, 0 }
};

static int
on_opt(int id, const char *arg, void *ctx, struct rp_err *e)
{
	struct opts *o = ctx;

	(void)e;
	switch (id) {
	case R_QUIET:
		rp_quiet = 1;
		break;
	case R_SIGN:
		o->sign = 1;
		break;
	case R_KEY:
		o->key = arg;
		break;
	case R_VERIFY:
		o->verify = 1;
		break;
	case R_REMOVE:
		o->remove_files = 1;
		break;
	case R_WAIT:
		o->wait_lock = 1;
		break;
	case R_CONFIG:
		o->config = arg;
		break;
	case R_POLICY:
		o->policy = arg;
		break;
	case R_REPO:
		o->repo = arg;
		break;
	case R_ROOT:
		o->root = arg;
		break;
	case R_DEBUG:
		rp_debug = 1;
		break;
	case R_VERSION:
		o->version = 1;
		break;
	case R_HELP:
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
	    "usage: repoc-remove [options] <db-file> <name>...\n"
	    "Options: -s --sign, -k --key FILE, -v --verify, -R --remove,\n"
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

int
main(int argc, char **argv)
{
	struct opts o;
	struct rp_sl ops, to_remove;
	struct rp_conf conf;
	struct rp_policy pol;
	struct rp_truststore ts;
	struct rp_db db;
	struct rp_err e;
	const char *db_path, *repo, *root;
	char repobuf[128], pass[512];
	char *lock_path = NULL, *sync_link = NULL, *files_path = NULL;
	char *files_link = NULL, *tdir = NULL, *db_dir = NULL;
	int loaded_pol = 0, is_recipes = 0, is_core = 0, have_lock = 0;
	int rc, status = 0;
	size_t i;

	rp_prog = "repoc-remove";
	memset(&o, 0, sizeof o);
	memset(pass, 0, sizeof pass);
	rp_sl_init(&ops);
	rp_sl_init(&to_remove);
	rc = rp_cli_parse(argc, argv, defs, on_opt, &o, &ops, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		usage(stderr);
		rp_sl_free(&ops);
		return rp_cli_status(rc);
	}
	if (o.version) {
		printf("repoc-remove %s\n", REPOC_VERSION);
		rp_sl_free(&ops);
		return 0;
	}
	if (o.help) {
		usage(stdout);
		rp_sl_free(&ops);
		return 0;
	}
	if (ops.n < 2) {
		rp_cli_errorf("expected <db-file> and at least one package name");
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
	lock_path = rp_xprintf("%s.lck", db_path);
	rc = rp_db_lock_take(lock_path, o.wait_lock, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		status = rp_cli_status(rc);
		goto done_ts;
	}
	have_lock = 1;

	if (o.verify) {
		rc = rp_sig_verify_file(&ts, db_path, NULL, repo, 0, NULL, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
			goto done_ts;
		}
	}
	{
		const char *read_from = db_path;

		if (!is_recipes && files_path != NULL &&
		    access(files_path, R_OK) == 0)
			read_from = files_path;
		rc = rp_db_read(read_from, repo, 0, &db, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
			goto done_ts;
		}
	}

	for (i = 1; i < ops.n; i++) {
		char *oldf = NULL;

		if (!rp_db_remove_name(&db, ops.v[i], &oldf)) {
			rp_cli_errorf("%s: package not found in %s",
			    ops.v[i], db_path);
			status = 1;
			goto done_db;
		}
		if (o.remove_files && oldf != NULL)
			rp_sl_addown(&to_remove, oldf);
		else
			free(oldf);
		if (!rp_quiet)
			printf("removed %s\n", ops.v[i]);
	}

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

	if (o.remove_files) {
		for (i = 0; i < to_remove.n; i++) {
			char *p = rp_xprintf("%s/%s", db_dir, to_remove.v[i]);
			char *s = rp_xprintf("%s.sig", p);

			unlink(p);
			unlink(s);
			free(p);
			free(s);
		}
	}

done_db:
	rp_db_free(&db);
done_ts:
	if (have_lock)
		rp_lock_release(lock_path);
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
	return status;
}
