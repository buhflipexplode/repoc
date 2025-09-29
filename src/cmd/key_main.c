/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * repoc-key: Ed25519 key generation, detached signing, verification and
 * trust store management (ADR 0032).  Options follow pacman-key where the
 * meaning is the same (docs/repoc-design.rst, "The key tool").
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
#include "sig.h"
#include "version.h"

enum {
	K_INIT = 1, K_POPULATE, K_IMPORT, K_LIST, K_DELETE, K_VERIFY,
	K_SIGN, K_GENKEY, K_KEY, K_REPO, K_ROOT, K_CONFIG,
	K_QUIET, K_DEBUG, K_VERSION, K_HELP
};

struct opts {
	int op;
	const char *key;
	const char *root;
	const char *config;
	struct rp_sl repos;
};

static const struct rp_opt defs[] = {
	{ "init", 0, 0, K_INIT },
	{ "populate", 0, 0, K_POPULATE },
	{ "import", 0, 0, K_IMPORT },
	{ "list-keys", 'l', 0, K_LIST },
	{ "delete", 'd', 0, K_DELETE },
	{ "verify", 'v', 0, K_VERIFY },
	{ "sign", 0, 0, K_SIGN },
	{ "generate-key", 0, 0, K_GENKEY },
	{ "key", 0, 1, K_KEY },
	{ "repo", 0, 1, K_REPO },
	{ "root", 'r', 1, K_ROOT },
	{ "config", 0, 1, K_CONFIG },
	{ "quiet", 'q', 0, K_QUIET },
	{ "debug", 0, 0, K_DEBUG },
	{ "version", 'V', 0, K_VERSION },
	{ "help", 'h', 0, K_HELP },
	{ NULL, 0, 0, 0 }
};

static int
on_opt(int id, const char *arg, void *ctx, struct rp_err *e)
{
	struct opts *o = ctx;

	switch (id) {
	case K_INIT:
	case K_POPULATE:
	case K_IMPORT:
	case K_LIST:
	case K_DELETE:
	case K_VERIFY:
	case K_SIGN:
	case K_GENKEY:
	case K_VERSION:
	case K_HELP:
		if (o->op != 0 && o->op != id)
			return rp_err_set(e, RP_E_USAGE, NULL,
			    "only one operation may be given");
		o->op = id;
		break;
	case K_KEY:
		o->key = arg;
		break;
	case K_REPO:
		rp_sl_add(&o->repos, arg);
		break;
	case K_ROOT:
		o->root = arg;
		break;
	case K_CONFIG:
		o->config = arg;
		break;
	case K_QUIET:
		rp_quiet = 1;
		break;
	case K_DEBUG:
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
	    "usage: repoc-key --init [-r ROOT]\n"
	    "       repoc-key --populate [-r ROOT] [keyring-dir]\n"
	    "       repoc-key --import [--repo REPO]... [-r ROOT] <pub-file>\n"
	    "       repoc-key -l | --list-keys [-r ROOT]\n"
	    "       repoc-key -d | --delete [-r ROOT] <key-id>\n"
	    "       repoc-key -v | --verify [--repo REPO] [-r ROOT] <file> [sig]\n"
	    "       repoc-key --sign --key <secret-key> <file>\n"
	    "       repoc-key --generate-key [--key <secret-key>] [secret-key [comment]]\n"
	    "       repoc-key -V | -h\n");
}

static int
read_line_fd(int fd, char *buf, size_t sz)
{
	size_t n = 0;

	while (n + 1 < sz) {
		char c;
		ssize_t r = read(fd, &c, 1);

		if (r <= 0)
			break;
		if (c == '\n')
			break;
		buf[n++] = c;
	}
	while (n > 0 && buf[n - 1] == '\r')
		n--;
	buf[n] = '\0';
	return (int)n;
}

static int
read_passphrase(const char *prompt, int confirm, char *out, size_t sz,
    struct rp_err *e)
{
	if (!isatty(0)) {
		if (read_line_fd(0, out, sz) <= 0)
			return rp_err_set(e, RP_E_USAGE, NULL,
			    "empty passphrase on standard input");
		return 0;
	}
	{
		int fd = open("/dev/tty", O_RDWR | O_CLOEXEC);
		struct termios oldt, newt;
		char again[512];
		int ok = 0;

		if (fd < 0)
			return rp_err_sys(e, RP_E_SYSTEM, "/dev/tty",
			    "cannot open terminal for passphrase");
		if (tcgetattr(fd, &oldt) != 0) {
			close(fd);
			return rp_err_sys(e, RP_E_SYSTEM, "/dev/tty",
			    "cannot query terminal settings");
		}
		newt = oldt;
		newt.c_lflag &= ~(tcflag_t)ECHO;
		tcsetattr(fd, TCSANOW, &newt);
		if (write(fd, prompt, strlen(prompt)) >= 0) {
			read_line_fd(fd, out, sz);
			if (write(fd, "\n", 1) >= 0)
				ok = 1;
		}
		if (ok && confirm) {
			const char *p2 = "Confirm passphrase: ";

			if (write(fd, p2, strlen(p2)) >= 0) {
				read_line_fd(fd, again, sizeof again);
				if (write(fd, "\n", 1) < 0)
					ok = 0;
			} else {
				ok = 0;
			}
		}
		tcsetattr(fd, TCSANOW, &oldt);
		close(fd);
		if (!ok || out[0] == '\0') {
			memset(again, 0, sizeof again);
			return rp_err_set(e, RP_E_USAGE, NULL,
			    "passphrase must not be empty");
		}
		if (confirm && strcmp(out, again) != 0) {
			memset(out, 0, sz);
			memset(again, 0, sizeof again);
			return rp_err_set(e, RP_E_USAGE, NULL,
			    "passphrases do not match");
		}
		memset(again, 0, sizeof again);
		return 0;
	}
}

static int
cmd_list(const char *tdir, struct rp_err *e)
{
	struct rp_truststore ts;
	size_t i, j;
	int rc;

	rc = rp_trust_load_dir(tdir, &ts, e);
	if (rc != 0)
		return rc;
	for (i = 0; i < ts.nkeys; i++) {
		const struct rp_pubkey_ent *k = &ts.keys[i];
		const struct rp_trust_ent *tr =
		    rp_trust_find_trusted(&ts, k->keyid);
		int rev = rp_trust_is_revoked(&ts, k->keyid);

		printf("%s\t", k->keyid_hex);
		if (rev) {
			printf("REVOKED");
		} else if (tr != NULL && tr->repos.n > 0) {
			for (j = 0; j < tr->repos.n; j++) {
				if (j > 0)
					putchar(',');
				fputs(tr->repos.v[j], stdout);
			}
		} else {
			printf("-");
		}
		if (tr != NULL && tr->has_expiry)
			printf("\t%04d-%02d-%02d", tr->exp_year, tr->exp_month,
			    tr->exp_day);
		else
			printf("\t-");
		if (k->comment != NULL && k->comment[0] != '\0')
			printf("\t%s", k->comment);
		putchar('\n');
	}
	/* Also show revoked key IDs that are no longer in curve.pub. */
	for (i = 0; i < ts.nrevoked; i++) {
		if (rp_trust_find_key(&ts, ts.revoked[i].keyid) != NULL)
			continue;
		printf("%s\tREVOKED\t-", ts.revoked[i].keyid_hex);
		if (ts.revoked[i].comment != NULL &&
		    ts.revoked[i].comment[0] != '\0')
			printf("\t%s", ts.revoked[i].comment);
		putchar('\n');
	}
	rp_trust_free(&ts);
	return 0;
}

int
main(int argc, char **argv)
{
	struct opts o;
	struct rp_sl ops;
	struct rp_conf conf;
	struct rp_err e;
	const char *root;
	char *tdir = NULL;
	int rc, status = 0;

	rp_prog = "repoc-key";
	memset(&o, 0, sizeof o);
	rp_sl_init(&o.repos);
	rp_sl_init(&ops);
	rc = rp_cli_parse(argc, argv, defs, on_opt, &o, &ops, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		usage(stderr);
		rp_sl_free(&ops);
		rp_sl_free(&o.repos);
		return rp_cli_status(rc);
	}
	if (o.op == K_VERSION) {
		printf("repoc-key %s\n", REPOC_VERSION);
		rp_sl_free(&ops);
		rp_sl_free(&o.repos);
		return 0;
	}
	if (o.op == K_HELP || o.op == 0) {
		usage(o.op == 0 ? stderr : stdout);
		rp_sl_free(&ops);
		rp_sl_free(&o.repos);
		return o.op == 0 ? 2 : 0;
	}

	if (rp_cmd_load_conf(o.config, &conf, &e) != 0) {
		rp_cli_error(&e);
		rp_sl_free(&ops);
		rp_sl_free(&o.repos);
		return rp_cli_status(e.code);
	}
	root = o.root != NULL ? o.root : conf.rootdir;
	tdir = rp_trust_default_dir(root);

	switch (o.op) {
	case K_INIT:
		if (ops.n != 0) {
			rp_cli_errorf("--init takes no operands");
			status = 2;
		} else if ((rc = rp_trust_init_dir(tdir, &e)) != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
		} else if (!rp_quiet) {
			printf("initialized trust store %s\n", tdir);
		}
		break;

	case K_POPULATE:
		if (ops.n > 1) {
			rp_cli_errorf("--populate takes at most one directory");
			status = 2;
		} else {
			char *sdir = ops.n == 1 ? rp_xstrdup(ops.v[0]) :
			    rp_keyring_default_dir(root);

			rc = rp_trust_populate(sdir, tdir, &e);
			if (rc != 0) {
				rp_cli_error(&e);
				status = rp_cli_status(rc);
			} else if (!rp_quiet) {
				printf("populated trust store %s from %s\n",
				    tdir, sdir);
			}
			free(sdir);
		}
		break;

	case K_IMPORT:
		if (ops.n != 1) {
			rp_cli_errorf("--import requires one public key file");
			status = 2;
		} else {
			struct rp_sl ids;
			size_t i;

			rp_sl_init(&ids);
			rc = rp_trust_import_file(tdir, ops.v[0], &o.repos,
			    NULL, &ids, &e);
			if (rc != 0) {
				rp_cli_error(&e);
				status = rp_cli_status(rc);
			} else if (!rp_quiet) {
				for (i = 0; i < ids.n; i++)
					printf("imported %s\n", ids.v[i]);
			}
			rp_sl_free(&ids);
		}
		break;

	case K_LIST:
		if (ops.n != 0) {
			rp_cli_errorf("--list-keys takes no operands");
			status = 2;
		} else if ((rc = cmd_list(tdir, &e)) != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
		}
		break;

	case K_DELETE:
		if (ops.n != 1) {
			rp_cli_errorf("--delete requires one key identifier");
			status = 2;
		} else if ((rc = rp_trust_delete_key(tdir, ops.v[0], &e)) != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
		} else if (!rp_quiet) {
			printf("deleted %s\n", ops.v[0]);
		}
		break;

	case K_VERIFY:
		if (ops.n < 1 || ops.n > 2) {
			rp_cli_errorf("--verify requires <file> [sig]");
			status = 2;
		} else {
			struct rp_truststore ts;
			char signer[17];
			const char *repo = o.repos.n > 0 ? o.repos.v[0] : NULL;

			rc = rp_trust_load_dir(tdir, &ts, &e);
			if (rc == 0)
				rc = rp_sig_verify_file(&ts, ops.v[0],
				    ops.n == 2 ? ops.v[1] : NULL, repo, 0,
				    signer, &e);
			if (rc != 0) {
				rp_cli_error(&e);
				status = rp_cli_status(rc);
			} else if (!rp_quiet) {
				printf("%s: good signature (key %s)\n",
				    ops.v[0], signer);
			}
			rp_trust_free(&ts);
		}
		break;

	case K_SIGN:
		if (ops.n != 1 || o.key == NULL) {
			rp_cli_errorf("--sign requires --key <secret-key> <file>");
			status = 2;
		} else {
			char pass[512], sha512[129];

			rc = read_passphrase("Passphrase: ", 0, pass,
			    sizeof pass, &e);
			if (rc == 0)
				rc = rp_sig_sign_file(ops.v[0], NULL, o.key,
				    pass, sha512, &e);
			memset(pass, 0, sizeof pass);
			if (rc != 0) {
				rp_cli_error(&e);
				status = rp_cli_status(rc);
			} else if (!rp_quiet) {
				printf("sha512 %s  %s\n", sha512, ops.v[0]);
				printf("wrote %s.sig\n", ops.v[0]);
			}
		}
		break;

	case K_GENKEY:
		{
			const char *sec = o.key != NULL ? o.key :
			    (ops.n >= 1 ? ops.v[0] : NULL);
			const char *comment = NULL;
			char *pub = NULL;
			char pass[512], idhex[17];

			if (o.key != NULL && ops.n >= 1)
				comment = ops.v[0];
			else if (o.key == NULL && ops.n >= 2)
				comment = ops.v[1];

			if (sec == NULL) {
				rp_cli_errorf("--generate-key requires an output "
				    "key path (or --key <path>)");
				status = 2;
				break;
			}
			rc = read_passphrase("New key passphrase: ", 1, pass,
			    sizeof pass, &e);
			if (rc == 0) {
				pub = rp_xprintf("%s.pub", sec);
				rc = rp_sig_keygen(sec, pub, pass, comment,
				    idhex, &e);
			}
			memset(pass, 0, sizeof pass);
			if (rc != 0) {
				rp_cli_error(&e);
				status = rp_cli_status(rc);
			} else if (!rp_quiet) {
				printf("generated key %s (%s, %s)\n",
				    idhex, sec, pub);
			}
			free(pub);
		}
		break;
	}

	free(tdir);
	rp_conf_free(&conf);
	rp_sl_free(&ops);
	rp_sl_free(&o.repos);
	return status;
}
