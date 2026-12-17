/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cli.h"
#include "test.h"

enum { A = 1, B, C, D, E_ };

struct got {
	int ids[32];
	char args[32][32];
	int n;
};

static const struct rp_opt defs[] = {
	{ "alpha", 'a', 0, A },
	{ "bravo", 'b', 1, B },
	{ "charlie", 'c', 0, C },
	{ "check", 'k', 0, D },
	{ "config", 0, 1, E_ },
	{ NULL, 0, 0, 0 }
};

static int
cb(int id, const char *arg, void *ctx, struct rp_err *e)
{
	struct got *g = ctx;

	(void)e;
	g->ids[g->n] = id;
	snprintf(g->args[g->n], sizeof g->args[0], "%s", arg != NULL ? arg : "");
	g->n++;
	return 0;
}

static int
cb_stop(int id, const char *arg, void *ctx, struct rp_err *e)
{
	(void)arg;
	(void)ctx;
	if (id == C)
		return rp_err_set(e, RP_E_USAGE, NULL, "stopped");
	return 0;
}

static int
parse(struct got *g, struct rp_sl *ops, struct rp_err *e, const char *line)
{
	char *copy = rp_xstrdup(line), *argv[32], *p;
	int argc = 1;

	argv[0] = (char *)"prog";
	for (p = strtok(copy, " "); p != NULL; p = strtok(NULL, " "))
		argv[argc++] = p;
	argv[argc] = NULL;
	g->n = 0;
	rp_sl_init(ops);
	{
		int rc = rp_cli_parse(argc, argv, defs, cb, g, ops, e);

		/* the operands point into copy: duplicate them now */
		{
			struct rp_sl dup;
			size_t i;

			rp_sl_init(&dup);
			for (i = 0; i < ops->n; i++)
				rp_sl_add(&dup, ops->v[i]);
			rp_sl_free(ops);
			*ops = dup;
		}
		free(copy);
		return rc;
	}
}

static void
test_parse(void)
{
	struct got g;
	struct rp_sl ops;
	struct rp_err e;

	CHECK_INT(parse(&g, &ops, &e, "-a x -b val y"), 0);
	CHECK_INT(g.n, 2);
	CHECK_INT(g.ids[0], A);
	CHECK_INT(g.ids[1], B);
	CHECK_STR(g.args[1], "val");
	CHECK_INT(ops.n, 2);
	CHECK_STR(ops.v[0], "x");
	CHECK_STR(ops.v[1], "y");
	rp_sl_free(&ops);

	/* clusters: -ack is three flags; -bval takes its argument */
	CHECK_INT(parse(&g, &ops, &e, "-ack"), 0);
	CHECK_INT(g.n, 3);
	CHECK_INT(g.ids[2], D);
	rp_sl_free(&ops);
	CHECK_INT(parse(&g, &ops, &e, "-abval"), 0);
	CHECK_INT(g.n, 2);
	CHECK_STR(g.args[1], "val");
	rp_sl_free(&ops);
	CHECK_INT(parse(&g, &ops, &e, "-kb v"), 0);
	CHECK_STR(g.args[1], "v");
	rp_sl_free(&ops);

	/* long options: --name=value, --name value, abbreviation */
	CHECK_INT(parse(&g, &ops, &e, "--bravo=1 --config f --al"), 0);
	CHECK_INT(g.n, 3);
	CHECK_STR(g.args[0], "1");
	CHECK_STR(g.args[1], "f");
	CHECK_INT(g.ids[2], A);
	rp_sl_free(&ops);
	CHECK_INT(parse(&g, &ops, &e, "--ch"), RP_E_USAGE);   /* charlie or check */
	CHECK(strstr(e.msg, "ambiguous") != NULL);
	rp_sl_free(&ops);
	CHECK_INT(parse(&g, &ops, &e, "--che"), 0);
	CHECK_INT(g.ids[0], D);
	rp_sl_free(&ops);

	/* "--" and "-" */
	CHECK_INT(parse(&g, &ops, &e, "-a -- -b -c"), 0);
	CHECK_INT(g.n, 1);
	CHECK_INT(ops.n, 2);
	CHECK_STR(ops.v[0], "-b");
	rp_sl_free(&ops);
	CHECK_INT(parse(&g, &ops, &e, "- x"), 0);
	CHECK_INT(ops.n, 2);
	CHECK_STR(ops.v[0], "-");
	rp_sl_free(&ops);

	/* errors */
	CHECK_INT(parse(&g, &ops, &e, "-z"), RP_E_USAGE);
	CHECK_STR(e.obj, "-z");
	rp_sl_free(&ops);
	CHECK_INT(parse(&g, &ops, &e, "--zzz"), RP_E_USAGE);
	rp_sl_free(&ops);
	CHECK_INT(parse(&g, &ops, &e, "-b"), RP_E_USAGE);
	rp_sl_free(&ops);
	CHECK_INT(parse(&g, &ops, &e, "--bravo"), RP_E_USAGE);
	rp_sl_free(&ops);
	CHECK_INT(parse(&g, &ops, &e, "--alpha=1"), RP_E_USAGE);
	rp_sl_free(&ops);
	CHECK_INT(parse(&g, &ops, &e, ""), 0);
	CHECK_INT(g.n, 0);
	rp_sl_free(&ops);
}

static void
test_stop(void)
{
	char *argv[] = { (char *)"p", (char *)"-a", (char *)"-c", (char *)"-a",
	    NULL };
	struct rp_sl ops;
	struct rp_err e;

	rp_sl_init(&ops);
	CHECK_INT(rp_cli_parse(3, argv, defs, cb_stop, NULL, &ops, &e),
	    RP_E_USAGE);
	CHECK_STR(e.msg, "stopped");
	rp_sl_free(&ops);
}

static void
test_status(void)
{
	CHECK_INT(rp_cli_status(0), 0);
	CHECK_INT(rp_cli_status(RP_E_USAGE), 2);
	CHECK_INT(rp_cli_status(RP_E_CONFIG), 3);
	CHECK_INT(rp_cli_status(RP_E_NETWORK), 4);
	CHECK_INT(rp_cli_status(RP_E_VERIFY), 5);
	CHECK_INT(rp_cli_status(RP_E_POLICY), 6);
	CHECK_INT(rp_cli_status(RP_E_RESOLVE), 7);
	CHECK_INT(rp_cli_status(RP_E_BUILD), 8);
	CHECK_INT(rp_cli_status(RP_E_LOCK), 9);
	CHECK_INT(rp_cli_status(RP_E_SYSTEM), 10);
	CHECK_INT(rp_cli_status(RP_E_FAIL), 1);
}

static void
test_color_tty(void)
{
	FILE *reg = tmpfile();
	int mfd = -1, sfd = -1;
	const char *sname;
	FILE *pty = NULL;

	CHECK(reg != NULL);
	unsetenv("NO_COLOR");
	setenv("TERM", "xterm-256color", 1);

	/* Non-TTY regular file: plain ASCII in auto mode, colored only if forced. */
	CHECK_INT(rp_cli_use_color(reg, NULL), 0);
	CHECK_INT(rp_cli_use_color(reg, "auto"), 0);
	CHECK_INT(rp_cli_use_color(reg, "never"), 0);
	CHECK_INT(rp_cli_use_color(reg, "always"), 1);
	CHECK_INT(rp_cli_use_color(NULL, NULL), 0);

	/* Real POSIX pseudo-terminal: test TTY, NO_COLOR, TERM=dumb, TERM=linux. */
	mfd = posix_openpt(O_RDWR | O_NOCTTY);
	if (mfd >= 0 && grantpt(mfd) == 0 && unlockpt(mfd) == 0 &&
	    (sname = ptsname(mfd)) != NULL) {
		sfd = open(sname, O_RDWR | O_NOCTTY);
		if (sfd >= 0)
			pty = fdopen(sfd, "w");
	}
	if (pty != NULL) {
		CHECK(isatty(fileno(pty)) == 1);
		unsetenv("NO_COLOR");
		setenv("TERM", "xterm-256color", 1);
		CHECK_INT(rp_cli_use_color(pty, NULL), 1);
		CHECK_INT(rp_cli_use_color(pty, "auto"), 1);
		CHECK_INT(rp_cli_use_color(pty, "never"), 0);

		setenv("TERM", "foot", 1);
		CHECK_INT(rp_cli_use_color(pty, NULL), 1);

		/* NO_COLOR disables auto color on TTY. */
		setenv("NO_COLOR", "1", 1);
		CHECK_INT(rp_cli_use_color(pty, NULL), 0);
		CHECK_INT(rp_cli_use_color(pty, "auto"), 0);
		/* Empty NO_COLOR is treated as unset per no-color.org. */
		setenv("NO_COLOR", "", 1);
		CHECK_INT(rp_cli_use_color(pty, NULL), 1);
		unsetenv("NO_COLOR");

		/* dumb / linux / unset TERM use plain ASCII. */
		setenv("TERM", "dumb", 1);
		CHECK_INT(rp_cli_use_color(pty, NULL), 0);
		setenv("TERM", "linux", 1);
		CHECK_INT(rp_cli_use_color(pty, NULL), 0);
		unsetenv("TERM");
		CHECK_INT(rp_cli_use_color(pty, NULL), 0);

		fclose(pty);
	} else if (sfd >= 0) {
		close(sfd);
	}
	if (mfd >= 0)
		close(mfd);
	fclose(reg);
}

int
main(void)
{
	T_BEGIN("cli");
	test_parse();
	test_stop();
	test_status();
	test_color_tty();
	return t_done();
}
