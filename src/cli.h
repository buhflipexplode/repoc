/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Shared command-line code: option parsing, diagnostics, exit status.
 */
#ifndef RP_CLI_H
#define RP_CLI_H

#include <stdio.h>

#include "util.h"

/* Curve Linux coral #EA8383 (234, 131, 131) and status ANSI SGR sequences. */
#define RP_CLR_CORAL "\033[1;38;2;234;131;131m"
#define RP_CLR_GREEN "\033[1;32m"
#define RP_CLR_BOLD  "\033[1m"
#define RP_CLR_RESET "\033[0m"

struct rp_opt {
	const char *lname;    /* long name without dashes, or NULL */
	int sname;            /* short option character, or 0 */
	int arg;              /* 0 none, 1 required */
	int id;               /* value passed to the callback */
};

/* The table ends with an entry that has lname NULL and sname 0. */
typedef int (*rp_opt_cb)(int id, const char *arg, void *ctx,
    struct rp_err *e);

/*
 * Parses argv (argv[0] is skipped).  Options may follow operands; "--" ends
 * the options.  A short option cluster is "-abc"; "-ovalue" and "-o value"
 * give an option its argument; "--name=value" and "--name value" likewise.
 * A long option may be shortened when that is unambiguous.  Operands are
 * appended to operands.  The callback returns 0 or a negative code, which
 * stops the parse.  An unknown option is RP_E_USAGE.
 */
int rp_cli_parse(int argc, char **argv, const struct rp_opt *defs,
    rp_opt_cb cb, void *ctx, struct rp_sl *operands, struct rp_err *e);

extern const char *rp_prog;
extern int rp_debug;
extern int rp_quiet;

void rp_cli_error(const struct rp_err *e);              /* prints, no exit */
void rp_cli_errorf(const char *fmt, ...);
void rp_cli_warn(const char *fmt, ...);
/* Exit status of a negative code (the negated code), or 0. */
int rp_cli_status(int code);
/*
 * Returns 1 when ANSI color should be used on `out`, 0 for plain ASCII.
 * `color_opt` may be NULL/"auto", "always", or "never".  In auto mode, color
 * is enabled only when `out` is an interactive TTY, NO_COLOR is unset (or
 * empty), and TERM is set and neither "dumb" nor "linux".
 */
int rp_cli_use_color(FILE *out, const char *color_opt);

#endif
