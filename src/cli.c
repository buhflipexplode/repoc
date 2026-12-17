/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cli.h"

const char *rp_prog = "repoc";
int rp_debug;
int rp_quiet;

int
rp_cli_status(int code)
{
	return code < 0 ? -code : 0;
}

void
rp_cli_error(const struct rp_err *e)
{
	fprintf(stderr, "%s: error: ", rp_prog);
	if (e->obj[0] != '\0')
		fprintf(stderr, "%s: ", e->obj);
	fprintf(stderr, "%s\n", e->msg);
}

void
rp_cli_errorf(const char *fmt, ...)
{
	va_list ap;

	fprintf(stderr, "%s: error: ", rp_prog);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

void
rp_cli_warn(const char *fmt, ...)
{
	va_list ap;

	fprintf(stderr, "%s: warning: ", rp_prog);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

int
rp_cli_use_color(FILE *out, const char *color_opt)
{
	const char *nc, *term;
	int fd;

	if (color_opt != NULL) {
		if (strcmp(color_opt, "never") == 0)
			return 0;
		if (strcmp(color_opt, "always") == 0)
			return 1;
	}
	nc = getenv("NO_COLOR");
	if (nc != NULL && nc[0] != '\0')
		return 0;
	if (out == NULL)
		return 0;
	fd = fileno(out);
	if (fd < 0 || !isatty(fd))
		return 0;
	term = getenv("TERM");
	if (term == NULL || term[0] == '\0' ||
	    strcmp(term, "dumb") == 0 || strcmp(term, "linux") == 0)
		return 0;
	return 1;
}

static const struct rp_opt *
find_long(const struct rp_opt *defs, const char *name, size_t n, int *amb)
{
	const struct rp_opt *d, *hit = NULL;

	*amb = 0;
	for (d = defs; d->lname != NULL || d->sname != 0; d++) {
		if (d->lname == NULL)
			continue;
		if (strlen(d->lname) == n && strncmp(d->lname, name, n) == 0)
			return d;
		if (strncmp(d->lname, name, n) == 0) {
			if (hit != NULL && hit->id != d->id)
				*amb = 1;
			hit = d;
		}
	}
	return *amb ? NULL : hit;
}

int
rp_cli_parse(int argc, char **argv, const struct rp_opt *defs, rp_opt_cb cb,
    void *ctx, struct rp_sl *operands, struct rp_err *e)
{
	int i, only_ops = 0, rc;

	for (i = 1; i < argc; i++) {
		char *a = argv[i];

		if (only_ops || a[0] != '-' || a[1] == '\0') {
			rp_sl_add(operands, a);
			continue;
		}
		if (a[1] == '-') {
			const struct rp_opt *d;
			const char *eq;
			size_t nl;
			int amb;

			if (a[2] == '\0') {
				only_ops = 1;
				continue;
			}
			eq = strchr(a + 2, '=');
			nl = eq != NULL ? (size_t)(eq - (a + 2)) : strlen(a + 2);
			d = find_long(defs, a + 2, nl, &amb);
			if (d == NULL)
				return rp_err_set(e, RP_E_USAGE, a, amb ?
				    "the option is ambiguous" :
				    "unrecognized option");
			if (d->arg == 0) {
				if (eq != NULL)
					return rp_err_set(e, RP_E_USAGE, a,
					    "the option takes no argument");
				rc = cb(d->id, NULL, ctx, e);
			} else if (eq != NULL) {
				rc = cb(d->id, eq + 1, ctx, e);
			} else if (i + 1 < argc) {
				rc = cb(d->id, argv[++i], ctx, e);
			} else {
				return rp_err_set(e, RP_E_USAGE, a,
				    "the option needs an argument");
			}
			if (rc != 0)
				return rc;
			continue;
		}
		{
			const char *p = a + 1;

			while (*p != '\0') {
				const struct rp_opt *d;

				for (d = defs; d->lname != NULL || d->sname != 0; d++)
					if (d->sname == (unsigned char)*p)
						break;
				if (d->lname == NULL && d->sname == 0) {
					char o[3] = { '-', *p, '\0' };

					return rp_err_set(e, RP_E_USAGE, o,
					    "unrecognized option");
				}
				p++;
				if (d->arg == 0) {
					rc = cb(d->id, NULL, ctx, e);
				} else if (*p != '\0') {
					rc = cb(d->id, p, ctx, e);
					p += strlen(p);
				} else if (i + 1 < argc) {
					rc = cb(d->id, argv[++i], ctx, e);
				} else {
					char o[3] = { '-', (char)d->sname, '\0' };

					return rp_err_set(e, RP_E_USAGE, o,
					    "the option needs an argument");
				}
				if (rc != 0)
					return rc;
			}
		}
	}
	return 0;
}
