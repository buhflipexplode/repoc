/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdlib.h>
#include <string.h>

#include "policy.h"

void
rp_policy_init(struct rp_policy *p)
{
	memset(p, 0, sizeof *p);
	rp_sl_init(&p->permitted);
	rp_sl_init(&p->prohibited);
}

void
rp_policy_free(struct rp_policy *p)
{
	size_t i;

	rp_sl_free(&p->permitted);
	rp_sl_free(&p->prohibited);
	for (i = 0; i < p->nexc; i++) {
		free(p->exc[i].pkg);
		free(p->exc[i].atom);
	}
	free(p->exc);
	for (i = 0; i < p->nnotice; i++) {
		free(p->notice[i].pkg);
		free(p->notice[i].path);
		free(p->notice[i].marker);
	}
	free(p->notice);
	for (i = 0; i < p->nrepo; i++)
		free(p->repo[i].name);
	free(p->repo);
	rp_policy_init(p);
}

static int
perr(struct rp_err *e, const char *obj, long line, const char *fmt, const char *a)
{
	char m[300];

	snprintf(m, sizeof m, fmt, a != NULL ? a : "");
	rp_err_set(e, RP_E_CONFIG, obj, "line %ld: %s", line, m);
	if (e != NULL)
		e->line = line;
	return RP_E_CONFIG;
}

/* Parses "ID" or "ID WITH EXC" and returns the normalized atom string. */
static int
atom_text(const char *s, char **out)
{
	struct rp_spdx_node *n;
	int rc = rp_spdx_parse(s, 0, &n, NULL);

	if (rc != 0)
		return -1;
	if (n->kind != RP_SPDX_ATOM) {
		rp_spdx_free(n);
		return -1;
	}
	*out = rp_spdx_atom_str(n);
	rp_spdx_free(n);
	return 0;
}

static int
parse_scope(const char *s)
{
	if (strcmp(s, "shipped") == 0)
		return RP_SCOPE_SHIPPED;
	if (strcmp(s, "build-time") == 0)
		return RP_SCOPE_BUILD;
	if (strcmp(s, "test-time") == 0)
		return RP_SCOPE_TEST;
	return 0;
}

static char *
strip_comment(char *s)
{
	char *p;

	for (p = s; *p != '\0'; p++)
		if (*p == '#' && (p == s || p[-1] == ' ' || p[-1] == '\t')) {
			*p = '\0';
			break;
		}
	return s;
}

int
rp_policy_parse(const char *text, size_t len, const char *obj,
    struct rp_policy *p, struct rp_err *e)
{
	const char *q = text, *end = text + len;
	long line = 0;

	rp_policy_init(p);
	if (memchr(text, '\0', len) != NULL)
		return rp_err_set(e, RP_E_CONFIG, obj, "the file has a NUL byte");
	if (!rp_utf8_valid(text, len))
		return rp_err_set(e, RP_E_CONFIG, obj,
		    "the file is not valid UTF-8");
	while (q < end) {
		const char *nl = memchr(q, '\n', (size_t)(end - q));
		const char *le = nl != NULL ? nl : end;
		char *ln = rp_xstrndup(q, (size_t)(le - q)), *s, *rest, *sp;
		int rc = 0;

		line++;
		q = nl != NULL ? nl + 1 : end;
		s = rp_trim(ln);
		if (*s == '\0' || *s == '#') {
			free(ln);
			continue;
		}
		sp = s;
		while (*sp != '\0' && *sp != ' ' && *sp != '\t')
			sp++;
		if (*sp != '\0')
			*sp++ = '\0';
		while (*sp == ' ' || *sp == '\t')
			sp++;
		rest = sp;
		if (strcmp(s, "notice") != 0)
			rest = rp_trim(strip_comment(rest));
		if (strcmp(s, "permitted") == 0) {
			char *a;

			if (*rest == '\0' || atom_text(rest, &a) != 0)
				rc = perr(e, obj, line,
				    "\"permitted\" needs one license atom, got \"%s\"",
				    rest);
			else
				rp_sl_addown(&p->permitted, a);
		} else if (strcmp(s, "prohibited") == 0) {
			if (*rest == '\0' || strpbrk(rest, " \t") != NULL)
				rc = perr(e, obj, line,
				    "\"prohibited\" needs one pattern, got \"%s\"",
				    rest);
			else
				rp_sl_add(&p->prohibited, rest);
		} else if (strcmp(s, "exception") == 0) {
			char *pkg = rest, *scope, *atom, *a;
			int sc;

			scope = pkg;
			while (*scope != '\0' && *scope != ' ' && *scope != '\t')
				scope++;
			if (*scope != '\0')
				*scope++ = '\0';
			while (*scope == ' ' || *scope == '\t')
				scope++;
			atom = scope;
			while (*atom != '\0' && *atom != ' ' && *atom != '\t')
				atom++;
			if (*atom != '\0')
				*atom++ = '\0';
			while (*atom == ' ' || *atom == '\t')
				atom++;
			sc = parse_scope(scope);
			if (*pkg == '\0' || sc == 0)
				rc = perr(e, obj, line,
				    "\"exception\" needs <package> <scope> <atom>"
				    " (scope shipped, build-time or test-time)",
				    NULL);
			else if (atom_text(atom, &a) != 0)
				rc = perr(e, obj, line,
				    "\"%s\" is not a license atom", atom);
			else {
				p->exc = rp_xrealloc(p->exc,
				    (p->nexc + 1) * sizeof *p->exc);
				p->exc[p->nexc].pkg = rp_xstrdup(pkg);
				p->exc[p->nexc].scope = sc;
				p->exc[p->nexc].atom = a;
				p->nexc++;
			}
		} else if (strcmp(s, "notice") == 0) {
			char *path = rest, *marker = NULL, *m;

			while (*rest != '\0' && *rest != ' ' && *rest != '\t')
				rest++;
			if (*rest != '\0')
				*rest++ = '\0';
			while (*rest == ' ' || *rest == '\t')
				rest++;
			/* package, path, optional marker */
			{
				char *pkg = path;

				path = rest;
				while (*rest != '\0' && *rest != ' ' && *rest != '\t')
					rest++;
				if (*rest != '\0')
					*rest++ = '\0';
				while (*rest == ' ' || *rest == '\t')
					rest++;
				if (*pkg == '\0' || *path == '\0') {
					rc = perr(e, obj, line,
					    "\"notice\" needs <package> <path>",
					    NULL);
				} else {
					if (*rest != '\0') {
						if (strncmp(rest, "marker", 6) != 0 ||
						    (rest[6] != ' ' && rest[6] != '\t')) {
							rc = perr(e, obj, line,
							    "expected \"marker <text>\" after "
							    "the path, got \"%s\"", rest);
						} else {
							m = rest + 6;
							while (*m == ' ' || *m == '\t')
								m++;
							if (*m == '\0' || strlen(m) > 256)
								rc = perr(e, obj, line,
								    "the marker is empty or "
								    "longer than 256 bytes",
								    NULL);
							else
								marker = m;
						}
					}
					if (rc == 0 && rp_path_check(path, NULL) != 0)
						rc = perr(e, obj, line,
						    "bad notice path \"%s\"", path);
					if (rc == 0) {
						p->notice = rp_xrealloc(p->notice,
						    (p->nnotice + 1) * sizeof *p->notice);
						p->notice[p->nnotice].pkg = rp_xstrdup(pkg);
						p->notice[p->nnotice].path = rp_xstrdup(path);
						p->notice[p->nnotice].marker =
						    marker != NULL ? rp_xstrdup(marker) : NULL;
						p->nnotice++;
					}
				}
			}
		} else if (strcmp(s, "repository") == 0) {
			char *name = rest, *kind = rest;
			int k = 0;

			while (*kind != '\0' && *kind != ' ' && *kind != '\t')
				kind++;
			if (*kind != '\0')
				*kind++ = '\0';
			while (*kind == ' ' || *kind == '\t')
				kind++;
			if (strcmp(kind, "binary") == 0)
				k = RP_REPO_BINARY;
			else if (strcmp(kind, "recipes") == 0)
				k = RP_REPO_RECIPES;
			if (*name == '\0' || k == 0)
				rc = perr(e, obj, line,
				    "\"repository\" needs <name> binary|recipes",
				    NULL);
			else if (rp_policy_repo_listed(p, name))
				rc = perr(e, obj, line,
				    "the repository \"%s\" is listed twice", name);
			else {
				p->repo = rp_xrealloc(p->repo,
				    (p->nrepo + 1) * sizeof *p->repo);
				p->repo[p->nrepo].name = rp_xstrdup(name);
				p->repo[p->nrepo].kind = k;
				p->nrepo++;
			}
		} else {
			rc = perr(e, obj, line, "unknown verb \"%s\"", s);
		}
		free(ln);
		if (rc != 0) {
			rp_policy_free(p);
			return rc;
		}
	}
	return 0;
}

int
rp_policy_load(const char *path, struct rp_policy *p, struct rp_err *e)
{
	char *data;
	size_t len;
	int rc;

	rp_policy_init(p);
	rc = rp_read_file(path, 1 << 20, &data, &len, e);
	if (rc != 0) {
		if (e != NULL)
			e->code = RP_E_CONFIG;
		return RP_E_CONFIG;
	}
	rc = rp_policy_parse(data, len, path, p, e);
	free(data);
	return rc;
}

int
rp_policy_repo_listed(const struct rp_policy *p, const char *name)
{
	size_t i;

	for (i = 0; i < p->nrepo; i++)
		if (strcmp(p->repo[i].name, name) == 0)
			return 1;
	return 0;
}

int
rp_policy_repo_kind(const struct rp_policy *p, const char *name)
{
	size_t i;

	for (i = 0; i < p->nrepo; i++)
		if (strcmp(p->repo[i].name, name) == 0)
			return p->repo[i].kind;
	return RP_REPO_BINARY;
}

/* ---- verdicts ---- */

void
rp_verdict_init(struct rp_verdict *v)
{
	v->rank = 0;
	rp_sl_init(&v->atoms);
	v->why = NULL;
}

void
rp_verdict_free(struct rp_verdict *v)
{
	rp_sl_free(&v->atoms);
	free(v->why);
	v->why = NULL;
}

const char *
rp_rank_name(int rank)
{
	switch (rank) {
	case RP_RANK_PERMITTED:
		return "permitted";
	case RP_RANK_EXCEPTED:
		return "excepted";
	case RP_RANK_ALLOWED:
		return "allowed";
	case RP_RANK_UNKNOWN:
		return "unknown";
	case RP_RANK_COPYLEFT:
		return "copyleft";
	}
	return "?";
}

const char *
rp_scope_name(int scope)
{
	switch (scope) {
	case RP_SCOPE_SHIPPED:
		return "shipped";
	case RP_SCOPE_BUILD:
		return "build-time";
	case RP_SCOPE_TEST:
		return "test-time";
	}
	return "?";
}

static int
scope_ok(int ctx, int rec)
{
	if (ctx == RP_SCOPE_TEST)
		return 1;
	if (ctx == RP_SCOPE_BUILD)
		return rec == RP_SCOPE_SHIPPED || rec == RP_SCOPE_BUILD;
	return rec == RP_SCOPE_SHIPPED;
}

static void
setwhy(char *why, size_t n, const char *fmt, const char *a)
{
	if (why != NULL && n > 0)
		snprintf(why, n, fmt, a != NULL ? a : "");
}

int
rp_policy_atom_rank(const struct rp_policy *p, const struct rp_pctx *c,
    const struct rp_spdx_node *atom, char *why, size_t whylen)
{
	char *as = rp_spdx_atom_str(atom);
	size_t i;
	int rank;

	if (atom->unparsed) {
		setwhy(why, whylen, "the value does not parse", NULL);
		free(as);
		return RP_RANK_UNKNOWN;
	}
	for (i = 0; i < p->permitted.n; i++)
		if (rp_ieq(p->permitted.v[i], as)) {
			setwhy(why, whylen, "permitted by the policy", NULL);
			free(as);
			return RP_RANK_PERMITTED;
		}
	for (i = 0; i < p->nexc; i++) {
		const struct rp_pol_exc *x = &p->exc[i];

		if (c->pkg != NULL && strcmp(x->pkg, "*") != 0 &&
		    strcmp(x->pkg, c->pkg) != 0)
			continue;
		if (c->pkg == NULL && strcmp(x->pkg, "*") != 0)
			continue;
		if (!scope_ok(c->scope, x->scope) || !rp_ieq(x->atom, as))
			continue;
		if (why != NULL && whylen > 0)
			snprintf(why, whylen, "exception for %s (%s)", x->pkg,
			    rp_scope_name(x->scope));
		free(as);
		return RP_RANK_EXCEPTED;
	}
	if (c->allow != NULL && !atom->is_ref) {
		for (i = 0; i < c->allow->n; i++)
			if (rp_glob(c->allow->v[i], as, 1) ||
			    rp_glob(c->allow->v[i], atom->nid, 1)) {
				if (why != NULL && whylen > 0)
					snprintf(why, whylen,
					    "allowed by allow-list: %s",
					    c->allow->v[i]);
				free(as);
				return RP_RANK_ALLOWED;
			}
	} else if (c->allow != NULL) {
		for (i = 0; i < c->allow->n; i++)
			if (rp_glob(c->allow->v[i], as, 1)) {
				if (why != NULL && whylen > 0)
					snprintf(why, whylen,
					    "allowed by allow-list: %s",
					    c->allow->v[i]);
				free(as);
				return RP_RANK_ALLOWED;
			}
	}
	rank = RP_RANK_UNKNOWN;
	if (!atom->is_ref)
		for (i = 0; i < p->prohibited.n; i++)
			if (rp_glob(p->prohibited.v[i], atom->nid, 1)) {
				if (why != NULL && whylen > 0)
					snprintf(why, whylen, "copyleft (%s)",
					    p->prohibited.v[i]);
				rank = RP_RANK_COPYLEFT;
				break;
			}
	if (rank == RP_RANK_UNKNOWN)
		setwhy(why, whylen, "not named by the policy", NULL);
	free(as);
	return rank;
}

struct eval {
	const struct rp_policy *p;
	const struct rp_pctx *c;
	struct rp_sl atoms;   /* atom strings seen */
	struct rp_sl whys;    /* the reason for each */
};

static int
eval_fn(void *ctx, const struct rp_spdx_node *atom)
{
	struct eval *ev = ctx;
	char why[160];
	int r = rp_policy_atom_rank(ev->p, ev->c, atom, why, sizeof why);

	rp_sl_addown(&ev->atoms, rp_spdx_atom_str(atom));
	rp_sl_add(&ev->whys, why);
	return r;
}

static void
build_why(struct rp_verdict *v, const struct eval *ev)
{
	struct rp_buf b;
	size_t i, j;

	rp_buf_init(&b);
	for (i = 0; i < v->atoms.n; i++) {
		for (j = 0; j < ev->atoms.n; j++)
			if (strcmp(ev->atoms.v[j], v->atoms.v[i]) == 0)
				break;
		if (i > 0)
			rp_buf_adds(&b, "; ");
		rp_buf_printf(&b, "%s: %s", v->atoms.v[i],
		    j < ev->atoms.n ? ev->whys.v[j] : "?");
	}
	v->why = rp_buf_steal(&b);
}

int
rp_policy_verdict(const struct rp_policy *p, const struct rp_pctx *c,
    const struct rp_spdx_node *expr, struct rp_verdict *v)
{
	struct eval ev;

	ev.p = p;
	ev.c = c;
	rp_sl_init(&ev.atoms);
	rp_sl_init(&ev.whys);
	rp_verdict_init(v);
	v->rank = rp_spdx_rank(expr, eval_fn, &ev, &v->atoms);
	build_why(v, &ev);
	rp_sl_free(&ev.atoms);
	rp_sl_free(&ev.whys);
	return 0;
}

int
rp_policy_lines_verdict(const struct rp_policy *p, const struct rp_pctx *c,
    const struct rp_sl *lines, unsigned flags, struct rp_verdict *v,
    struct rp_err *e)
{
	size_t i, j;
	struct rp_sl whys;

	rp_verdict_init(v);
	rp_sl_init(&whys);
	v->rank = 0;
	if (lines->n == 0)
		return rp_err_set(e, RP_E_POLICY, c->pkg,
		    "the package has no license");
	for (i = 0; i < lines->n; i++) {
		struct rp_spdx_node *n;
		struct rp_verdict lv;
		int rc = rp_spdx_parse(lines->v[i], flags, &n, e);

		if (rc != 0) {
			rp_verdict_free(v);
			rp_sl_free(&whys);
			return rc;
		}
		rp_policy_verdict(p, c, n, &lv);
		rp_spdx_free(n);
		if (lv.rank > v->rank) {
			rp_sl_free(&v->atoms);
			rp_sl_free(&whys);
			v->rank = lv.rank;
		}
		if (lv.rank == v->rank) {
			for (j = 0; j < lv.atoms.n; j++)
				rp_sl_add(&v->atoms, lv.atoms.v[j]);
			if (lv.why != NULL)
				rp_sl_add(&whys, lv.why);
		}
		rp_verdict_free(&lv);
	}
	{
		struct rp_buf b;

		rp_buf_init(&b);
		for (i = 0; i < whys.n; i++) {
			if (i > 0)
				rp_buf_adds(&b, "; ");
			rp_buf_adds(&b, whys.v[i]);
		}
		v->why = rp_buf_steal(&b);
	}
	rp_sl_free(&whys);
	return 0;
}

int
rp_verdict_acceptable(const struct rp_verdict *v, int is_core)
{
	return is_core ? v->rank <= RP_RANK_EXCEPTED : v->rank <= RP_RANK_ALLOWED;
}

int
rp_policy_check_licenses(const struct rp_policy *p, const char *pkg,
    const struct rp_sl *lines, const struct rp_sl *allow, int is_core,
    unsigned flags, struct rp_verdict *v, int *scope_used, struct rp_err *e)
{
	struct rp_pctx c;
	int rc;

	c.pkg = pkg;
	c.scope = RP_SCOPE_SHIPPED;
	c.allow = is_core ? NULL : allow;
	rc = rp_policy_lines_verdict(p, &c, lines, flags, v, e);
	if (rc != 0)
		return rc;
	if (scope_used != NULL)
		*scope_used = RP_SCOPE_SHIPPED;
	if (!rp_verdict_acceptable(v, is_core) && is_core) {
		struct rp_verdict v2;

		c.scope = RP_SCOPE_BUILD;
		rc = rp_policy_lines_verdict(p, &c, lines, flags, &v2, e);
		if (rc == 0 && rp_verdict_acceptable(&v2, is_core)) {
			rp_verdict_free(v);
			*v = v2;
			if (scope_used != NULL)
				*scope_used = RP_SCOPE_BUILD;
		} else if (rc == 0) {
			rp_verdict_free(&v2);
		}
	}
	if (!rp_verdict_acceptable(v, is_core))
		return rp_err_set(e, RP_E_POLICY, pkg,
		    "the license is %s: %s", rp_rank_name(v->rank),
		    v->why != NULL ? v->why : "");
	return 0;
}

size_t
rp_policy_notices(const struct rp_policy *p, const char *pkg, size_t **idx)
{
	size_t i, n = 0;

	*idx = rp_xmalloc((p->nnotice + 1) * sizeof **idx);
	for (i = 0; i < p->nnotice; i++)
		if (strcmp(p->notice[i].pkg, pkg) == 0)
			(*idx)[n++] = i;
	return n;
}
