/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdlib.h>
#include <string.h>

#include "closure.h"
#include "vercmp.h"

/* ---- the provider index ---- */

struct prov {
	char *name;
	char *ver;            /* NULL: an unversioned provision */
	size_t pkg;
};

struct cl {
	const struct rp_pmeta *pk;
	size_t n;
	const struct rp_policy *pol;
	const char *core;
	struct prov *pv;
	size_t npv;
	unsigned char *seen;  /* [pkg * 2 + ctx] */
	struct rp_sl *report;
	struct rp_sl path;
	size_t violations;
	/* verdict cache: 0 unknown, 1 ok, 2 refused; by [pkg * 2 + ctx] */
	unsigned char *vc;
};

static int
prov_cmp(const void *a, const void *b)
{
	const struct prov *x = a, *y = b;
	int c = strcmp(x->name, y->name);

	if (c != 0)
		return c;
	return x->pkg < y->pkg ? -1 : x->pkg > y->pkg ? 1 : 0;
}

static void
index_build(struct cl *c)
{
	size_t i, j, cap = 0;

	c->pv = NULL;
	c->npv = 0;
	for (i = 0; i < c->n; i++) {
		const struct rp_pmeta *m = &c->pk[i];

		if (m->repo == NULL || strcmp(m->repo, c->core) != 0)
			continue;
		cap += 1 + m->provides.n;
	}
	c->pv = rp_xmalloc((cap + 1) * sizeof *c->pv);
	for (i = 0; i < c->n; i++) {
		const struct rp_pmeta *m = &c->pk[i];

		if (m->repo == NULL || strcmp(m->repo, c->core) != 0)
			continue;
		c->pv[c->npv].name = rp_xstrdup(m->name);
		c->pv[c->npv].ver = rp_xstrdup(m->version);
		c->pv[c->npv].pkg = i;
		c->npv++;
		for (j = 0; j < m->provides.n; j++) {
			const char *s = m->provides.v[j], *eq = strchr(s, '=');

			c->pv[c->npv].name = eq != NULL ?
			    rp_xstrndup(s, (size_t)(eq - s)) : rp_xstrdup(s);
			c->pv[c->npv].ver = eq != NULL ? rp_xstrdup(eq + 1) : NULL;
			c->pv[c->npv].pkg = i;
			c->npv++;
		}
	}
	qsort(c->pv, c->npv, sizeof *c->pv, prov_cmp);
}

static void
index_free(struct cl *c)
{
	size_t i;

	for (i = 0; i < c->npv; i++) {
		free(c->pv[i].name);
		free(c->pv[i].ver);
	}
	free(c->pv);
}

static int
rel_matches_cl(const struct rp_rel *r, const char *name, const char *ver)
{
	if (r->op == RP_OP_EQ && rp_ends(r->name, ".so"))
		return strcmp(r->name, name) == 0 && ver != NULL &&
		    strcmp(ver, r->ver) == 0;
	return rp_rel_matches(r, name, ver);
}

/* The candidates in core for a relation: indexes into pk, no repeats. */
static size_t
candidates(struct cl *c, const struct rp_rel *r, size_t *out, size_t max)
{
	size_t lo = 0, hi = c->npv, mid, i, n = 0, j;

	while (lo < hi) {
		mid = (lo + hi) / 2;
		if (strcmp(c->pv[mid].name, r->name) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	for (i = lo; i < c->npv && strcmp(c->pv[i].name, r->name) == 0; i++) {
		int dup = 0;

		if (!rel_matches_cl(r, c->pv[i].name, c->pv[i].ver))
			continue;
		for (j = 0; j < n; j++)
			if (out[j] == c->pv[i].pkg)
				dup = 1;
		if (!dup && n < max)
			out[n++] = c->pv[i].pkg;
	}
	return n;
}

static void
violation(struct cl *c, char *msg)
{
	struct rp_buf buf;
	size_t i;

	rp_buf_init(&buf);
	for (i = 0; i < c->path.n; i++) {
		if (i > 0)
			rp_buf_adds(&buf, " -> ");
		rp_buf_adds(&buf, c->path.v[i]);
	}
	if (buf.len > 0)
		rp_buf_adds(&buf, ": ");
	rp_buf_adds(&buf, msg);
	free(msg);
	rp_sl_addown(c->report, rp_buf_steal(&buf));
	c->violations++;
}

/* Is the license of package i acceptable in context ctx (1 shipped, 2 build)? */
static int
license_ok(struct cl *c, size_t i, int ctx, struct rp_verdict *vout)
{
	struct rp_pctx pc;
	struct rp_verdict v;
	struct rp_err e;
	int rc;

	pc.pkg = c->pk[i].name;
	pc.scope = ctx == 1 ? RP_SCOPE_SHIPPED : RP_SCOPE_BUILD;
	pc.allow = NULL;
	rc = rp_policy_lines_verdict(c->pol, &pc, &c->pk[i].license,
	    RP_SPDX_FOREIGN, &v, &e);
	if (rc != 0) {
		if (vout != NULL) {
			rp_verdict_init(vout);
			vout->rank = RP_RANK_UNKNOWN;
			vout->why = rp_xstrdup(e.msg);
		}
		return 0;
	}
	rc = rp_verdict_acceptable(&v, 1);
	if (vout != NULL)
		*vout = v;
	else
		rp_verdict_free(&v);
	return rc;
}

static void
walk(struct cl *c, size_t i, int ctx)
{
	const struct rp_pmeta *m = &c->pk[i];
	size_t k, pass;

	if (c->seen[i * 2 + (size_t)(ctx - 1)])
		return;
	c->seen[i * 2 + (size_t)(ctx - 1)] = 1;
	rp_sl_add(&c->path, m->name);
	for (pass = 0; pass < 4; pass++) {
		const struct rp_sl *l = pass == 0 ? &m->depends :
		    pass == 1 ? &m->makedepends : pass == 2 ? &m->checkdepends :
		    &m->optdepends;
		int build = pass == 1 || pass == 2;
		const char *what = pass == 0 ? "depends" : pass == 1 ?
		    "makedepends" : pass == 2 ? "checkdepends" : "optdepends";
		int nctx = (ctx == 2 || build) ? 2 : 1;

		for (k = 0; k < l->n; k++) {
			char *spec = rp_xstrdup(l->v[k]);
			struct rp_rel r;
			struct rp_err pe;
			size_t *cand, nc, q;

			if (pass == 3) {
				char *colon = strchr(spec, ':');

				if (colon != NULL)
					*colon = '\0';
			}
			if (rp_rel_parse(spec, &r, &pe) != 0) {
				violation(c, rp_xprintf("%s %s: %s", what, spec, pe.msg));
				free(spec);
				continue;
			}
			cand = rp_xmalloc((c->npv + 1) * sizeof *cand);
			nc = candidates(c, &r, cand, c->npv);
			if (nc == 0) {
				/* look in the other databases, names and provides */
				size_t o, pj;
				const char *where = NULL, *whoname = NULL;

				for (o = 0; o < c->n && where == NULL; o++) {
					if (c->pk[o].repo != NULL &&
					    strcmp(c->pk[o].repo, c->core) == 0)
						continue;
					if (rel_matches_cl(&r, c->pk[o].name,
					    c->pk[o].version)) {
						where = c->pk[o].repo != NULL ?
						    c->pk[o].repo : "?";
						whoname = c->pk[o].name;
						break;
					}
					for (pj = 0; pj < c->pk[o].provides.n; pj++) {
						const char *ps = c->pk[o].provides.v[pj];
						const char *eq = strchr(ps, '=');
						char *pn = eq != NULL ?
						    rp_xstrndup(ps, (size_t)(eq - ps)) :
						    rp_xstrdup(ps);
						int hit = rel_matches_cl(&r, pn,
						    eq != NULL ? eq + 1 : NULL);

						free(pn);
						if (hit) {
							where = c->pk[o].repo != NULL ?
							    c->pk[o].repo : "?";
							whoname = c->pk[o].name;
							break;
						}
					}
				}
				if (where != NULL) {
					char *who = rp_xprintf("%s:%s", where, whoname);

					if (pass == 3)
						violation(c, rp_xprintf("optdepends %s is "
						    "provided only by %s: it must be a "
						    "core package or be removed", l->v[k],
						    who));
					else
						violation(c, rp_xprintf("%s %s is "
						    "provided only by %s", what, l->v[k],
						    who));
					free(who);
				} else if (pass == 3) {
					violation(c, rp_xprintf("optdepends %s has no "
					    "provider; it must be a core package or "
					    "be removed", l->v[k]));
				} else {
					violation(c, rp_xprintf("%s %s has no provider",
					    what, l->v[k]));
				}
			}
			for (q = 0; q < nc; q++) {
				size_t qi = cand[q];
				unsigned char *cache = &c->vc[qi * 2 + (size_t)(nctx - 1)];

				if (*cache == 0) {
					struct rp_verdict v;
					int ok = license_ok(c, qi, nctx, &v);

					*cache = ok ? 1 : 2;
					if (!ok) {
						char *lic = rp_xstrdup(
						    v.why != NULL ? v.why : "");

						rp_sl_add(&c->path, c->pk[qi].name);
						violation(c, rp_xprintf("%s is %s in a %s "
						    "context (%s)", c->pk[qi].name,
						    rp_rank_name(v.rank),
						    nctx == 1 ? "shipped" : "build-time",
						    lic));
						c->path.n--;
						free(c->path.v[c->path.n]);
						free(lic);
					}
					rp_verdict_free(&v);
				} else if (*cache == 2) {
					/* already reported once; report the new edge */
					rp_sl_add(&c->path, c->pk[qi].name);
					violation(c, rp_xprintf("%s is refused in a %s "
					    "context (%s)", c->pk[qi].name,
					    nctx == 1 ? "shipped" : "build-time",
					    what));
					c->path.n--;
					free(c->path.v[c->path.n]);
				}
				if (*cache == 1)
					walk(c, qi, nctx);
			}
			free(cand);
			rp_rel_free(&r);
			free(spec);
		}
	}
	c->path.n--;
	free(c->path.v[c->path.n]);
}

static void
mark_incoming(struct cl *c, unsigned char *in_run, unsigned char *in_build)
{
	size_t i, k, pass, q;

	for (i = 0; i < c->n; i++) {
		const struct rp_pmeta *m = &c->pk[i];

		if (m->repo == NULL || strcmp(m->repo, c->core) != 0)
			continue;
		for (pass = 0; pass < 4; pass++) {
			const struct rp_sl *l = pass == 0 ? &m->depends :
			    pass == 1 ? &m->makedepends :
			    pass == 2 ? &m->checkdepends : &m->optdepends;
			int is_build = (pass == 1 || pass == 2);

			for (k = 0; k < l->n; k++) {
				char *spec = rp_xstrdup(l->v[k]);
				struct rp_rel r;
				struct rp_err pe;
				size_t *cand, nc;

				if (pass == 3) {
					char *colon = strchr(spec, ':');

					if (colon != NULL)
						*colon = '\0';
				}
				if (rp_rel_parse(spec, &r, &pe) != 0) {
					free(spec);
					continue;
				}
				cand = rp_xmalloc((c->npv + 1) * sizeof *cand);
				nc = candidates(c, &r, cand, c->npv);
				for (q = 0; q < nc; q++) {
					if (is_build)
						in_build[cand[q]] = 1;
					else
						in_run[cand[q]] = 1;
				}
				free(cand);
				rp_rel_free(&r);
				free(spec);
			}
		}
	}
}

int
rp_closure_check(const struct rp_pmeta *pkgs, size_t n,
    const struct rp_policy *pol, const char *core, const struct rp_sl *start,
    struct rp_sl *report, struct rp_err *e)
{
	struct cl c;
	unsigned char *in_run, *in_build;
	size_t i;

	c.pk = pkgs;
	c.n = n;
	c.pol = pol;
	c.core = core;
	c.report = report;
	c.violations = 0;
	rp_sl_init(&c.path);
	c.seen = rp_xcalloc(n * 2 + 1, 1);
	c.vc = rp_xcalloc(n * 2 + 1, 1);
	in_run = rp_xcalloc(n + 1, 1);
	in_build = rp_xcalloc(n + 1, 1);
	index_build(&c);
	mark_incoming(&c, in_run, in_build);
	for (i = 0; i < n; i++) {
		int in_start, build_only;
		struct rp_verdict v;

		/* the closure rule is about core: extra and rev are not walked */
		in_start = pkgs[i].repo != NULL && strcmp(pkgs[i].repo, core) == 0 &&
		    (start == NULL || rp_sl_has(start, pkgs[i].name));
		if (!in_start)
			continue;
		/*
		 * An explicit start package (a recipe, a package file) must
		 * itself be acceptable.  A whole database is checked package by
		 * package when it is built, so the walk reports only edges.
		 */
		rp_verdict_init(&v);
		if (start != NULL && !license_ok(&c, i, 1, &v) &&
		    !license_ok(&c, i, 2, NULL)) {
			rp_sl_add(&c.path, pkgs[i].name);
			violation(&c, rp_xprintf("the license is %s: %s",
			    rp_rank_name(v.rank), v.why != NULL ? v.why : ""));
			c.path.n--;
			free(c.path.v[c.path.n]);
		}
		rp_verdict_free(&v);
		/* a build tool (build-time license exception, or a permissive
		 * tool reached only through makedepends/checkdepends) is walked
		 * in the build-time context: its own dependencies are build-time
		 * too, while any shipped runtime edge to it still walks in ctx=1 */
		build_only = !license_ok(&c, i, 1, NULL) ||
		    (in_build[i] && !in_run[i]);
		walk(&c, i, build_only ? 2 : 1);
	}
	index_free(&c);
	free(in_run);
	free(in_build);
	free(c.seen);
	free(c.vc);
	rp_sl_free(&c.path);
	if (c.violations > 0)
		return rp_err_set(e, RP_E_POLICY, core,
		    "the closure of %s has %lu violation%s", core,
		    (unsigned long)c.violations, c.violations == 1 ? "" : "s");
	return 0;
}
