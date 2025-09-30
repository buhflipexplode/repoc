/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "resolve.h"
#include "vercmp.h"

/* ---- init / free ---- */

void
rp_resolve_opts_init(struct rp_resolve_opts *ro)
{
	memset(ro, 0, sizeof *ro);
	rp_sl_init(&ro->ignorepkg);
	rp_sl_init(&ro->ignoregroup);
}

void
rp_resolve_opts_free(struct rp_resolve_opts *ro)
{
	rp_sl_free(&ro->ignorepkg);
	rp_sl_free(&ro->ignoregroup);
	memset(ro, 0, sizeof *ro);
}

void
rp_plan_init(struct rp_plan *p)
{
	memset(p, 0, sizeof *p);
	rp_sl_init(&p->notes);
	rp_sl_init(&p->warnings);
	rp_sl_init(&p->license_errors);
}

void
rp_plan_free(struct rp_plan *p)
{
	size_t i;

	for (i = 0; i < p->nremove; i++) {
		free(p->remove[i].name);
		free(p->remove[i].version);
		free(p->remove[i].replaced_by);
	}
	free(p->remove);
	for (i = 0; i < p->ninstall; i++) {
		rp_pmeta_free(&p->install[i].meta);
		free(p->install[i].local_file);
		free(p->install[i].old_version);
		if (p->install[i].has_verdict)
			rp_verdict_free(&p->install[i].verdict);
	}
	free(p->install);
	rp_sl_free(&p->notes);
	rp_sl_free(&p->warnings);
	rp_sl_free(&p->license_errors);
	rp_plan_init(p);
}

/* ---- metadata relation matching ---- */

int
rp_pmeta_satisfies(const struct rp_pmeta *m, const struct rp_rel *r,
    int ignore_ver)
{
	size_t i;

	if (rp_rel_matches_dep(r, m->name, m->version, ignore_ver))
		return 1;
	for (i = 0; i < m->provides.n; i++) {
		const char *ps = m->provides.v[i];
		const char *eq = strchr(ps, '=');
		char *pn = eq != NULL ? rp_xstrndup(ps, (size_t)(eq - ps)) :
		    rp_xstrdup(ps);
		int hit = rp_rel_matches_dep(r, pn,
		    eq != NULL ? eq + 1 : NULL, ignore_ver);

		free(pn);
		if (hit)
			return 1;
	}
	return 0;
}

/* ---- hash-indexed sync database lookup ---- */

struct sync_ref {
	size_t repo_idx;
	size_t ent_idx;
	const char *prov_ver; /* NULL for unversioned provides or exact name */
	struct sync_ref *next;
};

struct hash_bucket {
	char *key;
	struct sync_ref *head;
	struct hash_bucket *next;
};

struct str_map {
	struct hash_bucket **b;
	size_t nb;
};

static uint32_t
fnv1a(const char *s)
{
	uint32_t h = 2166136261u;

	for (; *s != '\0'; s++) {
		h ^= (unsigned char)*s;
		h *= 16777619u;
	}
	return h;
}

static void
map_init(struct str_map *m, size_t nb)
{
	m->nb = nb > 16 ? nb : 16;
	m->b = rp_xcalloc(m->nb, sizeof *m->b);
}

static void
map_free(struct str_map *m)
{
	size_t i;

	for (i = 0; i < m->nb; i++) {
		struct hash_bucket *bk = m->b[i];

		while (bk != NULL) {
			struct hash_bucket *nbk = bk->next;
			struct sync_ref *rf = bk->head;

			while (rf != NULL) {
				struct sync_ref *nrf = rf->next;

				free(rf);
				rf = nrf;
			}
			free(bk->key);
			free(bk);
			bk = nbk;
		}
	}
	free(m->b);
	m->b = NULL;
	m->nb = 0;
}

static void
map_put(struct str_map *m, const char *key, size_t repo_idx, size_t ent_idx,
    const char *prov_ver)
{
	uint32_t h = fnv1a(key) % (uint32_t)m->nb;
	struct hash_bucket *bk;
	struct sync_ref *rf, **tail;

	for (bk = m->b[h]; bk != NULL; bk = bk->next)
		if (strcmp(bk->key, key) == 0)
			break;
	if (bk == NULL) {
		bk = rp_xcalloc(1, sizeof *bk);
		bk->key = rp_xstrdup(key);
		bk->next = m->b[h];
		m->b[h] = bk;
	}
	rf = rp_xcalloc(1, sizeof *rf);
	rf->repo_idx = repo_idx;
	rf->ent_idx = ent_idx;
	rf->prov_ver = prov_ver;
	tail = &bk->head;
	while (*tail != NULL)
		tail = &(*tail)->next;
	*tail = rf;
}

static const struct sync_ref *
map_get(const struct str_map *m, const char *key)
{
	uint32_t h;
	struct hash_bucket *bk;

	if (m->nb == 0)
		return NULL;
	h = fnv1a(key) % (uint32_t)m->nb;
	for (bk = m->b[h]; bk != NULL; bk = bk->next)
		if (strcmp(bk->key, key) == 0)
			return bk->head;
	return NULL;
}

struct sync_index {
	const struct rp_db *dbs;
	size_t ndbs;
	struct str_map by_name;
	struct str_map by_prov;
};

static void
sidx_build(struct sync_index *ix, const struct rp_db *dbs, size_t ndbs)
{
	size_t i, j, k, total = 0;

	ix->dbs = dbs;
	ix->ndbs = ndbs;
	for (i = 0; i < ndbs; i++)
		total += dbs[i].n;
	map_init(&ix->by_name, total * 2 + 64);
	map_init(&ix->by_prov, total * 2 + 64);

	for (i = 0; i < ndbs; i++) {
		for (j = 0; j < dbs[i].n; j++) {
			const struct rp_dbent *ent = &dbs[i].e[j];

			map_put(&ix->by_name, ent->meta.name, i, j,
			    ent->meta.version);
			for (k = 0; k < ent->meta.provides.n; k++) {
				const char *ps = ent->meta.provides.v[k];
				const char *eq = strchr(ps, '=');
				char *pn = eq != NULL ?
				    rp_xstrndup(ps, (size_t)(eq - ps)) :
				    rp_xstrdup(ps);

				map_put(&ix->by_prov, pn, i, j,
				    eq != NULL ? eq + 1 : NULL);
				free(pn);
			}
		}
	}
}

static void
sidx_free(struct sync_index *ix)
{
	map_free(&ix->by_name);
	map_free(&ix->by_prov);
}

/*
 * Finds the best sync candidate for relation r.
 * Exact name match in first repo wins; otherwise provides match in first repo,
 * breaking ties by lowest package name in byte order.
 */
static const struct rp_dbent *
sidx_resolve_rel(const struct sync_index *ix, const struct rp_rel *r,
    int ignore_ver, const char *only_repo, size_t *repo_out,
    int *via_prov_out, size_t *nprov_cand_out)
{
	const struct sync_ref *rf;
	const struct rp_dbent *best = NULL;
	size_t best_repo = 0, nc = 0;

	if (via_prov_out != NULL)
		*via_prov_out = 0;
	if (nprov_cand_out != NULL)
		*nprov_cand_out = 0;

	/* 1. Exact package name match in repository priority order. */
	for (rf = map_get(&ix->by_name, r->name); rf != NULL; rf = rf->next) {
		const struct rp_dbent *ent = &ix->dbs[rf->repo_idx].e[rf->ent_idx];

		if (only_repo != NULL &&
		    strcmp(ix->dbs[rf->repo_idx].repo, only_repo) != 0)
			continue;
		if (!rp_rel_matches_dep(r, ent->meta.name, ent->meta.version,
		    ignore_ver))
			continue;
		if (best == NULL || rf->repo_idx < best_repo ||
		    (rf->repo_idx == best_repo &&
		    rp_vercmp(ent->meta.version, best->meta.version) > 0)) {
			best = ent;
			best_repo = rf->repo_idx;
		}
	}
	if (best != NULL) {
		if (repo_out != NULL)
			*repo_out = best_repo;
		return best;
	}

	/* 2. Providers match: first repo, then lowest package name in byte order. */
	for (rf = map_get(&ix->by_prov, r->name); rf != NULL; rf = rf->next) {
		const struct rp_dbent *ent = &ix->dbs[rf->repo_idx].e[rf->ent_idx];

		if (only_repo != NULL &&
		    strcmp(ix->dbs[rf->repo_idx].repo, only_repo) != 0)
			continue;
		if (!rp_rel_matches_dep(r, r->name, rf->prov_ver, ignore_ver))
			continue;
		nc++;
		if (best == NULL || rf->repo_idx < best_repo ||
		    (rf->repo_idx == best_repo &&
		    strcmp(ent->meta.name, best->meta.name) < 0)) {
			best = ent;
			best_repo = rf->repo_idx;
		}
	}
	if (best != NULL) {
		if (repo_out != NULL)
			*repo_out = best_repo;
		if (via_prov_out != NULL)
			*via_prov_out = 1;
		if (nprov_cand_out != NULL)
			*nprov_cand_out = nc;
	}
	return best;
}

/* ---- ignore helpers ---- */

static int
is_ignored(const struct rp_conf *conf, const struct rp_resolve_opts *ro,
    const struct rp_pmeta *m)
{
	size_t i, j;

	for (i = 0; i < conf->ignorepkg.n; i++)
		if (rp_glob(conf->ignorepkg.v[i], m->name, 0))
			return 1;
	for (i = 0; i < ro->ignorepkg.n; i++)
		if (rp_glob(ro->ignorepkg.v[i], m->name, 0))
			return 1;
	for (i = 0; i < m->groups.n; i++) {
		for (j = 0; j < conf->ignoregroup.n; j++)
			if (rp_glob(conf->ignoregroup.v[j], m->groups.v[i], 0))
				return 1;
		for (j = 0; j < ro->ignoregroup.n; j++)
			if (rp_glob(ro->ignoregroup.v[j], m->groups.v[i], 0))
				return 1;
	}
	return 0;
}

/* ---- plan manipulation helpers ---- */

static long
plan_find_install(const struct rp_plan *p, const char *name)
{
	size_t i;

	for (i = 0; i < p->ninstall; i++)
		if (strcmp(p->install[i].meta.name, name) == 0)
			return (long)i;
	return -1;
}

static long
plan_find_remove(const struct rp_plan *p, const char *name)
{
	size_t i;

	for (i = 0; i < p->nremove; i++)
		if (strcmp(p->remove[i].name, name) == 0)
			return (long)i;
	return -1;
}

static struct rp_plan_pkg *
plan_add_install(struct rp_plan *p, const struct rp_pmeta *meta,
    const struct rp_dbent *sync_ent, const char *local_file,
    const struct rp_localdb *ldb, int reason, int explicit_target,
    int is_recipe, int has_install_script)
{
	long ex = plan_find_install(p, meta->name);
	long lidx;
	struct rp_plan_pkg *it;

	if (ex >= 0) {
		if (explicit_target) {
			p->install[ex].explicit_target = 1;
			p->install[ex].reason = reason;
		}
		return &p->install[ex];
	}
	p->install = rp_xrealloc(p->install,
	    (p->ninstall + 1) * sizeof *p->install);
	it = &p->install[p->ninstall++];
	memset(it, 0, sizeof *it);
	rp_pmeta_copy(&it->meta, meta);
	it->sync_ent = sync_ent;
	it->local_file = local_file != NULL ? rp_xstrdup(local_file) : NULL;
	it->is_recipe = is_recipe;
	it->has_install_script = has_install_script;
	it->explicit_target = explicit_target;
	lidx = rp_localdb_find(ldb, meta->name);
	if (lidx >= 0) {
		it->is_upgrade = 1;
		it->old_version = rp_xstrdup(ldb->p[lidx].meta.version);
		/* Preserve installed reason on upgrade unless explicit override. */
		it->reason = explicit_target ? reason : ldb->p[lidx].reason;
	} else {
		it->reason = reason;
	}
	return it;
}

static void
plan_add_remove(struct rp_plan *p, const struct rp_conf *conf,
    const struct rp_local_pkg *lp, const char *replaced_by)
{
	struct rp_plan_rm *rm;

	if (plan_find_remove(p, lp->meta.name) >= 0)
		return;
	p->remove = rp_xrealloc(p->remove, (p->nremove + 1) * sizeof *p->remove);
	rm = &p->remove[p->nremove++];
	memset(rm, 0, sizeof *rm);
	rm->name = rp_xstrdup(lp->meta.name);
	rm->version = rp_xstrdup(lp->meta.version);
	rm->replaced_by = replaced_by != NULL ? rp_xstrdup(replaced_by) : NULL;
	rm->is_holdpkg = rp_sl_has(&conf->holdpkg, lp->meta.name);
}

/* ---- staying-set checks ---- */

/* Is installed package ldb->p[lidx] staying unchanged after this transaction? */
static int
local_stays(const struct rp_localdb *ldb, size_t lidx, const struct rp_plan *p)
{
	const char *nm = ldb->p[lidx].meta.name;

	if (plan_find_remove(p, nm) >= 0)
		return 0;
	if (plan_find_install(p, nm) >= 0)
		return 0;
	return 1;
}

static int
satisfied_by_plan_or_local(const struct rp_plan *p,
    const struct rp_localdb *ldb, const struct rp_rel *r, int ignore_ver)
{
	size_t i;

	for (i = 0; i < p->ninstall; i++)
		if (rp_pmeta_satisfies(&p->install[i].meta, r, ignore_ver))
			return 1;
	for (i = 0; i < ldb->n; i++) {
		if (!local_stays(ldb, i, p))
			continue;
		if (rp_local_pkg_satisfies(&ldb->p[i], r, ignore_ver))
			return 1;
	}
	return 0;
}

/* ---- dependency expansion with chain tracking ---- */

static char *
format_chain(const struct rp_plan *p, const long *parent, size_t idx,
    const char *rel)
{
	struct rp_sl rev;
	struct rp_buf b;
	size_t cur = idx, i;

	rp_sl_init(&rev);
	rp_buf_init(&b);
	for (;;) {
		rp_sl_add(&rev, p->install[cur].meta.name);
		if (parent[cur] < 0 || rev.n > 64)
			break;
		cur = (size_t)parent[cur];
	}
	for (i = rev.n; i > 0; i--) {
		rp_buf_adds(&b, rev.v[i - 1]);
		rp_buf_adds(&b, " -> ");
	}
	rp_buf_adds(&b, rel);
	rp_sl_free(&rev);
	return rp_buf_steal(&b);
}

static int
expand_deps(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_localdb *ldb, const struct sync_index *ix,
    const struct rp_resolve_opts *ro, struct rp_plan *plan, int allow_replaces,
    struct rp_err *e)
{
	long *parent = NULL;
	size_t pcap = 0, q = 0;
	int ignore_ver = ro->nodeps == 1;

	if (ro->nodeps >= 2)
		return 0;

	pcap = plan->ninstall + 32;
	parent = rp_xmalloc(pcap * sizeof *parent);
	for (q = 0; q < plan->ninstall; q++)
		parent[q] = -1;

	for (q = 0; q < plan->ninstall; q++) {
		size_t d;
		struct rp_sl deps_copy;

		/* Copy depends list because plan->install may realloc. */
		rp_sl_init(&deps_copy);
		for (d = 0; d < plan->install[q].meta.depends.n; d++)
			rp_sl_add(&deps_copy, plan->install[q].meta.depends.v[d]);

		/*
		 * Implicit 'sh' dependency for packages with .INSTALL if a
		 * provider exists in sync DBs and none is installed yet.
		 */
		if (plan->install[q].has_install_script && !ro->noscriptlet) {
			struct rp_rel shr;
			struct rp_err pe;

			if (rp_rel_parse("sh", &shr, &pe) == 0) {
				if (!satisfied_by_plan_or_local(plan, ldb, &shr, 0) &&
				    sidx_resolve_rel(ix, &shr, 0, NULL, NULL,
				    NULL, NULL) != NULL &&
				    !rp_sl_has(&deps_copy, "sh"))
					rp_sl_add(&deps_copy, "sh");
				rp_rel_free(&shr);
			}
		}

		for (d = 0; d < deps_copy.n; d++) {
			struct rp_rel r;
			const struct rp_dbent *cand;
			size_t ridx = 0, ncand = 0;
			int via_prov = 0;

			if (rp_rel_parse(deps_copy.v[d], &r, e) != 0) {
				rp_sl_free(&deps_copy);
				free(parent);
				return RP_E_RESOLVE;
			}
			if (satisfied_by_plan_or_local(plan, ldb, &r,
			    ignore_ver)) {
				rp_rel_free(&r);
				continue;
			}
			cand = sidx_resolve_rel(ix, &r, ignore_ver, NULL,
			    &ridx, &via_prov, &ncand);
			if (cand == NULL) {
				char *chain = format_chain(plan, parent, q,
				    deps_copy.v[d]);

				rp_err_set(e, RP_E_RESOLVE, deps_copy.v[d],
				    "unsatisfiable dependency: %s", chain);
				free(chain);
				rp_rel_free(&r);
				rp_sl_free(&deps_copy);
				free(parent);
				return RP_E_RESOLVE;
			}
			if (via_prov && ncand > 1)
				rp_sl_addown(&plan->notes, rp_xprintf(
				    "selected provider %s/%s for %s "
				    "(%lu providers available)",
				    ix->dbs[ridx].repo, cand->meta.name,
				    deps_copy.v[d], (unsigned long)ncand));
			if (plan_find_install(plan, cand->meta.name) < 0) {
				int is_rec = cand->is_recipe || (pol_loaded &&
				    rp_policy_repo_kind(pol,
				    ix->dbs[ridx].repo) == RP_REPO_RECIPES);
				size_t oldn = plan->ninstall;

				plan_add_install(plan, &cand->meta, cand, NULL,
				    ldb, 1, 0, is_rec, 0);
				if (plan->ninstall > oldn) {
					if (plan->ninstall > pcap) {
						pcap = plan->ninstall * 2;
						parent = rp_xrealloc(parent,
						    pcap * sizeof *parent);
					}
					parent[oldn] = (long)q;
				}
				/* Apply replaces for sync-added dependencies. */
				if (allow_replaces) {
					size_t ri, li;

					for (ri = 0; ri < cand->meta.replaces.n;
					    ri++) {
						struct rp_rel rr;
						struct rp_err re;

						if (rp_rel_parse(
						    cand->meta.replaces.v[ri],
						    &rr, &re) != 0)
							continue;
						for (li = 0; li < ldb->n; li++) {
							if (strcmp(ldb->p[li].meta.name,
							    cand->meta.name) == 0)
								continue;
							if (rp_local_pkg_satisfies(
							    &ldb->p[li], &rr, 0))
								plan_add_remove(
								    plan, conf,
								    &ldb->p[li],
								    cand->meta.name);
						}
						rp_rel_free(&rr);
					}
				}
			}
			rp_rel_free(&r);
		}
		rp_sl_free(&deps_copy);
	}
	free(parent);
	return 0;
}

/* ---- replaces and conflicts check ---- */

static int
pkg_replaces_installed(const struct rp_plan_pkg *inc,
    const struct rp_local_pkg *lp)
{
	size_t i;

	if (inc->sync_ent == NULL)
		return 0; /* -U does not process replaces */
	for (i = 0; i < inc->meta.replaces.n; i++) {
		struct rp_rel r;
		struct rp_err e;
		int hit = 0;

		if (rp_rel_parse(inc->meta.replaces.v[i], &r, &e) == 0) {
			hit = rp_local_pkg_satisfies(lp, &r, 0);
			rp_rel_free(&r);
		}
		if (hit)
			return 1;
	}
	return 0;
}

static int
check_conflicts(const struct rp_conf *conf, const struct rp_localdb *ldb,
    struct rp_plan *plan, int allow_replaces, struct rp_err *e)
{
	size_t i, j, k;

	/* First apply replaces from sync packages in the install plan. */
	if (allow_replaces) {
		for (i = 0; i < plan->ninstall; i++) {
			if (plan->install[i].sync_ent == NULL)
				continue;
			for (k = 0; k < ldb->n; k++) {
				if (strcmp(ldb->p[k].meta.name,
				    plan->install[i].meta.name) == 0)
					continue;
				if (pkg_replaces_installed(&plan->install[i],
				    &ldb->p[k]))
					plan_add_remove(plan, conf, &ldb->p[k],
					    plan->install[i].meta.name);
			}
		}
	}

	/* Check conflicts between incoming packages and all resulting packages. */
	for (i = 0; i < plan->ninstall; i++) {
		const struct rp_pmeta *a = &plan->install[i].meta;

		for (j = 0; j < a->conflicts.n; j++) {
			struct rp_rel r;
			struct rp_err pe;

			if (rp_rel_parse(a->conflicts.v[j], &r, &pe) != 0)
				continue;
			/* Against other incoming packages (never self). */
			for (k = 0; k < plan->ninstall; k++) {
				if (k == i)
					continue;
				if (strcmp(a->name,
				    plan->install[k].meta.name) == 0)
					continue;
				if (rp_pmeta_satisfies(&plan->install[k].meta,
				    &r, 0)) {
					rp_rel_free(&r);
					return rp_err_set(e, RP_E_RESOLVE,
					    a->name,
					    "unresolvable conflict between %s "
					    "and %s (%s)", a->name,
					    plan->install[k].meta.name,
					    a->conflicts.v[j]);
				}
			}
			/* Against staying installed packages. */
			for (k = 0; k < ldb->n; k++) {
				if (!local_stays(ldb, k, plan))
					continue;
				if (strcmp(a->name, ldb->p[k].meta.name) == 0)
					continue;
				if (rp_local_pkg_satisfies(&ldb->p[k], &r, 0)) {
					rp_rel_free(&r);
					return rp_err_set(e, RP_E_RESOLVE,
					    a->name,
					    "%s conflicts with installed "
					    "package %s (%s)", a->name,
					    ldb->p[k].meta.name,
					    a->conflicts.v[j]);
				}
			}
			rp_rel_free(&r);
		}
	}

	/* Reverse: staying installed packages' conflicts against incoming. */
	for (k = 0; k < ldb->n; k++) {
		const struct rp_pmeta *st = &ldb->p[k].meta;

		if (!local_stays(ldb, k, plan))
			continue;
		for (j = 0; j < st->conflicts.n; j++) {
			struct rp_rel r;
			struct rp_err pe;

			if (rp_rel_parse(st->conflicts.v[j], &r, &pe) != 0)
				continue;
			for (i = 0; i < plan->ninstall; i++) {
				if (strcmp(st->name,
				    plan->install[i].meta.name) == 0)
					continue;
				if (rp_pmeta_satisfies(&plan->install[i].meta,
				    &r, 0)) {
					rp_rel_free(&r);
					return rp_err_set(e, RP_E_RESOLVE,
					    plan->install[i].meta.name,
					    "installed package %s conflicts "
					    "with %s (%s)", st->name,
					    plan->install[i].meta.name,
					    st->conflicts.v[j]);
				}
			}
			rp_rel_free(&r);
		}
	}

	/*
	 * Also verify that any package removed via 'replaces' does not leave a
	 * staying package with an unsatisfied dependency.
	 */
	for (k = 0; k < ldb->n; k++) {
		if (!local_stays(ldb, k, plan))
			continue;
		for (j = 0; j < ldb->p[k].meta.depends.n; j++) {
			struct rp_rel r;
			struct rp_err pe;

			if (rp_rel_parse(ldb->p[k].meta.depends.v[j], &r,
			    &pe) != 0)
				continue;
			if (!satisfied_by_plan_or_local(plan, ldb, &r, 0)) {
				rp_rel_free(&r);
				return rp_err_set(e, RP_E_RESOLVE,
				    ldb->p[k].meta.name,
				    "transaction breaks dependency \"%s\" "
				    "required by %s",
				    ldb->p[k].meta.depends.v[j],
				    ldb->p[k].meta.name);
			}
			rp_rel_free(&r);
		}
	}
	return 0;
}

/* ---- topological ordering ---- */

/*
 * Orders plan->install so that if A depends on B (both in plan->install), B
 * appears before A.  Cycles are broken at the remaining node with fewest
 * depends, with a warning.
 */
static void
topo_sort_install(struct rp_plan *plan)
{
	size_t n = plan->ninstall, i, j, d;
	unsigned char *adj; /* adj[i * n + j] == 1 means i depends on j (j before i) */
	size_t *indeg, *order;
	unsigned char *done;
	size_t outn = 0;

	if (n <= 1)
		return;
	adj = rp_xcalloc(n * n, 1);
	indeg = rp_xcalloc(n, sizeof *indeg);
	order = rp_xmalloc(n * sizeof *order);
	done = rp_xcalloc(n, 1);

	for (i = 0; i < n; i++) {
		const struct rp_pmeta *m = &plan->install[i].meta;

		for (d = 0; d < m->depends.n; d++) {
			struct rp_rel r;
			struct rp_err pe;

			if (rp_rel_parse(m->depends.v[d], &r, &pe) != 0)
				continue;
			for (j = 0; j < n; j++) {
				if (j == i)
					continue;
				if (rp_pmeta_satisfies(&plan->install[j].meta,
				    &r, 0)) {
					if (!adj[i * n + j]) {
						adj[i * n + j] = 1;
						indeg[i]++;
					}
				}
			}
			rp_rel_free(&r);
		}
		/* Ordering edge: sh provider before any package with .INSTALL. */
		if (plan->install[i].has_install_script) {
			struct rp_rel shr;
			struct rp_err pe;

			if (rp_rel_parse("sh", &shr, &pe) == 0) {
				for (j = 0; j < n; j++) {
					if (j == i)
						continue;
					if (rp_pmeta_satisfies(
					    &plan->install[j].meta, &shr, 0)) {
						if (!adj[i * n + j]) {
							adj[i * n + j] = 1;
							indeg[i]++;
						}
					}
				}
				rp_rel_free(&shr);
			}
		}
	}

	while (outn < n) {
		long pick = -1;

		for (i = 0; i < n; i++) {
			if (!done[i] && indeg[i] == 0) {
				pick = (long)i;
				break;
			}
		}
		if (pick < 0) {
			/*
			 * Cycle: break at the remaining package with the
			 * fewest depends (design: "A cycle is broken at the
			 * edge whose package has the fewest depends, with a
			 * warning").
			 */
			size_t min_deps = (size_t)-1;

			for (i = 0; i < n; i++) {
				if (!done[i] &&
				    plan->install[i].meta.depends.n < min_deps) {
					min_deps =
					    plan->install[i].meta.depends.n;
					pick = (long)i;
				}
			}
			rp_sl_addown(&plan->warnings, rp_xprintf(
			    "dependency cycle detected; installing %s first",
			    plan->install[pick].meta.name));
		}
		done[pick] = 1;
		order[outn++] = (size_t)pick;
		for (i = 0; i < n; i++) {
			if (!done[i] && adj[i * n + (size_t)pick]) {
				adj[i * n + (size_t)pick] = 0;
				if (indeg[i] > 0)
					indeg[i]--;
			}
		}
	}

	{
		struct rp_plan_pkg *sorted = rp_xmalloc(n * sizeof *sorted);

		for (i = 0; i < n; i++)
			sorted[i] = plan->install[order[i]];
		free(plan->install);
		plan->install = sorted;
	}
	free(adj);
	free(indeg);
	free(order);
	free(done);
}

/*
 * Orders plan->remove in reverse dependency order: if A depends on B (both
 * in plan->remove), A is removed BEFORE B.
 */
static void
topo_sort_remove(const struct rp_localdb *ldb, struct rp_plan *plan)
{
	size_t n = plan->nremove, i, j, d, outn = 0;
	unsigned char *adj; /* adj[i * n + j] == 1 means j must be removed before i */
	size_t *indeg, *order;
	unsigned char *done;

	if (n <= 1)
		return;
	adj = rp_xcalloc(n * n, 1);
	indeg = rp_xcalloc(n, sizeof *indeg);
	order = rp_xmalloc(n * sizeof *order);
	done = rp_xcalloc(n, 1);

	for (i = 0; i < n; i++) {
		long li = rp_localdb_find(ldb, plan->remove[i].name);

		if (li < 0)
			continue;
		for (d = 0; d < ldb->p[li].meta.depends.n; d++) {
			struct rp_rel r;
			struct rp_err pe;

			if (rp_rel_parse(ldb->p[li].meta.depends.v[d], &r,
			    &pe) != 0)
				continue;
			for (j = 0; j < n; j++) {
				long lj;

				if (j == i)
					continue;
				lj = rp_localdb_find(ldb, plan->remove[j].name);
				if (lj >= 0 &&
				    rp_local_pkg_satisfies(&ldb->p[lj], &r, 0)) {
					/* i depends on j => i removed before j */
					if (!adj[j * n + i]) {
						adj[j * n + i] = 1;
						indeg[j]++;
					}
				}
			}
			rp_rel_free(&r);
		}
	}

	while (outn < n) {
		long pick = -1;

		for (i = 0; i < n; i++) {
			if (!done[i] && indeg[i] == 0) {
				pick = (long)i;
				break;
			}
		}
		if (pick < 0) {
			for (i = 0; i < n; i++)
				if (!done[i]) {
					pick = (long)i;
					break;
				}
		}
		done[pick] = 1;
		order[outn++] = (size_t)pick;
		for (i = 0; i < n; i++) {
			if (!done[i] && adj[i * n + (size_t)pick]) {
				adj[i * n + (size_t)pick] = 0;
				if (indeg[i] > 0)
					indeg[i]--;
			}
		}
	}

	{
		struct rp_plan_rm *sorted = rp_xmalloc(n * sizeof *sorted);

		for (i = 0; i < n; i++)
			sorted[i] = plan->remove[order[i]];
		free(plan->remove);
		plan->remove = sorted;
	}
	free(adj);
	free(indeg);
	free(order);
	free(done);
}

/* ---- license gate ---- */

static int
run_license_gate(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, struct rp_plan *plan, int print_only, struct rp_err *e)
{
	size_t i;

	if (!pol_loaded)
		return 0;
	for (i = 0; i < plan->ninstall; i++) {
		struct rp_plan_pkg *it = &plan->install[i];
		int is_core = it->meta.repo != NULL &&
		    strcmp(it->meta.repo, "core") == 0;
		const struct rp_sl *allow = is_core ? NULL : &conf->allow;
		int scope_used = 0;
		struct rp_err le;
		int rc;

		rp_verdict_init(&it->verdict);
		it->has_verdict = 1;
		rc = rp_policy_check_licenses(pol, it->meta.name,
		    &it->meta.license, allow, is_core,
		    is_core ? 0 : RP_SPDX_FOREIGN, &it->verdict, &scope_used,
		    &le);
		if (rc == 0) {
			it->verdict_accepted = 1;
		} else {
			it->verdict_accepted = 0;
			plan->license_failed = 1;
			rp_sl_addown(&plan->license_errors, rp_xprintf(
			    "%s (%s): %s%s%s", it->meta.name,
			    it->meta.repo != NULL ? it->meta.repo : "local",
			    le.msg,
			    it->verdict.why != NULL && it->verdict.why[0] != '\0' ?
			    " (" : "",
			    it->verdict.why != NULL && it->verdict.why[0] != '\0' ?
			    it->verdict.why : ""));
			if (it->verdict.why != NULL && it->verdict.why[0] != '\0') {
				size_t last = plan->license_errors.n - 1;
				char *s = rp_xprintf("%s)",
				    plan->license_errors.v[last]);

				free(plan->license_errors.v[last]);
				plan->license_errors.v[last] = s;
			}
		}
	}
	if (plan->license_failed && !print_only)
		return rp_err_set(e, RP_E_POLICY, NULL,
		    "license policy refused %lu package%s; edit AllowLicense "
		    "in repoc.conf to accept non-core licenses",
		    (unsigned long)plan->license_errors.n,
		    plan->license_errors.n == 1 ? "" : "s");
	return 0;
}

/* ---- public entry points ---- */

int
rp_resolve_sync(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_localdb *ldb, const struct rp_db *sync_dbs,
    size_t nsync, const struct rp_sl *targets, const struct rp_resolve_opts *ro,
    struct rp_plan *plan, struct rp_err *e)
{
	struct sync_index ix;
	size_t i, j, k;
	int def_reason = ro->asdeps ? 1 : 0;
	int rc;

	rp_plan_init(plan);
	sidx_build(&ix, sync_dbs, nsync);

	/* 1. -Su: sysupgrade installed packages and apply sync replaces. */
	if (ro->sysupgrade) {
		for (i = 0; i < ldb->n; i++) {
			const struct rp_local_pkg *lp = &ldb->p[i];
			struct rp_rel r;
			struct rp_err pe;
			const struct rp_dbent *ent;
			size_t ridx = 0;

			if (is_ignored(conf, ro, &lp->meta)) {
				rp_sl_addown(&plan->warnings, rp_xprintf(
				    "ignoring package upgrade for %s",
				    lp->meta.name));
				continue;
			}
			/* Check if any sync package replaces lp. */
			for (j = 0; j < nsync; j++) {
				for (k = 0; k < sync_dbs[j].n; k++) {
					const struct rp_dbent *se =
					    &sync_dbs[j].e[k];
					size_t ri;
					int hits = 0;

					if (strcmp(se->meta.name,
					    lp->meta.name) == 0)
						continue;
					for (ri = 0; ri < se->meta.replaces.n;
					    ri++) {
						struct rp_rel rr;

						if (rp_rel_parse(
						    se->meta.replaces.v[ri],
						    &rr, &pe) == 0) {
							if (rp_local_pkg_satisfies(
							    lp, &rr, 0))
								hits = 1;
							rp_rel_free(&rr);
						}
					}
					if (hits &&
					    !is_ignored(conf, ro, &se->meta)) {
						int is_rec = se->is_recipe ||
						    (pol_loaded &&
						    rp_policy_repo_kind(pol,
						    sync_dbs[j].repo) ==
						    RP_REPO_RECIPES);

						plan_add_install(plan, &se->meta,
						    se, NULL, ldb, lp->reason,
						    0, is_rec, 0);
						plan_add_remove(plan, conf, lp,
						    se->meta.name);
					}
				}
			}
			if (plan_find_remove(plan, lp->meta.name) >= 0)
				continue;
			if (rp_rel_parse(lp->meta.name, &r, &pe) == 0) {
				ent = sidx_resolve_rel(&ix, &r, 0, NULL, &ridx,
				    NULL, NULL);
				rp_rel_free(&r);
				if (ent != NULL &&
				    strcmp(ent->meta.name, lp->meta.name) == 0 &&
				    rp_vercmp(ent->meta.version,
				    lp->meta.version) > 0) {
					int is_rec = ent->is_recipe ||
					    (pol_loaded &&
					    rp_policy_repo_kind(pol,
					    sync_dbs[ridx].repo) ==
					    RP_REPO_RECIPES);

					plan_add_install(plan, &ent->meta, ent,
					    NULL, ldb, lp->reason, 0, is_rec, 0);
				}
			}
		}
	}

	/* 2. Explicit targets: repo/name, name, group, or provides. */
	for (i = 0; i < targets->n; i++) {
		const char *t = targets->v[i];
		const char *slash = strchr(t, '/');
		char *only_repo = NULL;
		const char *spec = t;
		struct rp_rel r;
		const struct rp_dbent *ent;
		size_t ridx = 0, ncand = 0;
		int via_prov = 0;

		if (slash != NULL) {
			only_repo = rp_xstrndup(t, (size_t)(slash - t));
			spec = slash + 1;
		}
		if (rp_rel_parse(spec, &r, e) != 0) {
			free(only_repo);
			sidx_free(&ix);
			return RP_E_RESOLVE;
		}
		ent = sidx_resolve_rel(&ix, &r, 0, only_repo, &ridx, &via_prov,
		    &ncand);
		if (ent != NULL && !via_prov) {
			long lidx = rp_localdb_find(ldb, ent->meta.name);
			int is_rec = ent->is_recipe || (pol_loaded &&
			    rp_policy_repo_kind(pol, sync_dbs[ridx].repo) ==
			    RP_REPO_RECIPES);

			if (ro->needed && lidx >= 0 &&
			    rp_vercmp(ldb->p[lidx].meta.version,
			    ent->meta.version) == 0) {
				rp_sl_addown(&plan->notes, rp_xprintf(
				    "%s-%s is up to date -- skipping",
				    ent->meta.name, ent->meta.version));
			} else {
				int reason = ro->asdeps ? 1 :
				    ro->asexplicit ? 0 : def_reason;

				plan_add_install(plan, &ent->meta, ent, NULL,
				    ldb, reason, 1, is_rec, 0);
			}
		} else {
			/* Check if spec is a group name. */
			int found_group = 0;

			if (r.op == RP_OP_NONE) {
				for (j = 0; j < nsync; j++) {
					if (only_repo != NULL &&
					    strcmp(sync_dbs[j].repo,
					    only_repo) != 0)
						continue;
					for (k = 0; k < sync_dbs[j].n; k++) {
						const struct rp_dbent *ge =
						    &sync_dbs[j].e[k];
						long lidx;
						int is_rec;

						if (!rp_sl_has(&ge->meta.groups,
						    spec))
							continue;
						found_group = 1;
						if (plan_find_install(plan,
						    ge->meta.name) >= 0)
							continue;
						lidx = rp_localdb_find(ldb,
						    ge->meta.name);
						if (ro->needed && lidx >= 0 &&
						    rp_vercmp(
						    ldb->p[lidx].meta.version,
						    ge->meta.version) == 0)
							continue;
						is_rec = ge->is_recipe ||
						    (pol_loaded &&
						    rp_policy_repo_kind(pol,
						    sync_dbs[j].repo) ==
						    RP_REPO_RECIPES);
						plan_add_install(plan,
						    &ge->meta, ge, NULL, ldb,
						    def_reason, 1, is_rec, 0);
					}
				}
			}
			if (!found_group && ent != NULL) {
				long lidx = rp_localdb_find(ldb, ent->meta.name);
				int is_rec = ent->is_recipe || (pol_loaded &&
				    rp_policy_repo_kind(pol,
				    sync_dbs[ridx].repo) == RP_REPO_RECIPES);

				if (ncand > 1)
					rp_sl_addown(&plan->notes, rp_xprintf(
					    "selected provider %s/%s for %s "
					    "(%lu providers available)",
					    sync_dbs[ridx].repo, ent->meta.name,
					    t, (unsigned long)ncand));
				if (!(ro->needed && lidx >= 0 &&
				    rp_vercmp(ldb->p[lidx].meta.version,
				    ent->meta.version) == 0))
					plan_add_install(plan, &ent->meta, ent,
					    NULL, ldb, def_reason, 1, is_rec, 0);
			} else if (!found_group) {
				rp_err_set(e, RP_E_RESOLVE, t,
				    "target not found");
				rp_rel_free(&r);
				free(only_repo);
				sidx_free(&ix);
				return RP_E_RESOLVE;
			}
		}
		rp_rel_free(&r);
		free(only_repo);
	}

	/* 3. Expand dependencies. */
	rc = expand_deps(conf, pol, pol_loaded, ldb, &ix, ro, plan, 1, e);
	sidx_free(&ix);
	if (rc != 0)
		return rc;

	/* 4. Apply replaces and check conflicts. */
	rc = check_conflicts(conf, ldb, plan, 1, e);
	if (rc != 0)
		return rc;

	/* 5. Topological sort. */
	topo_sort_remove(ldb, plan);
	topo_sort_install(plan);

	/* 6. License gate (before any download). */
	rc = run_license_gate(conf, pol, pol_loaded, plan, ro->print_only, e);
	return rc;
}

int
rp_resolve_upgrade(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_localdb *ldb, const struct rp_db *sync_dbs,
    size_t nsync, const struct rp_pkgfile *pkgs, const char *const *paths,
    size_t npkgs, const struct rp_resolve_opts *ro, struct rp_plan *plan,
    struct rp_err *e)
{
	struct sync_index ix;
	size_t i;
	int def_reason = ro->asdeps ? 1 : 0;
	int rc;

	rp_plan_init(plan);
	sidx_build(&ix, sync_dbs, nsync);

	for (i = 0; i < npkgs; i++) {
		long lidx = rp_localdb_find(ldb, pkgs[i].meta.name);
		struct rp_pmeta m;

		if (ro->needed && lidx >= 0 &&
		    rp_vercmp(ldb->p[lidx].meta.version,
		    pkgs[i].meta.version) == 0) {
			rp_sl_addown(&plan->notes, rp_xprintf(
			    "%s-%s is up to date -- skipping",
			    pkgs[i].meta.name, pkgs[i].meta.version));
			continue;
		}
		rp_pmeta_copy(&m, &pkgs[i].meta);
		free(m.repo);
		m.repo = NULL; /* -U package files count as coming from no repo */
		plan_add_install(plan, &m, NULL, paths[i], ldb, def_reason, 1,
		    0, pkgs[i].install_text != NULL);
		rp_pmeta_free(&m);
	}

	/* Expand dependencies (-U does not process replaces). */
	rc = expand_deps(conf, pol, pol_loaded, ldb, &ix, ro, plan, 0, e);
	sidx_free(&ix);
	if (rc != 0)
		return rc;

	rc = check_conflicts(conf, ldb, plan, 0, e);
	if (rc != 0)
		return rc;

	topo_sort_remove(ldb, plan);
	topo_sort_install(plan);

	rc = run_license_gate(conf, pol, pol_loaded, plan, ro->print_only, e);
	return rc;
}

/* Is installed package ldb->p[i] required by any staying package? */
static int
required_by_staying(const struct rp_localdb *ldb, size_t idx,
    const unsigned char *marked, char **by_out, char **rel_out)
{
	size_t i, d;

	for (i = 0; i < ldb->n; i++) {
		if (marked[i] || i == idx)
			continue;
		for (d = 0; d < ldb->p[i].meta.depends.n; d++) {
			struct rp_rel r;
			struct rp_err pe;
			int hit = 0;

			if (rp_rel_parse(ldb->p[i].meta.depends.v[d], &r,
			    &pe) != 0)
				continue;
			if (rp_local_pkg_satisfies(&ldb->p[idx], &r, 0)) {
				/*
				 * Only broken if NO other staying package
				 * satisfies r.
				 */
				size_t k;
				int other = 0;

				for (k = 0; k < ldb->n; k++) {
					if (marked[k] || k == idx)
						continue;
					if (rp_local_pkg_satisfies(&ldb->p[k],
					    &r, 0)) {
						other = 1;
						break;
					}
				}
				if (!other)
					hit = 1;
			}
			rp_rel_free(&r);
			if (hit) {
				if (by_out != NULL)
					*by_out = rp_xstrdup(
					    ldb->p[i].meta.name);
				if (rel_out != NULL)
					*rel_out = rp_xstrdup(
					    ldb->p[i].meta.depends.v[d]);
				return 1;
			}
		}
	}
	return 0;
}

int
rp_resolve_remove(const struct rp_conf *conf, const struct rp_localdb *ldb,
    const struct rp_sl *targets, const struct rp_resolve_opts *ro,
    struct rp_plan *plan, struct rp_err *e)
{
	unsigned char *marked;
	size_t i;
	int changed;

	rp_plan_init(plan);
	if (targets->n == 0)
		return rp_err_set(e, RP_E_USAGE, NULL,
		    "no targets specified for removal");
	marked = rp_xcalloc(ldb->n + 1, 1);

	for (i = 0; i < targets->n; i++) {
		long idx = rp_localdb_find(ldb, targets->v[i]);

		if (idx < 0) {
			free(marked);
			return rp_err_set(e, RP_E_RESOLVE, targets->v[i],
			    "target not found in local database");
		}
		marked[idx] = 1;
	}

	/* -u (--unneeded): drop any target still required by a staying package. */
	if (ro->unneeded) {
		do {
			changed = 0;
			for (i = 0; i < ldb->n; i++) {
				if (!marked[i])
					continue;
				if (required_by_staying(ldb, i, marked, NULL,
				    NULL)) {
					marked[i] = 0;
					changed = 1;
					rp_sl_addown(&plan->notes, rp_xprintf(
					    "skipping %s (still required)",
					    ldb->p[i].meta.name));
				}
			}
		} while (changed);
	}

	/* -c (--cascade): transitively add staying packages that depend on marked. */
	if (ro->cascade) {
		do {
			changed = 0;
			for (i = 0; i < ldb->n; i++) {
				size_t d;

				if (marked[i])
					continue;
				for (d = 0; d < ldb->p[i].meta.depends.n; d++) {
					struct rp_rel r;
					struct rp_err pe;
					size_t k;
					int sat = 0;

					if (rp_rel_parse(
					    ldb->p[i].meta.depends.v[d], &r,
					    &pe) != 0)
						continue;
					for (k = 0; k < ldb->n; k++) {
						if (!marked[k] &&
						    rp_local_pkg_satisfies(
						    &ldb->p[k], &r, 0)) {
							sat = 1;
							break;
						}
					}
					rp_rel_free(&r);
					if (!sat) {
						marked[i] = 1;
						changed = 1;
						break;
					}
				}
			}
		} while (changed);
	}

	/*
	 * -s (--recursive): transitively add dependencies of marked packages
	 * that have reason == 1 (dep) and are not required by any staying pkg.
	 */
	if (ro->recursive) {
		do {
			changed = 0;
			for (i = 0; i < ldb->n; i++) {
				size_t d;

				if (!marked[i])
					continue;
				for (d = 0; d < ldb->p[i].meta.depends.n; d++) {
					struct rp_rel r;
					struct rp_err pe;
					size_t k;

					if (rp_rel_parse(
					    ldb->p[i].meta.depends.v[d], &r,
					    &pe) != 0)
						continue;
					for (k = 0; k < ldb->n; k++) {
						if (marked[k] ||
						    ldb->p[k].reason != 1)
							continue;
						if (!rp_local_pkg_satisfies(
						    &ldb->p[k], &r, 0))
							continue;
						if (!required_by_staying(ldb, k,
						    marked, NULL, NULL)) {
							marked[k] = 1;
							changed = 1;
						}
					}
					rp_rel_free(&r);
				}
			}
		} while (changed);
	}

	/* Unless -d, verify no staying package is broken by this removal. */
	if (ro->nodeps == 0) {
		for (i = 0; i < ldb->n; i++) {
			char *by = NULL, *rel = NULL;

			if (!marked[i])
				continue;
			if (required_by_staying(ldb, i, marked, &by, &rel)) {
				rp_err_set(e, RP_E_RESOLVE, ldb->p[i].meta.name,
				    "removing %s breaks dependency \"%s\" "
				    "required by %s", ldb->p[i].meta.name,
				    rel, by);
				free(by);
				free(rel);
				free(marked);
				return RP_E_RESOLVE;
			}
		}
	}

	for (i = 0; i < ldb->n; i++)
		if (marked[i])
			plan_add_remove(plan, conf, &ldb->p[i], NULL);
	free(marked);

	topo_sort_remove(ldb, plan);
	return 0;
}
