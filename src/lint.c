/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdlib.h>
#include <string.h>

#include "lint.h"

static int
notice_matches(const struct rp_pol_notice *n, const char *path)
{
	const char *slash = strrchr(n->path, '/'), *base;
	size_t dl;

	if (slash == NULL)
		return rp_glob(n->path, path, 0);
	dl = (size_t)(slash - n->path);
	base = slash + 1;
	return strncmp(path, n->path, dl) == 0 && path[dl] == '/' &&
	    strchr(path + dl + 1, '/') == NULL && rp_glob(base, path + dl + 1, 0);
}

int
rp_lint_wants_head(const struct rp_policy *pol, const char *pkg,
    const char *path)
{
	size_t i;

	for (i = 0; i < pol->nnotice; i++)
		if (strcmp(pol->notice[i].pkg, pkg) == 0 &&
		    pol->notice[i].marker != NULL &&
		    notice_matches(&pol->notice[i], path))
			return 1;
	return 0;
}

int
rp_lint_wants_head_any(const struct rp_policy *pol, const char *path)
{
	size_t i;

	for (i = 0; i < pol->nnotice; i++)
		if (pol->notice[i].marker != NULL &&
		    notice_matches(&pol->notice[i], path))
			return 1;
	return 0;
}

void
rp_lint_notices(const struct rp_policy *pol, const char *pkg,
    const struct rp_ents *ents, rp_head_fn rd, void *ctx, struct rp_sl *errors)
{
	size_t i, k;

	for (i = 0; i < pol->nnotice; i++) {
		const struct rp_pol_notice *n = &pol->notice[i];
		int found = 0, nonempty = 0, marked = n->marker == NULL;

		if (strcmp(n->pkg, pkg) != 0)
			continue;
		for (k = 0; k < ents->n; k++) {
			const struct rp_ent *x = &ents->e[k];

			if (x->type != RP_MT_FILE || !notice_matches(n, x->path))
				continue;
			found = 1;
			if (x->size > 0)
				nonempty = 1;
			if (n->marker != NULL && x->size > 0 && rd != NULL) {
				char *d;
				size_t dl;

				if (rd(ctx, x, &d, &dl) == 0) {
					size_t ml = strlen(n->marker), p;

					for (p = 0; p + ml <= dl; p++)
						if (memcmp(d + p, n->marker, ml) == 0) {
							marked = 1;
							break;
						}
					free(d);
				}
			}
		}
		if (!found)
			rp_sl_addown(errors, rp_xprintf("%s: the notice %s is "
			    "missing", pkg, n->path));
		else if (!nonempty)
			rp_sl_addown(errors, rp_xprintf("%s: the notice %s is "
			    "empty", pkg, n->path));
		else if (!marked)
			rp_sl_addown(errors, rp_xprintf("%s: the notice %s does "
			    "not contain the text \"%s\"", pkg, n->path,
			    n->marker));
	}
}

int
rp_lint_license_dir(const char *pkg, const struct rp_ents *ents)
{
	char *pre = rp_xprintf("usr/share/licenses/%s/", pkg);
	size_t i, pl = strlen(pre);
	int has_data = 0, ok = 0;

	for (i = 0; i < ents->n; i++) {
		const struct rp_ent *x = &ents->e[i];

		if (x->type == RP_MT_FILE || x->type == RP_MT_LINK)
			has_data = 1;
		if (x->type == RP_MT_FILE && x->size > 0 &&
		    strncmp(x->path, pre, pl) == 0)
			ok = 1;
	}
	free(pre);
	return ok || !has_data;
}

int
rp_lint_package(const struct rp_policy *pol, const struct rp_pmeta *m,
    const struct rp_ents *ents, rp_head_fn rd, void *ctx,
    const struct rp_sl *allow, int is_core, struct rp_sl *errors,
    struct rp_sl *warnings, struct rp_verdict *v)
{
	struct rp_err e;
	size_t before = errors->n;
	int scope;

	if (rp_policy_check_licenses(pol, m->name, &m->license, allow, is_core,
	    is_core ? 0 : RP_SPDX_FOREIGN, v, &scope, &e) != 0)
		rp_sl_addown(errors, rp_xprintf("%s: %s", m->name, e.msg));
	if (ents != NULL) {
		rp_lint_notices(pol, m->name, ents, rd, ctx, errors);
		if (!rp_lint_license_dir(m->name, ents)) {
			char *msg = rp_xprintf("%s: no non-empty file under "
			    "usr/share/licenses/%s/", m->name, m->name);

			if (is_core)
				rp_sl_addown(errors, msg);
			else
				rp_sl_addown(warnings, msg);
		}
	}
	return errors->n > before ? RP_E_POLICY : 0;
}

int
rp_lint_sonames(const struct rp_pmeta *m, const struct rp_elf_list *elfs,
    int is_core, struct rp_sl *errors, struct rp_sl *warnings)
{
	struct rp_sl internal, reported;
	size_t i, j, before;

	if (elfs == NULL)
		return 0;
	before = errors->n;
	rp_sl_init(&internal);
	rp_sl_init(&reported);
	for (i = 0; i < elfs->warnings.n; i++)
		rp_sl_addown(warnings, rp_xprintf("%s: %s", m->name,
		    elfs->warnings.v[i]));
	for (i = 0; i < elfs->errors.n; i++) {
		char *msg = rp_xprintf("%s: %s", m->name, elfs->errors.v[i]);

		if (is_core)
			rp_sl_addown(errors, msg);
		else
			rp_sl_addown(warnings, msg);
	}
	for (i = 0; i < elfs->n; i++) {
		if (elfs->v[i].soname != NULL) {
			char *rel = rp_soname_to_rel(elfs->v[i].soname,
			    elfs->v[i].bits);

			if (!rp_sl_has(&internal, rel))
				rp_sl_addown(&internal, rel);
			else
				free(rel);
		}
	}
	for (i = 0; i < elfs->n; i++) {
		const struct rp_elf *el = &elfs->v[i];

		for (j = 0; j < el->needed.n; j++) {
			char *rel = rp_soname_to_rel(el->needed.v[j], el->bits);

			if (!rp_sl_has(&internal, rel) &&
			    !rp_sl_has(&m->depends, rel)) {
				char *key = rp_xprintf("%s|%s",
				    el->path != NULL ? el->path : "?", rel);

				if (!rp_sl_has(&reported, key)) {
					char *msg = rp_xprintf(
					    "%s: %s needs %s (not internal and "
					    "not declared in depend)", m->name,
					    el->path != NULL ? el->path : "?",
					    rel);

					rp_sl_add(&reported, key);
					if (is_core)
						rp_sl_addown(errors, msg);
					else
						rp_sl_addown(warnings, msg);
				}
				free(key);
			}
			free(rel);
		}
	}
	rp_sl_free(&internal);
	rp_sl_free(&reported);
	return errors->n > before ? RP_E_POLICY : 0;
}

void
rp_lint_table_header(struct rp_buf *out, int machine)
{
	if (machine)
		rp_buf_adds(out, "name\tversion\trepo\tlicense\tverdict\twhy\t"
		    "accepted\n");
	else
		rp_buf_adds(out, "name      version  repo   license  "
		    "verdict\n");
}

void
rp_lint_table_row(struct rp_buf *out, int machine, const struct rp_pmeta *m,
    const char *repo, const struct rp_verdict *v, int accepted)
{
	struct rp_buf lic;
	size_t i;

	rp_buf_init(&lic);
	for (i = 0; i < m->license.n; i++) {
		if (i > 0)
			rp_buf_adds(&lic, " AND ");
		rp_buf_adds(&lic, m->license.v[i]);
	}
	if (lic.p == NULL)
		rp_buf_adds(&lic, "(none)");
	if (machine)
		rp_buf_printf(out, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", m->name,
		    m->version, repo != NULL ? repo : "-", lic.p,
		    rp_rank_name(v->rank), v->why != NULL ? v->why : "",
		    accepted ? "yes" : "no");
	else
		rp_buf_printf(out, "%s  %s  %s  %s  %s%s%s\n", m->name,
		    m->version, repo != NULL ? repo : "-", lic.p,
		    accepted ? "accepted" : "refused",
		    v->why != NULL && v->why[0] != '\0' ? ": " : "",
		    v->why != NULL ? v->why : "");
	rp_buf_free(&lic);
}
