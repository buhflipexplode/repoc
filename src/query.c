/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <dirent.h>
#include <errno.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "cli.h"
#include "lint.h"
#include "query.h"
#include "vercmp.h"

/* ---- formatting helpers ---- */

static void
print_sl_field(FILE *out, const char *label, const struct rp_sl *l)
{
	size_t i;

	fprintf(out, "%-16s: ", label);
	if (l->n == 0) {
		fprintf(out, "None\n");
		return;
	}
	for (i = 0; i < l->n; i++) {
		if (i > 0)
			fprintf(out, "  ");
		fprintf(out, "%s", l->v[i]);
	}
	fputc('\n', out);
}

static void
print_optdeps_field(FILE *out, const struct rp_sl *l)
{
	size_t i;

	fprintf(out, "%-16s: ", "Optional Deps");
	if (l->n == 0) {
		fprintf(out, "None\n");
		return;
	}
	for (i = 0; i < l->n; i++) {
		if (i > 0)
			fprintf(out, "%18s", "");
		fprintf(out, "%s\n", l->v[i]);
	}
}

static void
format_time_utc(int64_t t, char *buf, size_t sz)
{
	time_t tt = (time_t)t;
	struct tm tm;

	if (gmtime_r(&tt, &tm) != NULL)
		strftime(buf, sz, "%Y-%m-%d %H:%M:%S UTC", &tm);
	else
		snprintf(buf, sz, "%lld", (long long)t);
}

static int
ci_contains(const char *hay, const char *needle)
{
	size_t nl = strlen(needle), i;

	if (hay == NULL)
		return 0;
	if (nl == 0)
		return 1;
	for (; *hay != '\0'; hay++) {
		for (i = 0; i < nl && hay[i] != '\0'; i++) {
			unsigned char a = (unsigned char)hay[i];
			unsigned char b = (unsigned char)needle[i];

			if (a >= 'A' && a <= 'Z')
				a = (unsigned char)(a + ('a' - 'A'));
			if (b >= 'A' && b <= 'Z')
				b = (unsigned char)(b + ('a' - 'A'));
			if (a != b)
				break;
		}
		if (i == nl)
			return 1;
	}
	return 0;
}

static int
terms_match(const struct rp_sl *terms, const char *name, const char *desc,
    const struct rp_sl *groups)
{
	size_t i, j;

	if (terms->n == 0)
		return 1;
	for (i = 0; i < terms->n; i++) {
		int hit = ci_contains(name, terms->v[i]) ||
		    ci_contains(desc, terms->v[i]);

		if (!hit && groups != NULL) {
			for (j = 0; j < groups->n; j++) {
				if (ci_contains(groups->v[j], terms->v[i])) {
					hit = 1;
					break;
				}
			}
		}
		if (!hit)
			return 0;
	}
	return 1;
}

/* ---- plan & license table printing ---- */

void
rp_query_print_plan(FILE *out, const struct rp_plan *plan, int verbose)
{
	size_t i;
	uint64_t total_isize = 0;

	if (plan->nremove > 0) {
		fprintf(out, "Packages to remove (%lu):\n",
		    (unsigned long)plan->nremove);
		for (i = 0; i < plan->nremove; i++) {
			fprintf(out, "  %s %s", plan->remove[i].name,
			    plan->remove[i].version);
			if (plan->remove[i].replaced_by != NULL)
				fprintf(out, " (replaced by %s)",
				    plan->remove[i].replaced_by);
			if (plan->remove[i].is_holdpkg)
				fprintf(out, " [HoldPkg]");
			fputc('\n', out);
		}
	}
	if (plan->ninstall > 0) {
		fprintf(out, "Packages to install/upgrade (%lu):\n",
		    (unsigned long)plan->ninstall);
		for (i = 0; i < plan->ninstall; i++) {
			const struct rp_plan_pkg *it = &plan->install[i];

			if (it->meta.has_isize)
				total_isize += it->meta.isize;
			fprintf(out, "  %s%s%s ",
			    it->meta.repo != NULL ? it->meta.repo : "",
			    it->meta.repo != NULL ? "/" : "",
			    it->meta.name);
			if (it->is_upgrade && it->old_version != NULL)
				fprintf(out, "%s -> %s", it->old_version,
				    it->meta.version);
			else
				fprintf(out, "%s", it->meta.version);
			if (it->is_recipe)
				fprintf(out, " [build from recipe]");
			if (verbose)
				fprintf(out, " (%s)",
				    it->reason ? "dep" : "explicit");
			fputc('\n', out);
			if (it->meta.optdepends.n > 0) {
				size_t k;

				fprintf(out, "    Optional dependencies:\n");
				for (k = 0; k < it->meta.optdepends.n; k++)
					fprintf(out, "      %s\n",
					    it->meta.optdepends.v[k]);
			}
		}
		fprintf(out, "Total Installed Size: %.2f MiB\n",
		    (double)total_isize / (1024.0 * 1024.0));
	}
}

void
rp_query_print_license_table(FILE *out, const struct rp_plan *plan, int machine)
{
	struct rp_buf b;
	size_t i;

	if (plan->ninstall == 0)
		return;
	rp_buf_init(&b);
	rp_lint_table_header(&b, machine);
	for (i = 0; i < plan->ninstall; i++) {
		const struct rp_plan_pkg *it = &plan->install[i];

		if (!it->has_verdict)
			continue;
		rp_lint_table_row(&b, machine, &it->meta,
		    it->meta.repo != NULL ? it->meta.repo : "local",
		    &it->verdict, it->verdict_accepted);
	}
	if (b.len > 0)
		fwrite(b.p, 1, b.len, out);
	rp_buf_free(&b);
}

void
rp_query_print_format(FILE *out, const struct rp_plan *plan, const char *fmt)
{
	size_t i;

	for (i = 0; i < plan->ninstall; i++) {
		const struct rp_plan_pkg *it = &plan->install[i];
		const char *p;

		for (p = fmt; *p != '\0'; p++) {
			if (*p != '%' || p[1] == '\0') {
				fputc(*p, out);
				continue;
			}
			p++;
			switch (*p) {
			case 'n':
				fputs(it->meta.name, out);
				break;
			case 'v':
				fputs(it->meta.version, out);
				break;
			case 'r':
				fputs(it->meta.repo != NULL ? it->meta.repo :
				    "local", out);
				break;
			case 'l':
				if (it->local_file != NULL)
					fputs(it->local_file, out);
				else if (it->sync_ent != NULL &&
				    it->sync_ent->filename != NULL)
					fputs(it->sync_ent->filename, out);
				break;
			case 's':
				fprintf(out, "%llu",
				    (unsigned long long)it->meta.isize);
				break;
			case 'd':
				fputs(it->meta.desc != NULL ? it->meta.desc :
				    "", out);
				break;
			case '%':
				fputc('%', out);
				break;
			default:
				fputc('%', out);
				fputc(*p, out);
				break;
			}
		}
		fputc('\n', out);
	}
	for (i = 0; i < plan->nremove; i++) {
		const struct rp_plan_rm *rm = &plan->remove[i];
		const char *p;

		for (p = fmt; *p != '\0'; p++) {
			if (*p != '%' || p[1] == '\0') {
				fputc(*p, out);
				continue;
			}
			p++;
			switch (*p) {
			case 'n':
				fputs(rm->name, out);
				break;
			case 'v':
				fputs(rm->version, out);
				break;
			case 'r':
				fputs("local", out);
				break;
			case '%':
				fputc('%', out);
				break;
			default:
				fputc('%', out);
				fputc(*p, out);
				break;
			}
		}
		fputc('\n', out);
	}
}

void
rp_query_print_trans_step(FILE *out, int color, size_t idx, size_t total,
    int action, const char *name, const char *old_ver, const char *ver)
{
	if (out == NULL)
		return;
	if (color)
		fprintf(out, "%s(%lu/%lu)%s ", RP_CLR_CORAL,
		    (unsigned long)idx, (unsigned long)total, RP_CLR_RESET);
	else
		fprintf(out, "(%lu/%lu) ", (unsigned long)idx,
		    (unsigned long)total);

	switch (action) {
	case RP_ACT_INSTALL:
		fprintf(out, "installing %s (%s)\n", name, ver);
		break;
	case RP_ACT_UPGRADE:
		fprintf(out, "upgrading %s (%s -> %s)\n", name,
		    old_ver != NULL ? old_ver : "?", ver);
		break;
	case RP_ACT_REINSTALL:
		fprintf(out, "reinstalling %s (%s)\n", name, ver);
		break;
	case RP_ACT_DOWNGRADE:
		fprintf(out, "downgrading %s (%s -> %s)\n", name,
		    old_ver != NULL ? old_ver : "?", ver);
		break;
	case RP_ACT_REMOVE:
		fprintf(out, "removing %s (%s)\n", name, ver);
		break;
	default:
		fprintf(out, "processing %s (%s)\n", name, ver);
		break;
	}
	fflush(out);
}

static void
print_summary_group(FILE *out, int color, const struct rp_trans_summary *sum,
    int action, const char *verb, size_t cnt)
{
	size_t i, seen = 0;

	if (cnt == 0)
		return;
	if (color)
		fprintf(out, "%s==>%s %s[OK]%s %s%s %lu package%s:%s ",
		    RP_CLR_CORAL, RP_CLR_RESET,
		    RP_CLR_GREEN, RP_CLR_RESET,
		    RP_CLR_BOLD, verb, (unsigned long)cnt,
		    cnt == 1 ? "" : "s", RP_CLR_RESET);
	else
		fprintf(out, "==> [OK] %s %lu package%s: ", verb,
		    (unsigned long)cnt, cnt == 1 ? "" : "s");

	for (i = 0; i < sum->npkgs; i++) {
		const struct rp_trans_done_pkg *dp = &sum->pkgs[i];

		if (dp->action != action)
			continue;
		if (seen > 0)
			fputs(", ", out);
		if ((action == RP_ACT_UPGRADE || action == RP_ACT_DOWNGRADE) &&
		    dp->old_version != NULL)
			fprintf(out, "%s (%s -> %s)", dp->name,
			    dp->old_version, dp->version);
		else
			fprintf(out, "%s (%s)", dp->name, dp->version);
		seen++;
	}
	fputc('\n', out);
}

void
rp_query_print_trans_summary(FILE *out, int color,
    const struct rp_trans_summary *sum)
{
	if (out == NULL || sum == NULL || sum->npkgs == 0)
		return;
	print_summary_group(out, color, sum, RP_ACT_INSTALL, "Installed",
	    sum->ninstalled);
	print_summary_group(out, color, sum, RP_ACT_UPGRADE, "Upgraded",
	    sum->nupgraded);
	print_summary_group(out, color, sum, RP_ACT_REINSTALL, "Reinstalled",
	    sum->nreinstalled);
	print_summary_group(out, color, sum, RP_ACT_DOWNGRADE, "Downgraded",
	    sum->ndowngraded);
	print_summary_group(out, color, sum, RP_ACT_REMOVE, "Removed",
	    sum->nremoved);
	fflush(out);
}

/* ---- -Q queries ---- */

static void
collect_required_by(const struct rp_localdb *ldb,
    const struct rp_local_pkg *pkg, struct rp_sl *reqby, struct rp_sl *optfor)
{
	size_t i, d;

	for (i = 0; i < ldb->n; i++) {
		if (strcmp(ldb->p[i].meta.name, pkg->meta.name) == 0)
			continue;
		for (d = 0; d < ldb->p[i].meta.depends.n; d++) {
			struct rp_rel r;
			struct rp_err pe;

			if (rp_rel_parse(ldb->p[i].meta.depends.v[d], &r,
			    &pe) == 0) {
				if (rp_local_pkg_satisfies(pkg, &r, 0) &&
				    !rp_sl_has(reqby, ldb->p[i].meta.name))
					rp_sl_add(reqby, ldb->p[i].meta.name);
				rp_rel_free(&r);
			}
		}
		if (optfor != NULL) {
			for (d = 0; d < ldb->p[i].meta.optdepends.n; d++) {
				char *sp = rp_xstrdup(
				    ldb->p[i].meta.optdepends.v[d]);
				char *col = strchr(sp, ':');
				struct rp_rel r;
				struct rp_err pe;

				if (col != NULL)
					*col = '\0';
				if (rp_rel_parse(sp, &r, &pe) == 0) {
					if (rp_local_pkg_satisfies(pkg, &r, 0) &&
					    !rp_sl_has(optfor,
					    ldb->p[i].meta.name))
						rp_sl_add(optfor,
						    ldb->p[i].meta.name);
					rp_rel_free(&r);
				}
				free(sp);
			}
		}
	}
}

void
rp_query_local_info(FILE *out, const struct rp_localdb *ldb,
    const struct rp_local_pkg *pkg)
{
	char btime[64], itime[64];
	struct rp_sl reqby, optfor;

	rp_sl_init(&reqby);
	rp_sl_init(&optfor);
	if (ldb != NULL)
		collect_required_by(ldb, pkg, &reqby, &optfor);
	format_time_utc(pkg->meta.builddate, btime, sizeof btime);
	format_time_utc(pkg->installdate, itime, sizeof itime);

	fprintf(out, "%-16s: %s\n", "Name", pkg->meta.name);
	fprintf(out, "%-16s: %s\n", "Version", pkg->meta.version);
	fprintf(out, "%-16s: %s\n", "Description",
	    pkg->meta.desc != NULL ? pkg->meta.desc : "None");
	fprintf(out, "%-16s: %s\n", "Architecture",
	    pkg->meta.arch != NULL ? pkg->meta.arch : "None");
	fprintf(out, "%-16s: %s\n", "URL",
	    pkg->meta.url != NULL ? pkg->meta.url : "None");
	print_sl_field(out, "Licenses", &pkg->meta.license);
	print_sl_field(out, "Groups", &pkg->meta.groups);
	print_sl_field(out, "Provides", &pkg->meta.provides);
	print_sl_field(out, "Depends On", &pkg->meta.depends);
	print_optdeps_field(out, &pkg->meta.optdepends);
	print_sl_field(out, "Required By", &reqby);
	print_sl_field(out, "Optional For", &optfor);
	print_sl_field(out, "Conflicts With", &pkg->meta.conflicts);
	print_sl_field(out, "Replaces", &pkg->meta.replaces);
	fprintf(out, "%-16s: %llu B\n", "Installed Size",
	    (unsigned long long)pkg->meta.isize);
	fprintf(out, "%-16s: %s\n", "Packager",
	    pkg->meta.packager != NULL ? pkg->meta.packager :
	    "Unknown Packager");
	fprintf(out, "%-16s: %s\n", "Build Date", btime);
	fprintf(out, "%-16s: %s\n", "Install Date", itime);
	fprintf(out, "%-16s: %s\n", "Install Reason",
	    pkg->reason ? "Installed as a dependency for another package" :
	    "Explicitly installed");
	fprintf(out, "%-16s: %s\n", "Install Script",
	    pkg->has_install ? "Yes" : "No");
	print_sl_field(out, "Validated By", &pkg->validation);
	fputc('\n', out);

	rp_sl_free(&reqby);
	rp_sl_free(&optfor);
}

void
rp_query_pkgfile_info(FILE *out, const struct rp_pkgfile *pf)
{
	char btime[64];

	format_time_utc(pf->meta.builddate, btime, sizeof btime);
	fprintf(out, "%-16s: %s\n", "Name", pf->meta.name);
	fprintf(out, "%-16s: %s\n", "Version", pf->meta.version);
	fprintf(out, "%-16s: %s\n", "Description",
	    pf->meta.desc != NULL ? pf->meta.desc : "None");
	fprintf(out, "%-16s: %s\n", "Architecture",
	    pf->meta.arch != NULL ? pf->meta.arch : "None");
	fprintf(out, "%-16s: %s\n", "URL",
	    pf->meta.url != NULL ? pf->meta.url : "None");
	print_sl_field(out, "Licenses", &pf->meta.license);
	print_sl_field(out, "Groups", &pf->meta.groups);
	print_sl_field(out, "Provides", &pf->meta.provides);
	print_sl_field(out, "Depends On", &pf->meta.depends);
	print_optdeps_field(out, &pf->meta.optdepends);
	print_sl_field(out, "Conflicts With", &pf->meta.conflicts);
	print_sl_field(out, "Replaces", &pf->meta.replaces);
	fprintf(out, "%-16s: %llu B\n", "Installed Size",
	    (unsigned long long)pf->meta.isize);
	fprintf(out, "%-16s: %s\n", "Packager",
	    pf->meta.packager != NULL ? pf->meta.packager :
	    "Unknown Packager");
	fprintf(out, "%-16s: %s\n", "Build Date", btime);
	fprintf(out, "%-16s: %s\n", "Install Script",
	    pf->install_text != NULL ? "Yes" : "No");
	fputc('\n', out);
}

void
rp_query_local_list(FILE *out, const struct rp_local_pkg *pkg, int quiet)
{
	size_t i;

	for (i = 0; i < pkg->files.n; i++) {
		if (quiet)
			fprintf(out, "/%s\n", pkg->files.v[i]);
		else
			fprintf(out, "%s /%s\n", pkg->meta.name,
			    pkg->files.v[i]);
	}
}

void
rp_query_pkgfile_list(FILE *out, const struct rp_pkgfile *pf, int quiet)
{
	size_t i;

	for (i = 0; i < pf->ents.n; i++) {
		const struct rp_ent *en = &pf->ents.e[i];
		const char *sl = en->type == RP_MT_DIR ? "/" : "";

		if (quiet)
			fprintf(out, "/%s%s\n", en->path, sl);
		else
			fprintf(out, "%s /%s%s\n", pf->meta.name, en->path, sl);
	}
}

static const struct rp_dbent *
find_in_sync_dbs(const struct rp_db *sync_dbs, size_t nsync, const char *name)
{
	size_t i;

	for (i = 0; i < nsync; i++) {
		long idx = rp_db_find(&sync_dbs[i], name);

		if (idx >= 0)
			return &sync_dbs[i].e[idx];
	}
	return NULL;
}

int
rp_query_local_filtered(FILE *out, const struct rp_localdb *ldb,
    const struct rp_db *sync_dbs, size_t nsync, const struct rp_sl *targets,
    const struct rp_qfilter *qf, struct rp_err *e)
{
	size_t i, printed = 0;
	int missing = 0;
	size_t nitems;

	nitems = targets->n > 0 ? targets->n : ldb->n;
	for (i = 0; i < nitems; i++) {
		const struct rp_local_pkg *pkg;
		const struct rp_dbent *se = NULL;

		if (targets->n > 0) {
			long idx = rp_localdb_find(ldb, targets->v[i]);

			if (idx < 0) {
				rp_err_set(e, RP_E_FAIL, targets->v[i],
				    "package was not found");
				missing = 1;
				continue;
			}
			pkg = &ldb->p[idx];
		} else {
			pkg = &ldb->p[i];
		}

		if (qf->explicit_only && pkg->reason != 0)
			continue;
		if (qf->deps_only && pkg->reason != 1)
			continue;
		if (qf->unrequired > 0) {
			struct rp_sl reqby, optfor;
			int used;

			rp_sl_init(&reqby);
			rp_sl_init(&optfor);
			collect_required_by(ldb, pkg, &reqby,
			    qf->unrequired >= 2 ? &optfor : NULL);
			used = reqby.n > 0 ||
			    (qf->unrequired >= 2 && optfor.n > 0);
			rp_sl_free(&reqby);
			rp_sl_free(&optfor);
			if (used)
				continue;
		}
		if (qf->foreign_only || qf->native_only || qf->upgrades_only)
			se = find_in_sync_dbs(sync_dbs, nsync, pkg->meta.name);
		if (qf->foreign_only && se != NULL)
			continue;
		if (qf->native_only && se == NULL)
			continue;
		if (qf->upgrades_only) {
			if (se == NULL ||
			    rp_vercmp(se->meta.version, pkg->meta.version) <= 0)
				continue;
		}

		printed++;
		if (qf->info) {
			rp_query_local_info(out, ldb, pkg);
		} else if (qf->list) {
			rp_query_local_list(out, pkg, qf->quiet);
		} else if (qf->upgrades_only) {
			if (qf->quiet)
				fprintf(out, "%s\n", pkg->meta.name);
			else
				fprintf(out, "%s %s -> %s\n", pkg->meta.name,
				    pkg->meta.version, se->meta.version);
		} else {
			if (qf->quiet)
				fprintf(out, "%s\n", pkg->meta.name);
			else
				fprintf(out, "%s %s\n", pkg->meta.name,
				    pkg->meta.version);
		}
	}

	if (missing)
		return RP_E_FAIL;
	if (targets->n == 0 && printed == 0 &&
	    (qf->upgrades_only || qf->foreign_only || qf->unrequired > 0 ||
	    qf->explicit_only || qf->deps_only || qf->native_only))
		return RP_E_FAIL;
	return 0;
}

static char *
normalize_query_path(const char *root, const char *p)
{
	size_t rl = strlen(root);
	const char *s = p;

	while (rl > 1 && root[rl - 1] == '/')
		rl--;
	if (rl > 1 && strncmp(s, root, rl) == 0 &&
	    (s[rl] == '/' || s[rl] == '\0'))
		s += rl;
	while (*s == '/')
		s++;
	return rp_xstrdup(s);
}

int
rp_query_local_owns(FILE *out, const struct rp_localdb *ldb, const char *root,
    const struct rp_sl *paths, int quiet, struct rp_err *e)
{
	size_t i, k;
	int rc = 0;

	if (paths->n == 0)
		return rp_err_set(e, RP_E_USAGE, NULL, "no paths specified");
	for (i = 0; i < paths->n; i++) {
		char *rel = normalize_query_path(root, paths->v[i]);
		int found = 0;

		for (k = 0; k < ldb->n; k++) {
			if (rp_local_pkg_has_file(&ldb->p[k], rel)) {
				found = 1;
				if (quiet)
					fprintf(out, "%s\n",
					    ldb->p[k].meta.name);
				else
					fprintf(out, "/%s is owned by %s %s\n",
					    rel, ldb->p[k].meta.name,
					    ldb->p[k].meta.version);
			}
		}
		if (!found) {
			rp_err_set(e, RP_E_FAIL, paths->v[i],
			    "no package owns %s", paths->v[i]);
			rc = RP_E_FAIL;
		}
		free(rel);
	}
	return rc;
}

int
rp_query_local_search(FILE *out, const struct rp_localdb *ldb,
    const struct rp_sl *terms, int quiet)
{
	size_t i, hits = 0;

	for (i = 0; i < ldb->n; i++) {
		const struct rp_local_pkg *pkg = &ldb->p[i];

		if (!terms_match(terms, pkg->meta.name, pkg->meta.desc,
		    &pkg->meta.groups))
			continue;
		hits++;
		if (quiet) {
			fprintf(out, "%s\n", pkg->meta.name);
		} else {
			fprintf(out, "local/%s %s\n    %s\n", pkg->meta.name,
			    pkg->meta.version,
			    pkg->meta.desc != NULL ? pkg->meta.desc : "");
		}
	}
	return hits > 0 ? 0 : RP_E_FAIL;
}

int
rp_query_local_groups(FILE *out, const struct rp_localdb *ldb,
    const struct rp_sl *targets, int quiet)
{
	size_t i, g, hits = 0;

	for (i = 0; i < ldb->n; i++) {
		for (g = 0; g < ldb->p[i].meta.groups.n; g++) {
			const char *grp = ldb->p[i].meta.groups.v[g];

			if (targets->n > 0 && !rp_sl_has(targets, grp))
				continue;
			hits++;
			if (quiet)
				fprintf(out, "%s\n", ldb->p[i].meta.name);
			else
				fprintf(out, "%s %s\n", grp,
				    ldb->p[i].meta.name);
		}
	}
	return hits > 0 ? 0 : RP_E_FAIL;
}

static char *
join_root_rel(const char *root, const char *rel)
{
	size_t rl = strlen(root);

	while (rl > 1 && root[rl - 1] == '/')
		rl--;
	if (rl == 1 && root[0] == '/')
		return rp_xprintf("/%s", rel);
	return rp_xprintf("%.*s/%s", (int)rl, root, rel);
}

int
rp_query_local_check(FILE *out, const struct rp_localdb *ldb, const char *root,
    const char *dbpath, const struct rp_sl *targets, int level, int quiet,
    struct rp_err *e)
{
	size_t i, nitems = targets->n > 0 ? targets->n : ldb->n;
	int status = 0;

	for (i = 0; i < nitems; i++) {
		const struct rp_local_pkg *pkg;
		struct rp_mtree mt;
		int mrc;
		size_t k, total = 0, missing = 0, altered = 0;

		if (targets->n > 0) {
			long idx = rp_localdb_find(ldb, targets->v[i]);

			if (idx < 0) {
				rp_err_set(e, RP_E_FAIL, targets->v[i],
				    "package was not found");
				status = RP_E_FAIL;
				continue;
			}
			pkg = &ldb->p[idx];
		} else {
			pkg = &ldb->p[i];
		}

		mrc = rp_localdb_read_mtree(dbpath, pkg, &mt, e);
		if (mrc < 0) {
			status = mrc;
			continue;
		}
		if (mrc == 1) {
			/* No mtree stored: verify files from %FILES% exist. */
			for (k = 0; k < pkg->files.n; k++) {
				const char *f = pkg->files.v[k];
				size_t fl = strlen(f);
				char *rel = (fl > 0 && f[fl - 1] == '/') ?
				    rp_xstrndup(f, fl - 1) : rp_xstrdup(f);
				char *full = join_root_rel(root, rel);
				struct stat st;

				total++;
				if (lstat(full, &st) != 0) {
					missing++;
					fprintf(stderr,
					    "repoc: warning: %s: /%s (missing)\n",
					    pkg->meta.name, rel);
				}
				free(full);
				free(rel);
			}
		} else {
			for (k = 0; k < mt.n; k++) {
				const struct rp_mt_ent *me = &mt.e[k];
				char *full;
				struct stat st;
				int is_bad = 0;

				if (me->path[0] == '.')
					continue;
				total++;
				full = join_root_rel(root, me->path);
				if (lstat(full, &st) != 0) {
					missing++;
					fprintf(stderr,
					    "repoc: warning: %s: /%s (missing)\n",
					    pkg->meta.name, me->path);
					free(full);
					continue;
				}
				if ((me->type == RP_MT_FILE && !S_ISREG(st.st_mode)) ||
				    (me->type == RP_MT_DIR && !S_ISDIR(st.st_mode)) ||
				    (me->type == RP_MT_LINK && !S_ISLNK(st.st_mode))) {
					fprintf(stderr,
					    "repoc: warning: %s: /%s (type mismatch)\n",
					    pkg->meta.name, me->path);
					is_bad = 1;
				}
				if (!is_bad && me->type == RP_MT_FILE) {
					if (me->has_size &&
					    (uint64_t)st.st_size != me->size) {
						fprintf(stderr,
						    "repoc: warning: %s: /%s "
						    "(size mismatch)\n",
						    pkg->meta.name, me->path);
						is_bad = 1;
					}
					if (((unsigned)st.st_mode & 07777u) !=
					    me->mode) {
						fprintf(stderr,
						    "repoc: warning: %s: /%s "
						    "(mode mismatch)\n",
						    pkg->meta.name, me->path);
						is_bad = 1;
					}
					if (level >= 2 && me->has_sha256) {
						char sha[65];
						struct rp_err he;

						if (rp_sha256_file(full, sha,
						    &he) != 0 ||
						    strcmp(sha, me->sha256) != 0) {
							fprintf(stderr,
							    "repoc: warning: "
							    "%s: /%s (SHA-256 "
							    "mismatch)\n",
							    pkg->meta.name,
							    me->path);
							is_bad = 1;
						}
					}
				} else if (!is_bad && me->type == RP_MT_LINK &&
				    me->link != NULL) {
					char lbuf[4097];
					ssize_t ln = readlink(full, lbuf,
					    sizeof lbuf - 1);

					if (ln < 0)
						is_bad = 1;
					else {
						lbuf[ln] = '\0';
						if (strcmp(lbuf, me->link) != 0) {
							fprintf(stderr,
							    "repoc: warning: "
							    "%s: /%s (symlink "
							    "target mismatch)\n",
							    pkg->meta.name,
							    me->path);
							is_bad = 1;
						}
					}
				}
				if (is_bad)
					altered++;
				free(full);
			}
			rp_mtree_free(&mt);
		}
		if (!quiet) {
			if (level >= 2)
				fprintf(out,
				    "%s: %lu total files, %lu missing files, "
				    "%lu altered files\n", pkg->meta.name,
				    (unsigned long)total,
				    (unsigned long)missing,
				    (unsigned long)altered);
			else
				fprintf(out,
				    "%s: %lu total files, %lu missing files\n",
				    pkg->meta.name, (unsigned long)total,
				    (unsigned long)(missing + altered));
		}
		if (missing > 0 || altered > 0)
			status = RP_E_VERIFY;
	}
	return status;
}

/* ---- -S read-only queries ---- */

int
rp_query_sync_search(FILE *out, const struct rp_localdb *ldb,
    const struct rp_db *sync_dbs, size_t nsync, const struct rp_sl *terms,
    int quiet)
{
	size_t i, j, hits = 0;

	for (i = 0; i < nsync; i++) {
		for (j = 0; j < sync_dbs[i].n; j++) {
			const struct rp_dbent *ent = &sync_dbs[i].e[j];

			if (!terms_match(terms, ent->meta.name, ent->meta.desc,
			    &ent->meta.groups))
				continue;
			hits++;
			if (quiet) {
				fprintf(out, "%s\n", ent->meta.name);
			} else {
				long lidx = ldb != NULL ?
				    rp_localdb_find(ldb, ent->meta.name) : -1;

				fprintf(out, "%s/%s %s", sync_dbs[i].repo,
				    ent->meta.name, ent->meta.version);
				if (lidx >= 0) {
					if (strcmp(ldb->p[lidx].meta.version,
					    ent->meta.version) == 0)
						fprintf(out, " [installed]");
					else
						fprintf(out, " [installed: %s]",
						    ldb->p[lidx].meta.version);
				}
				fprintf(out, "\n    %s\n",
				    ent->meta.desc != NULL ? ent->meta.desc :
				    "");
			}
		}
	}
	return hits > 0 ? 0 : RP_E_FAIL;
}

static void
print_sync_entry_info(FILE *out, const char *repo, const struct rp_dbent *ent)
{
	char btime[64];

	format_time_utc(ent->meta.builddate, btime, sizeof btime);
	fprintf(out, "%-16s: %s\n", "Repository", repo);
	fprintf(out, "%-16s: %s\n", "Name", ent->meta.name);
	fprintf(out, "%-16s: %s\n", "Version", ent->meta.version);
	fprintf(out, "%-16s: %s\n", "Description",
	    ent->meta.desc != NULL ? ent->meta.desc : "None");
	fprintf(out, "%-16s: %s\n", "Architecture",
	    ent->meta.arch != NULL ? ent->meta.arch : "None");
	fprintf(out, "%-16s: %s\n", "URL",
	    ent->meta.url != NULL ? ent->meta.url : "None");
	print_sl_field(out, "Licenses", &ent->meta.license);
	print_sl_field(out, "Groups", &ent->meta.groups);
	print_sl_field(out, "Provides", &ent->meta.provides);
	print_sl_field(out, "Depends On", &ent->meta.depends);
	print_optdeps_field(out, &ent->meta.optdepends);
	print_sl_field(out, "Conflicts With", &ent->meta.conflicts);
	print_sl_field(out, "Replaces", &ent->meta.replaces);
	fprintf(out, "%-16s: %llu B\n", "Download Size",
	    (unsigned long long)ent->csize);
	fprintf(out, "%-16s: %llu B\n", "Installed Size",
	    (unsigned long long)ent->meta.isize);
	fprintf(out, "%-16s: %s\n", "Packager",
	    ent->meta.packager != NULL ? ent->meta.packager :
	    "Unknown Packager");
	fprintf(out, "%-16s: %s\n", "Build Date", btime);
	fprintf(out, "%-16s: %s\n", "SHA-256 Sum",
	    ent->has_sha256 ? ent->sha256sum : "None");
	fputc('\n', out);
}

int
rp_query_sync_info(FILE *out, const struct rp_db *sync_dbs, size_t nsync,
    const struct rp_sl *targets, struct rp_err *e)
{
	size_t i, j;
	int rc = 0;

	if (targets->n == 0) {
		for (i = 0; i < nsync; i++)
			for (j = 0; j < sync_dbs[i].n; j++)
				print_sync_entry_info(out, sync_dbs[i].repo,
				    &sync_dbs[i].e[j]);
		return 0;
	}
	for (i = 0; i < targets->n; i++) {
		const char *t = targets->v[i];
		const char *slash = strchr(t, '/');
		char *only_repo = NULL;
		const char *name = t;
		int found = 0;

		if (slash != NULL) {
			only_repo = rp_xstrndup(t, (size_t)(slash - t));
			name = slash + 1;
		}
		for (j = 0; j < nsync; j++) {
			long idx;

			if (only_repo != NULL &&
			    strcmp(sync_dbs[j].repo, only_repo) != 0)
				continue;
			idx = rp_db_find(&sync_dbs[j], name);
			if (idx >= 0) {
				print_sync_entry_info(out, sync_dbs[j].repo,
				    &sync_dbs[j].e[idx]);
				found = 1;
				break;
			}
		}
		free(only_repo);
		if (!found) {
			rp_err_set(e, RP_E_FAIL, t, "package not found");
			rc = RP_E_FAIL;
		}
	}
	return rc;
}

int
rp_query_sync_list(FILE *out, const struct rp_localdb *ldb,
    const struct rp_db *sync_dbs, size_t nsync, const struct rp_sl *repos,
    int quiet, struct rp_err *e)
{
	size_t i, j;
	int rc = 0;

	if (repos->n > 0) {
		for (i = 0; i < repos->n; i++) {
			int found = 0;

			for (j = 0; j < nsync; j++) {
				if (strcmp(sync_dbs[j].repo, repos->v[i]) == 0) {
					found = 1;
					break;
				}
			}
			if (!found) {
				rp_err_set(e, RP_E_FAIL, repos->v[i],
				    "repository not found");
				rc = RP_E_FAIL;
			}
		}
		if (rc != 0)
			return rc;
	}

	for (i = 0; i < nsync; i++) {
		if (repos->n > 0 && !rp_sl_has(repos, sync_dbs[i].repo))
			continue;
		for (j = 0; j < sync_dbs[i].n; j++) {
			const struct rp_dbent *ent = &sync_dbs[i].e[j];

			if (quiet) {
				fprintf(out, "%s\n", ent->meta.name);
			} else {
				long lidx = ldb != NULL ?
				    rp_localdb_find(ldb, ent->meta.name) : -1;

				fprintf(out, "%s %s %s", sync_dbs[i].repo,
				    ent->meta.name, ent->meta.version);
				if (lidx >= 0) {
					if (strcmp(ldb->p[lidx].meta.version,
					    ent->meta.version) == 0)
						fprintf(out, " [installed]");
					else
						fprintf(out, " [installed: %s]",
						    ldb->p[lidx].meta.version);
				}
				fputc('\n', out);
			}
		}
	}
	return 0;
}

int
rp_query_sync_groups(FILE *out, const struct rp_db *sync_dbs, size_t nsync,
    const struct rp_sl *targets, int quiet)
{
	size_t i, j, g, hits = 0;

	for (i = 0; i < nsync; i++) {
		for (j = 0; j < sync_dbs[i].n; j++) {
			const struct rp_dbent *ent = &sync_dbs[i].e[j];

			for (g = 0; g < ent->meta.groups.n; g++) {
				const char *grp = ent->meta.groups.v[g];

				if (targets->n > 0 && !rp_sl_has(targets, grp))
					continue;
				hits++;
				if (quiet)
					fprintf(out, "%s\n", ent->meta.name);
				else
					fprintf(out, "%s %s\n", grp,
					    ent->meta.name);
			}
		}
	}
	return hits > 0 ? 0 : RP_E_FAIL;
}

int
rp_query_cache_clean(FILE *out, const struct rp_conf *conf,
    const struct rp_localdb *ldb, const struct rp_db *sync_dbs, size_t nsync,
    const char *cachedir, int clean_level, int quiet, struct rp_err *e)
{
	DIR *d = opendir(cachedir);
	struct dirent *de;
	size_t removed = 0;
	int keep_current = conf->cleanmethod != NULL &&
	    strcmp(conf->cleanmethod, "KeepCurrent") == 0;

	if (d == NULL) {
		if (errno == ENOENT)
			return 0;
		return rp_err_sys(e, RP_E_SYSTEM, cachedir,
		    "cannot open cache directory");
	}
	while ((de = readdir(d)) != NULL) {
		const char *nm = de->d_name;
		int keep = 0;
		char *full;

		if (nm[0] == '.')
			continue;
		if (clean_level < 2) {
			/* KeepInstalled or KeepCurrent */
			if (keep_current) {
				size_t i, j;

				for (i = 0; i < nsync && !keep; i++) {
					for (j = 0; j < sync_dbs[i].n; j++) {
						const char *fn =
						    sync_dbs[i].e[j].filename;

						if (fn != NULL &&
						    (strcmp(fn, nm) == 0 ||
						    (rp_starts(nm, fn) &&
						    strcmp(nm + strlen(fn),
						    ".sig") == 0))) {
							keep = 1;
							break;
						}
					}
				}
			} else if (ldb != NULL) {
				size_t i;

				for (i = 0; i < ldb->n; i++) {
					char *fn = rp_pmeta_filename(
					    &ldb->p[i].meta);

					if (strcmp(fn, nm) == 0 ||
					    (rp_starts(nm, fn) &&
					    strcmp(nm + strlen(fn),
					    ".sig") == 0)) {
						free(fn);
						keep = 1;
						break;
					}
					free(fn);
				}
			}
		}
		if (keep)
			continue;
		full = rp_xprintf("%s/%s", cachedir, nm);
		if (unlink(full) == 0)
			removed++;
		free(full);
	}
	closedir(d);
	if (!quiet)
		fprintf(out, "removed %lu file%s from %s\n",
		    (unsigned long)removed, removed == 1 ? "" : "s", cachedir);
	return 0;
}

/* ---- -F file database queries ---- */

int
rp_query_files(FILE *out, const struct rp_db *file_dbs, size_t nfiles,
    const struct rp_sl *targets, int is_regex, int list_mode, int quiet,
    int machine, struct rp_err *e)
{
	size_t t, i, j, k, hits = 0;

	if (list_mode) {
		for (t = 0; t < targets->n; t++) {
			const char *tgt = targets->v[t];
			const char *slash = strchr(tgt, '/');
			char *only_repo = NULL;
			const char *name = tgt;
			int found = 0;

			if (slash != NULL) {
				only_repo = rp_xstrndup(tgt,
				    (size_t)(slash - tgt));
				name = slash + 1;
			}
			for (i = 0; i < nfiles; i++) {
				long idx;

				if (only_repo != NULL &&
				    strcmp(file_dbs[i].repo, only_repo) != 0)
					continue;
				idx = rp_db_find(&file_dbs[i], name);
				if (idx < 0)
					continue;
				found = 1;
				hits++;
				for (k = 0; k < file_dbs[i].e[idx].files.n;
				    k++) {
					if (quiet)
						fprintf(out, "%s\n",
						    file_dbs[i].e[idx].files.v[k]);
					else
						fprintf(out, "%s %s\n",
						    file_dbs[i].e[idx].meta.name,
						    file_dbs[i].e[idx].files.v[k]);
				}
				break;
			}
			free(only_repo);
			if (!found) {
				rp_err_set(e, RP_E_FAIL, tgt,
				    "package was not found in file databases");
				return RP_E_FAIL;
			}
		}
		return hits > 0 ? 0 : RP_E_FAIL;
	}

	if (targets->n == 0)
		return rp_err_set(e, RP_E_USAGE, NULL,
		    "no search targets specified");

	for (t = 0; t < targets->n; t++) {
		const char *pat = targets->v[t];
		regex_t rx;

		if (is_regex) {
			if (regcomp(&rx, pat, REG_EXTENDED | REG_NOSUB) != 0)
				return rp_err_set(e, RP_E_USAGE, pat,
				    "invalid regular expression");
		}
		while (!is_regex && *pat == '/')
			pat++;

		for (i = 0; i < nfiles; i++) {
			for (j = 0; j < file_dbs[i].n; j++) {
				const struct rp_dbent *ent = &file_dbs[i].e[j];
				int pkg_hdr = 0;

				for (k = 0; k < ent->files.n; k++) {
					const char *f = ent->files.v[k];
					int match = 0;

					if (is_regex) {
						match = (regexec(&rx, f, 0,
						    NULL, 0) == 0);
					} else if (strchr(pat, '/') != NULL) {
						match = (strcmp(f, pat) == 0);
					} else {
						match = (strcmp(rp_basename(f),
						    pat) == 0);
					}
					if (!match)
						continue;
					hits++;
					if (machine) {
						fprintf(out, "%s\t%s\t%s\t%s\n",
						    file_dbs[i].repo,
						    ent->meta.name,
						    ent->meta.version, f);
					} else if (quiet) {
						fprintf(out, "%s/%s\n",
						    file_dbs[i].repo,
						    ent->meta.name);
						break;
					} else {
						if (!pkg_hdr) {
							fprintf(out,
							    "%s/%s %s\n",
							    file_dbs[i].repo,
							    ent->meta.name,
							    ent->meta.version);
							pkg_hdr = 1;
						}
						fprintf(out, "    %s\n", f);
					}
				}
			}
		}
		if (is_regex)
			regfree(&rx);
	}
	return hits > 0 ? 0 : RP_E_FAIL;
}

/* ---- -T deptest ---- */

int
rp_query_deptest(FILE *out, const struct rp_localdb *ldb,
    const struct rp_sl *rels)
{
	size_t i;
	int missing = 0;

	for (i = 0; i < rels->n; i++) {
		struct rp_rel r;
		struct rp_err pe;

		if (rp_rel_parse(rels->v[i], &r, &pe) != 0) {
			fprintf(out, "%s\n", rels->v[i]);
			missing = 1;
			continue;
		}
		if (!rp_localdb_satisfies(ldb, &r, -1, 0)) {
			fprintf(out, "%s\n", rels->v[i]);
			missing = 1;
		}
		rp_rel_free(&r);
	}
	return missing ? 127 : 0;
}
