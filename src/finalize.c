/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <archive.h>
#include <zstd.h>

#include "cmdcommon.h"
#include "elf.h"
#include "finalize.h"
#include "version.h"

/* ---- small tree helpers ---- */

static int
rm_tree(const char *path)
{
	struct stat st;

	if (lstat(path, &st) != 0)
		return errno == ENOENT ? 0 : -1;
	if (S_ISDIR(st.st_mode)) {
		DIR *d = opendir(path);
		struct dirent *de;
		int rc = 0;

		if (d == NULL)
			return -1;
		while ((de = readdir(d)) != NULL) {
			char *sub;

			if (strcmp(de->d_name, ".") == 0 ||
			    strcmp(de->d_name, "..") == 0)
				continue;
			sub = rp_xprintf("%s/%s", path, de->d_name);
			if (rm_tree(sub) != 0)
				rc = -1;
			free(sub);
		}
		closedir(d);
		if (rc == 0 && rmdir(path) != 0)
			rc = -1;
		return rc;
	}
	return unlink(path);
}

/* Paths below root that match a pattern whose components may be "*". */
static void
expand(const char *root, const char *rel, const char *pat, struct rp_sl *out)
{
	const char *slash = strchr(pat, '/');
	size_t cl = slash != NULL ? (size_t)(slash - pat) : strlen(pat);
	char *comp = rp_xstrndup(pat, cl);
	char *dir = rel[0] != '\0' ? rp_xprintf("%s/%s", root, rel) :
	    rp_xstrdup(root);

	if (strchr(comp, '*') == NULL) {
		char *nrel = rel[0] != '\0' ? rp_xprintf("%s/%s", rel, comp) :
		    rp_xstrdup(comp);
		char *full = rp_xprintf("%s/%s", root, nrel);
		struct stat st;

		if (lstat(full, &st) == 0) {
			if (slash == NULL)
				rp_sl_add(out, nrel);
			else
				expand(root, nrel, slash + 1, out);
		}
		free(nrel);
		free(full);
	} else {
		DIR *d = opendir(dir);
		struct dirent *de;

		if (d != NULL) {
			while ((de = readdir(d)) != NULL) {
				char *nrel;

				if (strcmp(de->d_name, ".") == 0 ||
				    strcmp(de->d_name, "..") == 0 ||
				    !rp_glob(comp, de->d_name, 0))
					continue;
				nrel = rel[0] != '\0' ?
				    rp_xprintf("%s/%s", rel, de->d_name) :
				    rp_xstrdup(de->d_name);
				if (slash == NULL)
					rp_sl_add(out, nrel);
				else
					expand(root, nrel, slash + 1, out);
				free(nrel);
			}
			closedir(d);
		}
	}
	free(comp);
	free(dir);
}

/* Calls fn for every non-directory below dir, depth first. */
static void
each_file(const char *root, const char *rel,
    void (*fn)(const char *root, const char *rel, void *ctx), void *ctx)
{
	char *dir = rel[0] != '\0' ? rp_xprintf("%s/%s", root, rel) :
	    rp_xstrdup(root);
	DIR *d = opendir(dir);
	struct dirent *de;
	struct rp_sl names;
	size_t i;

	free(dir);
	if (d == NULL)
		return;
	rp_sl_init(&names);
	while ((de = readdir(d)) != NULL)
		if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
			rp_sl_add(&names, de->d_name);
	closedir(d);
	rp_sl_sort(&names);
	for (i = 0; i < names.n; i++) {
		char *nrel = rel[0] != '\0' ?
		    rp_xprintf("%s/%s", rel, names.v[i]) : rp_xstrdup(names.v[i]);
		char *full = rp_xprintf("%s/%s", root, nrel);
		struct stat st;

		if (lstat(full, &st) == 0) {
			if (S_ISDIR(st.st_mode))
				each_file(root, nrel, fn, ctx);
			else
				fn(root, nrel, ctx);
		}
		free(nrel);
		free(full);
	}
	rp_sl_free(&names);
}

static int
rm_empty_dirs(const char *root, const char *rel)
{
	char *dir = rel[0] != '\0' ? rp_xprintf("%s/%s", root, rel) :
	    rp_xstrdup(root);
	DIR *d = opendir(dir);
	struct dirent *de;
	struct rp_sl names;
	size_t i;
	int left = 0;

	if (d == NULL) {
		free(dir);
		return 1;
	}
	rp_sl_init(&names);
	while ((de = readdir(d)) != NULL)
		if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
			rp_sl_add(&names, de->d_name);
	closedir(d);
	for (i = 0; i < names.n; i++) {
		char *nrel = rel[0] != '\0' ?
		    rp_xprintf("%s/%s", rel, names.v[i]) : rp_xstrdup(names.v[i]);
		char *full = rp_xprintf("%s/%s", root, nrel);
		struct stat st;

		if (lstat(full, &st) == 0 && S_ISDIR(st.st_mode)) {
			if (rm_empty_dirs(root, nrel))
				left++;
			else if (rmdir(full) != 0)
				left++;
		} else {
			left++;
		}
		free(nrel);
		free(full);
	}
	rp_sl_free(&names);
	free(dir);
	return left > 0;
}

/* ---- options ---- */

static const char *const default_options[] = {
	"strip", "docs", "!libtool", "!staticlibs", "emptydirs", "zipman",
	"purge", NULL
};

/* The effective option list: configuration first, the recipe overrides. */
static void
effective_options(const struct rp_recipe *r, const struct rp_conf *c,
    struct rp_sl *out)
{
	struct rp_sl cfg;
	size_t i, j;

	rp_sl_init(&cfg);
	if (c != NULL)
		rp_conf_build_words(c, "OPTIONS", &cfg);
	if (cfg.n == 0)
		for (i = 0; default_options[i] != NULL; i++)
			rp_sl_add(&cfg, default_options[i]);
	for (i = 0; i < cfg.n; i++)
		rp_sl_add(out, cfg.v[i]);
	rp_sl_free(&cfg);
	for (i = 0; i < r->options.n; i++) {
		const char *o = r->options.v[i];
		const char *name = o[0] == '!' ? o + 1 : o;
		int found = 0;

		for (j = 0; j < out->n; j++) {
			const char *on = out->v[j][0] == '!' ? out->v[j] + 1 :
			    out->v[j];

			if (strcmp(on, name) == 0) {
				free(out->v[j]);
				out->v[j] = rp_xstrdup(o);
				found = 1;
			}
		}
		if (!found)
			rp_sl_add(out, o);
	}
}

static int
opt_on(const struct rp_sl *o, const char *name)
{
	size_t i;
	int on = 0;

	for (i = 0; i < o->n; i++) {
		if (strcmp(o->v[i], name) == 0)
			on = 1;
		else if (o->v[i][0] == '!' && strcmp(o->v[i] + 1, name) == 0)
			on = 0;
	}
	return on;
}

static void
words_or(const struct rp_conf *c, const char *key, const char *dflt,
    struct rp_sl *out)
{
	if (c != NULL && rp_conf_build(c, key) != NULL)
		rp_conf_build_words(c, key, out);
	else
		rp_sl_split_words(out, dflt);
}

static void
rm_suffix_cb(const char *root, const char *rel, void *ctx)
{
	const char *suffix = ctx;

	if (rp_ends(rel, suffix)) {
		char *full = rp_xprintf("%s/%s", root, rel);

		unlink(full);
		free(full);
	}
}

static void
rm_static_cb(const char *root, const char *rel, void *ctx)
{
	char *full, *so;
	struct stat st;
	size_t n = strlen(rel);

	(void)ctx;
	if (!rp_ends(rel, ".a"))
		return;
	full = rp_xprintf("%s/%s", root, rel);
	so = rp_xprintf("%s/%.*s.so", root, (int)(n - 2), rel);
	if (lstat(full, &st) == 0 && S_ISREG(st.st_mode) &&
	    lstat(so, &st) == 0)
		unlink(full);
	free(full);
	free(so);
}

struct purge_ctx {
	const struct rp_sl *pats;
};

static void
purge_cb(const char *root, const char *rel, void *ctx)
{
	const struct purge_ctx *pc = ctx;
	size_t i;
	const char *base = rp_basename(rel);

	for (i = 0; i < pc->pats->n; i++) {
		const char *p = pc->pats->v[i];
		int hit = strchr(p, '/') != NULL ? rp_glob(p, rel, 0) :
		    rp_glob(p, base, 0);

		if (hit) {
			char *full = rp_xprintf("%s/%s", root, rel);

			unlink(full);
			free(full);
			return;
		}
	}
}

struct zip_ctx {
	struct rp_err *e;
	int rc;
};

static void
zip_cb(const char *root, const char *rel, void *ctx)
{
	struct zip_ctx *zc = ctx;
	char *full = rp_xprintf("%s/%s", root, rel);
	struct stat st;

	if (zc->rc != 0 || lstat(full, &st) != 0) {
		free(full);
		return;
	}
	if (rp_ends(rel, ".gz") || rp_ends(rel, ".bz2") || rp_ends(rel, ".xz") ||
	    rp_ends(rel, ".zst")) {
		free(full);
		return;
	}
	if (S_ISREG(st.st_mode)) {
		char *data, *out;
		size_t len;
		struct rp_buf gz;

		if (rp_read_file(full, 1u << 30, &data, &len, zc->e) != 0) {
			zc->rc = RP_E_SYSTEM;
			free(full);
			return;
		}
		rp_buf_init(&gz);
		if (rp_gzip(data, len, &gz, zc->e) != 0) {
			zc->rc = RP_E_SYSTEM;
		} else {
			out = rp_xprintf("%s.gz", full);
			if (rp_write_atomic(out, gz.p, gz.len,
			    (unsigned)st.st_mode & 07777u, zc->e) != 0)
				zc->rc = RP_E_SYSTEM;
			else
				unlink(full);
			free(out);
		}
		rp_buf_free(&gz);
		free(data);
	} else if (S_ISLNK(st.st_mode)) {
		char tgt[4098];
		ssize_t n = readlink(full, tgt, sizeof tgt - 1);

		if (n > 0 && !rp_ends(tgt, ".gz")) {
			char *nl, *nt;

			tgt[n] = '\0';
			nl = rp_xprintf("%s.gz", full);
			nt = rp_xprintf("%s.gz", tgt);
			unlink(full);
			if (symlink(nt, nl) != 0)
				zc->rc = rp_err_sys(zc->e, RP_E_SYSTEM, full,
				    "cannot rewrite the link");
			free(nl);
			free(nt);
		}
	}
	free(full);
}

static int
apply_options(const char *pkgdir, const struct rp_sl *opt,
    const struct rp_conf *c, struct rp_sl *warn, struct rp_err *e)
{
	size_t i, j;

	if (!opt_on(opt, "docs")) {
		struct rp_sl dirs, hit;

		rp_sl_init(&dirs);
		rp_sl_init(&hit);
		words_or(c, "DOC_DIRS", "usr/doc usr/share/doc usr/share/gtk-doc "
		    "usr/local/doc usr/local/share/doc opt/*/doc opt/*/gtk-doc",
		    &dirs);
		for (i = 0; i < dirs.n; i++)
			expand(pkgdir, "", dirs.v[i], &hit);
		for (j = 0; j < hit.n; j++) {
			char *p = rp_xprintf("%s/%s", pkgdir, hit.v[j]);

			rm_tree(p);
			free(p);
		}
		rp_sl_free(&dirs);
		rp_sl_free(&hit);
	}
	if (!opt_on(opt, "libtool"))
		each_file(pkgdir, "", rm_suffix_cb, (void *)".la");
	if (!opt_on(opt, "staticlibs"))
		each_file(pkgdir, "", rm_static_cb, NULL);
	if (opt_on(opt, "purge")) {
		struct rp_sl pats;
		struct purge_ctx pc;

		rp_sl_init(&pats);
		words_or(c, "PURGE_TARGETS",
		    "usr/info/dir usr/share/info/dir .packlist *.pod", &pats);
		pc.pats = &pats;
		each_file(pkgdir, "", purge_cb, &pc);
		rp_sl_free(&pats);
	}
	if (opt_on(opt, "zipman")) {
		struct rp_sl dirs, hit;
		struct zip_ctx zc;

		zc.e = e;
		zc.rc = 0;
		rp_sl_init(&dirs);
		rp_sl_init(&hit);
		words_or(c, "MAN_DIRS", "usr/man usr/info usr/share/man "
		    "usr/share/info usr/local/man usr/local/info "
		    "usr/local/share/man usr/local/share/info", &dirs);
		for (i = 0; i < dirs.n; i++)
			expand(pkgdir, "", dirs.v[i], &hit);
		for (j = 0; j < hit.n && zc.rc == 0; j++)
			each_file(pkgdir, hit.v[j], zip_cb, &zc);
		rp_sl_free(&dirs);
		rp_sl_free(&hit);
		if (zc.rc != 0)
			return zc.rc;
	}
	if (!opt_on(opt, "emptydirs"))
		rm_empty_dirs(pkgdir, "");
	if (opt_on(opt, "strip"))
		rp_sl_add(warn, "the option strip is not applied by this "
		    "version (it needs the build image)");
	return 0;
}

/* ---- .BUILDINFO ---- */

char *
rp_buildinfo_text(const struct rp_recipe *r, const struct rp_pmeta *m,
    const struct rp_build_params *bp, const struct rp_sl *eff_options)
{
	struct rp_buf b;
	size_t i;
	const char *v;

	rp_buf_init(&b);
	rp_buf_adds(&b, "format = 2\n");
	rp_buf_printf(&b, "pkgname = %s\n", m->name);
	rp_buf_printf(&b, "pkgbase = %s\n", m->base);
	rp_buf_printf(&b, "pkgver = %s\n", m->version);
	rp_buf_printf(&b, "pkgarch = %s\n", m->arch);
	rp_buf_printf(&b, "pkgbuild_sha256sum = %s\n", r->file_sha256);
	rp_buf_printf(&b, "packager = %s\n", bp->packager != NULL ?
	    bp->packager : "Unknown Packager");
	rp_buf_printf(&b, "builddate = %lld\n", (long long)bp->sde);
	rp_buf_adds(&b, "builddir = /build\nstartdir = /build/recipe\n");
	rp_buf_printf(&b, "buildtool = repoc\nbuildtoolver = %s\n", REPOC_VERSION);
	if (bp->conf != NULL) {
		struct rp_sl be;

		rp_sl_init(&be);
		rp_conf_build_words(bp->conf, "BUILDENV", &be);
		for (i = 0; i < be.n; i++)
			rp_buf_printf(&b, "buildenv = %s\n", be.v[i]);
		rp_sl_free(&be);
	}
	for (i = 0; i < eff_options->n; i++)
		rp_buf_printf(&b, "options = %s\n", eff_options->v[i]);
	if (bp->installed != NULL)
		for (i = 0; i < bp->installed->n; i++)
			rp_buf_printf(&b, "installed = %s\n", bp->installed->v[i]);
	/* the keys that ADR 0031 and ADR 0034 ask for */
	if (bp->conf != NULL) {
		if ((v = rp_conf_build(bp->conf, "CFLAGS")) != NULL)
			rp_buf_printf(&b, "cflags = %s\n", v);
		if ((v = rp_conf_build(bp->conf, "CXXFLAGS")) != NULL)
			rp_buf_printf(&b, "cxxflags = %s\n", v);
		if ((v = rp_conf_build(bp->conf, "LDFLAGS")) != NULL)
			rp_buf_printf(&b, "ldflags = %s\n", v);
		if ((v = rp_conf_build(bp->conf, "MAKEFLAGS")) != NULL)
			rp_buf_printf(&b, "makeflags = %s\n", v);
	}
	if (bp->image_digest != NULL && bp->image_digest[0] != '\0')
		rp_buf_printf(&b, "buildimage = %s\n", bp->image_digest);
	rp_buf_printf(&b, "libarchive = %s\n", archive_version_string());
	rp_buf_printf(&b, "zstd = %s\n", ZSTD_versionString());
	return rp_buf_steal(&b);
}

/* ---- packaging ---- */

static int
head_from_disk(void *ctx, const struct rp_ent *x, char **data, size_t *len)
{
	char buf[65536];
	struct rp_buf b;
	int fd;
	ssize_t n;

	(void)ctx;
	if (x->src == NULL)
		return -1;
	fd = open(x->src, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -1;
	rp_buf_init(&b);
	while ((n = read(fd, buf, sizeof buf)) > 0 && b.len < (1u << 20))
		rp_buf_addn(&b, buf, (size_t)n);
	close(fd);
	if (b.p == NULL)
		rp_buf_adds(&b, "");
	*len = b.len;
	*data = rp_buf_steal(&b);
	return 0;
}

static int
head_from_pkg(void *ctx, const struct rp_ent *x, char **data, size_t *len)
{
	size_t l;
	const char *h = rp_pkgfile_head(ctx, x->path, &l);

	if (h == NULL)
		return -1;
	*data = rp_xstrndup(h, l);
	*len = l;
	return 0;
}

static int
keep_notice(void *ctx, const char *path)
{
	/* ctx is an array { policy, pkgname } */
	void **c = ctx;

	return rp_lint_wants_head(c[0], c[1], path);
}

static int
scan_sonames(struct rp_pkgspec *s, const struct rp_build_params *bp,
    struct rp_sl *warns, struct rp_err *e)
{
	struct rp_sl lib_dirs, internal, new_prov, new_deps, need_file, need_rel;
	struct rp_sl avail, errs;
	size_t i, j;
	int rc = 0;

	rp_sl_init(&lib_dirs);
	rp_sl_init(&internal);
	rp_sl_init(&new_prov);
	rp_sl_init(&new_deps);
	rp_sl_init(&need_file);
	rp_sl_init(&need_rel);
	rp_sl_init(&avail);
	rp_sl_init(&errs);

	words_or(bp->conf, "LIB_DIRS", "usr/lib", &lib_dirs);
	for (i = 0; i < s->ents.n; i++) {
		const struct rp_ent *x = &s->ents.e[i];
		struct rp_elf el;
		struct rp_err ee;
		int erc;

		if (x->type != RP_MT_FILE || x->src == NULL)
			continue;
		rp_err_clear(&ee);
		erc = rp_elf_read_file(x->src, RP_ELF_MAXSIZE, &el, &ee);
		if (erc == RP_ELF_NOT_ELF)
			continue;
		if (erc == RP_ELF_TOOLARGE) {
			rp_sl_addown(warns, rp_xprintf(
			    "%s: ELF file exceeds 128 MiB limit, not scanned",
			    x->path));
			continue;
		}
		if (erc == RP_ELF_IGNORED) {
			rp_sl_addown(warns, rp_xprintf(
			    "%s: ELF file is not ET_EXEC or ET_DYN", x->path));
			rp_elf_free(&el);
			continue;
		}
		if (erc < 0) {
			rp_sl_addown(&errs, rp_xprintf("%s: %s", x->path,
			    ee.msg));
			rp_elf_free(&el);
			continue;
		}
		if (el.is_static)
			rp_sl_addown(warns, rp_xprintf(
			    "%s: static ELF executable", x->path));
		if (el.soname != NULL) {
			char *rel = rp_soname_to_rel(el.soname, el.bits);

			if (!rp_sl_has(&internal, rel))
				rp_sl_add(&internal, rel);
			if (rp_elf_in_libdirs(x->path, &lib_dirs) &&
			    !rp_sl_has(&s->meta.provides, rel) &&
			    !rp_sl_has(&new_prov, rel))
				rp_sl_add(&new_prov, rel);
			free(rel);
		}
		for (j = 0; j < el.needed.n; j++) {
			char *rel = rp_soname_to_rel(el.needed.v[j], el.bits);

			rp_sl_add(&need_file, x->path);
			rp_sl_addown(&need_rel, rel);
		}
		rp_elf_free(&el);
	}

	if (need_rel.n > 0) {
		if (bp->providers != NULL) {
			for (i = 0; i < bp->providers->n; i++)
				if (!rp_sl_has(&avail, bp->providers->v[i]))
					rp_sl_add(&avail, bp->providers->v[i]);
		}
		if (bp->dbpath != NULL) {
			rc = rp_cmd_installed_provides(bp->dbpath, &avail, e);
			if (rc != 0)
				goto out;
		}
		for (i = 0; i < need_rel.n; i++) {
			const char *rel = need_rel.v[i];

			if (rp_sl_has(&internal, rel) ||
			    rp_sl_has(&s->meta.depends, rel))
				continue;
			if (rp_sl_has(&avail, rel)) {
				if (!rp_sl_has(&new_deps, rel))
					rp_sl_add(&new_deps, rel);
			} else {
				rp_sl_addown(&errs, rp_xprintf(
				    "%s: needs %s, which no installed package "
				    "provides", need_file.v[i], rel));
			}
		}
	}

	if (errs.n > 0) {
		rc = rp_err_set(e, RP_E_POLICY, s->meta.name, "%s", errs.v[0]);
		goto out;
	}

	rp_sl_sort(&new_prov);
	for (i = 0; i < new_prov.n; i++)
		rp_sl_add(&s->meta.provides, new_prov.v[i]);
	rp_sl_sort(&new_deps);
	for (i = 0; i < new_deps.n; i++)
		rp_sl_add(&s->meta.depends, new_deps.v[i]);

out:
	rp_sl_free(&lib_dirs);
	rp_sl_free(&internal);
	rp_sl_free(&new_prov);
	rp_sl_free(&new_deps);
	rp_sl_free(&need_file);
	rp_sl_free(&need_rel);
	rp_sl_free(&avail);
	rp_sl_free(&errs);
	return rc;
}

static int
build_one(const struct rp_recipe *r, size_t idx, const char *pkgdir,
    const char *outdir, const struct rp_build_params *bp,
    const struct rp_sl *eff, char **outfile, struct rp_sl *warnings,
    struct rp_err *e)
{
	const struct rp_rpkg *pk = &r->pkgs[idx];
	struct rp_pkgspec s;
	struct rp_own own;
	char *file = NULL, *path = NULL;
	int rc;
	struct rp_sl errs, warns;
	struct rp_verdict v;

	rp_pkgspec_init(&s);
	rp_own_init(&own);
	rp_sl_init(&errs);
	rp_sl_init(&warns);
	rp_verdict_init(&v);
	rc = rp_tree_walk(pkgdir, bp->walk_flags, &s.ents, e);
	if (rc != 0)
		goto out;
	if (r->ownership != NULL) {
		rc = rp_own_parse(r->ownership, &own, e);
		if (rc != 0)
			goto out;
		rp_own_apply(&own, &s.ents);
	}
	rp_pmeta_copy(&s.meta, &pk->meta);
	free(s.meta.arch);
	s.meta.arch = rp_xstrdup(rp_recipe_pkgarch(r, bp->carch));
	free(s.meta.packager);
	s.meta.packager = rp_xstrdup(bp->packager != NULL ? bp->packager :
	    "Unknown Packager");
	rp_sl_addown(&s.meta.xdata, rp_xstrdup(r->split ? "pkgtype=split" :
	    "pkgtype=pkg"));
	if (bp->pol != NULL && bp->repo != NULL &&
	    rp_policy_repo_listed(bp->pol, bp->repo))
		rp_sl_addown(&s.meta.xdata, rp_xprintf("origin=%s",
		    rp_policy_repo_kind(bp->pol, bp->repo) == RP_REPO_RECIPES ?
		    "recipes" : "binary"));
	if (bp->recipe_digest != NULL)
		rp_sl_addown(&s.meta.xdata, rp_xprintf("recipedigest=%s",
		    bp->recipe_digest));
	s.sde = bp->sde;
	rc = scan_sonames(&s, bp, &warns, e);
	if (rc != 0)
		goto out;
	if (pk->install != NULL) {
		char *ip = rp_xprintf("%s/%s", r->dir, pk->install);

		rc = rp_read_file(ip, RP_PKG_MAXMETA, &s.install, NULL, e);
		free(ip);
		if (rc != 0)
			goto out;
	}
	s.buildinfo = rp_buildinfo_text(r, &pk->meta, bp, eff);
	/* BUILDINFO describes the finished package: arch and version */
	free(s.buildinfo);
	{
		struct rp_pmeta tmp;

		rp_pmeta_copy(&tmp, &pk->meta);
		free(tmp.arch);
		tmp.arch = rp_xstrdup(s.meta.arch);
		s.buildinfo = rp_buildinfo_text(r, &tmp, bp, eff);
		rp_pmeta_free(&tmp);
	}
	if (bp->pol != NULL) {
		rc = rp_lint_package(bp->pol, &s.meta, &s.ents, head_from_disk,
		    NULL, bp->allow, bp->is_core, &errs, &warns, &v);
		if (rc != 0) {
			rc = rp_err_set(e, RP_E_POLICY, pk->name, "%s",
			    errs.n > 0 ? errs.v[0] : "the package check failed");
			goto out;
		}
	}
	file = rp_pmeta_filename(&s.meta);
	path = rp_xprintf("%s/%s", outdir, file);
	rc = rp_pkg_write(&s, path, e);
	if (rc != 0)
		goto out;
	/* read back: a package that fails here is not delivered */
	{
		struct rp_pkgfile pf;
		void *kc[2];

		kc[0] = (void *)bp->pol;
		kc[1] = (void *)pk->name;
		rc = rp_pkg_read(path, RP_PKG_STRICT | RP_PKG_SCAN_ELF,
		    bp->pol != NULL ? keep_notice : NULL, kc, &pf, e);
		if (rc != 0) {
			unlink(path);
			goto out;
		}
		if (bp->pol != NULL) {
			struct rp_sl e2, w2;
			struct rp_verdict v2;

			rp_sl_init(&e2);
			rp_sl_init(&w2);
			rp_verdict_init(&v2);
			rc = rp_lint_package(bp->pol, &pf.meta, &pf.ents,
			    head_from_pkg, &pf, bp->allow, bp->is_core, &e2, &w2,
			    &v2);
			if (rc == 0)
				rc = rp_lint_sonames(&pf.meta, &pf.elfs,
				    bp->is_core, &e2, &w2);
			if (rc != 0) {
				rp_err_set(e, RP_E_POLICY, pk->name, "%s",
				    e2.n > 0 ? e2.v[0] : "the package check failed");
				unlink(path);
			}
			rp_sl_free(&e2);
			rp_sl_free(&w2);
			rp_verdict_free(&v2);
		}
		rp_pkgfile_free(&pf);
		if (rc != 0)
			goto out;
	}
	{
		size_t k;

		for (k = 0; k < warns.n; k++)
			rp_sl_add(warnings, warns.v[k]);
	}
	*outfile = path;
	path = NULL;
out:
	free(file);
	free(path);
	rp_pkgspec_free(&s);
	rp_own_free(&own);
	rp_sl_free(&errs);
	rp_sl_free(&warns);
	rp_verdict_free(&v);
	return rc;
}

int
rp_build_all(const struct rp_recipe *r, const char *prepared,
    const char *outdir, const struct rp_build_params *bp,
    struct rp_sl *outfiles, struct rp_sl *warnings, struct rp_err *e)
{
	struct rp_sl eff;
	size_t i;
	int rc = 0;

	rp_sl_init(&eff);
	effective_options(r, bp->conf, &eff);
	for (i = 0; i < r->npkgs && rc == 0; i++) {
		char *pkgdir = rp_xprintf("%s/%s", prepared, r->pkgs[i].name);
		struct stat st;
		char *out = NULL;

		if (stat(pkgdir, &st) != 0 || !S_ISDIR(st.st_mode)) {
			rc = rp_err_set(e, RP_E_BUILD, pkgdir,
			    "the prepared directory of the package is missing");
		} else {
			rc = apply_options(pkgdir, &eff, bp->conf, warnings, e);
			if (rc == 0)
				rc = build_one(r, i, pkgdir, outdir, bp, &eff, &out,
				    warnings, e);
		}
		if (rc == 0)
			rp_sl_addown(outfiles, out);
		free(pkgdir);
	}
	rp_sl_free(&eff);
	return rc;
}
