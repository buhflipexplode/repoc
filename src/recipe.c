/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "pending.h"
#include "pkg.h"
#include "policy.h"
#include "recipe.h"
#include "spdx.h"
#include "vercmp.h"

static const char rp_harness_text[] =
#include "sh_harness.inc"
;

void
rp_recipe_init(struct rp_recipe *r)
{
	memset(r, 0, sizeof *r);
	rp_pmeta_init(&r->basem);
	rp_sl_init(&r->arch);
	rp_sl_init(&r->source);
	rp_sl_init(&r->sha256sums);
	rp_sl_init(&r->noextract);
	rp_sl_init(&r->options);
	rp_sl_init(&r->makedepends);
	rp_sl_init(&r->checkdepends);
	rp_sl_init(&r->funcs);
	rp_sl_init(&r->errors);
	rp_sl_init(&r->warnings);
}

void
rp_recipe_free(struct rp_recipe *r)
{
	size_t i;

	rp_pmeta_free(&r->basem);
	free(r->dir);
	free(r->pkgbase);
	free(r->pkgver);
	free(r->pkgrel);
	free(r->fullver);
	free(r->install);
	free(r->ownership);
	free(r->varying);
	rp_sl_free(&r->arch);
	rp_sl_free(&r->source);
	rp_sl_free(&r->sha256sums);
	rp_sl_free(&r->noextract);
	rp_sl_free(&r->options);
	rp_sl_free(&r->makedepends);
	rp_sl_free(&r->checkdepends);
	rp_sl_free(&r->funcs);
	rp_sl_free(&r->errors);
	rp_sl_free(&r->warnings);
	for (i = 0; i < r->npkgs; i++) {
		free(r->pkgs[i].name);
		free(r->pkgs[i].fn);
		free(r->pkgs[i].install);
		rp_pmeta_free(&r->pkgs[i].meta);
	}
	free(r->pkgs);
	rp_recipe_init(r);
}

char *
rp_recipe_fnname(const char *pkgname)
{
	char *s = rp_xprintf("package_%s", pkgname), *p;

	for (p = s + 8; *p != '\0'; p++)
		if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
		    (*p >= '0' && *p <= '9') || *p == '_'))
			*p = '_';
	return s;
}

size_t
rp_recipe_errors(const struct rp_recipe *r)
{
	return r->errors.n;
}

static void
lerr(struct rp_recipe *r, const char *fmt, const char *a, const char *b)
{
	rp_sl_addown(&r->errors, rp_xprintf(fmt, a != NULL ? a : "",
	    b != NULL ? b : ""));
}

/* ---- the record table ---- */

struct vars {
	char **k;
	char **v;
	size_t n;
};

static void
vars_add(struct vars *t, const char *k, const char *v)
{
	t->k = rp_xrealloc(t->k, (t->n + 1) * sizeof *t->k);
	t->v = rp_xrealloc(t->v, (t->n + 1) * sizeof *t->v);
	t->k[t->n] = rp_xstrdup(k);
	t->v[t->n] = rp_xstrdup(v);
	t->n++;
}

static const char *
vars_get(const struct vars *t, const char *k)
{
	size_t i;

	for (i = 0; i < t->n; i++)
		if (strcmp(t->k[i], k) == 0)
			return t->v[i];
	return NULL;
}

static void
vars_free(struct vars *t)
{
	size_t i;

	for (i = 0; i < t->n; i++) {
		free(t->k[i]);
		free(t->v[i]);
	}
	free(t->k);
	free(t->v);
	memset(t, 0, sizeof *t);
}

/* A list variable whose value starts with "(" is a shell array. */
static int
is_array(const char *v)
{
	while (*v == ' ' || *v == '\t' || *v == '\n')
		v++;
	return *v == '(';
}

static int
get_words(const struct vars *t, struct rp_recipe *r, const char *name,
    struct rp_sl *out)
{
	const char *v = vars_get(t, name);

	if (v == NULL)
		return 0;
	if (is_array(v)) {
		lerr(r, "%s: a shell array is not allowed; use a string of "
		    "words", name, NULL);
		return -1;
	}
	rp_sl_split_words(out, v);
	return 0;
}

static int
get_lines(const struct vars *t, struct rp_recipe *r, const char *name,
    struct rp_sl *out)
{
	const char *v = vars_get(t, name);

	if (v == NULL)
		return 0;
	if (is_array(v)) {
		lerr(r, "%s: a shell array is not allowed; use a string of "
		    "lines", name, NULL);
		return -1;
	}
	rp_sl_split_lines(out, v);
	return 0;
}

static const char *
scalar(const struct vars *t, struct rp_recipe *r, const char *name)
{
	const char *v = vars_get(t, name);

	if (v == NULL)
		return NULL;
	if (strchr(v, '\n') != NULL) {
		lerr(r, "%s: the value has more than one line", name, NULL);
		return NULL;
	}
	if (is_array(v)) {
		lerr(r, "%s: a shell array is not allowed", name, NULL);
		return NULL;
	}
	return v;
}

static const struct {
	const char *name;
	unsigned bit;
} ovr_vars[] = {
	{ "pkgdesc", RP_OV_DESC },
	{ "url", RP_OV_URL },
	{ "license", RP_OV_LICENSE },
	{ "depends", RP_OV_DEPENDS },
	{ "optdepends", RP_OV_OPTDEPENDS },
	{ "provides", RP_OV_PROVIDES },
	{ "conflicts", RP_OV_CONFLICTS },
	{ "replaces", RP_OV_REPLACES },
	{ "backup", RP_OV_BACKUP },
	{ "groups", RP_OV_GROUPS },
	{ "install", RP_OV_INSTALL }
};

static const char *const known_opts[] = {
	"strip", "docs", "libtool", "staticlibs", "emptydirs", "zipman",
	"purge", NULL
};
static const char *const neg_only_opts[] = { "debug", "lto", NULL };

static int
in_strs(const char *const *l, const char *s)
{
	for (; *l != NULL; l++)
		if (strcmp(*l, s) == 0)
			return 1;
	return 0;
}

static int
is_digits(const char *s)
{
	if (*s == '\0')
		return 0;
	for (; *s != '\0'; s++)
		if (*s < '0' || *s > '9')
			return 0;
	return 1;
}

/* Words of the file that equal "autoreconf" or "fakeroot", outside comments. */
static void
scan_words(struct rp_recipe *r, const char *text, size_t len)
{
	static const char *const bad[] = { "autoreconf", "fakeroot", NULL };
	size_t i = 0;
	long line = 1;

	while (i < len) {
		size_t le = i, a;
		const char *ln = text + i;

		while (le < len && text[le] != '\n')
			le++;
		a = 0;
		while (i + a < le && (ln[a] == ' ' || ln[a] == '\t'))
			a++;
		if (i + a < le && ln[a] != '#') {
			size_t k;

			for (k = 0; bad[k] != NULL; k++) {
				size_t bl = strlen(bad[k]), p;

				for (p = a; p + bl <= le - i; p++) {
					int pre = p == 0 ? 0 : ln[p - 1];
					int post = p + bl < le - i ? ln[p + bl] : 0;

					if (memcmp(ln + p, bad[k], bl) != 0)
						continue;
					if ((pre >= 'a' && pre <= 'z') ||
					    (pre >= 'A' && pre <= 'Z') ||
					    (pre >= '0' && pre <= '9') ||
					    pre == '_' || pre == '-')
						continue;
					if ((post >= 'a' && post <= 'z') ||
					    (post >= 'A' && post <= 'Z') ||
					    (post >= '0' && post <= '9') ||
					    post == '_' || post == '-')
						continue;
					{
						char lb[32];

						snprintf(lb, sizeof lb, "line %ld", line);
						lerr(r, "%s: the word \"%s\" is not "
						    "allowed in a recipe", lb, bad[k]);
					}
					p = le;
				}
			}
		}
		i = le + 1;
		line++;
	}
}

static int
regular_in_dir(const char *dir, const char *name)
{
	struct stat st;
	char *p;
	int ok;

	if (name[0] == '\0' || name[0] == '/' || strstr(name, "..") != NULL)
		return 0;
	p = rp_xprintf("%s/%s", dir, name);
	ok = stat(p, &st) == 0 && S_ISREG(st.st_mode);
	free(p);
	return ok;
}

int
rp_recipe_from_records(const char *dir, const char *file_text, size_t file_len,
    const char *rec, size_t reclen, struct rp_recipe *r, struct rp_err *e)
{
	struct vars t;
	struct rp_sl fnames, pkgnames;
	const char *p = rec, *end = rec + reclen, *v;
	int got_end = 0;
	size_t i, j;
	unsigned long epoch = 0;

	memset(&t, 0, sizeof t);
	rp_sl_init(&fnames);
	rp_sl_init(&pkgnames);
	r->dir = rp_xstrdup(dir);
	rp_sha256_hex(file_text, file_len, r->file_sha256);
	scan_words(r, file_text, file_len);

	/* records */
	while (p < end) {
		char kind = *p++;
		const char *z;

		if (kind == 'E') {
			if (p >= end || *p++ != '\0')
				break;
			got_end = 1;
			continue;
		}
		if (kind != 'V' && kind != 'F')
			goto badrec;
		if (p >= end || *p++ != '\0')
			goto badrec;
		z = memchr(p, '\0', (size_t)(end - p));
		if (z == NULL)
			goto badrec;
		if (kind == 'F') {
			char *nm = rp_xstrndup(p, (size_t)(z - p));

			rp_sl_addown(&fnames, nm);
			p = z + 1;
		} else {
			char *nm = rp_xstrndup(p, (size_t)(z - p));
			const char *vs = z + 1, *z2;

			z2 = memchr(vs, '\0', (size_t)(end - vs));
			if (z2 == NULL) {
				free(nm);
				goto badrec;
			}
			{
				char *vv = rp_xstrndup(vs, (size_t)(z2 - vs));

				vars_add(&t, nm, vv);
				free(vv);
			}
			free(nm);
			p = z2 + 1;
		}
	}
	if (!got_end) {
		rp_err_set(e, RP_E_VERIFY, dir,
		    "the recipe did not finish its evaluation");
		goto fail;
	}

	/* names */
	if (get_words(&t, r, "pkgname", &pkgnames) != 0)
		goto done;
	if (pkgnames.n == 0)
		lerr(r, "pkgname: not set", NULL, NULL);
	for (i = 0; i < pkgnames.n; i++) {
		struct rp_err pe;

		if (rp_pkgname_check(pkgnames.v[i], &pe) != 0)
			lerr(r, "pkgname: %s", pe.msg, NULL);
		for (j = 0; j < i; j++)
			if (strcmp(pkgnames.v[i], pkgnames.v[j]) == 0)
				lerr(r, "pkgname: \"%s\" is listed twice",
				    pkgnames.v[i], NULL);
	}
	r->split = pkgnames.n > 1;
	v = scalar(&t, r, "pkgbase");
	r->pkgbase = rp_xstrdup(v != NULL && v[0] != '\0' ? v :
	    pkgnames.n > 0 ? pkgnames.v[0] : "");
	if (v != NULL && v[0] != '\0') {
		struct rp_err pe;

		if (rp_pkgname_check(v, &pe) != 0)
			lerr(r, "pkgbase: %s", pe.msg, NULL);
	}

	/* version */
	v = scalar(&t, r, "pkgver");
	if (v == NULL || v[0] == '\0') {
		lerr(r, "pkgver: not set", NULL, NULL);
	} else {
		struct rp_err pe;
		char *probe = rp_xprintf("%s-1", v);

		if (strpbrk(v, ":/-<> \t=") != NULL)
			lerr(r, "pkgver: \"%s\" has a character that is not "
			    "allowed (: / - < > = or a blank)", v, NULL);
		else if (rp_ver_check(probe, 1, &pe) != 0)
			lerr(r, "pkgver: %s", pe.msg, NULL);
		free(probe);
		r->pkgver = rp_xstrdup(v);
	}
	v = scalar(&t, r, "pkgrel");
	if (v == NULL || v[0] == '\0') {
		lerr(r, "pkgrel: not set", NULL, NULL);
	} else {
		char *dot = strchr(v, '.');
		char *maj = dot != NULL ? rp_xstrndup(v, (size_t)(dot - v)) :
		    rp_xstrdup(v);
		int ok = is_digits(maj) && (dot == NULL || is_digits(dot + 1));

		if (!ok || atol(maj) < 1)
			lerr(r, "pkgrel: \"%s\" must be a decimal number of at "
			    "least 1, with an optional .minor", v, NULL);
		free(maj);
		r->pkgrel = rp_xstrdup(v);
	}
	v = scalar(&t, r, "epoch");
	if (v != NULL && v[0] != '\0') {
		if (!is_digits(v) || strlen(v) > 9)
			lerr(r, "epoch: \"%s\" is not a decimal number", v, NULL);
		else
			epoch = strtoul(v, NULL, 10);
	}
	r->epoch = epoch;
	if (r->pkgver != NULL && r->pkgrel != NULL) {
		if (epoch > 0)
			r->fullver = rp_xprintf("%lu:%s-%s", epoch, r->pkgver,
			    r->pkgrel);
		else
			r->fullver = rp_xprintf("%s-%s", r->pkgver, r->pkgrel);
	}

	/* arch */
	if (get_words(&t, r, "arch", &r->arch) == 0) {
		if (r->arch.n == 0)
			lerr(r, "arch: not set", NULL, NULL);
		for (i = 0; i < r->arch.n; i++)
			if (strcmp(r->arch.v[i], "x86_64") != 0 &&
			    strcmp(r->arch.v[i], "any") != 0)
				lerr(r, "arch: \"%s\" is not x86_64 or any",
				    r->arch.v[i], NULL);
	}

	/* lists */
	get_words(&t, r, "makedepends", &r->makedepends);
	get_words(&t, r, "checkdepends", &r->checkdepends);
	get_words(&t, r, "options", &r->options);
	get_words(&t, r, "noextract", &r->noextract);
	get_words(&t, r, "source", &r->source);
	get_words(&t, r, "sha256sums", &r->sha256sums);
	{
		static const char *const other[] = {
			"md5sums", "sha1sums", "sha224sums", "sha384sums",
			"sha512sums", "b2sums", NULL
		};
		size_t k;

		for (k = 0; other[k] != NULL; k++)
			if (vars_get(&t, other[k]) != NULL)
				lerr(r, "%s: only sha256sums is accepted", other[k],
				    NULL);
	}
	if (r->source.n != r->sha256sums.n)
		lerr(r, "sha256sums: %s", r->source.n > r->sha256sums.n ?
		    "there are fewer sums than sources" :
		    "there are more sums than sources", NULL);
	for (i = 0; i < r->sha256sums.n; i++) {
		const char *s = r->sha256sums.v[i];
		size_t k;
		int ok = strlen(s) == 64;

		for (k = 0; ok && k < 64; k++)
			if (!((s[k] >= '0' && s[k] <= '9') ||
			    (s[k] >= 'a' && s[k] <= 'f')))
				ok = 0;
		if (!ok)
			lerr(r, "sha256sums: \"%s\" is not 64 lower-case hex "
			    "digits (SKIP is not accepted)", s, NULL);
	}
	for (i = 0; i < r->source.n; i++) {
		const char *s = r->source.v[i], *u = strstr(s, "::");
		const char *url = u != NULL ? u + 2 : s;

		if (u != NULL && (u == s || memchr(s, '/', (size_t)(u - s)) != NULL))
			lerr(r, "source: bad file name in \"%s\"", s, NULL);
		if (strstr(url, "://") != NULL) {
			if (!rp_starts(url, "https://") && !rp_starts(url, "http://") &&
			    !rp_starts(url, "file://"))
				lerr(r, "source: only https, http and file URLs "
				    "are fetched (\"%s\")", s, NULL);
		} else if (u != NULL) {
			lerr(r, "source: \"%s\" has a name but no URL", s, NULL);
		} else if (!regular_in_dir(dir, s)) {
			lerr(r, "source: the file \"%s\" is not in the recipe "
			    "directory", s, NULL);
		}
	}
	for (i = 0; i < r->options.n; i++) {
		const char *o = r->options.v[i];
		int neg = o[0] == '!';

		if (neg)
			o++;
		if (!in_strs(known_opts, o) &&
		    !(in_strs(neg_only_opts, o) && neg))
			lerr(r, "options: \"%s\" is not known%s", r->options.v[i],
			    in_strs(neg_only_opts, o) ? " (only !debug and !lto)"
			    : "");
	}
	{
		struct rp_sl *rel[2];
		const char *names[2] = { "makedepends", "checkdepends" };
		size_t k;

		rel[0] = &r->makedepends;
		rel[1] = &r->checkdepends;
		for (k = 0; k < 2; k++)
			for (i = 0; i < rel[k]->n; i++) {
				struct rp_rel rr;
				struct rp_err pe;

				if (rp_rel_parse(rel[k]->v[i], &rr, &pe) != 0)
					lerr(r, "%s: %s", names[k], pe.msg);
				else
					rp_rel_free(&rr);
			}
	}
	v = scalar(&t, r, "install");
	if (v != NULL && v[0] != '\0') {
		r->install = rp_xstrdup(v);
		if (!regular_in_dir(dir, v))
			lerr(r, "install: the file \"%s\" is not in the recipe "
			    "directory", v, NULL);
	}
	v = vars_get(&t, PN_VAR_OWNERSHIP);
	if (v != NULL) {
		struct rp_own o;
		struct rp_err pe;

		r->ownership = rp_xstrdup(v);
		if (rp_own_parse(v, &o, &pe) != 0)
			lerr(r, "%s: %s", PN_VAR_OWNERSHIP, pe.msg);
		else
			rp_own_free(&o);
	}
	v = vars_get(&t, PN_VAR_VARYING);
	if (v != NULL) {
		struct rp_sl w;

		r->varying = rp_xstrdup(v);
		rp_sl_init(&w);
		rp_sl_split_words(&w, v);
		for (i = 0; i < w.n; i++) {
			struct rp_err pe;

			if (rp_path_check(w.v[i], &pe) != 0)
				lerr(r, "%s: %s", PN_VAR_VARYING, pe.msg);
		}
		rp_sl_free(&w);
	}

	/* functions */
	for (i = 0; i < fnames.n; i++)
		rp_sl_add(&r->funcs, fnames.v[i]);
	{
		/* a harness without typeset reports only the known names */
		r->funcs_known = 1;
		r->has_prepare = rp_sl_has(&fnames, "prepare");
		r->has_build = rp_sl_has(&fnames, "build");
		r->has_check = rp_sl_has(&fnames, "check");
		r->has_package = rp_sl_has(&fnames, "package");
		if (rp_sl_has(&fnames, "pkgver"))
			lerr(r, "pkgver(): a function that sets the version is "
			    "not supported", NULL, NULL);
	}

	/* base values */
	rp_pmeta_init(&r->basem);
	v = scalar(&t, r, "pkgdesc");
	if (v != NULL)
		r->basem.desc = rp_xstrdup(v);
	v = scalar(&t, r, "url");
	if (v != NULL)
		r->basem.url = rp_xstrdup(v);
	get_lines(&t, r, "license", &r->basem.license);
	get_words(&t, r, "depends", &r->basem.depends);
	get_lines(&t, r, "optdepends", &r->basem.optdepends);
	get_words(&t, r, "provides", &r->basem.provides);
	get_words(&t, r, "conflicts", &r->basem.conflicts);
	get_words(&t, r, "replaces", &r->basem.replaces);
	get_words(&t, r, "backup", &r->basem.backup);
	get_words(&t, r, "groups", &r->basem.groups);

	/* packages */
	r->npkgs = pkgnames.n;
	r->pkgs = rp_xcalloc(r->npkgs != 0 ? r->npkgs : 1, sizeof *r->pkgs);
	for (i = 0; i < r->npkgs; i++) {
		struct rp_rpkg *pk = &r->pkgs[i];
		struct rp_pmeta *m = &pk->meta;
		const char *suf;
		size_t k;

		pk->name = rp_xstrdup(pkgnames.v[i]);
		pk->fn = rp_recipe_fnname(pk->name);
		suf = pk->fn + 8;
		for (j = 0; j < i; j++)
			if (strcmp(r->pkgs[j].fn, pk->fn) == 0)
				lerr(r, "pkgname: \"%s\" and \"%s\" give the same "
				    "function name", r->pkgs[j].name, pk->name);
		pk->has_func = rp_sl_has(&fnames, pk->fn);
		if (r->split && !pk->has_func)
			lerr(r, "%s: the function is missing", pk->fn, NULL);
		rp_pmeta_copy(m, &r->basem);
		free(m->name);
		free(m->base);
		free(m->version);
		free(m->arch);
		m->name = rp_xstrdup(pk->name);
		m->base = rp_xstrdup(r->pkgbase);
		m->version = r->fullver != NULL ? rp_xstrdup(r->fullver) : NULL;
		m->arch = rp_xstrdup(rp_recipe_pkgarch(r, "x86_64"));
		for (k = 0; k < r->makedepends.n; k++)
			rp_sl_add(&m->makedepends, r->makedepends.v[k]);
		for (k = 0; k < r->checkdepends.n; k++)
			rp_sl_add(&m->checkdepends, r->checkdepends.v[k]);
		if (r->install != NULL)
			pk->install = rp_xstrdup(r->install);
		/* overrides */
		for (k = 0; k < sizeof ovr_vars / sizeof ovr_vars[0]; k++) {
			char *name = rp_xprintf("%s%s_%s", PN_VAR_OVERRIDE_PREFIX,
			    ovr_vars[k].name, suf);
			const char *ov = vars_get(&t, name);

			if (ov != NULL) {
				unsigned bit = ovr_vars[k].bit;

				pk->overrides |= bit;
				if (bit == RP_OV_DESC) {
					free(m->desc);
					m->desc = rp_xstrdup(ov);
				} else if (bit == RP_OV_URL) {
					free(m->url);
					m->url = rp_xstrdup(ov);
				} else if (bit == RP_OV_INSTALL) {
					free(pk->install);
					pk->install = ov[0] != '\0' ?
					    rp_xstrdup(ov) : NULL;
					if (ov[0] != '\0' && !regular_in_dir(dir, ov))
						lerr(r, "%s: the file \"%s\" is not in "
						    "the recipe directory", name, ov);
				} else {
					struct rp_sl *dst = bit == RP_OV_LICENSE ?
					    &m->license : bit == RP_OV_DEPENDS ?
					    &m->depends : bit == RP_OV_OPTDEPENDS ?
					    &m->optdepends : bit == RP_OV_PROVIDES ?
					    &m->provides : bit == RP_OV_CONFLICTS ?
					    &m->conflicts : bit == RP_OV_REPLACES ?
					    &m->replaces : bit == RP_OV_BACKUP ?
					    &m->backup : &m->groups;

					rp_sl_free(dst);
					if (is_array(ov))
						lerr(r, "%s: a shell array is not "
						    "allowed", name, NULL);
					else if (bit == RP_OV_LICENSE ||
					    bit == RP_OV_OPTDEPENDS)
						rp_sl_split_lines(dst, ov);
					else
						rp_sl_split_words(dst, ov);
				}
			}
			free(name);
		}
		/* checks of the final values */
		if (m->desc != NULL && strlen(m->desc) > 200)
			lerr(r, "%s: pkgdesc is longer than 200 bytes", pk->name,
			    NULL);
		if (m->license.n == 0)
			lerr(r, "%s: license: not set", pk->name, NULL);
		for (k = 0; k < m->license.n; k++) {
			struct rp_spdx_node *n;
			struct rp_err pe;

			if (rp_spdx_parse(m->license.v[k], 0, &n, &pe) != 0)
				lerr(r, "%s: license \"%s\" is not an SPDX "
				    "expression", pk->name, m->license.v[k]);
			else
				rp_spdx_free(n);
		}
		{
			struct rp_sl *rels[4];

			rels[0] = &m->depends;
			rels[1] = &m->provides;
			rels[2] = &m->conflicts;
			rels[3] = &m->replaces;
			for (j = 0; j < 4; j++)
				for (k = 0; k < rels[j]->n; k++) {
					struct rp_rel rr;
					struct rp_err pe;

					if (rp_rel_parse(rels[j]->v[k], &rr, &pe) != 0)
						lerr(r, "%s: %s", pk->name, pe.msg);
					else
						rp_rel_free(&rr);
				}
		}
		for (k = 0; k < m->optdepends.n; k++) {
			char *c = strchr(m->optdepends.v[k], ':');
			char *nm = c != NULL ?
			    rp_xstrndup(m->optdepends.v[k],
			    (size_t)(c - m->optdepends.v[k])) :
			    rp_xstrdup(m->optdepends.v[k]);
			struct rp_rel rr;
			struct rp_err pe;

			if (rp_rel_parse(nm, &rr, &pe) != 0)
				lerr(r, "%s: optdepends: %s", pk->name, pe.msg);
			else
				rp_rel_free(&rr);
			free(nm);
		}
		for (k = 0; k < m->backup.n; k++) {
			struct rp_err pe;

			if (m->backup.v[k][0] == '/')
				lerr(r, "%s: backup \"%s\" has a leading slash",
				    pk->name, m->backup.v[k]);
			else if (rp_path_check(m->backup.v[k], &pe) != 0)
				lerr(r, "%s: backup: %s", pk->name, pe.msg);
		}
	}
	/* a non-split recipe needs package() or package_<name>() */
	if (!r->split && r->npkgs == 1 && !r->has_package &&
	    !r->pkgs[0].has_func)
		lerr(r, "package: the function is missing", NULL, NULL);
	/* the names of functions that are not phases */
	if (r->funcs_known) {
		for (i = 0; i < fnames.n; i++) {
			const char *f = fnames.v[i];

			if (strcmp(f, "prepare") == 0 || strcmp(f, "build") == 0 ||
			    strcmp(f, "check") == 0 || strcmp(f, "package") == 0 ||
			    strcmp(f, "pkgver") == 0)
				continue;
			for (j = 0; j < r->npkgs; j++)
				if (strcmp(r->pkgs[j].fn, f) == 0)
					break;
			if (j == r->npkgs)
				lerr(r, "%s: a function that is not a phase of "
				    "this recipe", f, NULL);
		}
	}
done:
	vars_free(&t);
	rp_sl_free(&fnames);
	rp_sl_free(&pkgnames);
	if (r->errors.n > 0)
		return rp_err_set(e, RP_E_VERIFY, dir,
		    "the recipe has %lu error%s; the first: %s",
		    (unsigned long)r->errors.n, r->errors.n == 1 ? "" : "s",
		    r->errors.v[0]);
	return 0;
badrec:
	rp_err_set(e, RP_E_VERIFY, dir, "the harness output is malformed");
fail:
	vars_free(&t);
	rp_sl_free(&fnames);
	rp_sl_free(&pkgnames);
	return RP_E_VERIFY;
}

const char *
rp_recipe_pkgarch(const struct rp_recipe *r, const char *carch)
{
	if (carch == NULL)
		carch = "x86_64";
	if (rp_sl_has(&r->arch, carch))
		return strcmp(carch, "any") == 0 ? "any" : "x86_64";
	if (rp_sl_has(&r->arch, "any"))
		return "any";
	return "x86_64";
}

/* ---- running the harness ---- */

static int
run_harness(const char *dir, const struct rp_eval_opts *o, struct rp_buf *rec,
    struct rp_buf *errtxt, struct rp_err *e)
{
	int p3[2], p2[2], status, rc = 0;
	pid_t pid;
	const char *shell = o != NULL && o->shell != NULL ? o->shell : "/bin/sh";
	int timeout = o != NULL && o->timeout > 0 ? o->timeout : 60;
	const char *path = o != NULL && o->env_path != NULL ? o->env_path :
	    getenv("PATH");
	char *penv, *senv, *recipe;
	char *envp[8];
	char *argv[9];
	time_t t0 = time(NULL);
	int open3 = 1, open2 = 1;

	if (path == NULL)
		path = "/usr/bin:/bin";
	if (pipe(p3) != 0 || pipe(p2) != 0)
		return rp_err_sys(e, RP_E_SYSTEM, dir, "cannot create a pipe");
	recipe = rp_xprintf("%s/PKGBUILD", dir);
	penv = rp_xprintf("PATH=%s", path);
	senv = rp_xprintf("startdir=%s", dir);
	envp[0] = penv;
	envp[1] = (char *)"HOME=/nonexistent";
	envp[2] = (char *)"LC_ALL=C.UTF-8";
	envp[3] = (char *)"TZ=UTC";
	envp[4] = (char *)"TERM=dumb";
	envp[5] = senv;
	envp[6] = NULL;
	argv[0] = (char *)"sh";
	argv[1] = (char *)"-c";
	argv[2] = (char *)rp_harness_text;
	argv[3] = (char *)"repoc-harness";
	argv[4] = recipe;
	argv[5] = (char *)PN_VAR_OVERRIDE_PREFIX;
	argv[6] = (char *)PN_VAR_OWNERSHIP;
	argv[7] = (char *)PN_VAR_VARYING;
	argv[8] = NULL;
	pid = fork();
	if (pid < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, dir, "cannot fork");
		goto out;
	}
	if (pid == 0) {
		int nul = open("/dev/null", O_RDWR);

		close(p3[0]);
		close(p2[0]);
		if (nul >= 0) {
			dup2(nul, 0);
			dup2(nul, 1);
		}
		dup2(p2[1], 2);
		if (p3[1] != 3) {
			dup2(p3[1], 3);
			close(p3[1]);
		}
		if (p2[1] > 3)
			close(p2[1]);
		if (nul > 3)
			close(nul);
		if (chdir(dir) != 0)
			_exit(126);
		execve(shell, argv, envp);
		_exit(127);
	}
	close(p3[1]);
	close(p2[1]);
	while (open3 || open2) {
		struct pollfd pf[2];
		int n = 0, left = timeout - (int)(time(NULL) - t0), k;
		char buf[8192];

		if (left <= 0) {
			kill(pid, SIGKILL);
			rc = rp_err_set(e, RP_E_BUILD, dir,
			    "evaluating the recipe took longer than %d seconds",
			    timeout);
			break;
		}
		if (open3) {
			pf[n].fd = p3[0];
			pf[n].events = POLLIN;
			n++;
		}
		if (open2) {
			pf[n].fd = p2[0];
			pf[n].events = POLLIN;
			n++;
		}
		k = poll(pf, (nfds_t)n, left * 1000);
		if (k < 0) {
			if (errno == EINTR)
				continue;
			rc = rp_err_sys(e, RP_E_SYSTEM, dir, "poll failed");
			break;
		}
		for (k = 0; k < n; k++) {
			ssize_t r;

			if (!(pf[k].revents & (POLLIN | POLLHUP | POLLERR)))
				continue;
			r = read(pf[k].fd, buf, sizeof buf);
			if (r <= 0) {
				if (pf[k].fd == p3[0])
					open3 = 0;
				else
					open2 = 0;
				continue;
			}
			if (pf[k].fd == p3[0]) {
				if (rec->len + (size_t)r > RP_RECIPE_MAXRECORDS) {
					kill(pid, SIGKILL);
					rc = rp_err_set(e, RP_E_BUILD, dir,
					    "the recipe printed more than 16 MiB");
					open3 = open2 = 0;
					break;
				}
				rp_buf_addn(rec, buf, (size_t)r);
			} else if (errtxt->len < 4096) {
				rp_buf_addn(errtxt, buf, (size_t)r);
			}
		}
	}
	close(p3[0]);
	close(p2[0]);
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	if (rc == 0) {
		if (WIFEXITED(status) && WEXITSTATUS(status) == 127 &&
		    rec->len == 0 && errtxt->len == 0)
			rc = rp_err_set(e, RP_E_BUILD, dir,
			    "cannot run the shell %s", shell);
		else if (WIFSIGNALED(status))
			rc = rp_err_set(e, RP_E_BUILD, dir,
			    "the recipe shell died of signal %d", WTERMSIG(status));
		else if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
			char *t = errtxt->p != NULL ? errtxt->p : "";
			char *nl = strchr(t, '\n');

			if (nl != NULL)
				*nl = '\0';
			rc = rp_err_set(e, RP_E_VERIFY, dir,
			    "evaluating the recipe failed (status %d): %s",
			    WEXITSTATUS(status), t);
		}
	}
out:
	free(penv);
	free(senv);
	free(recipe);
	return rc;
}

int
rp_recipe_eval(const char *dir, const struct rp_eval_opts *o,
    struct rp_recipe *r, struct rp_err *e)
{
	char *file, *text;
	size_t len;
	struct rp_buf rec, errtxt;
	int rc;

	rp_recipe_init(r);
	file = rp_xprintf("%s/PKGBUILD", dir);
	rc = rp_read_file(file, RP_RECIPE_MAXFILE, &text, &len, e);
	free(file);
	if (rc != 0)
		return rc;
	if (memchr(text, '\0', len) != NULL || !rp_utf8_valid(text, len)) {
		free(text);
		return rp_err_set(e, RP_E_VERIFY, dir,
		    "PKGBUILD has a NUL byte or is not valid UTF-8");
	}
	rp_buf_init(&rec);
	rp_buf_init(&errtxt);
	rc = run_harness(dir, o, &rec, &errtxt, e);
	if (rc == 0)
		rc = rp_recipe_from_records(dir, text, len,
		    rec.p != NULL ? rec.p : "", rec.len, r, e);
	free(text);
	rp_buf_free(&rec);
	rp_buf_free(&errtxt);
	return rc;
}

/* ---- --printsrcinfo ---- */

static void
pl(struct rp_buf *b, const char *key, const char *val)
{
	if (val != NULL && val[0] != '\0')
		rp_buf_printf(b, "\t%s = %s\n", key, val);
}

static void
pls(struct rp_buf *b, const char *key, const struct rp_sl *l)
{
	size_t i;

	for (i = 0; i < l->n; i++)
		pl(b, key, l->v[i]);
}

void
rp_recipe_printsrcinfo(const struct rp_recipe *r, struct rp_buf *out)
{
	const struct rp_pmeta *m;
	size_t i;

	if (r->npkgs == 0)
		return;
	m = &r->basem;
	rp_buf_printf(out, "pkgbase = %s\n", r->pkgbase);
	/* the base values are those of the first package without overrides */
	pl(out, "pkgdesc", m->desc);
	pl(out, "pkgver", r->pkgver);
	pl(out, "pkgrel", r->pkgrel);
	if (r->epoch != 0)
		rp_buf_printf(out, "\tepoch = %lu\n", r->epoch);
	pl(out, "url", m->url);
	pl(out, "install", r->install);
	pls(out, "arch", &r->arch);
	pls(out, "groups", &m->groups);
	pls(out, "license", &m->license);
	pls(out, "checkdepends", &r->checkdepends);
	pls(out, "makedepends", &r->makedepends);
	pls(out, "depends", &m->depends);
	pls(out, "optdepends", &m->optdepends);
	pls(out, "provides", &m->provides);
	pls(out, "conflicts", &m->conflicts);
	pls(out, "replaces", &m->replaces);
	pls(out, "options", &r->options);
	pls(out, "backup", &m->backup);
	pls(out, "noextract", &r->noextract);
	pls(out, "source", &r->source);
	pls(out, "sha256sums", &r->sha256sums);
	for (i = 0; i < r->npkgs; i++) {
		const struct rp_rpkg *pk = &r->pkgs[i];

		rp_buf_printf(out, "\npkgname = %s\n", pk->name);
		if (pk->overrides & RP_OV_DESC)
			pl(out, "pkgdesc", pk->meta.desc);
		if (pk->overrides & RP_OV_URL)
			pl(out, "url", pk->meta.url);
		if (pk->overrides & RP_OV_INSTALL)
			pl(out, "install", pk->install);
		if (pk->overrides & RP_OV_GROUPS)
			pls(out, "groups", &pk->meta.groups);
		if (pk->overrides & RP_OV_LICENSE)
			pls(out, "license", &pk->meta.license);
		if (pk->overrides & RP_OV_DEPENDS)
			pls(out, "depends", &pk->meta.depends);
		if (pk->overrides & RP_OV_OPTDEPENDS)
			pls(out, "optdepends", &pk->meta.optdepends);
		if (pk->overrides & RP_OV_PROVIDES)
			pls(out, "provides", &pk->meta.provides);
		if (pk->overrides & RP_OV_CONFLICTS)
			pls(out, "conflicts", &pk->meta.conflicts);
		if (pk->overrides & RP_OV_REPLACES)
			pls(out, "replaces", &pk->meta.replaces);
		if (pk->overrides & RP_OV_BACKUP)
			pls(out, "backup", &pk->meta.backup);
	}
}
