/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdlib.h>
#include <string.h>

#include "meta.h"
#include "vercmp.h"

void
rp_pmeta_init(struct rp_pmeta *m)
{
	memset(m, 0, sizeof *m);
	rp_sl_init(&m->license);
	rp_sl_init(&m->groups);
	rp_sl_init(&m->depends);
	rp_sl_init(&m->makedepends);
	rp_sl_init(&m->checkdepends);
	rp_sl_init(&m->optdepends);
	rp_sl_init(&m->provides);
	rp_sl_init(&m->conflicts);
	rp_sl_init(&m->replaces);
	rp_sl_init(&m->backup);
	rp_sl_init(&m->xdata);
}

void
rp_pmeta_free(struct rp_pmeta *m)
{
	free(m->name);
	free(m->base);
	free(m->version);
	free(m->desc);
	free(m->url);
	free(m->arch);
	free(m->packager);
	free(m->repo);
	rp_sl_free(&m->license);
	rp_sl_free(&m->groups);
	rp_sl_free(&m->depends);
	rp_sl_free(&m->makedepends);
	rp_sl_free(&m->checkdepends);
	rp_sl_free(&m->optdepends);
	rp_sl_free(&m->provides);
	rp_sl_free(&m->conflicts);
	rp_sl_free(&m->replaces);
	rp_sl_free(&m->backup);
	rp_sl_free(&m->xdata);
	rp_pmeta_init(m);
}

static char *
dupn(const char *s)
{
	return s != NULL ? rp_xstrdup(s) : NULL;
}

static void
copy_sl(struct rp_sl *d, const struct rp_sl *s)
{
	size_t i;

	for (i = 0; i < s->n; i++)
		rp_sl_add(d, s->v[i]);
}

void
rp_pmeta_copy(struct rp_pmeta *d, const struct rp_pmeta *s)
{
	rp_pmeta_init(d);
	d->name = dupn(s->name);
	d->base = dupn(s->base);
	d->version = dupn(s->version);
	d->desc = dupn(s->desc);
	d->url = dupn(s->url);
	d->arch = dupn(s->arch);
	d->packager = dupn(s->packager);
	d->repo = dupn(s->repo);
	d->builddate = s->builddate;
	d->has_builddate = s->has_builddate;
	d->isize = s->isize;
	d->has_isize = s->has_isize;
	copy_sl(&d->license, &s->license);
	copy_sl(&d->groups, &s->groups);
	copy_sl(&d->depends, &s->depends);
	copy_sl(&d->makedepends, &s->makedepends);
	copy_sl(&d->checkdepends, &s->checkdepends);
	copy_sl(&d->optdepends, &s->optdepends);
	copy_sl(&d->provides, &s->provides);
	copy_sl(&d->conflicts, &s->conflicts);
	copy_sl(&d->replaces, &s->replaces);
	copy_sl(&d->backup, &s->backup);
	copy_sl(&d->xdata, &s->xdata);
}

char *
rp_pmeta_xdata(const struct rp_pmeta *m, const char *key)
{
	size_t i, kl = strlen(key);

	for (i = 0; i < m->xdata.n; i++)
		if (strncmp(m->xdata.v[i], key, kl) == 0 &&
		    m->xdata.v[i][kl] == '=')
			return rp_xstrdup(m->xdata.v[i] + kl + 1);
	return NULL;
}

static int
single(const struct rp_kv *kv, const char *key, const char *obj, int required,
    const char **out, struct rp_err *e)
{
	size_t i, n = 0;

	*out = NULL;
	for (i = 0; i < kv->n; i++)
		if (strcmp(kv->e[i].key, key) == 0) {
			if (++n > 1)
				return rp_err_set(e, RP_E_VERIFY, obj,
				    "the key \"%s\" occurs more than once", key);
			*out = kv->e[i].val;
		}
	if (required && n == 0)
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "the required key \"%s\" is missing", key);
	return 0;
}

int
rp_pmeta_from_kv(const struct rp_kv *kv, const char *obj, int strict,
    struct rp_pmeta *m, struct rp_err *e)
{
	const char *v;
	uint64_t u;

	rp_pmeta_init(m);
	if (single(kv, "pkgname", obj, 1, &v, e) != 0)
		goto fail;
	m->name = rp_xstrdup(v);
	if (single(kv, "pkgbase", obj, 0, &v, e) != 0)
		goto fail;
	m->base = rp_xstrdup(v != NULL ? v : m->name);
	if (single(kv, "pkgver", obj, 1, &v, e) != 0)
		goto fail;
	m->version = rp_xstrdup(v);
	if (single(kv, "arch", obj, 1, &v, e) != 0)
		goto fail;
	m->arch = rp_xstrdup(v);
	if (single(kv, "pkgdesc", obj, 0, &v, e) != 0)
		goto fail;
	m->desc = dupn(v);
	if (single(kv, "url", obj, 0, &v, e) != 0)
		goto fail;
	m->url = dupn(v);
	if (single(kv, "packager", obj, 0, &v, e) != 0)
		goto fail;
	m->packager = dupn(v);
	if (single(kv, "builddate", obj, 0, &v, e) != 0)
		goto fail;
	if (v != NULL) {
		if (rp_parse_u64(v, &u) != 0 || u > (uint64_t)INT64_MAX) {
			rp_err_set(e, RP_E_VERIFY, obj,
			    "builddate \"%s\" is not a decimal number", v);
			goto fail;
		}
		m->builddate = (int64_t)u;
		m->has_builddate = 1;
	}
	if (single(kv, "size", obj, 0, &v, e) != 0)
		goto fail;
	if (v != NULL) {
		if (rp_parse_u64(v, &u) != 0) {
			rp_err_set(e, RP_E_VERIFY, obj,
			    "size \"%s\" is not a decimal number", v);
			goto fail;
		}
		m->isize = u;
		m->has_isize = 1;
	}
	rp_kv_getall(kv, "license", &m->license);
	rp_kv_getall(kv, "group", &m->groups);
	rp_kv_getall(kv, "depend", &m->depends);
	rp_kv_getall(kv, "makedepend", &m->makedepends);
	rp_kv_getall(kv, "checkdepend", &m->checkdepends);
	rp_kv_getall(kv, "optdepend", &m->optdepends);
	rp_kv_getall(kv, "provides", &m->provides);
	rp_kv_getall(kv, "conflict", &m->conflicts);
	rp_kv_getall(kv, "replaces", &m->replaces);
	rp_kv_getall(kv, "backup", &m->backup);
	rp_kv_getall(kv, "xdata", &m->xdata);
	/* the file name rules */
	if (strict) {
		if (rp_pkgname_check(m->name, e) != 0)
			goto fail;
	} else if (m->name[0] == '\0' || m->name[0] == '-' ||
	    strpbrk(m->name, "/ \t\n:<>=") != NULL) {
		rp_err_set(e, RP_E_VERIFY, obj,
		    "the package name \"%s\" is not usable", m->name);
		goto fail;
	}
	if (rp_ver_check(m->version, 1, e) != 0)
		goto fail;
	if (strict) {
		size_t i;

		if (strcmp(m->arch, "x86_64") != 0 && strcmp(m->arch, "any") != 0) {
			rp_err_set(e, RP_E_VERIFY, obj,
			    "the architecture \"%s\" is not x86_64 or any", m->arch);
			goto fail;
		}
		if (m->license.n == 0) {
			rp_err_set(e, RP_E_VERIFY, obj, "the package has no license");
			goto fail;
		}
		if (m->desc != NULL && strlen(m->desc) > 200) {
			rp_err_set(e, RP_E_VERIFY, obj,
			    "pkgdesc is longer than 200 bytes");
			goto fail;
		}
		for (i = 0; i < m->backup.n; i++)
			if (m->backup.v[i][0] == '/') {
				rp_err_set(e, RP_E_VERIFY, obj,
				    "backup \"%s\" has a leading slash",
				    m->backup.v[i]);
				goto fail;
			}
	}
	return 0;
fail:
	rp_pmeta_free(m);
	return RP_E_VERIFY;
}

static void
add_all(struct rp_kv *kv, const char *key, const struct rp_sl *l)
{
	size_t i;

	for (i = 0; i < l->n; i++)
		rp_kv_add(kv, key, l->v[i]);
}

int
rp_pmeta_to_kv(const struct rp_pmeta *m, struct rp_kv *kv, struct rp_err *e)
{
	char num[32];

	rp_kv_init(kv);
	if (m->name == NULL || m->version == NULL || m->arch == NULL ||
	    !m->has_builddate || !m->has_isize)
		return rp_err_set(e, RP_E_FAIL, m->name,
		    "the metadata is incomplete");
	rp_kv_add(kv, "pkgname", m->name);
	rp_kv_add(kv, "pkgbase", m->base != NULL ? m->base : m->name);
	add_all(kv, "xdata", &m->xdata);
	rp_kv_add(kv, "pkgver", m->version);
	if (m->desc != NULL && m->desc[0] != '\0')
		rp_kv_add(kv, "pkgdesc", m->desc);
	if (m->url != NULL && m->url[0] != '\0')
		rp_kv_add(kv, "url", m->url);
	snprintf(num, sizeof num, "%lld", (long long)m->builddate);
	rp_kv_add(kv, "builddate", num);
	rp_kv_add(kv, "packager", m->packager != NULL ? m->packager :
	    "Unknown Packager");
	snprintf(num, sizeof num, "%llu", (unsigned long long)m->isize);
	rp_kv_add(kv, "size", num);
	rp_kv_add(kv, "arch", m->arch);
	add_all(kv, "license", &m->license);
	add_all(kv, "replaces", &m->replaces);
	add_all(kv, "group", &m->groups);
	add_all(kv, "conflict", &m->conflicts);
	add_all(kv, "provides", &m->provides);
	add_all(kv, "backup", &m->backup);
	add_all(kv, "depend", &m->depends);
	add_all(kv, "optdepend", &m->optdepends);
	add_all(kv, "makedepend", &m->makedepends);
	add_all(kv, "checkdepend", &m->checkdepends);
	return 0;
}

char *
rp_pmeta_filename(const struct rp_pmeta *m)
{
	return rp_xprintf("%s-%s-%s.pkg.tar.zst", m->name, m->version, m->arch);
}
