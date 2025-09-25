/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdlib.h>
#include <string.h>

#include <unistd.h>

#include <archive.h>
#include <archive_entry.h>

#include "dbread.h"
#include "kv.h"

void
rp_dbset_init(struct rp_dbset *d)
{
	d->pk = NULL;
	d->n = 0;
}

void
rp_dbset_free(struct rp_dbset *d)
{
	size_t i;

	for (i = 0; i < d->n; i++)
		rp_pmeta_free(&d->pk[i]);
	free(d->pk);
	rp_dbset_init(d);
}

void
rp_dbset_add(struct rp_dbset *d, const struct rp_pmeta *m)
{
	d->pk = rp_xrealloc(d->pk, (d->n + 1) * sizeof *d->pk);
	rp_pmeta_copy(&d->pk[d->n++], m);
}

static const char *
first(const struct rp_secs *s, const char *name)
{
	const struct rp_sec *x = rp_secs_get(s, name);

	return x != NULL && x->lines.n > 0 ? x->lines.v[0] : NULL;
}

static void
all(const struct rp_secs *s, const char *name, struct rp_sl *out)
{
	const struct rp_sec *x = rp_secs_get(s, name);
	size_t i;

	if (x != NULL)
		for (i = 0; i < x->lines.n; i++)
			rp_sl_add(out, x->lines.v[i]);
}

static int dbset_read_inner(struct rp_dbset *d, const char *path,
    const char *repo, struct rp_err *e);

int
rp_dbset_read(struct rp_dbset *d, const char *path, const char *repo,
    struct rp_err *e)
{
	char *loc = rp_locale_push();
	int rc = dbset_read_inner(d, path, repo, e);

	rp_locale_pop(loc);
	return rc;
}

static int
dbset_read_inner(struct rp_dbset *d, const char *path, const char *repo,
    struct rp_err *e)
{
	struct archive *a;
	struct archive_entry *en;
	int r, rc = 0;

	if (access(path, R_OK) != 0)
		return rp_err_sys(e, RP_E_SYSTEM, path, "cannot read the database");
	a = archive_read_new();
	archive_read_support_filter_all(a);
	archive_read_support_format_tar(a);
	if (archive_read_open_filename(a, path, 65536) != ARCHIVE_OK) {
		rc = rp_err_set(e, RP_E_VERIFY, path, "cannot open: %s",
		    archive_error_string(a));
		archive_read_free(a);
		return rc;
	}
	while (rc == 0 && (r = archive_read_next_header(a, &en)) != ARCHIVE_EOF) {
		const char *nm;
		struct rp_buf b;
		struct rp_secs s;
		char buf[65536];
		la_ssize_t n;
		struct rp_pmeta m;

		if (r != ARCHIVE_OK && r != ARCHIVE_WARN) {
			rc = rp_err_set(e, RP_E_VERIFY, path, "archive error: %s",
			    archive_error_string(a));
			break;
		}
		nm = archive_entry_pathname(en);
		if (nm == NULL || archive_entry_filetype(en) != AE_IFREG ||
		    !rp_ends(nm, "/desc"))
			continue;
		rp_buf_init(&b);
		while ((n = archive_read_data(a, buf, sizeof buf)) > 0) {
			if (b.len > (4u << 20)) {
				rc = rp_err_set(e, RP_E_VERIFY, nm,
				    "a desc file is larger than 4 MiB");
				break;
			}
			rp_buf_addn(&b, buf, (size_t)n);
		}
		if (rc == 0 && n < 0)
			rc = rp_err_set(e, RP_E_VERIFY, nm, "read error: %s",
			    archive_error_string(a));
		if (rc == 0) {
			if (b.p == NULL)
				rp_buf_adds(&b, "");
			rc = rp_secs_parse(b.p, b.len, nm, &s, e);
		}
		if (rc == 0) {
			const char *v;

			rp_pmeta_init(&m);
			v = first(&s, "NAME");
			m.name = rp_xstrdup(v != NULL ? v : "");
			v = first(&s, "BASE");
			m.base = rp_xstrdup(v != NULL ? v : m.name);
			v = first(&s, "VERSION");
			m.version = rp_xstrdup(v != NULL ? v : "");
			v = first(&s, "DESC");
			if (v != NULL)
				m.desc = rp_xstrdup(v);
			v = first(&s, "URL");
			if (v != NULL)
				m.url = rp_xstrdup(v);
			v = first(&s, "ARCH");
			m.arch = rp_xstrdup(v != NULL ? v : "");
			v = first(&s, "PACKAGER");
			if (v != NULL)
				m.packager = rp_xstrdup(v);
			all(&s, "LICENSE", &m.license);
			all(&s, "GROUPS", &m.groups);
			all(&s, "DEPENDS", &m.depends);
			all(&s, "MAKEDEPENDS", &m.makedepends);
			all(&s, "CHECKDEPENDS", &m.checkdepends);
			all(&s, "OPTDEPENDS", &m.optdepends);
			all(&s, "PROVIDES", &m.provides);
			all(&s, "CONFLICTS", &m.conflicts);
			all(&s, "REPLACES", &m.replaces);
			m.repo = rp_xstrdup(repo);
			d->pk = rp_xrealloc(d->pk, (d->n + 1) * sizeof *d->pk);
			d->pk[d->n++] = m;
			rp_secs_free(&s);
		}
		rp_buf_free(&b);
	}
	archive_read_free(a);
	return rc;
}
