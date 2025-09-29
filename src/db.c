/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <archive.h>
#include <archive_entry.h>

#include "closure.h"
#include "db.h"
#include "kv.h"
#include "vercmp.h"

/* ---- entry helpers ---- */

void
rp_dbent_init(struct rp_dbent *ent)
{
	memset(ent, 0, sizeof *ent);
	rp_pmeta_init(&ent->meta);
	rp_sl_init(&ent->files);
}

void
rp_dbent_free(struct rp_dbent *ent)
{
	rp_pmeta_free(&ent->meta);
	free(ent->filename);
	free(ent->md5sum);
	free(ent->pgpsig);
	rp_sl_free(&ent->files);
	rp_dbent_init(ent);
}

void
rp_dbent_copy(struct rp_dbent *dst, const struct rp_dbent *src)
{
	size_t i;

	rp_dbent_init(dst);
	rp_pmeta_copy(&dst->meta, &src->meta);
	dst->filename = src->filename != NULL ? rp_xstrdup(src->filename) : NULL;
	dst->csize = src->csize;
	dst->has_csize = src->has_csize;
	memcpy(dst->sha256sum, src->sha256sum, sizeof dst->sha256sum);
	dst->has_sha256 = src->has_sha256;
	dst->md5sum = src->md5sum != NULL ? rp_xstrdup(src->md5sum) : NULL;
	dst->pgpsig = src->pgpsig != NULL ? rp_xstrdup(src->pgpsig) : NULL;
	dst->is_recipe = src->is_recipe;
	dst->has_files = src->has_files;
	for (i = 0; i < src->files.n; i++)
		rp_sl_add(&dst->files, src->files.v[i]);
}

void
rp_db_init(struct rp_db *db, const char *repo)
{
	memset(db, 0, sizeof *db);
	db->repo = repo != NULL ? rp_xstrdup(repo) : NULL;
}

void
rp_db_free(struct rp_db *db)
{
	size_t i;

	for (i = 0; i < db->n; i++)
		rp_dbent_free(&db->e[i]);
	free(db->e);
	free(db->repo);
	memset(db, 0, sizeof *db);
}

long
rp_db_find(const struct rp_db *db, const char *name)
{
	size_t i;

	for (i = 0; i < db->n; i++)
		if (db->e[i].meta.name != NULL &&
		    strcmp(db->e[i].meta.name, name) == 0)
			return (long)i;
	return -1;
}

void
rp_db_recalc_newest(struct rp_db *db)
{
	size_t i;

	db->has_newest = 0;
	db->newest_builddate = 0;
	for (i = 0; i < db->n; i++) {
		if (!db->e[i].meta.has_builddate)
			continue;
		if (!db->has_newest ||
		    db->e[i].meta.builddate > db->newest_builddate) {
			db->newest_builddate = db->e[i].meta.builddate;
			db->has_newest = 1;
		}
	}
}

void
rp_db_upsert(struct rp_db *db, const struct rp_dbent *ent,
    char **replaced_filename)
{
	long idx = rp_db_find(db, ent->meta.name);

	if (replaced_filename != NULL)
		*replaced_filename = NULL;
	if (idx >= 0) {
		if (replaced_filename != NULL && db->e[idx].filename != NULL)
			*replaced_filename = rp_xstrdup(db->e[idx].filename);
		rp_dbent_free(&db->e[idx]);
		rp_dbent_copy(&db->e[idx], ent);
	} else {
		if (db->n == db->cap) {
			db->cap = db->cap != 0 ? db->cap * 2 : 32;
			db->e = rp_xrealloc(db->e, db->cap * sizeof *db->e);
		}
		rp_dbent_copy(&db->e[db->n++], ent);
	}
	rp_db_recalc_newest(db);
}

int
rp_db_remove_name(struct rp_db *db, const char *name, char **removed_filename)
{
	long idx = rp_db_find(db, name);

	if (removed_filename != NULL)
		*removed_filename = NULL;
	if (idx < 0)
		return 0;
	if (removed_filename != NULL && db->e[idx].filename != NULL)
		*removed_filename = rp_xstrdup(db->e[idx].filename);
	rp_dbent_free(&db->e[idx]);
	if ((size_t)idx + 1 < db->n)
		memmove(&db->e[idx], &db->e[idx + 1],
		    (db->n - (size_t)idx - 1) * sizeof *db->e);
	db->n--;
	rp_db_recalc_newest(db);
	return 1;
}

/* ---- entry construction from a verified package ---- */

static int
path_str_cmp(const void *a, const void *b)
{
	return rp_path_cmp(*(char *const *)a, *(char *const *)b);
}

int
rp_db_ent_from_pkg(const struct rp_pkgfile *pf, const char *pkg_path,
    const char *repo, struct rp_dbent *out, struct rp_err *e)
{
	char *pt;
	size_t i;

	(void)e;
	rp_dbent_init(out);
	rp_pmeta_copy(&out->meta, &pf->meta);
	free(out->meta.repo);
	out->meta.repo = repo != NULL ? rp_xstrdup(repo) : NULL;
	out->filename = rp_xstrdup(rp_basename(pkg_path));
	out->csize = pf->file_size;
	out->has_csize = 1;
	memcpy(out->sha256sum, pf->sha256, 65);
	out->has_sha256 = 1;
	pt = rp_pmeta_xdata(&pf->meta, "pkgtype");
	out->is_recipe = pt != NULL && strcmp(pt, "src") == 0;
	free(pt);
	if (!out->is_recipe) {
		out->has_files = 1;
		for (i = 0; i < pf->ents.n; i++) {
			const struct rp_ent *x = &pf->ents.e[i];

			if (x->type == RP_MT_DIR)
				rp_sl_addown(&out->files,
				    rp_xprintf("%s/", x->path));
			else
				rp_sl_add(&out->files, x->path);
		}
		if (out->files.n > 1)
			qsort(out->files.v, out->files.n, sizeof *out->files.v,
			    path_str_cmp);
	}
	return 0;
}

/* ---- formatting desc and files ---- */

static void
add_sec_one(struct rp_secs *s, const char *name, const char *val)
{
	struct rp_sec *sec;

	if (val == NULL || val[0] == '\0')
		return;
	sec = rp_secs_add(s, name);
	rp_sl_add(&sec->lines, val);
}

static void
add_sec_sl(struct rp_secs *s, const char *name, const struct rp_sl *l)
{
	struct rp_sec *sec;
	size_t i;

	if (l->n == 0)
		return;
	sec = rp_secs_add(s, name);
	for (i = 0; i < l->n; i++)
		rp_sl_add(&sec->lines, l->v[i]);
}

int
rp_db_desc_text(const struct rp_dbent *ent, struct rp_buf *out,
    struct rp_err *e)
{
	struct rp_secs s;
	char num[32];

	if (ent->filename == NULL || ent->meta.name == NULL ||
	    ent->meta.version == NULL || ent->meta.arch == NULL ||
	    !ent->has_csize || !ent->has_sha256 || !ent->meta.has_builddate)
		return rp_err_set(e, RP_E_FAIL,
		    ent->meta.name != NULL ? ent->meta.name : "db",
		    "database entry is missing required metadata");

	rp_secs_init(&s);
	add_sec_one(&s, "FILENAME", ent->filename);
	add_sec_one(&s, "NAME", ent->meta.name);
	add_sec_one(&s, "BASE", ent->meta.base != NULL ? ent->meta.base :
	    ent->meta.name);
	add_sec_one(&s, "VERSION", ent->meta.version);
	add_sec_one(&s, "DESC", ent->meta.desc);
	add_sec_sl(&s, "GROUPS", &ent->meta.groups);
	snprintf(num, sizeof num, "%llu", (unsigned long long)ent->csize);
	add_sec_one(&s, "CSIZE", num);
	if (!ent->is_recipe && ent->meta.has_isize) {
		snprintf(num, sizeof num, "%llu",
		    (unsigned long long)ent->meta.isize);
		add_sec_one(&s, "ISIZE", num);
	}
	/* Never emit %MD5SUM% or %PGPSIG%. */
	add_sec_one(&s, "SHA256SUM", ent->sha256sum);
	add_sec_one(&s, "URL", ent->meta.url);
	add_sec_sl(&s, "LICENSE", &ent->meta.license);
	add_sec_one(&s, "ARCH", ent->meta.arch);
	snprintf(num, sizeof num, "%lld", (long long)ent->meta.builddate);
	add_sec_one(&s, "BUILDDATE", num);
	add_sec_one(&s, "PACKAGER", ent->meta.packager != NULL &&
	    ent->meta.packager[0] != '\0' ? ent->meta.packager :
	    "Unknown Packager");
	add_sec_sl(&s, "REPLACES", &ent->meta.replaces);
	add_sec_sl(&s, "CONFLICTS", &ent->meta.conflicts);
	add_sec_sl(&s, "PROVIDES", &ent->meta.provides);
	add_sec_sl(&s, "DEPENDS", &ent->meta.depends);
	add_sec_sl(&s, "OPTDEPENDS", &ent->meta.optdepends);
	add_sec_sl(&s, "MAKEDEPENDS", &ent->meta.makedepends);
	add_sec_sl(&s, "CHECKDEPENDS", &ent->meta.checkdepends);
	rp_secs_write(&s, out);
	rp_secs_free(&s);
	return 0;
}

void
rp_db_files_text(const struct rp_dbent *ent, struct rp_buf *out)
{
	size_t i;

	rp_buf_adds(out, "%FILES%\n");
	for (i = 0; i < ent->files.n; i++) {
		rp_buf_adds(out, ent->files.v[i]);
		rp_buf_addc(out, '\n');
	}
	rp_buf_addc(out, '\n');
}

/* ---- reader ---- */

struct raw_pkg {
	char *dir;
	char *desc_txt;
	size_t desc_len;
	char *files_txt;
	size_t files_len;
};

struct raw_list {
	struct raw_pkg *v;
	size_t n;
	size_t cap;
};

static struct raw_pkg *
raw_find_or_add(struct raw_list *l, const char *dir, size_t dirlen)
{
	size_t i;
	struct raw_pkg *p;

	/* Fast path: entries of the same package are usually adjacent. */
	if (l->n > 0 && strlen(l->v[l->n - 1].dir) == dirlen &&
	    memcmp(l->v[l->n - 1].dir, dir, dirlen) == 0)
		return &l->v[l->n - 1];
	for (i = 0; i < l->n; i++)
		if (strlen(l->v[i].dir) == dirlen &&
		    memcmp(l->v[i].dir, dir, dirlen) == 0)
			return &l->v[i];
	if (l->n == l->cap) {
		l->cap = l->cap != 0 ? l->cap * 2 : 64;
		l->v = rp_xrealloc(l->v, l->cap * sizeof *l->v);
	}
	p = &l->v[l->n++];
	memset(p, 0, sizeof *p);
	p->dir = rp_xstrndup(dir, dirlen);
	return p;
}

static void
raw_list_free(struct raw_list *l)
{
	size_t i;

	for (i = 0; i < l->n; i++) {
		free(l->v[i].dir);
		free(l->v[i].desc_txt);
		free(l->v[i].files_txt);
	}
	free(l->v);
	l->v = NULL;
	l->n = l->cap = 0;
}

static const char *
sec_first(const struct rp_secs *s, const char *name)
{
	const struct rp_sec *x = rp_secs_get(s, name);

	return x != NULL && x->lines.n > 0 ? x->lines.v[0] : NULL;
}

static void
sec_all(const struct rp_secs *s, const char *name, struct rp_sl *out)
{
	const struct rp_sec *x = rp_secs_get(s, name);
	size_t i;

	if (x != NULL)
		for (i = 0; i < x->lines.n; i++)
			rp_sl_add(out, x->lines.v[i]);
}

static int
parse_desc_entry(const struct raw_pkg *rp, const char *repo, unsigned flags,
    struct rp_dbent *ent, struct rp_err *e)
{
	struct rp_secs s;
	const char *v;
	uint64_t u;
	char *obj = rp_xprintf("%s/desc", rp->dir);
	int strict = (flags & RP_DB_STRICT) != 0;
	int rc;

	rp_dbent_init(ent);
	rc = rp_secs_parse(rp->desc_txt, rp->desc_len, obj, &s, e);
	if (rc != 0) {
		free(obj);
		return rc;
	}
	v = sec_first(&s, "NAME");
	if (v == NULL || v[0] == '\0') {
		rc = rp_err_set(e, RP_E_VERIFY, obj, "%NAME% is missing");
		goto out;
	}
	ent->meta.name = rp_xstrdup(v);

	v = sec_first(&s, "VERSION");
	if (v == NULL || v[0] == '\0') {
		rc = rp_err_set(e, RP_E_VERIFY, obj, "%VERSION% is missing");
		goto out;
	}
	ent->meta.version = rp_xstrdup(v);

	if (strict) {
		char *wantdir = rp_xprintf("%s-%s", ent->meta.name,
		    ent->meta.version);

		if (strcmp(wantdir, rp->dir) != 0) {
			rc = rp_err_set(e, RP_E_VERIFY, obj,
			    "entry directory \"%s\" does not match \"%s\"",
			    rp->dir, wantdir);
			free(wantdir);
			goto out;
		}
		free(wantdir);
	}

	v = sec_first(&s, "BASE");
	ent->meta.base = rp_xstrdup(v != NULL ? v : ent->meta.name);
	v = sec_first(&s, "FILENAME");
	if (v != NULL) {
		ent->filename = rp_xstrdup(v);
	} else if (strict) {
		rc = rp_err_set(e, RP_E_VERIFY, obj, "%FILENAME% is missing");
		goto out;
	}
	v = sec_first(&s, "DESC");
	if (v != NULL)
		ent->meta.desc = rp_xstrdup(v);
	v = sec_first(&s, "URL");
	if (v != NULL)
		ent->meta.url = rp_xstrdup(v);
	v = sec_first(&s, "ARCH");
	if (v != NULL) {
		ent->meta.arch = rp_xstrdup(v);
	} else if (strict) {
		rc = rp_err_set(e, RP_E_VERIFY, obj, "%ARCH% is missing");
		goto out;
	} else {
		ent->meta.arch = rp_xstrdup("");
	}
	v = sec_first(&s, "PACKAGER");
	if (v != NULL)
		ent->meta.packager = rp_xstrdup(v);
	else if (strict) {
		rc = rp_err_set(e, RP_E_VERIFY, obj, "%PACKAGER% is missing");
		goto out;
	}

	v = sec_first(&s, "CSIZE");
	if (v != NULL) {
		if (rp_parse_u64(v, &u) != 0) {
			rc = rp_err_set(e, RP_E_VERIFY, obj,
			    "%CSIZE% is not a decimal number");
			goto out;
		}
		ent->csize = u;
		ent->has_csize = 1;
	} else if (strict) {
		rc = rp_err_set(e, RP_E_VERIFY, obj, "%CSIZE% is missing");
		goto out;
	}

	v = sec_first(&s, "ISIZE");
	if (v != NULL) {
		if (rp_parse_u64(v, &u) != 0) {
			rc = rp_err_set(e, RP_E_VERIFY, obj,
			    "%ISIZE% is not a decimal number");
			goto out;
		}
		ent->meta.isize = u;
		ent->meta.has_isize = 1;
	} else {
		ent->is_recipe = 1;
	}

	v = sec_first(&s, "SHA256SUM");
	if (v != NULL) {
		unsigned char tmp[32];

		if (strlen(v) != 64 || rp_hex_decode(v, tmp, 32) != 0) {
			rc = rp_err_set(e, RP_E_VERIFY, obj,
			    "%SHA256SUM% is not 64 hex digits");
			goto out;
		}
		memcpy(ent->sha256sum, v, 65);
		ent->has_sha256 = 1;
	} else if (strict) {
		rc = rp_err_set(e, RP_E_VERIFY, obj, "%SHA256SUM% is missing");
		goto out;
	}

	v = sec_first(&s, "MD5SUM");
	if (v != NULL)
		ent->md5sum = rp_xstrdup(v);
	v = sec_first(&s, "PGPSIG");
	if (v != NULL)
		ent->pgpsig = rp_xstrdup(v);

	v = sec_first(&s, "BUILDDATE");
	if (v != NULL) {
		if (rp_parse_u64(v, &u) != 0 || u > (uint64_t)INT64_MAX) {
			rc = rp_err_set(e, RP_E_VERIFY, obj,
			    "%BUILDDATE% is not a decimal number");
			goto out;
		}
		ent->meta.builddate = (int64_t)u;
		ent->meta.has_builddate = 1;
	} else if (strict) {
		rc = rp_err_set(e, RP_E_VERIFY, obj, "%BUILDDATE% is missing");
		goto out;
	}

	sec_all(&s, "LICENSE", &ent->meta.license);
	if (strict && ent->meta.license.n == 0) {
		rc = rp_err_set(e, RP_E_VERIFY, obj, "%LICENSE% is missing");
		goto out;
	}
	sec_all(&s, "GROUPS", &ent->meta.groups);
	sec_all(&s, "DEPENDS", &ent->meta.depends);
	sec_all(&s, "MAKEDEPENDS", &ent->meta.makedepends);
	sec_all(&s, "CHECKDEPENDS", &ent->meta.checkdepends);
	sec_all(&s, "OPTDEPENDS", &ent->meta.optdepends);
	sec_all(&s, "PROVIDES", &ent->meta.provides);
	sec_all(&s, "CONFLICTS", &ent->meta.conflicts);
	sec_all(&s, "REPLACES", &ent->meta.replaces);
	ent->meta.repo = repo != NULL ? rp_xstrdup(repo) : NULL;

	if (rp->files_txt != NULL) {
		char *fobj = rp_xprintf("%s/files", rp->dir);
		struct rp_secs fs;

		ent->has_files = 1;
		/* Allow an empty %FILES% section for metapackages. */
		if (strcmp(rp->files_txt, "%FILES%\n") == 0 ||
		    strcmp(rp->files_txt, "%FILES%\n\n") == 0) {
			free(fobj);
		} else {
			rc = rp_secs_parse(rp->files_txt, rp->files_len, fobj,
			    &fs, e);
			free(fobj);
			if (rc != 0)
				goto out;
			sec_all(&fs, "FILES", &ent->files);
			rp_secs_free(&fs);
		}
	}
out:
	rp_secs_free(&s);
	free(obj);
	if (rc != 0)
		rp_dbent_free(ent);
	return rc;
}

static int
name_ptr_cmp(const void *a, const void *b)
{
	const struct rp_dbent *x = *(const struct rp_dbent *const *)a;
	const struct rp_dbent *y = *(const struct rp_dbent *const *)b;

	return strcmp(x->meta.name, y->meta.name);
}

static int
db_read_inner(const char *path, const char *repo, unsigned flags,
    struct rp_db *db, struct rp_err *e)
{
	struct stat st;
	struct archive *a;
	struct archive_entry *en;
	struct raw_list raw;
	size_t nents = 0, i;
	int r, rc = 0;

	rp_db_init(db, repo);
	memset(&raw, 0, sizeof raw);
	if (stat(path, &st) != 0) {
		rp_db_free(db);
		return rp_err_sys(e, RP_E_SYSTEM, path,
		    "cannot stat database");
	}
	if (!S_ISREG(st.st_mode)) {
		rp_db_free(db);
		return rp_err_set(e, RP_E_VERIFY, path,
		    "database is not a regular file");
	}
	if ((uint64_t)st.st_size > RP_DB_MAXFILE) {
		rp_db_free(db);
		return rp_err_set(e, RP_E_VERIFY, path,
		    "database file exceeds 1 GiB limit");
	}

	a = archive_read_new();
	archive_read_support_filter_all(a);
	archive_read_support_format_tar(a);
	if (archive_read_open_filename(a, path, 65536) != ARCHIVE_OK) {
		rc = rp_err_set(e, RP_E_VERIFY, path, "cannot open: %s",
		    archive_error_string(a));
		archive_read_free(a);
		rp_db_free(db);
		return rc;
	}
	while (rc == 0 && (r = archive_read_next_header(a, &en)) != ARCHIVE_EOF) {
		const char *nm, *slash, *leaf;
		mode_t ft;
		struct rp_buf b;
		char buf[65536];
		la_ssize_t n;
		struct raw_pkg *rp;

		if (r != ARCHIVE_OK && r != ARCHIVE_WARN) {
			rc = rp_err_set(e, RP_E_VERIFY, path,
			    "archive error: %s", archive_error_string(a));
			break;
		}
		if (++nents > RP_DB_MAXENTRIES) {
			rc = rp_err_set(e, RP_E_VERIFY, path,
			    "database exceeds %u archive entries",
			    RP_DB_MAXENTRIES);
			break;
		}
		nm = archive_entry_pathname_utf8(en);
		if (nm == NULL)
			nm = archive_entry_pathname(en);
		if (nm == NULL || rp_path_check(nm, e) != 0) {
			rc = RP_E_VERIFY;
			break;
		}
		ft = archive_entry_filetype(en);
		if (ft == AE_IFDIR)
			continue;
		if (ft != AE_IFREG) {
			rc = rp_err_set(e, RP_E_VERIFY, nm,
			    "unexpected non-regular entry in database");
			break;
		}
		slash = strchr(nm, '/');
		if (slash == NULL || strchr(slash + 1, '/') != NULL)
			continue;
		leaf = slash + 1;
		if (strcmp(leaf, "desc") != 0 && strcmp(leaf, "files") != 0)
			continue;

		rp_buf_init(&b);
		while ((n = archive_read_data(a, buf, sizeof buf)) > 0) {
			if (b.len + (size_t)n > RP_DB_MAXDESC) {
				rc = rp_err_set(e, RP_E_VERIFY, nm,
				    "database member exceeds 4 MiB");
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
			rp = raw_find_or_add(&raw, nm, (size_t)(slash - nm));
			if (leaf[0] == 'd') {
				if (rp->desc_txt != NULL) {
					rc = rp_err_set(e, RP_E_VERIFY, nm,
					    "duplicate desc entry");
				} else {
					rp->desc_len = b.len;
					rp->desc_txt = rp_buf_steal(&b);
				}
			} else {
				if (rp->files_txt != NULL) {
					rc = rp_err_set(e, RP_E_VERIFY, nm,
					    "duplicate files entry");
				} else {
					rp->files_len = b.len;
					rp->files_txt = rp_buf_steal(&b);
				}
			}
		}
		rp_buf_free(&b);
	}
	archive_read_free(a);

	if (rc == 0) {
		db->cap = raw.n > 0 ? raw.n : 1;
		db->e = rp_xmalloc(db->cap * sizeof *db->e);
		for (i = 0; i < raw.n && rc == 0; i++) {
			if (raw.v[i].desc_txt == NULL) {
				if (flags & RP_DB_STRICT)
					rc = rp_err_set(e, RP_E_VERIFY,
					    raw.v[i].dir,
					    "entry has files without desc");
				continue;
			}
			rc = parse_desc_entry(&raw.v[i], repo, flags,
			    &db->e[db->n], e);
			if (rc == 0)
				db->n++;
		}
	}
	/* Reject duplicate package names. */
	if (rc == 0 && db->n > 1) {
		struct rp_dbent **ix = rp_xmalloc(db->n * sizeof *ix);

		for (i = 0; i < db->n; i++)
			ix[i] = &db->e[i];
		qsort(ix, db->n, sizeof *ix, name_ptr_cmp);
		for (i = 1; i < db->n; i++) {
			if (strcmp(ix[i - 1]->meta.name, ix[i]->meta.name) == 0) {
				rc = rp_err_set(e, RP_E_VERIFY,
				    ix[i]->meta.name,
				    "duplicate package entry in database");
				break;
			}
		}
		free(ix);
	}
	raw_list_free(&raw);
	if (rc != 0) {
		rp_db_free(db);
		return rc;
	}
	rp_db_recalc_newest(db);
	return 0;
}

int
rp_db_read(const char *path, const char *repo, unsigned flags,
    struct rp_db *db, struct rp_err *e)
{
	char *loc = rp_locale_push();
	int rc = db_read_inner(path, repo, flags, db, e);

	rp_locale_pop(loc);
	return rc;
}

/* ---- writer ---- */

struct db_item {
	char *dir;
	const struct rp_dbent *ent;
};

static int
db_item_cmp(const void *a, const void *b)
{
	return rp_path_cmp(((const struct db_item *)a)->dir,
	    ((const struct db_item *)b)->dir);
}

static int
put_dir(struct archive *a, const char *dir, int64_t mtime, struct rp_err *e)
{
	struct archive_entry *en = archive_entry_new();
	char *p = rp_xprintf("%s/", dir);
	int rc = 0;

	archive_entry_update_pathname_utf8(en, p);
	archive_entry_set_filetype(en, AE_IFDIR);
	archive_entry_set_perm(en, 0755);
	archive_entry_set_uid(en, 0);
	archive_entry_set_gid(en, 0);
	archive_entry_update_uname_utf8(en, "root");
	archive_entry_update_gname_utf8(en, "root");
	archive_entry_set_mtime(en, (time_t)mtime, 0);
	archive_entry_set_size(en, 0);
	if (archive_write_header(a, en) != ARCHIVE_OK)
		rc = rp_err_set(e, RP_E_SYSTEM, p, "archive error: %s",
		    archive_error_string(a));
	archive_entry_free(en);
	free(p);
	return rc;
}

static int
put_file(struct archive *a, const char *path, const char *data, size_t len,
    int64_t mtime, struct rp_err *e)
{
	struct archive_entry *en = archive_entry_new();
	int rc = 0;

	archive_entry_update_pathname_utf8(en, path);
	archive_entry_set_filetype(en, AE_IFREG);
	archive_entry_set_perm(en, 0644);
	archive_entry_set_uid(en, 0);
	archive_entry_set_gid(en, 0);
	archive_entry_update_uname_utf8(en, "root");
	archive_entry_update_gname_utf8(en, "root");
	archive_entry_set_mtime(en, (time_t)mtime, 0);
	archive_entry_set_size(en, (la_int64_t)len);
	if (archive_write_header(a, en) != ARCHIVE_OK)
		rc = rp_err_set(e, RP_E_SYSTEM, path, "archive error: %s",
		    archive_error_string(a));
	if (rc == 0 && len > 0 && archive_write_data(a, data, len) < 0)
		rc = rp_err_set(e, RP_E_SYSTEM, path, "archive error: %s",
		    archive_error_string(a));
	archive_entry_free(en);
	return rc;
}

static int
db_write_inner(const struct rp_db *db, const char *path, int with_files,
    struct rp_err *e)
{
	struct db_item *items = NULL;
	size_t i;
	char *dir = rp_dirname(path), *tmpl = NULL;
	int fd = -1, rc = 0;
	struct archive *a = NULL;

	if (rp_mkdir_p(dir, 0755, e) != 0) {
		free(dir);
		return RP_E_SYSTEM;
	}
	free(dir);

	if (db->n > 0) {
		items = rp_xmalloc(db->n * sizeof *items);
		for (i = 0; i < db->n; i++) {
			items[i].dir = rp_xprintf("%s-%s",
			    db->e[i].meta.name, db->e[i].meta.version);
			items[i].ent = &db->e[i];
		}
		qsort(items, db->n, sizeof *items, db_item_cmp);
	}

	tmpl = rp_xprintf("%s.tmpXXXXXX", path);
	fd = mkstemp(tmpl);
	if (fd < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, path,
		    "cannot create temporary database file");
		goto out;
	}
	a = archive_write_new();
	archive_write_set_format_pax_restricted(a);
	archive_write_add_filter_zstd(a);
	if (archive_write_set_options(a,
	    "zstd:compression-level=19,zstd:threads=1") != ARCHIVE_OK) {
		rc = rp_err_set(e, RP_E_SYSTEM, path,
		    "libarchive refuses zstd options: %s",
		    archive_error_string(a));
		goto out;
	}
	if (archive_write_open_fd(a, fd) != ARCHIVE_OK) {
		rc = rp_err_set(e, RP_E_SYSTEM, path, "archive error: %s",
		    archive_error_string(a));
		goto out;
	}

	for (i = 0; i < db->n && rc == 0; i++) {
		const struct rp_dbent *ent = items[i].ent;
		int64_t mtime = ent->meta.has_builddate ?
		    ent->meta.builddate : 0;
		struct rp_buf desc, files;
		char *p;

		rp_buf_init(&desc);
		rp_buf_init(&files);
		rc = rp_db_desc_text(ent, &desc, e);
		if (rc == 0)
			rc = put_dir(a, items[i].dir, mtime, e);
		if (rc == 0) {
			p = rp_xprintf("%s/desc", items[i].dir);
			rc = put_file(a, p, desc.p, desc.len, mtime, e);
			free(p);
		}
		if (rc == 0 && with_files) {
			rp_db_files_text(ent, &files);
			p = rp_xprintf("%s/files", items[i].dir);
			rc = put_file(a, p, files.p, files.len, mtime, e);
			free(p);
		}
		rp_buf_free(&desc);
		rp_buf_free(&files);
	}

	if (rc == 0 && archive_write_close(a) != ARCHIVE_OK)
		rc = rp_err_set(e, RP_E_SYSTEM, path, "archive error: %s",
		    archive_error_string(a));
	if (rc == 0 && fchmod(fd, 0644) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "cannot set mode");
	if (rc == 0 && fsync(fd) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "fsync failed");
out:
	if (a != NULL)
		archive_write_free(a);
	if (fd >= 0 && close(fd) != 0 && rc == 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "close failed");
	if (rc == 0 && rename(tmpl, path) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "rename failed");
	if (rc != 0 && tmpl != NULL)
		unlink(tmpl);
	free(tmpl);
	if (items != NULL) {
		for (i = 0; i < db->n; i++)
			free(items[i].dir);
		free(items);
	}
	return rc;
}

int
rp_db_write(const struct rp_db *db, const char *path, int with_files,
    struct rp_err *e)
{
	char *loc = rp_locale_push();
	int rc = db_write_inner(db, path, with_files, e);

	rp_locale_pop(loc);
	return rc;
}

/* ---- rollback and core closure verification ---- */

int
rp_db_check_rollback(const struct rp_db *old_db, const struct rp_db *new_db,
    struct rp_err *e)
{
	if (!old_db->has_newest)
		return 0;
	if (!new_db->has_newest)
		return rp_err_set(e, RP_E_VERIFY,
		    new_db->repo != NULL ? new_db->repo : "database",
		    "database rollback refused: new database has no build "
		    "timestamps (previous newest was %lld)",
		    (long long)old_db->newest_builddate);
	if (new_db->newest_builddate < old_db->newest_builddate)
		return rp_err_set(e, RP_E_VERIFY,
		    new_db->repo != NULL ? new_db->repo : "database",
		    "database rollback refused: newest entry time %lld is "
		    "older than existing %lld",
		    (long long)new_db->newest_builddate,
		    (long long)old_db->newest_builddate);
	return 0;
}

int
rp_db_verify_core(const struct rp_db *core_db, const struct rp_policy *pol,
    const struct rp_db *other_dbs, size_t nother, struct rp_sl *report,
    struct rp_err *e)
{
	struct rp_pmeta *all = NULL;
	size_t total = core_db->n, i, j, idx = 0;
	const char *core = core_db->repo != NULL ? core_db->repo : "core";
	size_t self_bad = 0;
	int rc = 0;

	/* Check every core package's own license (without allow-list). */
	for (i = 0; i < core_db->n; i++) {
		struct rp_verdict v;
		struct rp_err pe;

		rp_verdict_init(&v);
		if (rp_policy_check_licenses(pol, core_db->e[i].meta.name,
		    &core_db->e[i].meta.license, NULL, 1, 0, &v, NULL,
		    &pe) != 0) {
			if (report != NULL)
				rp_sl_addown(report, rp_xprintf("%s: %s",
				    core_db->e[i].meta.name, pe.msg));
			self_bad++;
		}
		rp_verdict_free(&v);
	}

	for (i = 0; i < nother; i++)
		total += other_dbs[i].n;
	all = rp_xmalloc((total + 1) * sizeof *all);
	for (i = 0; i < core_db->n; i++) {
		rp_pmeta_copy(&all[idx], &core_db->e[i].meta);
		free(all[idx].repo);
		all[idx].repo = rp_xstrdup(core);
		idx++;
	}
	for (i = 0; i < nother; i++) {
		for (j = 0; j < other_dbs[i].n; j++) {
			rp_pmeta_copy(&all[idx], &other_dbs[i].e[j].meta);
			if (all[idx].repo == NULL && other_dbs[i].repo != NULL)
				all[idx].repo = rp_xstrdup(other_dbs[i].repo);
			idx++;
		}
	}

	{
		struct rp_sl cl_rep;

		rp_sl_init(&cl_rep);
		rc = rp_closure_check(all, idx, pol, core, NULL, &cl_rep, e);
		if (report != NULL)
			for (i = 0; i < cl_rep.n; i++)
				rp_sl_add(report, cl_rep.v[i]);
		rp_sl_free(&cl_rep);
	}
	for (i = 0; i < idx; i++)
		rp_pmeta_free(&all[i]);
	free(all);

	if (self_bad > 0 && rc == 0)
		return rp_err_set(e, RP_E_POLICY, core,
		    "%lu package%s in %s failed the license check",
		    (unsigned long)self_bad, self_bad == 1 ? "" : "s", core);
	return rc;
}

/* ---- companion paths, symlinks, lock ---- */

void
rp_db_derive_paths(const char *db_path, char **sync_link,
    char **files_path, char **files_link)
{
	const char *dot = strstr(db_path, ".db.tar");
	const char *end;

	if (sync_link != NULL)
		*sync_link = NULL;
	if (files_path != NULL)
		*files_path = NULL;
	if (files_link != NULL)
		*files_link = NULL;

	if (dot != NULL) {
		size_t pre = (size_t)(dot - db_path);

		if (sync_link != NULL)
			*sync_link = rp_xprintf("%.*s.db", (int)pre, db_path);
		if (files_path != NULL)
			*files_path = rp_xprintf("%.*s.files.tar.zst",
			    (int)pre, db_path);
		if (files_link != NULL)
			*files_link = rp_xprintf("%.*s.files", (int)pre,
			    db_path);
		return;
	}
	end = rp_ends(db_path, ".db") ? db_path + strlen(db_path) - 3 : NULL;
	if (end != NULL) {
		size_t pre = (size_t)(end - db_path);

		if (files_path != NULL)
			*files_path = rp_xprintf("%.*s.files", (int)pre,
			    db_path);
	} else if (files_path != NULL) {
		*files_path = rp_xprintf("%s.files", db_path);
	}
}

int
rp_db_link_alias(const char *target_path, const char *link_path,
    struct rp_err *e)
{
	char *dir = rp_dirname(link_path);
	const char *base = rp_basename(target_path);
	char *tmpl = rp_xprintf("%s/.repoc-lnk-%ld-XXXXXX", dir,
	    (long)getpid());
	int fd, rc = 0;

	free(dir);
	/* Reserve a unique temporary name, then replace it with a symlink. */
	fd = mkstemp(tmpl);
	if (fd < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, link_path,
		    "cannot create temporary link name");
		free(tmpl);
		return rc;
	}
	close(fd);
	unlink(tmpl);
	if (symlink(base, tmpl) != 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, link_path,
		    "cannot create symlink");
	} else if (rename(tmpl, link_path) != 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, link_path,
		    "cannot rename symlink into place");
		unlink(tmpl);
	}
	free(tmpl);
	return rc;
}

int
rp_db_lock_take(const char *lock_path, int wait, struct rp_err *e)
{
	int tries = wait ? 300 : 1;
	int i, rc;

	for (i = 0; i < tries; i++) {
		struct rp_err tmp;

		rc = rp_lock_take(lock_path, &tmp);
		if (rc == 0)
			return 0;
		if (rc != RP_E_LOCK || i + 1 == tries) {
			if (e != NULL)
				*e = tmp;
			return rc;
		}
		{
			struct timespec ts;

			ts.tv_sec = 0;
			ts.tv_nsec = 100000000L; /* 100 ms */
			nanosleep(&ts, NULL);
		}
	}
	return RP_E_LOCK;
}
