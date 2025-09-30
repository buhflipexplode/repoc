/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "kv.h"
#include "localdb.h"

/* ---- package record helpers ---- */

void
rp_local_pkg_init(struct rp_local_pkg *pkg)
{
	memset(pkg, 0, sizeof *pkg);
	rp_pmeta_init(&pkg->meta);
	rp_sl_init(&pkg->validation);
	rp_sl_init(&pkg->files);
}

void
rp_local_pkg_free(struct rp_local_pkg *pkg)
{
	size_t i;

	rp_pmeta_free(&pkg->meta);
	rp_sl_free(&pkg->validation);
	rp_sl_free(&pkg->files);
	for (i = 0; i < pkg->nbackup; i++)
		free(pkg->backup[i].path);
	free(pkg->backup);
	free(pkg->dir_name);
	rp_local_pkg_init(pkg);
}

void
rp_local_pkg_copy(struct rp_local_pkg *dst, const struct rp_local_pkg *src)
{
	size_t i;

	rp_local_pkg_init(dst);
	rp_pmeta_copy(&dst->meta, &src->meta);
	dst->installdate = src->installdate;
	dst->reason = src->reason;
	for (i = 0; i < src->validation.n; i++)
		rp_sl_add(&dst->validation, src->validation.v[i]);
	for (i = 0; i < src->files.n; i++)
		rp_sl_add(&dst->files, src->files.v[i]);
	if (src->nbackup > 0) {
		dst->backup = rp_xcalloc(src->nbackup, sizeof *dst->backup);
		dst->nbackup = src->nbackup;
		for (i = 0; i < src->nbackup; i++) {
			dst->backup[i].path = rp_xstrdup(src->backup[i].path);
			memcpy(dst->backup[i].hash, src->backup[i].hash,
			    sizeof dst->backup[i].hash);
			dst->backup[i].is_md5 = src->backup[i].is_md5;
		}
	}
	dst->has_mtree = src->has_mtree;
	dst->has_install = src->has_install;
	dst->dir_name = src->dir_name != NULL ? rp_xstrdup(src->dir_name) : NULL;
}

const struct rp_backup_ent *
rp_local_pkg_find_backup(const struct rp_local_pkg *pkg, const char *relpath)
{
	size_t i;

	for (i = 0; i < pkg->nbackup; i++)
		if (strcmp(pkg->backup[i].path, relpath) == 0)
			return &pkg->backup[i];
	return NULL;
}

int
rp_local_pkg_has_file(const struct rp_local_pkg *pkg, const char *relpath)
{
	size_t i, rl = strlen(relpath);

	while (rl > 0 && relpath[rl - 1] == '/')
		rl--;
	for (i = 0; i < pkg->files.n; i++) {
		const char *f = pkg->files.v[i];
		size_t fl = strlen(f);

		if (fl > 0 && f[fl - 1] == '/')
			fl--;
		if (fl == rl && memcmp(f, relpath, rl) == 0)
			return 1;
	}
	return 0;
}

int
rp_local_pkg_satisfies(const struct rp_local_pkg *pkg, const struct rp_rel *r,
    int ignore_ver)
{
	size_t i;

	if (rp_rel_matches_dep(r, pkg->meta.name, pkg->meta.version, ignore_ver))
		return 1;
	for (i = 0; i < pkg->meta.provides.n; i++) {
		const char *ps = pkg->meta.provides.v[i];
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

/* ---- localdb container ---- */

void
rp_localdb_init(struct rp_localdb *ldb, const char *dbpath)
{
	memset(ldb, 0, sizeof *ldb);
	ldb->dbpath = dbpath != NULL ? rp_xstrdup(dbpath) : NULL;
}

void
rp_localdb_free(struct rp_localdb *ldb)
{
	size_t i;

	for (i = 0; i < ldb->n; i++)
		rp_local_pkg_free(&ldb->p[i]);
	free(ldb->p);
	free(ldb->dbpath);
	memset(ldb, 0, sizeof *ldb);
}

long
rp_localdb_find(const struct rp_localdb *ldb, const char *name)
{
	size_t i;

	for (i = 0; i < ldb->n; i++)
		if (ldb->p[i].meta.name != NULL &&
		    strcmp(ldb->p[i].meta.name, name) == 0)
			return (long)i;
	return -1;
}

long
rp_localdb_owner(const struct rp_localdb *ldb, const char *relpath)
{
	size_t i;

	while (*relpath == '/')
		relpath++;
	for (i = 0; i < ldb->n; i++)
		if (rp_local_pkg_has_file(&ldb->p[i], relpath))
			return (long)i;
	return -1;
}

int
rp_localdb_owns_dir_symlink(const struct rp_localdb *ldb, const char *relpath)
{
	size_t i;

	while (*relpath == '/')
		relpath++;
	for (i = 0; i < ldb->n; i++) {
		struct rp_mtree mt;
		const struct rp_mt_ent *me;
		struct rp_err e;

		if (!rp_local_pkg_has_file(&ldb->p[i], relpath))
			continue;
		if (!ldb->p[i].has_mtree)
			return 1;
		if (rp_localdb_read_mtree(ldb->dbpath, &ldb->p[i], &mt, &e) == 0) {
			me = rp_mtree_find(&mt, relpath);
			if (me != NULL && me->type == RP_MT_LINK) {
				rp_mtree_free(&mt);
				return 1;
			}
			rp_mtree_free(&mt);
		}
	}
	return 0;
}

/* ---- parsing ---- */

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
parse_local_pkg(const char *local_dir, const char *entry_name,
    struct rp_local_pkg *pkg, struct rp_err *e)
{
	char *desc_p = rp_xprintf("%s/%s/desc", local_dir, entry_name);
	char *files_p = rp_xprintf("%s/%s/files", local_dir, entry_name);
	char *mtree_p = rp_xprintf("%s/%s/mtree", local_dir, entry_name);
	char *inst_p = rp_xprintf("%s/%s/install", local_dir, entry_name);
	char *txt = NULL;
	size_t len = 0;
	struct rp_secs s;
	const char *v;
	uint64_t u;
	int rc;

	rp_local_pkg_init(pkg);
	pkg->dir_name = rp_xstrdup(entry_name);

	rc = rp_read_file(desc_p, 4u << 20, &txt, &len, e);
	if (rc != 0)
		goto out;
	rc = rp_secs_parse(txt, len, desc_p, &s, e);
	free(txt);
	txt = NULL;
	if (rc != 0)
		goto out;

	v = sec_first(&s, "NAME");
	if (v == NULL || v[0] == '\0') {
		rc = rp_err_set(e, RP_E_VERIFY, desc_p, "%NAME% is missing");
		rp_secs_free(&s);
		goto out;
	}
	pkg->meta.name = rp_xstrdup(v);

	v = sec_first(&s, "VERSION");
	if (v == NULL || v[0] == '\0') {
		rc = rp_err_set(e, RP_E_VERIFY, desc_p, "%VERSION% is missing");
		rp_secs_free(&s);
		goto out;
	}
	pkg->meta.version = rp_xstrdup(v);

	v = sec_first(&s, "BASE");
	pkg->meta.base = rp_xstrdup(v != NULL ? v : pkg->meta.name);
	v = sec_first(&s, "DESC");
	if (v != NULL)
		pkg->meta.desc = rp_xstrdup(v);
	v = sec_first(&s, "URL");
	if (v != NULL)
		pkg->meta.url = rp_xstrdup(v);
	v = sec_first(&s, "ARCH");
	pkg->meta.arch = rp_xstrdup(v != NULL ? v : "");
	v = sec_first(&s, "PACKAGER");
	if (v != NULL)
		pkg->meta.packager = rp_xstrdup(v);

	v = sec_first(&s, "BUILDDATE");
	if (v != NULL && rp_parse_u64(v, &u) == 0 && u <= (uint64_t)INT64_MAX) {
		pkg->meta.builddate = (int64_t)u;
		pkg->meta.has_builddate = 1;
	}
	v = sec_first(&s, "INSTALLDATE");
	if (v != NULL && rp_parse_u64(v, &u) == 0 && u <= (uint64_t)INT64_MAX)
		pkg->installdate = (int64_t)u;
	v = sec_first(&s, "SIZE");
	if (v != NULL && rp_parse_u64(v, &u) == 0) {
		pkg->meta.isize = u;
		pkg->meta.has_isize = 1;
	}
	v = sec_first(&s, "REASON");
	if (v != NULL && strcmp(v, "1") == 0)
		pkg->reason = 1;

	sec_all(&s, "GROUPS", &pkg->meta.groups);
	sec_all(&s, "LICENSE", &pkg->meta.license);
	sec_all(&s, "VALIDATION", &pkg->validation);
	sec_all(&s, "REPLACES", &pkg->meta.replaces);
	sec_all(&s, "DEPENDS", &pkg->meta.depends);
	sec_all(&s, "OPTDEPENDS", &pkg->meta.optdepends);
	sec_all(&s, "CONFLICTS", &pkg->meta.conflicts);
	sec_all(&s, "PROVIDES", &pkg->meta.provides);
	sec_all(&s, "XDATA", &pkg->meta.xdata);
	rp_secs_free(&s);

	/* files (optional for metapackages, or empty %FILES%) */
	if (access(files_p, F_OK) == 0) {
		rc = rp_read_file(files_p, 32u << 20, &txt, &len, e);
		if (rc != 0)
			goto out;
		if (len > 0 && strcmp(txt, "%FILES%\n") != 0 &&
		    strcmp(txt, "%FILES%\n\n") != 0) {
			struct rp_secs fs;
			const struct rp_sec *bk;
			size_t i;

			/*
			 * Some local databases have an empty %FILES% followed
			 * by %BACKUP%; handle that cleanly by checking for
			 * "%FILES%\n\n%BACKUP%".
			 */
			const char *p = txt;
			size_t plen = len;

			if (rp_starts(p, "%FILES%\n\n")) {
				p += 9;
				plen -= 9;
			}
			if (plen > 0) {
				rc = rp_secs_parse(p, plen, files_p, &fs, e);
				if (rc != 0) {
					free(txt);
					goto out;
				}
				sec_all(&fs, "FILES", &pkg->files);
				bk = rp_secs_get(&fs, "BACKUP");
				if (bk != NULL && bk->lines.n > 0) {
					pkg->backup = rp_xcalloc(bk->lines.n,
					    sizeof *pkg->backup);
					for (i = 0; i < bk->lines.n; i++) {
						const char *ln = bk->lines.v[i];
						const char *tab = strchr(ln, '\t');
						size_t hl;

						if (tab == NULL)
							continue;
						hl = strlen(tab + 1);
						if (hl != 64 && hl != 32)
							continue;
						pkg->backup[pkg->nbackup].path =
						    rp_xstrndup(ln,
						    (size_t)(tab - ln));
						memcpy(
						    pkg->backup[pkg->nbackup].hash,
						    tab + 1, hl + 1);
						pkg->backup[pkg->nbackup].is_md5 =
						    (hl == 32);
						pkg->nbackup++;
					}
				}
				rp_secs_free(&fs);
			}
		}
		free(txt);
	}

	pkg->has_mtree = (access(mtree_p, R_OK) == 0);
	pkg->has_install = (access(inst_p, R_OK) == 0);
	rc = 0;

out:
	free(desc_p);
	free(files_p);
	free(mtree_p);
	free(inst_p);
	if (rc != 0)
		rp_local_pkg_free(pkg);
	return rc;
}

static int
local_pkg_cmp(const void *a, const void *b)
{
	const struct rp_local_pkg *x = a, *y = b;

	return strcmp(x->meta.name, y->meta.name);
}

int
rp_localdb_load(const char *dbpath, struct rp_localdb *ldb, struct rp_err *e)
{
	char *ldir = rp_xprintf("%s/local", dbpath);
	DIR *d;
	struct dirent *de;
	struct rp_sl dirs;
	size_t i;
	int rc = 0;

	rp_localdb_init(ldb, dbpath);
	rp_sl_init(&dirs);
	d = opendir(ldir);
	if (d == NULL) {
		if (errno == ENOENT) {
			free(ldir);
			return 0;
		}
		rc = rp_err_sys(e, RP_E_SYSTEM, ldir,
		    "cannot open local database directory");
		free(ldir);
		rp_localdb_free(ldb);
		return rc;
	}
	while ((de = readdir(d)) != NULL) {
		char *full;
		struct stat st;

		if (de->d_name[0] == '.' ||
		    strcmp(de->d_name, "ALPM_DB_VERSION") == 0)
			continue;
		full = rp_xprintf("%s/%s", ldir, de->d_name);
		if (stat(full, &st) == 0 && S_ISDIR(st.st_mode))
			rp_sl_add(&dirs, de->d_name);
		free(full);
	}
	closedir(d);
	rp_sl_sort(&dirs);

	if (dirs.n > 0) {
		ldb->cap = dirs.n;
		ldb->p = rp_xcalloc(ldb->cap, sizeof *ldb->p);
	}
	for (i = 0; i < dirs.n; i++) {
		rc = parse_local_pkg(ldir, dirs.v[i], &ldb->p[ldb->n], e);
		if (rc != 0)
			break;
		ldb->n++;
	}
	rp_sl_free(&dirs);
	free(ldir);
	if (rc != 0) {
		rp_localdb_free(ldb);
		return rc;
	}
	if (ldb->n > 1)
		qsort(ldb->p, ldb->n, sizeof *ldb->p, local_pkg_cmp);
	return 0;
}

static void
rm_dir_shallow(const char *path)
{
	DIR *d = opendir(path);
	struct dirent *de;

	if (d == NULL)
		return;
	while ((de = readdir(d)) != NULL) {
		char *p;

		if (strcmp(de->d_name, ".") == 0 ||
		    strcmp(de->d_name, "..") == 0)
			continue;
		p = rp_xprintf("%s/%s", path, de->d_name);
		unlink(p);
		free(p);
	}
	closedir(d);
	rmdir(path);
}

void
rp_localdb_cleanup_temps(const char *dbpath, struct rp_sl *cleaned)
{
	char *ldir = rp_xprintf("%s/local", dbpath);
	DIR *d = opendir(ldir);
	struct dirent *de;

	if (d == NULL) {
		free(ldir);
		return;
	}
	while ((de = readdir(d)) != NULL) {
		if (rp_starts(de->d_name, ".repoc-tmp-") ||
		    rp_starts(de->d_name, ".repoc-old-")) {
			char *p = rp_xprintf("%s/%s", ldir, de->d_name);

			rm_dir_shallow(p);
			if (cleaned != NULL)
				rp_sl_add(cleaned, de->d_name);
			free(p);
		}
	}
	closedir(d);
	free(ldir);
}

/* ---- formatting ---- */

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
rp_localdb_desc_text(const struct rp_local_pkg *pkg, struct rp_buf *out,
    struct rp_err *e)
{
	struct rp_secs s;
	char num[32];

	if (pkg->meta.name == NULL || pkg->meta.version == NULL)
		return rp_err_set(e, RP_E_FAIL, "localdb",
		    "local package entry is missing name or version");

	rp_secs_init(&s);
	/* Exact canonical section order (docs/repoc-design.rst, Local database). */
	add_sec_one(&s, "NAME", pkg->meta.name);
	add_sec_one(&s, "VERSION", pkg->meta.version);
	add_sec_one(&s, "BASE", pkg->meta.base != NULL ? pkg->meta.base :
	    pkg->meta.name);
	add_sec_one(&s, "DESC", pkg->meta.desc);
	add_sec_one(&s, "URL", pkg->meta.url);
	add_sec_one(&s, "ARCH", pkg->meta.arch);
	if (pkg->meta.has_builddate) {
		snprintf(num, sizeof num, "%lld",
		    (long long)pkg->meta.builddate);
		add_sec_one(&s, "BUILDDATE", num);
	}
	snprintf(num, sizeof num, "%lld", (long long)pkg->installdate);
	add_sec_one(&s, "INSTALLDATE", num);
	add_sec_one(&s, "PACKAGER", pkg->meta.packager != NULL &&
	    pkg->meta.packager[0] != '\0' ? pkg->meta.packager :
	    "Unknown Packager");
	if (pkg->meta.has_isize) {
		snprintf(num, sizeof num, "%llu",
		    (unsigned long long)pkg->meta.isize);
		add_sec_one(&s, "SIZE", num);
	}
	if (pkg->reason == 1)
		add_sec_one(&s, "REASON", "1");
	add_sec_sl(&s, "GROUPS", &pkg->meta.groups);
	add_sec_sl(&s, "LICENSE", &pkg->meta.license);
	if (pkg->validation.n > 0)
		add_sec_sl(&s, "VALIDATION", &pkg->validation);
	else
		add_sec_one(&s, "VALIDATION", "none");
	add_sec_sl(&s, "REPLACES", &pkg->meta.replaces);
	add_sec_sl(&s, "DEPENDS", &pkg->meta.depends);
	add_sec_sl(&s, "OPTDEPENDS", &pkg->meta.optdepends);
	add_sec_sl(&s, "CONFLICTS", &pkg->meta.conflicts);
	add_sec_sl(&s, "PROVIDES", &pkg->meta.provides);
	add_sec_sl(&s, "XDATA", &pkg->meta.xdata);
	rp_secs_write(&s, out);
	rp_secs_free(&s);
	return 0;
}

void
rp_localdb_files_text(const struct rp_local_pkg *pkg, struct rp_buf *out)
{
	size_t i;

	rp_buf_adds(out, "%FILES%\n");
	for (i = 0; i < pkg->files.n; i++) {
		rp_buf_adds(out, pkg->files.v[i]);
		rp_buf_addc(out, '\n');
	}
	rp_buf_addc(out, '\n');
	if (pkg->nbackup > 0) {
		rp_buf_adds(out, "%BACKUP%\n");
		for (i = 0; i < pkg->nbackup; i++)
			rp_buf_printf(out, "%s\t%s\n",
			    pkg->backup[i].path, pkg->backup[i].hash);
		rp_buf_addc(out, '\n');
	}
}

/* ---- atomic write & removal ---- */

static int
write_file_sync(const char *path, const void *data, size_t len, unsigned mode,
    struct rp_err *e)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
	    (mode_t)mode);
	const char *p = data;
	int rc = 0;

	if (fd < 0)
		return rp_err_sys(e, RP_E_SYSTEM, path, "cannot create file");
	while (len > 0) {
		ssize_t n = write(fd, p, len);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			rc = rp_err_sys(e, RP_E_SYSTEM, path, "write error");
			break;
		}
		p += n;
		len -= (size_t)n;
	}
	if (rc == 0 && fchmod(fd, (mode_t)mode) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "cannot set mode");
	if (rc == 0 && fsync(fd) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "fsync failed");
	if (close(fd) != 0 && rc == 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "close failed");
	return rc;
}

static void
fsync_dir(const char *dir)
{
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);

	if (fd >= 0) {
		(void)fsync(fd);
		close(fd);
	}
}

static int
ensure_version_file(const char *ldir, struct rp_err *e)
{
	char *vp = rp_xprintf("%s/ALPM_DB_VERSION", ldir);
	int rc = 0;

	if (access(vp, F_OK) != 0)
		rc = rp_write_atomic(vp, RP_ALPM_DB_VERSION,
		    sizeof RP_ALPM_DB_VERSION - 1, 0644, e);
	free(vp);
	return rc;
}

int
rp_localdb_write_pkg(struct rp_localdb *ldb, const char *dbpath,
    const struct rp_local_pkg *pkg, const char *mtree_gz, size_t mtree_gz_len,
    const char *install_text, const char *old_dir_name, struct rp_err *e)
{
	char *ldir = rp_xprintf("%s/local", dbpath);
	char *new_dir_name = rp_xprintf("%s-%s", pkg->meta.name,
	    pkg->meta.version);
	char *dst_dir = rp_xprintf("%s/%s", ldir, new_dir_name);
	char *tmp_dir = rp_xprintf("%s/.repoc-tmp-XXXXXX", ldir);
	struct rp_buf desc, files;
	char *p;
	int rc;

	rp_buf_init(&desc);
	rp_buf_init(&files);

	rc = rp_mkdir_p(ldir, 0755, e);
	if (rc == 0)
		rc = ensure_version_file(ldir, e);
	if (rc == 0)
		rc = rp_localdb_desc_text(pkg, &desc, e);
	if (rc != 0)
		goto out;
	rp_localdb_files_text(pkg, &files);

	if (mkdtemp(tmp_dir) == NULL) {
		rc = rp_err_sys(e, RP_E_SYSTEM, ldir,
		    "cannot create temporary database directory");
		goto out;
	}
	if (chmod(tmp_dir, 0755) != 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, tmp_dir, "chmod failed");
		rm_dir_shallow(tmp_dir);
		goto out;
	}

	p = rp_xprintf("%s/desc", tmp_dir);
	rc = write_file_sync(p, desc.p, desc.len, 0644, e);
	free(p);
	if (rc == 0) {
		p = rp_xprintf("%s/files", tmp_dir);
		rc = write_file_sync(p, files.p, files.len, 0644, e);
		free(p);
	}
	if (rc == 0 && mtree_gz != NULL && mtree_gz_len > 0) {
		p = rp_xprintf("%s/mtree", tmp_dir);
		rc = write_file_sync(p, mtree_gz, mtree_gz_len, 0644, e);
		free(p);
	}
	if (rc == 0 && install_text != NULL) {
		p = rp_xprintf("%s/install", tmp_dir);
		rc = write_file_sync(p, install_text, strlen(install_text),
		    0644, e);
		free(p);
	}
	if (rc != 0) {
		rm_dir_shallow(tmp_dir);
		goto out;
	}
	fsync_dir(tmp_dir);

	if (old_dir_name != NULL && strcmp(old_dir_name, new_dir_name) == 0) {
		/* Reinstall of same name-version: swap via .repoc-old-* */
		char *bak_dir = rp_xprintf("%s/.repoc-old-%ld-%s", ldir,
		    (long)getpid(), new_dir_name);

		rm_dir_shallow(bak_dir);
		if (access(dst_dir, F_OK) == 0 &&
		    rename(dst_dir, bak_dir) != 0) {
			rc = rp_err_sys(e, RP_E_SYSTEM, dst_dir,
			    "cannot move old local database entry aside");
			rm_dir_shallow(tmp_dir);
			free(bak_dir);
			goto out;
		}
		if (rename(tmp_dir, dst_dir) != 0) {
			rc = rp_err_sys(e, RP_E_SYSTEM, dst_dir,
			    "cannot rename local database entry into place");
			(void)rename(bak_dir, dst_dir);
			rm_dir_shallow(tmp_dir);
			free(bak_dir);
			goto out;
		}
		rm_dir_shallow(bak_dir);
		free(bak_dir);
	} else {
		/* Fresh install or upgrade to a different version. */
		if (access(dst_dir, F_OK) == 0) {
			char *bak_dir = rp_xprintf("%s/.repoc-old-%ld-%s", ldir,
			    (long)getpid(), new_dir_name);

			rm_dir_shallow(bak_dir);
			if (rename(dst_dir, bak_dir) != 0) {
				rc = rp_err_sys(e, RP_E_SYSTEM, dst_dir,
				    "cannot replace existing local database "
				    "entry");
				rm_dir_shallow(tmp_dir);
				free(bak_dir);
				goto out;
			}
			if (rename(tmp_dir, dst_dir) != 0) {
				rc = rp_err_sys(e, RP_E_SYSTEM, dst_dir,
				    "cannot rename local database entry into "
				    "place");
				(void)rename(bak_dir, dst_dir);
				rm_dir_shallow(tmp_dir);
				free(bak_dir);
				goto out;
			}
			rm_dir_shallow(bak_dir);
			free(bak_dir);
		} else if (rename(tmp_dir, dst_dir) != 0) {
			rc = rp_err_sys(e, RP_E_SYSTEM, dst_dir,
			    "cannot rename local database entry into place");
			rm_dir_shallow(tmp_dir);
			goto out;
		}
		if (old_dir_name != NULL &&
		    strcmp(old_dir_name, new_dir_name) != 0) {
			char *old_path = rp_xprintf("%s/%s", ldir, old_dir_name);

			rm_dir_shallow(old_path);
			free(old_path);
		}
	}
	fsync_dir(ldir);

	/* Update in-memory ldb if provided. */
	if (ldb != NULL) {
		long idx = rp_localdb_find(ldb, pkg->meta.name);
		struct rp_local_pkg copy;

		rp_local_pkg_copy(&copy, pkg);
		free(copy.dir_name);
		copy.dir_name = rp_xstrdup(new_dir_name);
		copy.has_mtree = (mtree_gz != NULL && mtree_gz_len > 0);
		copy.has_install = (install_text != NULL);
		if (idx >= 0) {
			rp_local_pkg_free(&ldb->p[idx]);
			ldb->p[idx] = copy;
		} else {
			if (ldb->n == ldb->cap) {
				ldb->cap = ldb->cap != 0 ? ldb->cap * 2 : 32;
				ldb->p = rp_xrealloc(ldb->p,
				    ldb->cap * sizeof *ldb->p);
			}
			ldb->p[ldb->n++] = copy;
			if (ldb->n > 1)
				qsort(ldb->p, ldb->n, sizeof *ldb->p,
				    local_pkg_cmp);
		}
	}

out:
	rp_buf_free(&desc);
	rp_buf_free(&files);
	free(tmp_dir);
	free(dst_dir);
	free(new_dir_name);
	free(ldir);
	return rc;
}

int
rp_localdb_remove_pkg(struct rp_localdb *ldb, const char *dbpath,
    const char *pkg_name, struct rp_err *e)
{
	long idx;
	char *p;

	if (ldb == NULL)
		return rp_err_set(e, RP_E_FAIL, pkg_name,
		    "local database is not loaded");
	idx = rp_localdb_find(ldb, pkg_name);
	if (idx < 0)
		return rp_err_set(e, RP_E_RESOLVE, pkg_name,
		    "package is not installed");
	p = rp_xprintf("%s/local/%s", dbpath, ldb->p[idx].dir_name);
	rm_dir_shallow(p);
	free(p);
	p = rp_xprintf("%s/local", dbpath);
	fsync_dir(p);
	free(p);

	rp_local_pkg_free(&ldb->p[idx]);
	if ((size_t)idx + 1 < ldb->n)
		memmove(&ldb->p[idx], &ldb->p[idx + 1],
		    (ldb->n - (size_t)idx - 1) * sizeof *ldb->p);
	ldb->n--;
	return 0;
}

int
rp_localdb_set_reason(struct rp_localdb *ldb, const char *dbpath,
    const char *pkg_name, int reason, struct rp_err *e)
{
	long idx = rp_localdb_find(ldb, pkg_name);
	struct rp_buf desc;
	char *desc_p;
	int old_reason, rc;

	if (idx < 0)
		return rp_err_set(e, RP_E_RESOLVE, pkg_name,
		    "package is not installed");
	old_reason = ldb->p[idx].reason;
	ldb->p[idx].reason = reason ? 1 : 0;
	rp_buf_init(&desc);
	rc = rp_localdb_desc_text(&ldb->p[idx], &desc, e);
	if (rc == 0) {
		desc_p = rp_xprintf("%s/local/%s/desc", dbpath,
		    ldb->p[idx].dir_name);
		rc = rp_write_atomic(desc_p, desc.p, desc.len, 0644, e);
		free(desc_p);
	}
	rp_buf_free(&desc);
	if (rc != 0)
		ldb->p[idx].reason = old_reason;
	return rc;
}

/* ---- mtree / install readers ---- */

int
rp_localdb_read_mtree(const char *dbpath, const struct rp_local_pkg *pkg,
    struct rp_mtree *mt, struct rp_err *e)
{
	char *mp = rp_xprintf("%s/local/%s/mtree", dbpath, pkg->dir_name);
	char *gz = NULL;
	size_t gzlen = 0;
	struct rp_buf raw;
	int rc;

	rp_mtree_init(mt);
	if (access(mp, R_OK) != 0) {
		free(mp);
		return 1;
	}
	rc = rp_read_file(mp, RP_PKG_MAXMTREE, &gz, &gzlen, e);
	if (rc != 0) {
		free(mp);
		return rc;
	}
	rp_buf_init(&raw);
	rc = rp_gunzip(gz, gzlen, RP_PKG_MAXMTREE, &raw, e);
	free(gz);
	if (rc == 0)
		rc = rp_mtree_parse(raw.p, raw.len, mp, mt, e);
	rp_buf_free(&raw);
	free(mp);
	return rc;
}

int
rp_localdb_read_install(const char *dbpath, const struct rp_local_pkg *pkg,
    char **text, size_t *len, struct rp_err *e)
{
	char *ip = rp_xprintf("%s/local/%s/install", dbpath, pkg->dir_name);
	int rc;

	*text = NULL;
	if (len != NULL)
		*len = 0;
	if (access(ip, R_OK) != 0) {
		free(ip);
		return 1;
	}
	rc = rp_read_file(ip, RP_PKG_MAXMETA, text, len, e);
	free(ip);
	return rc;
}

/* ---- relation & consistency queries ---- */

int
rp_localdb_satisfies(const struct rp_localdb *ldb, const struct rp_rel *r,
    long skip_idx, int ignore_ver)
{
	size_t i;

	for (i = 0; i < ldb->n; i++) {
		if ((long)i == skip_idx)
			continue;
		if (rp_local_pkg_satisfies(&ldb->p[i], r, ignore_ver))
			return 1;
	}
	return 0;
}

struct file_owner {
	const char *path;
	const char *pkg;
};

static int
fo_cmp(const void *a, const void *b)
{
	const struct file_owner *x = a, *y = b;

	return strcmp(x->path, y->path);
}

int
rp_localdb_check_consistency(const struct rp_localdb *ldb, struct rp_sl *errors)
{
	size_t i, j, total_files = 0, nf = 0;
	struct file_owner *fo;

	for (i = 0; i < ldb->n; i++) {
		const struct rp_local_pkg *pkg = &ldb->p[i];

		total_files += pkg->files.n;
		/* Check all dependencies are satisfied. */
		for (j = 0; j < pkg->meta.depends.n; j++) {
			struct rp_rel r;
			struct rp_err pe;

			if (rp_rel_parse(pkg->meta.depends.v[j], &r, &pe) != 0) {
				rp_sl_addown(errors, rp_xprintf(
				    "%s: invalid dependency \"%s\"",
				    pkg->meta.name, pkg->meta.depends.v[j]));
				continue;
			}
			if (!rp_localdb_satisfies(ldb, &r, -1, 0))
				rp_sl_addown(errors, rp_xprintf(
				    "%s: unsatisfied dependency \"%s\"",
				    pkg->meta.name, pkg->meta.depends.v[j]));
			rp_rel_free(&r);
		}
		/* Check no conflicts with other installed packages. */
		for (j = 0; j < pkg->meta.conflicts.n; j++) {
			struct rp_rel r;
			struct rp_err pe;
			size_t k;

			if (rp_rel_parse(pkg->meta.conflicts.v[j], &r, &pe) != 0)
				continue;
			for (k = 0; k < ldb->n; k++) {
				if (k == i)
					continue;
				if (rp_local_pkg_satisfies(&ldb->p[k], &r, 0))
					rp_sl_addown(errors, rp_xprintf(
					    "%s conflicts with %s (%s)",
					    pkg->meta.name,
					    ldb->p[k].meta.name,
					    pkg->meta.conflicts.v[j]));
			}
			rp_rel_free(&r);
		}
	}

	/* Check duplicate non-directory file ownership. */
	if (total_files > 0) {
		fo = rp_xmalloc(total_files * sizeof *fo);
		for (i = 0; i < ldb->n; i++) {
			for (j = 0; j < ldb->p[i].files.n; j++) {
				const char *f = ldb->p[i].files.v[j];
				size_t fl = strlen(f);

				if (fl > 0 && f[fl - 1] == '/')
					continue;
				fo[nf].path = f;
				fo[nf].pkg = ldb->p[i].meta.name;
				nf++;
			}
		}
		if (nf > 1) {
			qsort(fo, nf, sizeof *fo, fo_cmp);
			for (i = 1; i < nf; i++) {
				if (strcmp(fo[i - 1].path, fo[i].path) == 0 &&
				    strcmp(fo[i - 1].pkg, fo[i].pkg) != 0)
					rp_sl_addown(errors, rp_xprintf(
					    "file \"%s\" is owned by both %s "
					    "and %s", fo[i].path,
					    fo[i - 1].pkg, fo[i].pkg));
			}
		}
		free(fo);
	}
	return errors->n == 0 ? 0 : RP_E_VERIFY;
}

/* ---- build local_pkg from verified rp_pkgfile ---- */

static int
path_str_cmp(const void *a, const void *b)
{
	return rp_path_cmp(*(char *const *)a, *(char *const *)b);
}

void
rp_local_pkg_from_pkgfile(const struct rp_pkgfile *pf, int64_t installdate,
    int reason, const struct rp_sl *validation, struct rp_local_pkg *out)
{
	size_t i;

	rp_local_pkg_init(out);
	rp_pmeta_copy(&out->meta, &pf->meta);
	out->installdate = installdate;
	out->reason = reason ? 1 : 0;
	out->dir_name = rp_xprintf("%s-%s", pf->meta.name, pf->meta.version);
	if (validation != NULL && validation->n > 0) {
		for (i = 0; i < validation->n; i++)
			rp_sl_add(&out->validation, validation->v[i]);
	} else {
		rp_sl_add(&out->validation, "none");
	}
	for (i = 0; i < pf->ents.n; i++) {
		const struct rp_ent *x = &pf->ents.e[i];

		if (x->type == RP_MT_DIR)
			rp_sl_addown(&out->files, rp_xprintf("%s/", x->path));
		else
			rp_sl_add(&out->files, x->path);
	}
	if (out->files.n > 1)
		qsort(out->files.v, out->files.n, sizeof *out->files.v,
		    path_str_cmp);
	if (pf->meta.backup.n > 0) {
		out->backup = rp_xcalloc(pf->meta.backup.n, sizeof *out->backup);
		for (i = 0; i < pf->meta.backup.n; i++) {
			const char *bp = pf->meta.backup.v[i];
			const struct rp_ent *ent = rp_ents_find(&pf->ents, bp);

			if (ent != NULL && ent->has_sha256) {
				out->backup[out->nbackup].path = rp_xstrdup(bp);
				memcpy(out->backup[out->nbackup].hash,
				    ent->sha256, 65);
				out->backup[out->nbackup].is_md5 = 0;
				out->nbackup++;
			}
		}
	}
	out->has_mtree = pf->has_mtree;
	out->has_install = (pf->install_text != NULL);
}
