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
#include <archive_entry.h>

#include "pkg.h"
#include "vercmp.h"

/* ---- entries ---- */

void
rp_ents_init(struct rp_ents *l)
{
	l->e = NULL;
	l->n = l->cap = 0;
}

void
rp_ents_free(struct rp_ents *l)
{
	size_t i;

	for (i = 0; i < l->n; i++) {
		free(l->e[i].path);
		free(l->e[i].link);
		free(l->e[i].hardlink);
		free(l->e[i].src);
	}
	free(l->e);
	rp_ents_init(l);
}

struct rp_ent *
rp_ents_add(struct rp_ents *l, const char *path, int type)
{
	struct rp_ent *x;

	if (l->n == l->cap) {
		l->cap = l->cap != 0 ? l->cap * 2 : 64;
		l->e = rp_xrealloc(l->e, l->cap * sizeof *l->e);
	}
	x = &l->e[l->n++];
	memset(x, 0, sizeof *x);
	x->path = rp_xstrdup(path);
	x->type = type;
	return x;
}

static int
ent_cmp(const void *a, const void *b)
{
	return rp_path_cmp(((const struct rp_ent *)a)->path,
	    ((const struct rp_ent *)b)->path);
}

void
rp_ents_sort(struct rp_ents *l)
{
	if (l->n > 1)
		qsort(l->e, l->n, sizeof *l->e, ent_cmp);
}

const struct rp_ent *
rp_ents_find(const struct rp_ents *l, const char *path)
{
	size_t i;

	for (i = 0; i < l->n; i++)
		if (strcmp(l->e[i].path, path) == 0)
			return &l->e[i];
	return NULL;
}

/* ---- ownership table ---- */

void
rp_own_init(struct rp_own *o)
{
	o->r = NULL;
	o->n = 0;
}

void
rp_own_free(struct rp_own *o)
{
	size_t i;

	for (i = 0; i < o->n; i++)
		free(o->r[i].pattern);
	free(o->r);
	rp_own_init(o);
}

int
rp_own_parse(const char *text, struct rp_own *o, struct rp_err *e)
{
	struct rp_sl lines;
	size_t i;

	rp_own_init(o);
	rp_sl_init(&lines);
	rp_sl_split_lines(&lines, text);
	for (i = 0; i < lines.n; i++) {
		struct rp_sl w;
		char *colon;
		uint64_t u, g;
		unsigned m = 0;
		int has_mode = 0;
		struct rp_own_rule *r;

		if (lines.v[i][0] == '#')
			continue;
		rp_sl_init(&w);
		rp_sl_split_words(&w, lines.v[i]);
		if (w.n < 2 || w.n > 3) {
			rp_sl_free(&w);
			rp_own_free(o);
			rp_err_set(e, RP_E_VERIFY, lines.v[i],
			    "an ownership line is \"<path-pattern> <uid>:<gid> "
			    "[<mode>]\"");
			rp_sl_free(&lines);
			return RP_E_VERIFY;
		}
		colon = strchr(w.v[1], ':');
		if (colon == NULL) {
			goto bad;
		} else {
			*colon = '\0';
			if (rp_parse_u64(w.v[1], &u) != 0 ||
			    rp_parse_u64(colon + 1, &g) != 0 ||
			    u > 0xffffffffu || g > 0xffffffffu)
				goto bad;
		}
		if (w.n == 3) {
			size_t k, n = strlen(w.v[2]);

			if (n < 3 || n > 5)
				goto bad;
			for (k = 0; k < n; k++) {
				if (w.v[2][k] < '0' || w.v[2][k] > '7')
					goto bad;
				m = m * 8 + (unsigned)(w.v[2][k] - '0');
			}
			if (m & ~07777u)
				goto bad;
			has_mode = 1;
		}
		if (w.v[0][0] == '/') {
bad:
			rp_sl_free(&w);
			rp_own_free(o);
			rp_err_set(e, RP_E_VERIFY, lines.v[i],
			    "bad ownership line");
			rp_sl_free(&lines);
			return RP_E_VERIFY;
		}
		o->r = rp_xrealloc(o->r, (o->n + 1) * sizeof *o->r);
		r = &o->r[o->n++];
		r->pattern = rp_xstrdup(w.v[0]);
		r->uid = (unsigned long)u;
		r->gid = (unsigned long)g;
		r->has_mode = has_mode;
		r->mode = m;
		rp_sl_free(&w);
	}
	rp_sl_free(&lines);
	return 0;
}

void
rp_own_apply(const struct rp_own *o, struct rp_ents *ents)
{
	size_t i, j;

	for (i = 0; i < ents->n; i++)
		for (j = 0; j < o->n; j++)
			if (rp_glob(o->r[j].pattern, ents->e[i].path, 0)) {
				ents->e[i].uid = o->r[j].uid;
				ents->e[i].gid = o->r[j].gid;
				if (o->r[j].has_mode &&
				    ents->e[i].type != RP_MT_LINK)
					ents->e[i].mode = o->r[j].mode;
			}
}

/* ---- tree walk ---- */

static int
walk_dir(const char *disk, const char *rel, unsigned flags,
    struct rp_ents *out, struct rp_err *e, int depth)
{
	DIR *d;
	struct dirent *de;
	struct rp_sl names;
	size_t i;
	int rc = 0;

	if (depth > 256)
		return rp_err_set(e, RP_E_VERIFY, rel, "directories nest "
		    "deeper than 256");
	d = opendir(disk);
	if (d == NULL)
		return rp_err_sys(e, RP_E_SYSTEM, disk, "cannot read directory");
	rp_sl_init(&names);
	while ((de = readdir(d)) != NULL)
		if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
			rp_sl_add(&names, de->d_name);
	closedir(d);
	rp_sl_sort(&names);
	for (i = 0; i < names.n && rc == 0; i++) {
		char *dp = rp_xprintf("%s/%s", disk, names.v[i]);
		char *rp = rel[0] != '\0' ? rp_xprintf("%s/%s", rel, names.v[i]) :
		    rp_xstrdup(names.v[i]);
		struct stat st;
		struct rp_ent *x;

		if (rel[0] == '\0' && names.v[i][0] == '.') {
			rc = rp_err_set(e, RP_E_VERIFY, rp, "a name that starts "
			    "with \".\" at the top of the tree is not allowed");
		} else if (rp_path_check(rp, e) != 0) {
			rc = RP_E_VERIFY;
		} else if (lstat(dp, &st) != 0) {
			rc = rp_err_sys(e, RP_E_SYSTEM, dp, "cannot stat");
		} else if (out->n >= RP_PKG_MAXENTRIES) {
			rc = rp_err_set(e, RP_E_VERIFY, rp,
			    "more than %d entries", RP_PKG_MAXENTRIES);
		} else if (S_ISREG(st.st_mode)) {
			x = rp_ents_add(out, rp, RP_MT_FILE);
			x->size = (uint64_t)st.st_size;
			x->src = rp_xstrdup(dp);
			x->mode = (unsigned)st.st_mode & 07777u;
			if (flags & RP_WALK_FS_OWNER) {
				x->uid = st.st_uid;
				x->gid = st.st_gid;
			}
		} else if (S_ISDIR(st.st_mode)) {
			x = rp_ents_add(out, rp, RP_MT_DIR);
			x->mode = (unsigned)st.st_mode & 07777u;
			if (flags & RP_WALK_FS_OWNER) {
				x->uid = st.st_uid;
				x->gid = st.st_gid;
			}
			rc = walk_dir(dp, rp, flags, out, e, depth + 1);
		} else if (S_ISLNK(st.st_mode)) {
			char tgt[4098];
			ssize_t n = readlink(dp, tgt, sizeof tgt - 1);

			if (n < 0) {
				rc = rp_err_sys(e, RP_E_SYSTEM, dp,
				    "cannot read link");
			} else if (n == 0 || n > 4096) {
				rc = rp_err_set(e, RP_E_VERIFY, rp,
				    "the link target is empty or longer than "
				    "4096 bytes");
			} else if (!rp_utf8_valid(tgt, (size_t)n) ||
			    memchr(tgt, '\0', (size_t)n) != NULL) {
				rc = rp_err_set(e, RP_E_VERIFY, rp,
				    "the link target is not valid UTF-8");
			} else {
				x = rp_ents_add(out, rp, RP_MT_LINK);
				x->mode = 0777;
				x->link = rp_xstrndup(tgt, (size_t)n);
				if (flags & RP_WALK_FS_OWNER) {
					x->uid = st.st_uid;
					x->gid = st.st_gid;
				}
			}
		} else {
			rc = rp_err_set(e, RP_E_VERIFY, rp,
			    "a device, FIFO or socket cannot be packaged");
		}
		free(dp);
		free(rp);
	}
	rp_sl_free(&names);
	return rc;
}

int
rp_tree_walk(const char *root, unsigned flags, struct rp_ents *out,
    struct rp_err *e)
{
	int rc;

	rp_ents_init(out);
	rc = walk_dir(root, "", flags, out, e, 0);
	if (rc != 0) {
		rp_ents_free(out);
		return rc;
	}
	rp_ents_sort(out);
	return 0;
}

/* ---- writer ---- */

void
rp_pkgspec_init(struct rp_pkgspec *s)
{
	memset(s, 0, sizeof *s);
	rp_pmeta_init(&s->meta);
	rp_ents_init(&s->ents);
}

void
rp_pkgspec_free(struct rp_pkgspec *s)
{
	rp_pmeta_free(&s->meta);
	free(s->buildinfo);
	free(s->install);
	rp_ents_free(&s->ents);
	memset(s, 0, sizeof *s);
}

static int
is_meta_name(const char *p)
{
	return strcmp(p, ".PKGINFO") == 0 || strcmp(p, ".MTREE") == 0 ||
	    strcmp(p, ".BUILDINFO") == 0 || strcmp(p, ".INSTALL") == 0;
}

static int
hash_src(struct rp_ent *x, struct rp_err *e)
{
	struct rp_sha256 *c;
	char buf[65536];
	int fd = open(x->src, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	ssize_t n;
	uint64_t total = 0;

	if (fd < 0)
		return rp_err_sys(e, RP_E_SYSTEM, x->src, "cannot open");
	c = rp_sha256_new();
	while ((n = read(fd, buf, sizeof buf)) > 0) {
		rp_sha256_update(c, buf, (size_t)n);
		total += (uint64_t)n;
	}
	close(fd);
	rp_sha256_final_hex(c, x->sha256);
	if (n < 0)
		return rp_err_sys(e, RP_E_SYSTEM, x->src, "read error");
	x->size = total;
	x->has_sha256 = 1;
	return 0;
}

static int
put_header(struct archive *a, const char *path, int type, unsigned mode,
    unsigned long uid, unsigned long gid, uint64_t size, int64_t time,
    const char *link, struct rp_err *e)
{
	struct archive_entry *en = archive_entry_new();
	char *p = NULL;
	int rc = 0;

	if (type == RP_MT_DIR)
		p = rp_xprintf("%s/", path);
	if (archive_entry_update_pathname_utf8(en, p != NULL ? p : path) == 0) {
		rc = rp_err_set(e, RP_E_VERIFY, path,
		    "the path cannot be stored as UTF-8");
		goto out;
	}
	archive_entry_set_filetype(en, type == RP_MT_DIR ? AE_IFDIR :
	    type == RP_MT_LINK ? AE_IFLNK : AE_IFREG);
	archive_entry_set_perm(en, (mode_t)mode);
	archive_entry_set_uid(en, (la_int64_t)uid);
	archive_entry_set_gid(en, (la_int64_t)gid);
	archive_entry_update_uname_utf8(en, uid == 0 ? "root" : "");
	archive_entry_update_gname_utf8(en, gid == 0 ? "root" : "");
	archive_entry_set_mtime(en, (time_t)time, 0);
	archive_entry_set_size(en, type == RP_MT_FILE ? (la_int64_t)size : 0);
	if (type == RP_MT_LINK &&
	    archive_entry_update_symlink_utf8(en, link) == 0) {
		rc = rp_err_set(e, RP_E_VERIFY, path,
		    "the link target cannot be stored as UTF-8");
		goto out;
	}
	if (archive_write_header(a, en) != ARCHIVE_OK)
		rc = rp_err_set(e, RP_E_SYSTEM, path, "archive error: %s",
		    archive_error_string(a));
out:
	archive_entry_free(en);
	free(p);
	return rc;
}

static int
put_text(struct archive *a, const char *name, const char *data, size_t len,
    int64_t time, struct rp_err *e)
{
	int rc = put_header(a, name, RP_MT_FILE, 0644, 0, 0, len, time, NULL, e);

	if (rc == 0 && len > 0 && archive_write_data(a, data, len) < 0)
		rc = rp_err_set(e, RP_E_SYSTEM, name, "archive error: %s",
		    archive_error_string(a));
	return rc;
}

static void
mt_meta(struct rp_mtree *mt, const char *name, const char *data, size_t len,
    int64_t time)
{
	struct rp_mt_ent *x = rp_mtree_add(mt, name);

	x->type = RP_MT_FILE;
	x->mode = 0644;
	x->has_time = 1;
	x->time = time;
	x->has_size = 1;
	x->size = len;
	x->has_sha256 = 1;
	rp_sha256_hex(data, len, x->sha256);
}

static int pkg_write_inner(struct rp_pkgspec *s, const char *path,
    struct rp_err *e);

int
rp_pkg_write(struct rp_pkgspec *s, const char *path, struct rp_err *e)
{
	char *loc = rp_locale_push();
	int rc = pkg_write_inner(s, path, e);

	rp_locale_pop(loc);
	return rc;
}

static int
pkg_write_inner(struct rp_pkgspec *s, const char *path, struct rp_err *e)
{
	size_t i;
	uint64_t total = 0;
	struct rp_kv kv;
	struct rp_buf pkginfo, mtree_txt, mtree_gz;
	struct rp_mtree mt;
	struct archive *a = NULL;
	char *tmpl = NULL;
	int fd = -1, rc = 0;
	struct rp_ent *x;

	rp_buf_init(&pkginfo);
	rp_buf_init(&mtree_txt);
	rp_buf_init(&mtree_gz);
	rp_mtree_init(&mt);
	rp_kv_init(&kv);

	/* checks and the content hashes */
	for (i = 0; i < s->ents.n; i++) {
		x = &s->ents.e[i];
		if (rp_path_check(x->path, e) != 0)
			return RP_E_VERIFY;
		if (is_meta_name(x->path) || x->path[0] == '.')
			return rp_err_set(e, RP_E_VERIFY, x->path,
			    "a data entry may not start with \".\"");
		if (i > 0 && rp_path_cmp(s->ents.e[i - 1].path, x->path) >= 0)
			return rp_err_set(e, RP_E_VERIFY, x->path,
			    "the entries are not sorted or a path is repeated");
		if (x->type == RP_MT_FILE) {
			if (x->src == NULL)
				return rp_err_set(e, RP_E_VERIFY, x->path,
				    "a regular file has no source");
			rc = hash_src(x, e);
			if (rc != 0)
				return rc;
			total += x->size;
		} else if (x->type == RP_MT_LINK && x->link == NULL) {
			return rp_err_set(e, RP_E_VERIFY, x->path,
			    "a link has no target");
		}
		if ((x->mode & ~07777u) != 0)
			return rp_err_set(e, RP_E_VERIFY, x->path,
			    "the mode has bits other than permission and set-id");
	}
	s->meta.isize = total;
	s->meta.has_isize = 1;
	s->meta.builddate = s->sde;
	s->meta.has_builddate = 1;
	rc = rp_pmeta_to_kv(&s->meta, &kv, e);
	if (rc != 0)
		return rc;
	rp_kv_write(&kv, &pkginfo);
	rp_kv_free(&kv);

	/* the .MTREE */
	if (!s->recipe_archive) {
		if (s->buildinfo != NULL)
			mt_meta(&mt, ".BUILDINFO", s->buildinfo,
			    strlen(s->buildinfo), s->sde);
		if (s->install != NULL)
			mt_meta(&mt, ".INSTALL", s->install, strlen(s->install),
			    s->sde);
		mt_meta(&mt, ".PKGINFO", pkginfo.p, pkginfo.len, s->sde);
		for (i = 0; i < s->ents.n; i++) {
			x = &s->ents.e[i];
			{
				struct rp_mt_ent *m = rp_mtree_add(&mt, x->path);

				m->type = x->type;
				m->mode = x->mode;
				m->uid = x->uid;
				m->gid = x->gid;
				m->has_time = 1;
				m->time = s->sde;
				if (x->type == RP_MT_LINK)
					m->link = rp_xstrdup(x->link);
				if (x->type == RP_MT_FILE) {
					m->has_size = 1;
					m->size = x->size;
					m->has_sha256 = 1;
					memcpy(m->sha256, x->sha256, 65);
				}
			}
		}
		rp_mtree_write(&mt, &mtree_txt);
		rc = rp_gzip(mtree_txt.p, mtree_txt.len, &mtree_gz, e);
		if (rc != 0)
			goto out;
	}

	/* the archive */
	tmpl = rp_xprintf("%s.tmpXXXXXX", path);
	fd = mkstemp(tmpl);
	if (fd < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, path,
		    "cannot create the package file");
		goto out;
	}
	a = archive_write_new();
	archive_write_set_format_pax_restricted(a);
	archive_write_add_filter_zstd(a);
	if (archive_write_set_options(a,
	    "zstd:compression-level=19,zstd:threads=1") != ARCHIVE_OK) {
		rc = rp_err_set(e, RP_E_SYSTEM, path,
		    "libarchive refuses the zstd options: %s",
		    archive_error_string(a));
		goto out;
	}
	if (archive_write_open_fd(a, fd) != ARCHIVE_OK) {
		rc = rp_err_set(e, RP_E_SYSTEM, path, "archive error: %s",
		    archive_error_string(a));
		goto out;
	}
	if (!s->recipe_archive && s->buildinfo != NULL)
		rc = put_text(a, ".BUILDINFO", s->buildinfo,
		    strlen(s->buildinfo), s->sde, e);
	if (rc == 0 && !s->recipe_archive && s->install != NULL)
		rc = put_text(a, ".INSTALL", s->install, strlen(s->install),
		    s->sde, e);
	if (rc == 0 && !s->recipe_archive)
		rc = put_text(a, ".MTREE", mtree_gz.p, mtree_gz.len, s->sde, e);
	if (rc == 0)
		rc = put_text(a, ".PKGINFO", pkginfo.p, pkginfo.len, s->sde, e);
	for (i = 0; rc == 0 && i < s->ents.n; i++) {
		x = &s->ents.e[i];
		rc = put_header(a, x->path, x->type, x->mode, x->uid, x->gid,
		    x->size, s->sde, x->link, e);
		if (rc == 0 && x->type == RP_MT_FILE) {
			struct rp_sha256 *c = rp_sha256_new();
			char h[65], buf[65536];
			int sfd = open(x->src, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
			ssize_t n;
			uint64_t got = 0;

			if (sfd < 0) {
				rc = rp_err_sys(e, RP_E_SYSTEM, x->src,
				    "cannot open");
				rp_sha256_final_hex(c, h);
				break;
			}
			while ((n = read(sfd, buf, sizeof buf)) > 0) {
				rp_sha256_update(c, buf, (size_t)n);
				got += (uint64_t)n;
				if (got > x->size)
					break;
				if (archive_write_data(a, buf, (size_t)n) < 0) {
					rc = rp_err_set(e, RP_E_SYSTEM, x->path,
					    "archive error: %s",
					    archive_error_string(a));
					break;
				}
			}
			close(sfd);
			rp_sha256_final_hex(c, h);
			if (rc == 0 && (n < 0 || got != x->size ||
			    strcmp(h, x->sha256) != 0))
				rc = rp_err_set(e, RP_E_VERIFY, x->path,
				    "the file changed while the package was "
				    "written");
		}
	}
	if (rc == 0 && archive_write_close(a) != ARCHIVE_OK)
		rc = rp_err_set(e, RP_E_SYSTEM, path, "archive error: %s",
		    archive_error_string(a));
	if (rc == 0 && fchmod(fd, 0644) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "cannot set the mode");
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
	rp_buf_free(&pkginfo);
	rp_buf_free(&mtree_txt);
	rp_buf_free(&mtree_gz);
	rp_mtree_free(&mt);
	rp_kv_free(&kv);
	return rc;
}

/* ---- reader ---- */

void
rp_pkgfile_init(struct rp_pkgfile *p)
{
	memset(p, 0, sizeof *p);
	rp_pmeta_init(&p->meta);
	rp_kv_init(&p->pkginfo);
	rp_kv_init(&p->buildinfo);
	rp_mtree_init(&p->mtree);
	rp_ents_init(&p->ents);
	rp_elf_list_init(&p->elfs);
	rp_sl_init(&p->warnings);
	rp_sl_init(&p->head_paths);
	rp_sl_init(&p->head_data);
}

void
rp_pkgfile_free(struct rp_pkgfile *p)
{
	rp_pmeta_free(&p->meta);
	rp_kv_free(&p->pkginfo);
	rp_kv_free(&p->buildinfo);
	free(p->pkginfo_text);
	free(p->buildinfo_text);
	free(p->install_text);
	free(p->mtree_text);
	free(p->mtree_gz);
	rp_mtree_free(&p->mtree);
	rp_ents_free(&p->ents);
	rp_elf_list_free(&p->elfs);
	rp_sl_free(&p->warnings);
	rp_sl_free(&p->head_paths);
	rp_sl_free(&p->head_data);
	free(p->head_len);
	rp_pkgfile_init(p);
}

const char *
rp_pkgfile_head(const struct rp_pkgfile *p, const char *path, size_t *len)
{
	size_t i;

	for (i = 0; i < p->head_paths.n; i++)
		if (strcmp(p->head_paths.v[i], path) == 0) {
			if (len != NULL)
				*len = p->head_len[i];
			return p->head_data.v[i];
		}
	return NULL;
}

int
rp_pkg_filename_check(const char *file, const struct rp_pmeta *m,
    struct rp_err *e)
{
	const char *base = rp_basename(file), *suf = strstr(base, ".pkg.tar");
	char *want, *got, *c;
	size_t n;
	int ok;

	if (suf == NULL)
		return rp_err_set(e, RP_E_VERIFY, file,
		    "the file name does not end in .pkg.tar[.compression]");
	got = rp_xstrndup(base, (size_t)(suf - base));
	while ((c = strstr(got, "%3A")) != NULL || (c = strstr(got, "%3a")) != NULL) {
		*c = ':';
		memmove(c + 1, c + 3, strlen(c + 3) + 1);
	}
	want = rp_xprintf("%s-%s-%s", m->name, m->version, m->arch);
	n = strlen(want);
	ok = strcmp(got, want) == 0;
	if (!ok)
		rp_err_set(e, RP_E_VERIFY, file,
		    "the file name does not match the package (expected %s)",
		    want);
	free(got);
	free(want);
	(void)n;
	return ok ? 0 : RP_E_VERIFY;
}

struct rd {
	struct rp_pkgfile *p;
	struct rp_ents meta;        /* the metadata entries */
	int stage;                  /* strict order */
	int seen_data;
	uint64_t total;
	unsigned flags;
	rp_keep_fn keep;
	void *kctx;
};

static int
meta_index(const char *n)
{
	if (strcmp(n, ".BUILDINFO") == 0)
		return 1;
	if (strcmp(n, ".INSTALL") == 0)
		return 2;
	if (strcmp(n, ".MTREE") == 0)
		return 3;
	if (strcmp(n, ".PKGINFO") == 0)
		return 4;
	return 0;
}

static int
mt_cmp_ptr(const void *a, const void *b)
{
	return strcmp((*(const struct rp_mt_ent *const *)a)->path,
	    (*(const struct rp_mt_ent *const *)b)->path);
}

static int
ent_ptr_cmp(const void *a, const void *b)
{
	return strcmp((*(const struct rp_ent *const *)a)->path,
	    (*(const struct rp_ent *const *)b)->path);
}

static int
check_one(const struct rp_ent *x, const struct rp_mt_ent *m, int strict,
    int64_t builddate, struct rp_err *e)
{
	const char *p = x->path;

	if (m->type != x->type)
		return rp_err_set(e, RP_E_VERIFY, p,
		    ".MTREE: the type differs from the archive");
	if (m->mode != x->mode)
		return rp_err_set(e, RP_E_VERIFY, p,
		    ".MTREE: the mode is %o, the archive has %o", m->mode,
		    x->mode);
	if (m->uid != x->uid || m->gid != x->gid)
		return rp_err_set(e, RP_E_VERIFY, p,
		    ".MTREE: the owner differs from the archive");
	if (m->has_time && m->time != x->time)
		return rp_err_set(e, RP_E_VERIFY, p,
		    ".MTREE: the time differs from the archive");
	if (x->type == RP_MT_FILE) {
		if (m->has_size && m->size != x->size)
			return rp_err_set(e, RP_E_VERIFY, p,
			    ".MTREE: the size is %llu, the archive has %llu",
			    (unsigned long long)m->size,
			    (unsigned long long)x->size);
		if (strict && (!m->has_size || !m->has_sha256))
			return rp_err_set(e, RP_E_VERIFY, p,
			    ".MTREE: a file has no size or no sha256digest");
		if (m->has_sha256 && strcmp(m->sha256, x->sha256) != 0)
			return rp_err_set(e, RP_E_VERIFY, p,
			    ".MTREE: the sha256digest differs from the content");
	} else if (x->type == RP_MT_LINK) {
		if (m->link == NULL || strcmp(m->link, x->link) != 0)
			return rp_err_set(e, RP_E_VERIFY, p,
			    ".MTREE: the link target differs from the archive");
	}
	if (strict && x->time != builddate)
		return rp_err_set(e, RP_E_VERIFY, p,
		    "the time of the entry is not the build date");
	return 0;
}

static int
read_all(struct archive *a, struct rp_buf *b, uint64_t max, const char *name,
    struct rp_err *e)
{
	char buf[65536];
	la_ssize_t n;

	while ((n = archive_read_data(a, buf, sizeof buf)) > 0) {
		if (b->len + (size_t)n > max)
			return rp_err_set(e, RP_E_VERIFY, name,
			    "the metadata file is larger than %llu bytes",
			    (unsigned long long)max);
		rp_buf_addn(b, buf, (size_t)n);
	}
	if (n < 0)
		return rp_err_set(e, RP_E_VERIFY, name, "read error: %s",
		    archive_error_string(a));
	if (b->p == NULL)
		rp_buf_adds(b, "");
	return 0;
}

static int pkg_read_inner(const char *path, unsigned flags, rp_keep_fn keep,
    void *kctx, struct rp_pkgfile *out, struct rp_err *e);

int
rp_pkg_read(const char *path, unsigned flags, rp_keep_fn keep, void *kctx,
    struct rp_pkgfile *out, struct rp_err *e)
{
	char *loc = rp_locale_push();
	int rc = pkg_read_inner(path, flags, keep, kctx, out, e);

	rp_locale_pop(loc);
	return rc;
}

static int
pkg_read_inner(const char *path, unsigned flags, rp_keep_fn keep, void *kctx,
    struct rp_pkgfile *out, struct rp_err *e)
{
	struct archive *a;
	struct archive_entry *en;
	struct rd rd;
	struct stat st;
	int rc = 0, r;
	int strict = (flags & RP_PKG_STRICT) != 0;
	size_t nlinks = 0;
	size_t i;
	struct rp_buf pi, bi, in, mt;

	rp_pkgfile_init(out);
	rd.p = out;
	rp_ents_init(&rd.meta);
	rd.stage = 0;
	rd.seen_data = 0;
	rd.total = 0;
	rd.flags = flags;
	rd.keep = keep;
	rd.kctx = kctx;
	rp_buf_init(&pi);
	rp_buf_init(&bi);
	rp_buf_init(&in);
	rp_buf_init(&mt);

	if (stat(path, &st) != 0)
		return rp_err_sys(e, RP_E_SYSTEM, path, "cannot stat");
	if (!S_ISREG(st.st_mode))
		return rp_err_set(e, RP_E_VERIFY, path, "not a regular file");
	if ((uint64_t)st.st_size > RP_PKG_MAXFILE)
		return rp_err_set(e, RP_E_VERIFY, path,
		    "the file is larger than 8 GiB");
	out->file_size = (uint64_t)st.st_size;
	rc = rp_sha256_file(path, out->sha256, e);
	if (rc != 0)
		return rc;

	a = archive_read_new();
	archive_read_support_filter_all(a);
	archive_read_support_format_tar(a);
	if (archive_read_open_filename(a, path, 65536) != ARCHIVE_OK) {
		rc = rp_err_set(e, RP_E_VERIFY, path,
		    "cannot open the archive: %s", archive_error_string(a));
		archive_read_free(a);
		return rc;
	}
	while (rc == 0 && (r = archive_read_next_header(a, &en)) != ARCHIVE_EOF) {
		const char *raw, *tgt, *hl;
		char *name;
		size_t nl;
		int type, mi;
		mode_t md;
		struct rp_ent *x;

		if (r != ARCHIVE_OK && r != ARCHIVE_WARN) {
			rc = rp_err_set(e, RP_E_VERIFY, path,
			    "archive error: %s", archive_error_string(a));
			break;
		}
		if (out->ents.n + rd.meta.n >= RP_PKG_MAXENTRIES) {
			rc = rp_err_set(e, RP_E_VERIFY, path,
			    "more than %d entries", RP_PKG_MAXENTRIES);
			break;
		}
		raw = archive_entry_pathname_utf8(en);
		if (raw == NULL)
			raw = archive_entry_pathname(en);
		if (raw == NULL) {
			rc = rp_err_set(e, RP_E_VERIFY, path,
			    "an entry has no usable path");
			break;
		}
		if (rp_path_check(raw, e) != 0) {
			rc = RP_E_VERIFY;
			break;
		}
		nl = strlen(raw);
		name = rp_xstrndup(raw, raw[nl - 1] == '/' ? nl - 1 : nl);
		md = archive_entry_filetype(en);
		hl = archive_entry_hardlink_utf8(en);
		if (hl == NULL)
			hl = archive_entry_hardlink(en);
		if (hl != NULL && strict) {
			rc = rp_err_set(e, RP_E_VERIFY, name,
			    "hard-link entries are not allowed in a package of repoc");
			free(name);
			break;
		}
		if (hl != NULL) {
			/* foreign packages: the entry has the content of its target */
			const struct rp_ent *tg;
			size_t hl_n = strlen(hl);
			char *tn = rp_xstrndup(hl, hl_n > 0 && hl[hl_n - 1] == '/' ?
			    hl_n - 1 : hl_n);

			tg = rp_ents_find(&out->ents, tn);
			if (tg == NULL || tg->type != RP_MT_FILE) {
				rc = rp_err_set(e, RP_E_VERIFY, name,
				    "the hard link names \"%s\", which is not an "
				    "earlier regular file", tn);
				free(tn);
				free(name);
				break;
			}
			x = rp_ents_add(&out->ents, name, RP_MT_FILE);
			tg = rp_ents_find(&out->ents, tn);
			x->mode = (unsigned)archive_entry_perm(en);
			x->uid = (unsigned long)archive_entry_uid(en);
			x->gid = (unsigned long)archive_entry_gid(en);
			x->time = (int64_t)archive_entry_mtime(en);
			x->size = tg->size;
			memcpy(x->sha256, tg->sha256, 65);
			x->has_sha256 = tg->has_sha256;
			x->hardlink = tn;
			nlinks++;
			free(name);
			continue;
		}
		if (md == AE_IFREG)
			type = RP_MT_FILE;
		else if (md == AE_IFDIR)
			type = RP_MT_DIR;
		else if (md == AE_IFLNK)
			type = RP_MT_LINK;
		else {
			rc = rp_err_set(e, RP_E_VERIFY, name,
			    "only files, directories and symbolic links are "
			    "allowed");
			free(name);
			break;
		}
		if ((type == RP_MT_DIR) != (raw[nl - 1] == '/')) {
			rc = rp_err_set(e, RP_E_VERIFY, name,
			    "a directory entry needs a trailing slash and a "
			    "file entry may not have one");
			free(name);
			break;
		}
		mi = meta_index(name);
		if (name[0] == '.' && mi == 0) {
			rc = rp_err_set(e, RP_E_VERIFY, name,
			    "unknown entry whose name starts with \".\"");
			free(name);
			break;
		}
		if (strchr(name, '/') != NULL && name[0] == '.') {
			rc = rp_err_set(e, RP_E_VERIFY, name,
			    "a path in the metadata area");
			free(name);
			break;
		}
		if (mi != 0 && type != RP_MT_FILE) {
			rc = rp_err_set(e, RP_E_VERIFY, name,
			    "a metadata entry must be a regular file");
			free(name);
			break;
		}
		x = NULL;
		if (mi != 0) {
			uint64_t max = mi == 1 ? RP_PKG_MAXBUILDINFO :
			    mi == 3 ? RP_PKG_MAXMTREE : RP_PKG_MAXMETA;
			struct rp_buf *b = mi == 1 ? &bi : mi == 2 ? &in :
			    mi == 3 ? &mt : &pi;
			struct rp_ent *m;

			if (b->p != NULL) {
				rc = rp_err_set(e, RP_E_VERIFY, name,
				    "the metadata entry occurs twice");
				free(name);
				break;
			}
			if (strict && (mi <= rd.stage || rd.seen_data)) {
				rc = rp_err_set(e, RP_E_VERIFY, name,
				    "the metadata entries are out of order");
				free(name);
				break;
			}
			rd.stage = mi;
			rc = read_all(a, b, max, name, e);
			if (rc != 0) {
				free(name);
				break;
			}
			m = rp_ents_add(&rd.meta, name, RP_MT_FILE);
			m->mode = (unsigned)archive_entry_perm(en);
			m->uid = (unsigned long)archive_entry_uid(en);
			m->gid = (unsigned long)archive_entry_gid(en);
			m->time = (int64_t)archive_entry_mtime(en);
			m->size = b->len;
			rp_sha256_hex(b->p, b->len, m->sha256);
			m->has_sha256 = 1;
			free(name);
			continue;
		}
		if (strict && rd.stage < 4 && !rd.seen_data) {
			rc = rp_err_set(e, RP_E_VERIFY, name,
			    "a data entry comes before .PKGINFO");
			free(name);
			break;
		}
		rd.seen_data = 1;
		x = rp_ents_add(&out->ents, name, type);
		x->mode = (unsigned)archive_entry_perm(en);
		x->uid = (unsigned long)archive_entry_uid(en);
		x->gid = (unsigned long)archive_entry_gid(en);
		x->time = (int64_t)archive_entry_mtime(en);
		free(name);
		if (type == RP_MT_LINK) {
			tgt = archive_entry_symlink_utf8(en);
			if (tgt == NULL)
				tgt = archive_entry_symlink(en);
			if (tgt == NULL || tgt[0] == '\0' || strlen(tgt) > 4096) {
				rc = rp_err_set(e, RP_E_VERIFY, x->path,
				    "the link target is empty or longer than "
				    "4096 bytes");
				break;
			}
			x->link = rp_xstrdup(tgt);
		} else if (type == RP_MT_FILE) {
			struct rp_sha256 *c = rp_sha256_new();
			char buf[65536], h[65];
			la_ssize_t n;
			uint64_t got = 0;
			int keepit = keep != NULL && keep(kctx, x->path);
			int scan_elf = (flags & RP_PKG_SCAN_ELF) != 0;
			int elf_state = scan_elf ? 0 : -1;
			struct rp_buf head, elfbuf;

			rp_buf_init(&head);
			rp_buf_init(&elfbuf);
			while ((n = archive_read_data(a, buf, sizeof buf)) > 0) {
				got += (uint64_t)n;
				rd.total += (uint64_t)n;
				if (rd.total > RP_PKG_MAXDATA) {
					rc = rp_err_set(e, RP_E_VERIFY, path,
					    "more than 64 GiB of data");
					break;
				}
				rp_sha256_update(c, buf, (size_t)n);
				if (keepit && head.len < (1u << 20)) {
					size_t room = (1u << 20) - head.len;

					rp_buf_addn(&head, buf,
					    (size_t)n < room ? (size_t)n : room);
				}
				if (elf_state == 0) {
					if (elfbuf.len + (size_t)n > RP_ELF_MAXSIZE) {
						elf_state = -2;
						rp_buf_free(&elfbuf);
					} else {
						rp_buf_addn(&elfbuf, buf,
						    (size_t)n);
						if (elfbuf.len >= 4) {
							if ((unsigned char)elfbuf.p[0] == 0x7f &&
							    elfbuf.p[1] == 'E' &&
							    elfbuf.p[2] == 'L' &&
							    elfbuf.p[3] == 'F') {
								elf_state = 1;
							} else {
								elf_state = -1;
								rp_buf_free(&elfbuf);
							}
						}
					}
				} else if (elf_state == 1) {
					if (elfbuf.len + (size_t)n > RP_ELF_MAXSIZE) {
						elf_state = -2;
						rp_buf_free(&elfbuf);
					} else {
						rp_buf_addn(&elfbuf, buf,
						    (size_t)n);
					}
				}
			}
			rp_sha256_final_hex(c, h);
			if (rc == 0 && n < 0)
				rc = rp_err_set(e, RP_E_VERIFY, x->path,
				    "read error: %s", archive_error_string(a));
			if (rc == 0 && got != (uint64_t)archive_entry_size(en))
				rc = rp_err_set(e, RP_E_VERIFY, x->path,
				    "the content is shorter than the header says");
			x->size = got;
			memcpy(x->sha256, h, 65);
			x->has_sha256 = 1;
			if (rc == 0 && elf_state == -2) {
				rp_sl_addown(&out->elfs.warnings, rp_xprintf(
				    "%s: ELF file exceeds 128 MiB limit, not scanned",
				    x->path));
			} else if (rc == 0 && elf_state == 1) {
				struct rp_elf el;
				struct rp_err ee;
				int erc;

				rp_err_clear(&ee);
				erc = rp_elf_parse(elfbuf.p, elfbuf.len,
				    x->path, &el, &ee);
				if (erc == RP_ELF_OK) {
					struct rp_elf *dst =
					    rp_elf_list_add(&out->elfs);

					*dst = el;
					dst->path = rp_xstrdup(x->path);
					if (dst->is_static)
						rp_sl_addown(&out->elfs.warnings,
						    rp_xprintf("%s: static ELF "
						    "executable", x->path));
				} else if (erc == RP_ELF_IGNORED) {
					rp_sl_addown(&out->elfs.warnings,
					    rp_xprintf("%s: ELF file is not "
					    "ET_EXEC or ET_DYN", x->path));
					rp_elf_free(&el);
				} else if (erc < 0) {
					rp_sl_addown(&out->elfs.errors,
					    rp_xprintf("%s: %s", x->path,
					    ee.msg));
					rp_elf_free(&el);
				} else {
					rp_elf_free(&el);
				}
			}
			rp_buf_free(&elfbuf);
			if (keepit) {
				size_t k = out->head_paths.n;

				rp_sl_add(&out->head_paths, x->path);
				rp_sl_add(&out->head_data, head.p != NULL ? head.p : "");
				out->head_len = rp_xrealloc(out->head_len,
				    (k + 1) * sizeof *out->head_len);
				out->head_len[k] = head.len;
			}
			rp_buf_free(&head);
			if (rc != 0)
				break;
		}
		/* a rule of the writer: sorted, no repeat */
		if (strict && out->ents.n >= 2 &&
		    rp_path_cmp(out->ents.e[out->ents.n - 2].path,
		    out->ents.e[out->ents.n - 1].path) >= 0) {
			rc = rp_err_set(e, RP_E_VERIFY, out->ents.e[out->ents.n - 1].path,
			    "the entries are not in the sorting order");
			break;
		}
	}
	archive_read_free(a);
	if (rc != 0)
		goto fail;

	/* .PKGINFO */
	if (pi.p == NULL) {
		rc = rp_err_set(e, RP_E_VERIFY, path, ".PKGINFO is missing");
		goto fail;
	}
	out->pkginfo_text = rp_buf_steal(&pi);
	rc = rp_kv_parse(out->pkginfo_text, strlen(out->pkginfo_text),
	    ".PKGINFO", &out->pkginfo, e);
	if (rc != 0)
		goto fail;
	rc = rp_pmeta_from_kv(&out->pkginfo, ".PKGINFO", strict, &out->meta, e);
	if (rc != 0)
		goto fail;
	if (strstr(rp_basename(path), ".pkg.tar") != NULL) {
		rc = rp_pkg_filename_check(path, &out->meta, e);
		if (rc != 0)
			goto fail;
	} else if (strstr(rp_basename(path), ".src.tar") != NULL) {
		const char *base = rp_basename(path);
		const char *suf = strstr(base, ".src.tar");
		char *got = rp_xstrndup(base, (size_t)(suf - base));
		char *want = rp_xprintf("%s-%s",
		    out->meta.base != NULL ? out->meta.base : out->meta.name,
		    out->meta.version);
		char *cc;

		while ((cc = strstr(got, "%3A")) != NULL ||
		    (cc = strstr(got, "%3a")) != NULL) {
			*cc = ':';
			memmove(cc + 1, cc + 3, strlen(cc + 3) + 1);
		}
		if (strcmp(got, want) != 0) {
			rc = rp_err_set(e, RP_E_VERIFY, path,
			    "the recipe archive name does not match (expected %s)",
			    want);
			free(got);
			free(want);
			goto fail;
		}
		free(got);
		free(want);
	}
	{
		char *pt = rp_pmeta_xdata(&out->meta, "pkgtype");
		int is_src = pt != NULL && strcmp(pt, "src") == 0;

		free(pt);
		if (bi.p != NULL) {
			out->buildinfo_text = rp_buf_steal(&bi);
			rc = rp_kv_parse(out->buildinfo_text,
			    strlen(out->buildinfo_text), ".BUILDINFO",
			    &out->buildinfo, e);
			if (rc != 0)
				goto fail;
			out->has_buildinfo = 1;
		} else if (strict && !is_src) {
			rc = rp_err_set(e, RP_E_VERIFY, path,
			    ".BUILDINFO is missing");
			goto fail;
		}
		if (in.p != NULL) {
			if (memchr(in.p, '\0', in.len) != NULL) {
				rc = rp_err_set(e, RP_E_VERIFY, ".INSTALL",
				    "the scriptlet has a NUL byte");
				goto fail;
			}
			out->install_text = rp_buf_steal(&in);
		}
		if (mt.p != NULL) {
			struct rp_buf txt;

			rp_buf_init(&txt);
			rc = rp_gunzip(mt.p, mt.len, RP_PKG_MAXMTREE, &txt, e);
			if (rc != 0) {
				rp_buf_free(&txt);
				if (e != NULL)
					snprintf(e->obj, sizeof e->obj,
					    ".MTREE");
				goto fail;
			}
			out->mtree_gz_len = mt.len;
			out->mtree_gz = rp_buf_steal(&mt);
			out->mtree_text = rp_buf_steal(&txt);
			rc = rp_mtree_parse(out->mtree_text,
			    strlen(out->mtree_text), ".MTREE", &out->mtree, e);
			if (rc != 0)
				goto fail;
			out->has_mtree = 1;
		} else if (strict && !is_src) {
			rc = rp_err_set(e, RP_E_VERIFY, path,
			    ".MTREE is missing");
			goto fail;
		} else if (!is_src) {
			rp_sl_add(&out->warnings, "the package has no .MTREE; "
			    "its files cannot be checked");
		}
	}

	/* paths: no repeat, among data entries and metadata */
	{
		struct rp_ent **idx = rp_xmalloc((out->ents.n + 1) * sizeof *idx);
		size_t k;

		for (k = 0; k < out->ents.n; k++)
			idx[k] = &out->ents.e[k];
		if (out->ents.n > 1)
			qsort(idx, out->ents.n, sizeof *idx, ent_ptr_cmp);
		for (k = 1; k < out->ents.n; k++)
			if (strcmp(idx[k - 1]->path, idx[k]->path) == 0) {
				rc = rp_err_set(e, RP_E_VERIFY, idx[k]->path,
				    "the path occurs twice");
				break;
			}
		free(idx);
		if (rc != 0)
			goto fail;
	}

	/* .MTREE against the archive */
	if (out->has_mtree) {
		struct rp_mt_ent **ix = rp_xmalloc((out->mtree.n + 1) * sizeof *ix);
		size_t k, matched = 0;
		int pass;

		for (k = 0; k < out->mtree.n; k++)
			ix[k] = &out->mtree.e[k];
		if (out->mtree.n > 1)
			qsort(ix, out->mtree.n, sizeof *ix, mt_cmp_ptr);
		for (pass = 0; pass < 2 && rc == 0; pass++) {
			const struct rp_ents *src = pass == 0 ? &rd.meta : &out->ents;

			for (k = 0; k < src->n && rc == 0; k++) {
				const struct rp_ent *x = &src->e[k];
				struct rp_mt_ent key, *kp = &key, **f;

				if (strcmp(x->path, ".MTREE") == 0)
					continue;
				key.path = x->path;
				f = bsearch(&kp, ix, out->mtree.n, sizeof *ix,
				    mt_cmp_ptr);
				if (f == NULL) {
					rc = rp_err_set(e, RP_E_VERIFY, x->path,
					    ".MTREE: the entry has no line");
					break;
				}
				matched++;
				rc = check_one(x, *f, strict, out->meta.builddate, e);
			}
		}
		/* a metadata entry named in the mtree but absent is caught here */
		if (rc == 0 && matched != out->mtree.n)
			rc = rp_err_set(e, RP_E_VERIFY, path,
			    ".MTREE: %lu lines have no entry in the archive",
			    (unsigned long)(out->mtree.n - matched));
		free(ix);
		if (rc != 0)
			goto fail;
	}

	/*
	 * size: the sum of the regular files.  A hard link counts as a copy (the
	 * writer's rule) or, in a foreign package, once.
	 */
	{
		uint64_t sum = 0, sum_once = 0;

		for (i = 0; i < out->ents.n; i++)
			if (out->ents.e[i].type == RP_MT_FILE) {
				sum += out->ents.e[i].size;
				if (out->ents.e[i].hardlink == NULL)
					sum_once += out->ents.e[i].size;
			}
		if (out->meta.has_isize && out->meta.isize != sum &&
		    !(nlinks > 0 && out->meta.isize == sum_once)) {
			rc = rp_err_set(e, RP_E_VERIFY, path,
			    ".PKGINFO: size is %llu, the files add up to %llu",
			    (unsigned long long)out->meta.isize,
			    (unsigned long long)sum);
			goto fail;
		}
		if (!out->meta.has_isize && strict) {
			rc = rp_err_set(e, RP_E_VERIFY, path,
			    ".PKGINFO: size is missing");
			goto fail;
		}
	}
	/* backup files */
	for (i = 0; i < out->meta.backup.n; i++) {
		const struct rp_ent *x = rp_ents_find(&out->ents,
		    out->meta.backup.v[i]);

		if (x == NULL || x->type != RP_MT_FILE) {
			if (strict) {
				rc = rp_err_set(e, RP_E_VERIFY,
				    out->meta.backup.v[i],
				    "a backup file is not a regular file of the "
				    "package");
				goto fail;
			}
			rp_sl_addown(&out->warnings, rp_xprintf(
			    "backup entry %s is not in the package",
			    out->meta.backup.v[i]));
		}
	}
	rp_ents_free(&rd.meta);
	rp_buf_free(&pi);
	rp_buf_free(&bi);
	rp_buf_free(&in);
	rp_buf_free(&mt);
	return 0;
fail:
	rp_ents_free(&rd.meta);
	rp_buf_free(&pi);
	rp_buf_free(&bi);
	rp_buf_free(&in);
	rp_buf_free(&mt);
	rp_pkgfile_free(out);
	return rc != 0 ? rc : RP_E_VERIFY;
}
