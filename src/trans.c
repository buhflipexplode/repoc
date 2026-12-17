/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <archive.h>
#include <archive_entry.h>

#include "build.h"
#include "cli.h"
#include "recipe.h"
#include "scriptlet.h"
#include "sync.h"
#include "trans.h"
#include "vercmp.h"

/* ---- signal handling ---- */

static volatile sig_atomic_t g_trans_sig = 0;

static void
on_trans_signal(int sig)
{
	if (g_trans_sig == 0)
		g_trans_sig = sig;
}

/* ---- pure backup & pattern rules ---- */

int
rp_backup_decide_install(int has_old, int disk_exists, int disk_eq_old,
    int new_eq_old, int is_noupgrade)
{
	if (is_noupgrade && disk_exists)
		disk_eq_old = 0;
	if (!has_old) {
		if (!disk_exists)
			return RP_BK_WRITE;
		return is_noupgrade ? RP_BK_REPOCNEW : RP_BK_WRITE;
	}
	if (!disk_exists)
		return RP_BK_REPOCNEW;
	if (disk_eq_old)
		return RP_BK_WRITE;
	if (new_eq_old)
		return RP_BK_KEEP;
	return RP_BK_REPOCNEW;
}

int
rp_backup_decide_remove(int nosave, int disk_exists, int disk_eq_old,
    int is_noupgrade)
{
	if (!disk_exists)
		return RP_BK_NONE;
	if (nosave)
		return RP_BK_DELETE;
	if (is_noupgrade)
		disk_eq_old = 0;
	return disk_eq_old ? RP_BK_DELETE : RP_BK_REPOCSAVE;
}

int
rp_noextract_match(const struct rp_sl *patterns, const char *relpath)
{
	size_t i;
	int skip = 0;

	for (i = 0; i < patterns->n; i++) {
		const char *pat = patterns->v[i];

		if (pat[0] == '!') {
			if (rp_glob(pat + 1, relpath, 0))
				skip = 0;
		} else {
			if (rp_glob(pat, relpath, 0))
				skip = 1;
		}
	}
	return skip;
}

int
rp_patterns_match(const struct rp_sl *patterns, const char *relpath)
{
	size_t i;

	for (i = 0; i < patterns->n; i++)
		if (rp_glob(patterns->v[i], relpath, 0))
			return 1;
	return 0;
}

void
rp_trans_opts_init(struct rp_trans_opts *o)
{
	memset(o, 0, sizeof *o);
	rp_sl_init(&o->overwrite);
}

void
rp_trans_opts_free(struct rp_trans_opts *o)
{
	rp_sl_free(&o->overwrite);
	memset(o, 0, sizeof *o);
}

void
rp_trans_summary_init(struct rp_trans_summary *s)
{
	memset(s, 0, sizeof *s);
}

void
rp_trans_summary_free(struct rp_trans_summary *s)
{
	size_t i;

	if (s == NULL)
		return;
	for (i = 0; i < s->npkgs; i++) {
		free(s->pkgs[i].name);
		free(s->pkgs[i].old_version);
		free(s->pkgs[i].version);
	}
	free(s->pkgs);
	memset(s, 0, sizeof *s);
}

static void
summary_record(struct rp_trans_summary *s, int action, const char *name,
    const char *old_ver, const char *ver)
{
	struct rp_trans_done_pkg *dp;

	if (s == NULL)
		return;
	if (s->npkgs == s->cap) {
		s->cap = s->cap == 0 ? 16 : s->cap * 2;
		s->pkgs = rp_xrealloc(s->pkgs, s->cap * sizeof *s->pkgs);
	}
	dp = &s->pkgs[s->npkgs++];
	dp->action = action;
	dp->name = rp_xstrdup(name);
	dp->old_version = old_ver != NULL ? rp_xstrdup(old_ver) : NULL;
	dp->version = rp_xstrdup(ver);
	switch (action) {
	case RP_ACT_INSTALL: s->ninstalled++; break;
	case RP_ACT_UPGRADE: s->nupgraded++; break;
	case RP_ACT_REINSTALL: s->nreinstalled++; break;
	case RP_ACT_DOWNGRADE: s->ndowngraded++; break;
	case RP_ACT_REMOVE: s->nremoved++; break;
	default: break;
	}
}

/* ---- unfinished transaction log check ---- */

void
rp_trans_check_unfinished(const char *logfile, struct rp_sl *unfinished)
{
	char *data = NULL;
	size_t len = 0, i;
	struct rp_err e;
	struct rp_sl open_pkgs;
	const char *p, *end;

	if (logfile == NULL || access(logfile, R_OK) != 0)
		return;
	if (rp_read_file(logfile, 32u << 20, &data, &len, &e) != 0)
		return;
	rp_sl_init(&open_pkgs);
	p = data;
	end = data + len;
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		size_t n = nl != NULL ? (size_t)(nl - p) : (size_t)(end - p);
		char *line = rp_xstrndup(p, n);
		const char *rb = strstr(line, "] ");

		if (rb != NULL) {
			const char *m = rb + 2;

			if (rp_starts(m, "begin pkg ")) {
				const char *rest = m + 10;
				const char *sp = strchr(rest, ' ');

				if (sp != NULL) {
					const char *nm = sp + 1;
					const char *sp2 = strchr(nm, ' ');
					char *pkg = sp2 != NULL ?
					    rp_xstrndup(nm, (size_t)(sp2 - nm)) :
					    rp_xstrdup(nm);

					if (!rp_sl_has(&open_pkgs, pkg))
						rp_sl_addown(&open_pkgs, pkg);
					else
						free(pkg);
				}
			} else if (rp_starts(m, "end pkg ")) {
				const char *rest = m + 8;
				const char *sp = strchr(rest, ' ');

				if (sp != NULL) {
					const char *nm = sp + 1;
					const char *sp2 = strchr(nm, ' ');
					char *pkg = sp2 != NULL ?
					    rp_xstrndup(nm, (size_t)(sp2 - nm)) :
					    rp_xstrdup(nm);

					for (i = 0; i < open_pkgs.n; i++) {
						if (strcmp(open_pkgs.v[i], pkg)
						    == 0) {
							free(open_pkgs.v[i]);
							if (i + 1 < open_pkgs.n)
								memmove(
								    &open_pkgs.v[i],
								    &open_pkgs.v[i + 1],
								    (open_pkgs.n - i - 1) *
								    sizeof *open_pkgs.v);
							open_pkgs.n--;
							break;
						}
					}
					free(pkg);
				}
			}
		}
		free(line);
		p = nl != NULL ? nl + 1 : end;
	}
	for (i = 0; i < open_pkgs.n; i++)
		rp_sl_add(unfinished, open_pkgs.v[i]);
	rp_sl_free(&open_pkgs);
	free(data);
}

/* ---- helpers ---- */

static char *
root_join(const char *root, const char *rel)
{
	size_t rl = strlen(root);

	while (rl > 1 && root[rl - 1] == '/')
		rl--;
	while (*rel == '/')
		rel++;
	if (rl == 1 && root[0] == '/')
		return rp_xprintf("/%s", rel);
	return rp_xprintf("%.*s/%s", (int)rl, root, rel);
}

static void
add_warn(struct rp_sl *warns, char *msg)
{
	if (warns != NULL)
		rp_sl_addown(warns, msg);
	else
		free(msg);
}

/* Compares disk file against old backup hash (SHA-256 or legacy MD5). */
static int
disk_matches_backup(const char *fullpath, const struct rp_backup_ent *old)
{
	struct rp_err e;

	if (old->is_md5) {
		char md5[33];

		if (rp_md5_file(fullpath, md5, &e) != 0)
			return 0;
		return rp_ieq(md5, old->hash);
	}
	{
		char sha[65];

		if (rp_sha256_file(fullpath, sha, &e) != 0)
			return 0;
		return rp_ieq(sha, old->hash);
	}
}

/* Compares incoming package entry hash with old backup hash (always SHA-256 for Curve). */
static int
new_matches_backup(const struct rp_ent *new_ent,
    const struct rp_backup_ent *old, const char *new_md5)
{
	if (old->is_md5)
		return new_md5 != NULL && rp_ieq(new_md5, old->hash);
	return new_ent != NULL && new_ent->has_sha256 &&
	    rp_ieq(new_ent->sha256, old->hash);
}

static int
disk_matches_ent(const char *fullpath, const struct rp_ent *ent)
{
	struct stat st;

	if (lstat(fullpath, &st) != 0)
		return 0;
	if (ent->type == RP_MT_FILE) {
		char sha[65];
		struct rp_err e;

		if (!S_ISREG(st.st_mode))
			return 0;
		if ((uint64_t)st.st_size != ent->size)
			return 0;
		if (!ent->has_sha256)
			return 0;
		if (rp_sha256_file(fullpath, sha, &e) != 0)
			return 0;
		return strcmp(sha, ent->sha256) == 0;
	}
	if (ent->type == RP_MT_LINK) {
		char buf[4097];
		ssize_t n;

		if (!S_ISLNK(st.st_mode) || ent->link == NULL)
			return 0;
		n = readlink(fullpath, buf, sizeof buf - 1);
		if (n < 0)
			return 0;
		buf[n] = '\0';
		return strcmp(buf, ent->link) == 0;
	}
	return 0;
}

/* ---- safe openat(..., O_NOFOLLOW) path traversal below root ---- */

/*
 * Resolves relative path (normalizing '..' without escaping root) when
 * following an owned directory symlink.
 */
static char *
resolve_symlink_in_root(const char *parent_rel, const char *target)
{
	struct rp_sl comps;
	char *combined;
	const char *p, *q;
	struct rp_buf out;
	size_t i;

	rp_sl_init(&comps);
	if (target[0] == '/')
		combined = rp_xstrdup(target + 1);
	else if (parent_rel[0] == '\0')
		combined = rp_xstrdup(target);
	else
		combined = rp_xprintf("%s/%s", parent_rel, target);

	p = combined;
	while (*p != '\0') {
		while (*p == '/')
			p++;
		if (*p == '\0')
			break;
		q = strchr(p, '/');
		if (q == NULL)
			q = p + strlen(p);
		if (q - p == 1 && p[0] == '.') {
			/* skip */
		} else if (q - p == 2 && p[0] == '.' && p[1] == '.') {
			if (comps.n > 0) {
				free(comps.v[comps.n - 1]);
				comps.n--;
			}
		} else {
			rp_sl_addn(&comps, p, (size_t)(q - p));
		}
		p = q;
	}
	free(combined);

	rp_buf_init(&out);
	for (i = 0; i < comps.n; i++) {
		if (i > 0)
			rp_buf_addc(&out, '/');
		rp_buf_adds(&out, comps.v[i]);
	}
	rp_sl_free(&comps);
	return rp_buf_steal(&out);
}

/*
 * Opens the parent directory of relpath below root_fd using O_NOFOLLOW on
 * every component.  A symlink component is followed ONLY when owned in ldb
 * (or in cur_symlinks) and pointing to a directory inside root.
 * Sets *leaf_out to point into relpath (the final component).
 */
static int
open_parent_safe(int root_fd, const struct rp_localdb *ldb,
    const struct rp_sl *cur_symlinks, const char *relpath, int create_dirs,
    int *dirfd_out, const char **leaf_out, struct rp_err *e)
{
	char *cur_path = rp_xstrdup(relpath);
	int hops = 0;

	for (;;) {
		const char *slash = strrchr(cur_path, '/');
		int fd = dup(root_fd);
		struct rp_buf walked;
		const char *p, *q;
		int restarted = 0;

		if (fd < 0) {
			free(cur_path);
			return rp_err_sys(e, RP_E_SYSTEM, relpath, "dup failed");
		}
		if (slash == NULL) {
			*dirfd_out = fd;
			*leaf_out = strrchr(relpath, '/');
			*leaf_out = *leaf_out != NULL ? *leaf_out + 1 : relpath;
			free(cur_path);
			return 0;
		}
		rp_buf_init(&walked);
		p = cur_path;
		while (p < slash) {
			char *comp;
			int nfd;

			while (*p == '/')
				p++;
			if (p >= slash)
				break;
			q = strchr(p, '/');
			if (q == NULL || q > slash)
				q = slash;
			comp = rp_xstrndup(p, (size_t)(q - p));
			nfd = openat(fd, comp,
			    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
			if (nfd < 0 && errno == ENOENT && create_dirs) {
				if (mkdirat(fd, comp, 0755) == 0 ||
				    errno == EEXIST)
					nfd = openat(fd, comp,
					    O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
					    O_CLOEXEC);
			}
			if (nfd < 0 && (errno == ELOOP || errno == ENOTDIR)) {
				struct stat st;

				if (fstatat(fd, comp, &st,
				    AT_SYMLINK_NOFOLLOW) == 0 &&
				    S_ISLNK(st.st_mode)) {
					char *partial = walked.len > 0 ?
					    rp_xprintf("%s/%s", walked.p, comp) :
					    rp_xstrdup(comp);
					int owned = (ldb != NULL &&
					    rp_localdb_owns_dir_symlink(ldb,
					    partial)) ||
					    (cur_symlinks != NULL &&
					    rp_sl_has(cur_symlinks, partial));

					if (!owned) {
						rp_err_set(e, RP_E_VERIFY,
						    relpath,
						    "path traversal guard: "
						    "unowned symbolic link "
						    "\"%s\" in path", partial);
						free(partial);
						free(comp);
						rp_buf_free(&walked);
						close(fd);
						free(cur_path);
						return RP_E_VERIFY;
					}
					if (++hops > 16) {
						rp_err_set(e, RP_E_VERIFY,
						    relpath,
						    "too many symbolic link "
						    "hops in path");
						free(partial);
						free(comp);
						rp_buf_free(&walked);
						close(fd);
						free(cur_path);
						return RP_E_VERIFY;
					}
					{
						char lbuf[4097];
						ssize_t ln = readlinkat(fd,
						    comp, lbuf,
						    sizeof lbuf - 1);
						char *resolved, *next_path;

						if (ln < 0) {
							rp_err_sys(e,
							    RP_E_SYSTEM,
							    partial,
							    "readlinkat failed");
							free(partial);
							free(comp);
							rp_buf_free(&walked);
							close(fd);
							free(cur_path);
							return RP_E_SYSTEM;
						}
						lbuf[ln] = '\0';
						resolved =
						    resolve_symlink_in_root(
						    walked.len > 0 ? walked.p :
						    "", lbuf);
						next_path = resolved[0] != '\0' ?
						    rp_xprintf("%s%s", resolved,
						    q) : rp_xstrdup(q + 1);
						free(resolved);
						free(partial);
						free(comp);
						rp_buf_free(&walked);
						close(fd);
						free(cur_path);
						cur_path = next_path;
						restarted = 1;
						break;
					}
				}
			}
			if (nfd < 0) {
				rp_err_sys(e, RP_E_SYSTEM, relpath,
				    "cannot traverse directory \"%s\"", comp);
				free(comp);
				rp_buf_free(&walked);
				close(fd);
				free(cur_path);
				return RP_E_SYSTEM;
			}
			close(fd);
			fd = nfd;
			if (walked.len > 0)
				rp_buf_addc(&walked, '/');
			rp_buf_adds(&walked, comp);
			free(comp);
			p = q;
		}
		if (restarted)
			continue;
		rp_buf_free(&walked);
		*dirfd_out = fd;
		*leaf_out = strrchr(relpath, '/');
		*leaf_out = *leaf_out != NULL ? *leaf_out + 1 : relpath;
		free(cur_path);
		return 0;
	}
}

/* ---- file conflict check ---- */

struct incoming_path {
	const char *path;
	const char *pkg;
	int type;
};

static int
ip_cmp(const void *a, const void *b)
{
	return strcmp(((const struct incoming_path *)a)->path,
	    ((const struct incoming_path *)b)->path);
}

static int
pkg_in_remove_or_upgrade(const struct rp_plan *plan, const char *name)
{
	size_t i;

	for (i = 0; i < plan->nremove; i++)
		if (strcmp(plan->remove[i].name, name) == 0)
			return 1;
	for (i = 0; i < plan->ninstall; i++)
		if (strcmp(plan->install[i].meta.name, name) == 0)
			return 1;
	return 0;
}

int
rp_trans_check_file_conflicts(const struct rp_conf *conf,
    const struct rp_localdb *ldb, const struct rp_plan *plan,
    const struct rp_pkgfile *pfs, const char *root,
    const struct rp_sl *overwrite, struct rp_sl *conflicts_out,
    struct rp_err *e)
{
	size_t i, j, total = 0, nip = 0;
	struct incoming_path *ips;

	for (i = 0; i < plan->ninstall; i++)
		total += pfs[i].ents.n;

	/* 1. Package-vs-package conflicts within the transaction. */
	if (total > 0) {
		ips = rp_xmalloc(total * sizeof *ips);
		for (i = 0; i < plan->ninstall; i++) {
			for (j = 0; j < pfs[i].ents.n; j++) {
				const struct rp_ent *en = &pfs[i].ents.e[j];

				if (rp_noextract_match(&conf->noextract,
				    en->path))
					continue;
				ips[nip].path = en->path;
				ips[nip].pkg = plan->install[i].meta.name;
				ips[nip].type = en->type;
				nip++;
			}
		}
		if (nip > 1) {
			qsort(ips, nip, sizeof *ips, ip_cmp);
			for (i = 1; i < nip; i++) {
				if (strcmp(ips[i - 1].path, ips[i].path) != 0)
					continue;
				if (strcmp(ips[i - 1].pkg, ips[i].pkg) == 0)
					continue;
				if (ips[i - 1].type == RP_MT_DIR &&
				    ips[i].type == RP_MT_DIR)
					continue;
				rp_sl_addown(conflicts_out, rp_xprintf(
				    "%s: exists in both %s and %s",
				    ips[i].path, ips[i - 1].pkg, ips[i].pkg));
			}
		}
		free(ips);
	}

	/* 2. Incoming vs staying installed packages & filesystem. */
	for (i = 0; i < plan->ninstall; i++) {
		const char *pname = plan->install[i].meta.name;
		long old_idx = rp_localdb_find(ldb, pname);

		for (j = 0; j < pfs[i].ents.n; j++) {
			const struct rp_ent *en = &pfs[i].ents.e[j];
			long owner;
			char *full;
			struct stat st;

			if (rp_noextract_match(&conf->noextract, en->path))
				continue;

			owner = rp_localdb_owner(ldb, en->path);
			if (en->type == RP_MT_DIR) {
				/*
				 * A directory conflicts only with a
				 * non-directory (an owned symlink to a
				 * directory counts as a directory).
				 */
				full = root_join(root, en->path);
				if (lstat(full, &st) == 0 &&
				    !S_ISDIR(st.st_mode)) {
					int ok_link = 0;

					if (S_ISLNK(st.st_mode) &&
					    rp_localdb_owns_dir_symlink(ldb,
					    en->path)) {
						struct stat tst;

						if (stat(full, &tst) == 0 &&
						    S_ISDIR(tst.st_mode))
							ok_link = 1;
					}
					if (!ok_link && (owner < 0 ||
					    !pkg_in_remove_or_upgrade(plan,
					    ldb->p[owner].meta.name))) {
						rp_sl_addown(conflicts_out,
						    rp_xprintf(
						    "%s: %s exists in "
						    "filesystem as a "
						    "non-directory",
						    pname, en->path));
					}
				}
				free(full);
				continue;
			}

			/* Non-directory entry: check staying owner. */
			if (owner >= 0 &&
			    !pkg_in_remove_or_upgrade(plan,
			    ldb->p[owner].meta.name)) {
				rp_sl_addown(conflicts_out, rp_xprintf(
				    "%s: %s is already owned by %s",
				    pname, en->path, ldb->p[owner].meta.name));
				continue;
			}

			/*
			 * If owned by old version of this package (upgrade) or
			 * a package being removed, no filesystem conflict.
			 */
			if (old_idx >= 0 &&
			    rp_local_pkg_has_file(&ldb->p[old_idx], en->path))
				continue;
			if (owner >= 0 &&
			    pkg_in_remove_or_upgrade(plan,
			    ldb->p[owner].meta.name))
				continue;

			/* Check unowned filesystem path. */
			full = root_join(root, en->path);
			if (lstat(full, &st) == 0) {
				if (S_ISDIR(st.st_mode)) {
					rp_sl_addown(conflicts_out, rp_xprintf(
					    "%s: %s exists in filesystem as a "
					    "directory", pname, en->path));
				} else if (overwrite != NULL &&
				    rp_patterns_match(overwrite, en->path)) {
					/* allowed by --overwrite */
				} else if (disk_matches_ent(full, en)) {
					/* identical file or symlink */
				} else {
					rp_sl_addown(conflicts_out, rp_xprintf(
					    "%s: %s exists in filesystem "
					    "(unowned)", pname, en->path));
				}
			}
			free(full);
		}
	}

	if (conflicts_out->n > 0)
		return rp_err_set(e, RP_E_SYSTEM, NULL,
		    "found %lu file conflict%s; transaction aborted",
		    (unsigned long)conflicts_out->n,
		    conflicts_out->n == 1 ? "" : "s");
	return 0;
}

/* ---- extraction of one package ---- */

static int
write_reg_atomic_at(int dirfd, const char *leaf, struct archive *a,
    const struct rp_ent *en, int is_root, unsigned long *seq, struct rp_err *e)
{
	char tmp[128];
	int fd = -1, rc = 0;
	char buf[65536];
	la_ssize_t n;

	for (;;) {
		snprintf(tmp, sizeof tmp, ".repoc-%ld-%lu", (long)getpid(),
		    (*seq)++);
		fd = openat(dirfd, tmp,
		    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (fd >= 0)
			break;
		if (errno != EEXIST)
			return rp_err_sys(e, RP_E_SYSTEM, en->path,
			    "cannot create temporary extraction file");
	}
	while ((n = archive_read_data(a, buf, sizeof buf)) > 0) {
		const char *p = buf;
		size_t rem = (size_t)n;

		while (rem > 0) {
			ssize_t w = write(fd, p, rem);

			if (w < 0) {
				if (errno == EINTR)
					continue;
				rc = rp_err_sys(e, RP_E_SYSTEM, en->path,
				    "write error during extraction");
				break;
			}
			p += w;
			rem -= (size_t)w;
		}
		if (rc != 0)
			break;
	}
	if (rc == 0 && n < 0)
		rc = rp_err_set(e, RP_E_VERIFY, en->path,
		    "archive read error: %s", archive_error_string(a));
	if (rc == 0 && is_root) {
		if (fchown(fd, (uid_t)en->uid, (gid_t)en->gid) != 0)
			rc = rp_err_sys(e, RP_E_SYSTEM, en->path,
			    "fchown failed");
	}
	if (rc == 0 && fchmod(fd, (mode_t)en->mode) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, en->path, "fchmod failed");
	if (rc == 0 && en->time != 0) {
		struct timespec ts[2];

		ts[0].tv_sec = (time_t)en->time;
		ts[0].tv_nsec = 0;
		ts[1].tv_sec = (time_t)en->time;
		ts[1].tv_nsec = 0;
		(void)futimens(fd, ts);
	}
	if (close(fd) != 0 && rc == 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, en->path, "close failed");
	if (rc == 0 && renameat(dirfd, tmp, dirfd, leaf) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, en->path,
		    "rename into place failed");
	if (rc != 0)
		unlinkat(dirfd, tmp, 0);
	return rc;
}

static int
write_symlink_atomic_at(int dirfd, const char *leaf, const char *target,
    unsigned long *seq, const char *relpath, struct rp_err *e)
{
	char tmp[128];

	for (;;) {
		snprintf(tmp, sizeof tmp, ".repoc-%ld-%lu", (long)getpid(),
		    (*seq)++);
		if (symlinkat(target, dirfd, tmp) == 0)
			break;
		if (errno != EEXIST)
			return rp_err_sys(e, RP_E_SYSTEM, relpath,
			    "symlinkat failed");
	}
	if (renameat(dirfd, tmp, dirfd, leaf) != 0) {
		int rc = rp_err_sys(e, RP_E_SYSTEM, relpath,
		    "rename symlink into place failed");

		unlinkat(dirfd, tmp, 0);
		return rc;
	}
	return 0;
}

static int
copy_hardlink_atomic_at(int dirfd, const char *leaf, const char *root,
    const char *hl_target, const struct rp_ent *en, int is_root,
    unsigned long *seq, struct rp_err *e)
{
	char *src = root_join(root, hl_target);
	char tmp[128];
	int sfd, dfd = -1, rc = 0;
	char buf[65536];
	ssize_t n;

	sfd = open(src, O_RDONLY | O_CLOEXEC);
	free(src);
	if (sfd < 0)
		return rp_err_sys(e, RP_E_SYSTEM, en->path,
		    "cannot open hard link target");
	for (;;) {
		snprintf(tmp, sizeof tmp, ".repoc-%ld-%lu", (long)getpid(),
		    (*seq)++);
		dfd = openat(dirfd, tmp,
		    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (dfd >= 0)
			break;
		if (errno != EEXIST) {
			close(sfd);
			return rp_err_sys(e, RP_E_SYSTEM, en->path,
			    "cannot create temporary extraction file");
		}
	}
	while ((n = read(sfd, buf, sizeof buf)) > 0) {
		const char *p = buf;
		size_t rem = (size_t)n;

		while (rem > 0) {
			ssize_t w = write(dfd, p, rem);

			if (w < 0) {
				if (errno == EINTR)
					continue;
				rc = rp_err_sys(e, RP_E_SYSTEM, en->path,
				    "write error");
				break;
			}
			p += w;
			rem -= (size_t)w;
		}
		if (rc != 0)
			break;
	}
	if (rc == 0 && n < 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, en->path, "read error");
	close(sfd);
	if (rc == 0 && is_root)
		(void)fchown(dfd, (uid_t)en->uid, (gid_t)en->gid);
	if (rc == 0)
		(void)fchmod(dfd, (mode_t)en->mode);
	if (close(dfd) != 0 && rc == 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, en->path, "close failed");
	if (rc == 0 && renameat(dirfd, tmp, dirfd, leaf) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, en->path, "rename failed");
	if (rc != 0)
		unlinkat(dirfd, tmp, 0);
	return rc;
}

static int
extract_pkg(const struct rp_conf *conf, const struct rp_localdb *ldb,
    const struct rp_local_pkg *old_pkg, const struct rp_pkgfile *pf,
    const char *pkg_path, const char *root, int *warned_nonroot,
    struct rp_sl *warnings, struct rp_err *e)
{
	char *loc = rp_locale_push();
	struct archive *a;
	struct archive_entry *ae;
	int root_fd, r, rc = 0;
	int is_root = (geteuid() == 0);
	unsigned long seq = 0;
	struct rp_sl cur_symlinks;

	rp_sl_init(&cur_symlinks);
	if (!is_root && warned_nonroot != NULL && !*warned_nonroot) {
		add_warn(warnings, rp_xstrdup(
		    "not running as root: file ownership will not be applied"));
		*warned_nonroot = 1;
	}

	if (rp_mkdir_p(root, 0755, e) != 0) {
		rp_locale_pop(loc);
		return RP_E_SYSTEM;
	}
	root_fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (root_fd < 0) {
		rp_locale_pop(loc);
		return rp_err_sys(e, RP_E_SYSTEM, root,
		    "cannot open root directory");
	}

	a = archive_read_new();
	archive_read_support_filter_all(a);
	archive_read_support_format_tar(a);
	if (archive_read_open_filename(a, pkg_path, 65536) != ARCHIVE_OK) {
		rc = rp_err_set(e, RP_E_VERIFY, pkg_path, "cannot open: %s",
		    archive_error_string(a));
		archive_read_free(a);
		close(root_fd);
		rp_locale_pop(loc);
		return rc;
	}

	while (rc == 0 && (r = archive_read_next_header(a, &ae)) != ARCHIVE_EOF) {
		const char *nm, *leaf = NULL;
		char *clean_path;
		size_t cl;
		mode_t ft;
		const struct rp_ent *en;
		int dirfd = -1;

		if (g_trans_sig != 0) {
			rc = -(128 + (int)g_trans_sig);
			break;
		}
		if (r != ARCHIVE_OK && r != ARCHIVE_WARN) {
			rc = rp_err_set(e, RP_E_VERIFY, pkg_path,
			    "archive error: %s", archive_error_string(a));
			break;
		}
		nm = archive_entry_pathname_utf8(ae);
		if (nm == NULL)
			nm = archive_entry_pathname(ae);
		if (nm == NULL) {
			rc = rp_err_set(e, RP_E_VERIFY, pkg_path,
			    "archive entry has no pathname");
			break;
		}
		/* Skip metadata entries. */
		if (nm[0] == '.') {
			archive_read_data_skip(a);
			continue;
		}
		if (rp_path_check(nm, e) != 0) {
			rc = RP_E_VERIFY;
			break;
		}
		clean_path = rp_xstrdup(nm);
		cl = strlen(clean_path);
		if (cl > 0 && clean_path[cl - 1] == '/')
			clean_path[--cl] = '\0';

		if (rp_noextract_match(&conf->noextract, clean_path)) {
			free(clean_path);
			archive_read_data_skip(a);
			continue;
		}

		en = rp_ents_find(&pf->ents, clean_path);
		ft = archive_entry_filetype(ae);

		rc = open_parent_safe(root_fd, ldb, &cur_symlinks, clean_path,
		    1, &dirfd, &leaf, e);
		if (rc != 0) {
			free(clean_path);
			break;
		}

		if (ft == AE_IFDIR) {
			struct stat st;

			if (fstatat(dirfd, leaf, &st, AT_SYMLINK_NOFOLLOW) != 0) {
				if (mkdirat(dirfd, leaf,
				    en != NULL ? (mode_t)en->mode : 0755) != 0 &&
				    errno != EEXIST) {
					rc = rp_err_sys(e, RP_E_SYSTEM,
					    clean_path, "mkdirat failed");
				} else if (is_root && en != NULL) {
					(void)fchownat(dirfd, leaf,
					    (uid_t)en->uid, (gid_t)en->gid,
					    AT_SYMLINK_NOFOLLOW);
					(void)fchmodat(dirfd, leaf,
					    (mode_t)en->mode, 0);
				} else if (en != NULL) {
					(void)fchmodat(dirfd, leaf,
					    (mode_t)en->mode, 0);
				}
			}
			/* Existing directory keeps its mode and owner. */
		} else if (ft == AE_IFLNK) {
			const char *lt = archive_entry_symlink_utf8(ae);

			if (lt == NULL)
				lt = archive_entry_symlink(ae);
			if (lt == NULL) {
				rc = rp_err_set(e, RP_E_VERIFY, clean_path,
				    "symlink entry has no target");
			} else {
				rc = write_symlink_atomic_at(dirfd, leaf, lt,
				    &seq, clean_path, e);
				if (rc == 0)
					rp_sl_add(&cur_symlinks, clean_path);
			}
		} else if (ft == AE_IFREG ||
		    archive_entry_hardlink(ae) != NULL) {
			const char *hl = archive_entry_hardlink_utf8(ae);
			int is_backup = rp_sl_has(&pf->meta.backup, clean_path);
			int is_noup = rp_patterns_match(&conf->noupgrade,
			    clean_path);
			char *target_leaf = NULL;
			int action = RP_BK_WRITE;

			if (hl == NULL)
				hl = archive_entry_hardlink(ae);

			if (is_backup || is_noup) {
				const struct rp_backup_ent *old_bk =
				    old_pkg != NULL ?
				    rp_local_pkg_find_backup(old_pkg,
				    clean_path) : NULL;
				struct stat dst_st;
				int disk_exists = (fstatat(dirfd, leaf, &dst_st,
				    AT_SYMLINK_NOFOLLOW) == 0);
				int disk_eq_old = 0, new_eq_old = 0;

				if (old_bk != NULL) {
					char *full = root_join(root, clean_path);
					const struct rp_mt_ent *me =
					    pf->has_mtree ?
					    rp_mtree_find(&pf->mtree, clean_path) :
					    NULL;

					if (disk_exists)
						disk_eq_old =
						    disk_matches_backup(full,
						    old_bk);
					new_eq_old = new_matches_backup(en,
					    old_bk,
					    me != NULL && me->has_md5 ?
					    me->md5 : NULL);
					free(full);
				}
				action = rp_backup_decide_install(
				    old_bk != NULL, disk_exists, disk_eq_old,
				    new_eq_old, is_noup);
			}

			if (action == RP_BK_KEEP) {
				archive_read_data_skip(a);
			} else {
				const char *use_leaf = leaf;

				if (action == RP_BK_REPOCNEW) {
					target_leaf = rp_xprintf("%s%s", leaf,
					    RP_BACKUP_NEW_SUFFIX);
					use_leaf = target_leaf;
					add_warn(warnings, rp_xprintf(
					    "%s installed as %s%s", clean_path,
					    clean_path, RP_BACKUP_NEW_SUFFIX));
				}
				if (en == NULL) {
					rc = rp_err_set(e, RP_E_VERIFY,
					    clean_path,
					    "entry missing from verified "
					    "package index");
				} else if (hl != NULL) {
					rc = copy_hardlink_atomic_at(dirfd,
					    use_leaf, root, hl, en, is_root,
					    &seq, e);
				} else {
					rc = write_reg_atomic_at(dirfd,
					    use_leaf, a, en, is_root, &seq, e);
				}
				free(target_leaf);
			}
		} else {
			rc = rp_err_set(e, RP_E_VERIFY, clean_path,
			    "unsupported archive entry type");
		}
		close(dirfd);
		free(clean_path);
	}

	archive_read_free(a);
	close(root_fd);
	rp_sl_free(&cur_symlinks);
	rp_locale_pop(loc);
	return rc;
}

/* ---- removal & upgrade obsolete-file cleanup ---- */

static void
remove_pkg_files(const struct rp_conf *conf, const struct rp_localdb *ldb,
    const struct rp_local_pkg *pkg, const struct rp_local_pkg *keep_pkg,
    const char *root, int nosave, struct rp_sl *warnings)
{
	size_t i;

	for (i = pkg->files.n; i > 0; i--) {
		const char *f = pkg->files.v[i - 1];
		size_t fl = strlen(f);
		int is_dir = (fl > 0 && f[fl - 1] == '/');
		char *rel = is_dir ? rp_xstrndup(f, fl - 1) : rp_xstrdup(f);
		char *full;

		if (keep_pkg != NULL && rp_local_pkg_has_file(keep_pkg, rel)) {
			free(rel);
			continue;
		}
		/* Do not delete a file owned by another staying package. */
		if (!is_dir && ldb != NULL) {
			size_t k;
			int shared = 0;

			for (k = 0; k < ldb->n; k++) {
				if (strcmp(ldb->p[k].meta.name,
				    pkg->meta.name) == 0)
					continue;
				if (rp_local_pkg_has_file(&ldb->p[k], rel)) {
					shared = 1;
					break;
				}
			}
			if (shared) {
				free(rel);
				continue;
			}
		}

		full = root_join(root, rel);
		if (is_dir) {
			(void)rmdir(full);
		} else {
			const struct rp_backup_ent *bk =
			    rp_local_pkg_find_backup(pkg, rel);
			int is_noup = rp_patterns_match(&conf->noupgrade, rel);

			if (bk != NULL || is_noup) {
				struct stat st;
				int disk_exists = (lstat(full, &st) == 0);
				int disk_eq_old = (disk_exists && bk != NULL) ?
				    disk_matches_backup(full, bk) : 0;
				int act = rp_backup_decide_remove(nosave,
				    disk_exists, disk_eq_old, is_noup);

				if (act == RP_BK_REPOCSAVE) {
					char *saved = rp_xprintf("%s%s", full,
					    RP_BACKUP_SAVE_SUFFIX);

					if (rename(full, saved) == 0)
						add_warn(warnings, rp_xprintf(
						    "%s saved as %s%s", rel,
						    rel, RP_BACKUP_SAVE_SUFFIX));
					free(saved);
				} else if (act == RP_BK_DELETE) {
					(void)unlink(full);
				}
			} else {
				(void)unlink(full);
			}
		}
		free(full);
		free(rel);
	}
}

/* ---- recipe-only repository local build ---- */

static int
extract_recipe_archive(const char *src_archive, const char *dst_dir,
    struct rp_err *e)
{
	char *loc = rp_locale_push();
	struct archive *a;
	struct archive_entry *ae;
	int r, rc = 0;

	a = archive_read_new();
	archive_read_support_filter_all(a);
	archive_read_support_format_tar(a);
	if (archive_read_open_filename(a, src_archive, 65536) != ARCHIVE_OK) {
		rc = rp_err_set(e, RP_E_VERIFY, src_archive, "cannot open: %s",
		    archive_error_string(a));
		archive_read_free(a);
		rp_locale_pop(loc);
		return rc;
	}
	while (rc == 0 && (r = archive_read_next_header(a, &ae)) != ARCHIVE_EOF) {
		const char *nm;
		char *outp, *dir;
		mode_t ft;

		if (r != ARCHIVE_OK && r != ARCHIVE_WARN) {
			rc = rp_err_set(e, RP_E_VERIFY, src_archive,
			    "archive error: %s", archive_error_string(a));
			break;
		}
		nm = archive_entry_pathname_utf8(ae);
		if (nm == NULL)
			nm = archive_entry_pathname(ae);
		if (nm == NULL || nm[0] == '.') {
			archive_read_data_skip(a);
			continue;
		}
		if (rp_path_check(nm, e) != 0) {
			rc = RP_E_VERIFY;
			break;
		}
		ft = archive_entry_filetype(ae);
		outp = rp_xprintf("%s/%s", dst_dir, nm);
		if (ft == AE_IFDIR) {
			rc = rp_mkdir_p(outp, 0755, e);
		} else if (ft == AE_IFREG) {
			struct rp_buf b;
			char buf[65536];
			la_ssize_t n;

			dir = rp_dirname(outp);
			rc = rp_mkdir_p(dir, 0755, e);
			free(dir);
			rp_buf_init(&b);
			while (rc == 0 &&
			    (n = archive_read_data(a, buf, sizeof buf)) > 0) {
				if (b.len + (size_t)n > (16u << 20)) {
					rc = rp_err_set(e, RP_E_VERIFY, nm,
					    "recipe archive file exceeds 16 MiB");
					break;
				}
				rp_buf_addn(&b, buf, (size_t)n);
			}
			if (rc == 0 && n < 0)
				rc = rp_err_set(e, RP_E_VERIFY, nm,
				    "archive read error: %s",
				    archive_error_string(a));
			if (rc == 0)
				rc = rp_write_atomic(outp,
				    b.p != NULL ? b.p : "", b.len, 0644, e);
			rp_buf_free(&b);
		} else {
			archive_read_data_skip(a);
		}
		free(outp);
	}
	archive_read_free(a);
	rp_locale_pop(loc);
	return rc;
}

static int
build_from_recipe_entry(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_plan_pkg *it, const char *src_archive,
    const char *cachedir, const char *dbpath, char **built_path_out,
    struct rp_err *e)
{
	char tmpl[] = "/tmp/rp-rec-XXXXXX";
	char *rec_dir = NULL, *out_dir = NULL;
	struct rp_recipe rec;
	struct rp_conf bconf;
	struct rp_driver_opts dopts;
	struct rp_sl outfiles, warns;
	size_t i;
	int found = 0, rc = 0;

	*built_path_out = NULL;
	if (conf->sandbox == NULL ||
	    (strcmp(conf->sandbox, "current") != 0 &&
	    strcmp(conf->sandbox, "podman") != 0))
		return rp_err_set(e, RP_E_BUILD, it->meta.name,
		    "building recipe from recipes-only repository \"%s\" "
		    "requires Sandbox = podman or Sandbox = current",
		    it->meta.repo != NULL ? it->meta.repo : "extra");

	if (mkdtemp(tmpl) == NULL)
		return rp_err_sys(e, RP_E_SYSTEM, "/tmp",
		    "cannot create recipe work directory");

	rec_dir = rp_xprintf("%s/%s/%s", tmpl,
	    it->meta.repo != NULL ? it->meta.repo : "extra",
	    it->meta.base != NULL ? it->meta.base : it->meta.name);
	out_dir = rp_xprintf("%s/pkgdest", tmpl);
	rc = rp_mkdir_p(rec_dir, 0755, e);
	if (rc == 0)
		rc = rp_mkdir_p(out_dir, 0755, e);
	if (rc == 0)
		rc = extract_recipe_archive(src_archive, rec_dir, e);
	if (rc != 0)
		goto out;

	/* Evaluate recipe and check agreement with the signed DB entry. */
	rp_recipe_init(&rec);
	if (strcmp(conf->sandbox, "podman") == 0)
		rc = rp_build_eval_podman(conf, rec_dir, NULL, &rec, e);
	else
		rc = rp_recipe_eval(rec_dir, NULL, &rec, e);
	if (rc != 0) {
		rp_recipe_free(&rec);
		goto out;
	}
	for (i = 0; i < rec.npkgs; i++) {
		if (strcmp(rec.pkgs[i].name, it->meta.name) == 0) {
			found = 1;
			if (strcmp(rec.pkgs[i].meta.version,
			    it->meta.version) != 0)
				rc = rp_err_set(e, RP_E_VERIFY, it->meta.name,
				    "recipe version %s disagrees with database "
				    "entry %s", rec.pkgs[i].meta.version,
				    it->meta.version);
			break;
		}
	}
	if (rc == 0 && !found)
		rc = rp_err_set(e, RP_E_VERIFY, it->meta.name,
		    "recipe archive does not declare package %s",
		    it->meta.name);
	rp_recipe_free(&rec);
	if (rc != 0)
		goto out;

	/* Build with rp_build_driver into out_dir. */
	rp_conf_init(&bconf);
	/* Shallow copy relevant build settings. */
	free(bconf.sandbox);
	bconf.sandbox = rp_xstrdup(conf->sandbox);
	if (conf->image != NULL)
		bconf.image = rp_xstrdup(conf->image);
	if (conf->cpus != NULL)
		bconf.cpus = rp_xstrdup(conf->cpus);
	if (conf->memory != NULL)
		bconf.memory = rp_xstrdup(conf->memory);
	if (conf->pids != NULL)
		bconf.pids = rp_xstrdup(conf->pids);
	if (conf->timeout != NULL)
		bconf.timeout = rp_xstrdup(conf->timeout);
	for (i = 0; i < conf->allow.n; i++)
		rp_sl_add(&bconf.allow, conf->allow.v[i]);
	for (i = 0; i < conf->build.n; i++)
		if (strcmp(conf->build.e[i].key, "PKGDEST") != 0 &&
		    strcmp(conf->build.e[i].key, "BUILDDIR") != 0)
			rp_kv_add(&bconf.build, conf->build.e[i].key,
			    conf->build.e[i].val);
	rp_kv_add(&bconf.build, "PKGDEST", out_dir);
	{
		char *bdir = rp_xprintf("%s/work", tmpl);

		rp_kv_add(&bconf.build, "BUILDDIR", bdir);
		free(bdir);
	}

	memset(&dopts, 0, sizeof dopts);
	dopts.recipe_dir = rec_dir;
	dopts.dbpath = dbpath;
	dopts.sde = (int64_t)time(NULL);
	dopts.force = 1;
	dopts.clean = 1;
	rp_sl_init(&outfiles);
	rp_sl_init(&warns);
	rc = rp_build_driver(&bconf, pol, pol_loaded, &dopts, &outfiles,
	    &warns, e);
	rp_conf_free(&bconf);
	rp_sl_free(&warns);
	if (rc == 0) {
		char *want_prefix = rp_xprintf("%s-%s-", it->meta.name,
		    it->meta.version);

		for (i = 0; i < outfiles.n; i++) {
			const char *bn = rp_basename(outfiles.v[i]);

			if (rp_starts(bn, want_prefix)) {
				char *dst = rp_xprintf("%s/%s", cachedir, bn);
				char *data = NULL;
				size_t dlen = 0;

				rc = rp_read_file(outfiles.v[i],
				    (size_t)256 << 20, &data, &dlen, e);
				if (rc == 0)
					rc = rp_write_atomic(dst, data, dlen,
					    0644, e);
				free(data);
				if (rc == 0)
					*built_path_out = dst;
				else
					free(dst);
				break;
			}
		}
		free(want_prefix);
		if (rc == 0 && *built_path_out == NULL)
			rc = rp_err_set(e, RP_E_BUILD, it->meta.name,
			    "build produced no package file for %s",
			    it->meta.name);
	}
	rp_sl_free(&outfiles);

out:
	free(rec_dir);
	free(out_dir);
	rp_build_rm_tree(tmpl);
	return rc;
}

/* ---- second license check & DB agreement ---- */

static int
licenses_agree(const struct rp_sl *a, const struct rp_sl *b)
{
	size_t i;

	if (a->n != b->n)
		return 0;
	for (i = 0; i < a->n; i++)
		if (strcmp(a->v[i], b->v[i]) != 0)
			return 0;
	return 1;
}

static int
verify_pkg_license_second(const struct rp_conf *conf,
    const struct rp_policy *pol, int pol_loaded, const struct rp_plan_pkg *it,
    const struct rp_pkgfile *pf, struct rp_err *e)
{
	int is_core = it->meta.repo != NULL &&
	    strcmp(it->meta.repo, "core") == 0;

	/* Package .PKGINFO must agree with the signed database entry. */
	if (it->sync_ent != NULL) {
		if (strcmp(pf->meta.name, it->meta.name) != 0 ||
		    strcmp(pf->meta.version, it->meta.version) != 0)
			return rp_err_set(e, RP_E_VERIFY, it->meta.name,
			    "package metadata (%s %s) disagrees with database "
			    "entry (%s %s)", pf->meta.name, pf->meta.version,
			    it->meta.name, it->meta.version);
		if (it->meta.license.n > 0 &&
		    !licenses_agree(&pf->meta.license, &it->meta.license))
			return rp_err_set(e, RP_E_VERIFY, it->meta.name,
			    "package .PKGINFO license disagrees with database "
			    "entry");
	}
	if (!pol_loaded)
		return 0;
	{
		struct rp_verdict v;
		int scope_used = 0, rc;

		rp_verdict_init(&v);
		rc = rp_policy_check_licenses(pol, pf->meta.name,
		    &pf->meta.license, is_core ? NULL : &conf->allow, is_core,
		    is_core ? 0 : RP_SPDX_FOREIGN, &v, &scope_used, e);
		rp_verdict_free(&v);
		return rc;
	}
}

/* ---- main transaction runner ---- */

static void
fire_hook(const struct rp_trans_opts *to, const char *step, const char *pkg)
{
	if (to->step_hook != NULL)
		to->step_hook(step, pkg, to->step_ctx);
}

int
rp_trans_run(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_truststore *ts, struct rp_localdb *ldb,
    const struct rp_plan *plan, const struct rp_trans_opts *to,
    struct rp_sl *warnings_out, struct rp_err *e)
{
	char *lock_path = NULL;
	char **pkg_paths = NULL;
	struct rp_sl *validations = NULL;
	struct rp_pkgfile *pfs = NULL;
	size_t i, npfs = 0, step_idx = 0, total_steps = 0;
	int have_lock = 0, rc = 0;
	int warned_nonroot = 0, warned_nochroot = 0;
	struct sigaction sa_new, sa_old_int, sa_old_term;
	int sigs_installed = 0;

	/* Root "/" requires root privilege before starting. */
	if (strcmp(to->root, "/") == 0 && geteuid() != 0 && !to->downloadonly)
		return rp_err_set(e, RP_E_SYSTEM, to->root,
		    "you must be root to modify /");

	/* HoldPkg check: refused if --noconfirm is set. */
	for (i = 0; i < plan->nremove; i++) {
		if (plan->remove[i].is_holdpkg && to->noconfirm)
			return rp_err_set(e, RP_E_RESOLVE,
			    plan->remove[i].name,
			    "%s is in HoldPkg and cannot be removed with "
			    "--noconfirm", plan->remove[i].name);
	}

	/* Ensure dbpath & log dir exist. */
	rc = rp_mkdir_p(to->dbpath, 0755, e);
	if (rc != 0)
		return rc;
	if (to->logfile != NULL) {
		char *ldir = rp_dirname(to->logfile);

		(void)rp_mkdir_p(ldir, 0755, NULL);
		free(ldir);
	}

	/* Step 1: Lock. */
	lock_path = rp_xprintf("%s/db.lck", to->dbpath);
	rc = rp_lock_take_client(lock_path, to->remove_stale_lock, e);
	if (rc != 0) {
		free(lock_path);
		return rc;
	}
	have_lock = 1;
	fire_hook(to, "lock", NULL);

	/* Clean any crashed localdb temp dirs and report unfinished log entries. */
	{
		struct rp_sl cleaned, unfin;

		rp_sl_init(&cleaned);
		rp_sl_init(&unfin);
		rp_localdb_cleanup_temps(to->dbpath, &cleaned);
		for (i = 0; i < cleaned.n; i++)
			add_warn(warnings_out, rp_xprintf(
			    "removed leftover temporary database directory %s",
			    cleaned.v[i]));
		rp_trans_check_unfinished(to->logfile, &unfin);
		for (i = 0; i < unfin.n; i++)
			add_warn(warnings_out, rp_xprintf(
			    "previous transaction did not finish for %s; "
			    "reinstall it with --overwrite if files are "
			    "damaged", unfin.v[i]));
		rp_sl_free(&cleaned);
		rp_sl_free(&unfin);
	}

	/* Step 2: Confirm (if callback provided and not --noconfirm). */
	if (!to->noconfirm && to->confirm != NULL) {
		if (!to->confirm(plan, to->confirm_ctx)) {
			rc = rp_err_set(e, RP_E_FAIL, NULL,
			    "transaction cancelled by user");
			goto out;
		}
	}

	/* Step 3: Fetch missing sync packages into cachedir & verify sig+sha256. */
	if (plan->ninstall > 0) {
		pkg_paths = rp_xcalloc(plan->ninstall, sizeof *pkg_paths);
		validations = rp_xcalloc(plan->ninstall, sizeof *validations);
		for (i = 0; i < plan->ninstall; i++)
			rp_sl_init(&validations[i]);
	}

	for (i = 0; i < plan->ninstall; i++) {
		const struct rp_plan_pkg *it = &plan->install[i];

		if (it->local_file != NULL) {
			/* -U local package file: apply LocalFileSigLevel. */
			int siglvl = rp_sync_effective_siglevel(conf, NULL,
			    RP_SIG_PACKAGE, 1);
			int sigst = RP_SIG_SKIPPED;

			if (siglvl == RP_SIG_REQUIRED ||
			    (siglvl == RP_SIG_OPTIONAL && ts != NULL &&
			    ts->nkeys > 0)) {
				rc = rp_sig_check_file(ts, siglvl,
				    it->local_file, NULL, NULL, 0, &sigst, e);
				if (rc != 0)
					goto out;
			}
			pkg_paths[i] = rp_xstrdup(it->local_file);
			if (sigst == RP_SIG_VERIFIED)
				rp_sl_add(&validations[i],
				    RP_VALIDATION_ED25519);
			else
				rp_sl_add(&validations[i], "none");
		} else if (it->sync_ent != NULL) {
			char *fetched = NULL;

			rc = rp_sync_fetch_pkg(conf, ts, to->cachedir,
			    to->arch, it->meta.repo, it->sync_ent, &fetched,
			    &validations[i], e);
			if (rc != 0)
				goto out;
			if (it->is_recipe) {
				char *built = NULL;

				rc = build_from_recipe_entry(conf, pol,
				    pol_loaded, it, fetched, to->cachedir,
				    to->dbpath, &built, e);
				free(fetched);
				if (rc != 0)
					goto out;
				pkg_paths[i] = built;
			} else {
				pkg_paths[i] = fetched;
			}
		} else {
			rc = rp_err_set(e, RP_E_FAIL, it->meta.name,
			    "plan entry has neither local file nor sync entry");
			goto out;
		}
	}

	if (to->downloadonly)
		goto out;

	/* Step 4: Integrity pass — verify EVERY package before changing anything. */
	if (plan->ninstall > 0)
		pfs = rp_xcalloc(plan->ninstall, sizeof *pfs);
	for (i = 0; i < plan->ninstall; i++) {
		rc = rp_pkg_read(pkg_paths[i], 0, NULL, NULL, &pfs[i], e);
		if (rc != 0)
			goto out;
		npfs = i + 1;
		/* If mtree was present & verified, ensure sha256 validation is recorded. */
		if (pfs[i].has_mtree && !rp_sl_has(&validations[i], "sha256") &&
		    plan->install[i].sync_ent != NULL)
			rp_sl_add(&validations[i], "sha256");
		/* Second license check + DB-vs-PKGINFO agreement. */
		rc = verify_pkg_license_second(conf, pol, pol_loaded,
		    &plan->install[i], &pfs[i], e);
		if (rc != 0)
			goto out;
	}
	fire_hook(to, "verify", NULL);

	/* Step 5: File conflicts check (unless --dbonly). */
	if (!to->dbonly && plan->ninstall > 0) {
		struct rp_sl conflicts;

		rp_sl_init(&conflicts);
		rc = rp_trans_check_file_conflicts(conf, ldb, plan, pfs,
		    to->root, &to->overwrite, &conflicts, e);
		if (rc != 0) {
			for (i = 0; i < conflicts.n; i++)
				add_warn(warnings_out, rp_xprintf(
				    "conflict: %s", conflicts.v[i]));
			rp_sl_free(&conflicts);
			goto out;
		}
		rp_sl_free(&conflicts);
	}
	fire_hook(to, "conflicts", NULL);

	/* Install signal handlers for graceful interruption. */
	g_trans_sig = 0;
	memset(&sa_new, 0, sizeof sa_new);
	sa_new.sa_handler = on_trans_signal;
	sigemptyset(&sa_new.sa_mask);
	sigaction(SIGINT, &sa_new, &sa_old_int);
	sigaction(SIGTERM, &sa_new, &sa_old_term);
	sigs_installed = 1;

	/* Step 6: Log begin. */
	if (to->logfile != NULL)
		(void)rp_log_append(to->logfile, "begin transaction");

	for (i = 0; i < plan->nremove; i++)
		if (rp_localdb_find(ldb, plan->remove[i].name) >= 0)
			total_steps++;
	total_steps += plan->ninstall;

	/* Step 7a: Removals (in plan->remove order). */
	for (i = 0; i < plan->nremove; i++) {
		const struct rp_plan_rm *rm = &plan->remove[i];
		long lidx = rp_localdb_find(ldb, rm->name);
		struct rp_local_pkg saved_old;
		char *inst_txt = NULL;
		size_t inst_len = 0;

		if (g_trans_sig != 0) {
			rc = -(128 + (int)g_trans_sig);
			goto interrupted;
		}
		if (lidx < 0)
			continue;
		rp_local_pkg_copy(&saved_old, &ldb->p[lidx]);
		if (to->logfile != NULL)
			(void)rp_log_append(to->logfile, "begin pkg remove %s %s",
			    rm->name, rm->version);
		step_idx++;
		if (!to->quiet && to->progress != NULL)
			to->progress(step_idx, total_steps, RP_ACT_REMOVE,
			    rm->name, NULL, saved_old.meta.version,
			    to->progress_ctx);

		if (!to->noscriptlet && !to->dbonly && saved_old.has_install) {
			struct rp_err ie;

			(void)rp_localdb_read_install(to->dbpath, &saved_old,
			    &inst_txt, &inst_len, &ie);
		}

		/* pre_remove: failure stops package and transaction. */
		fire_hook(to, "pre_scriptlet", rm->name);
		if (!to->noscriptlet && !to->dbonly && inst_txt != NULL) {
			rc = rp_scriptlet_run(to->root, inst_txt, "pre_remove",
			    saved_old.meta.version, NULL, to->logfile,
			    &warned_nochroot, &g_trans_sig, e);
			if (rc != 0) {
				free(inst_txt);
				rp_local_pkg_free(&saved_old);
				goto out;
			}
		}

		/* Remove files (unless --dbonly). */
		fire_hook(to, "remove", rm->name);
		if (!to->dbonly)
			remove_pkg_files(conf, ldb, &saved_old, NULL, to->root,
			    to->nosave, warnings_out);

		/* Remove local DB entry. */
		fire_hook(to, "localdb", rm->name);
		rc = rp_localdb_remove_pkg(ldb, to->dbpath, rm->name, e);
		if (rc != 0) {
			free(inst_txt);
			rp_local_pkg_free(&saved_old);
			goto out;
		}

		/* post_remove: non-zero produces warning and continues. */
		fire_hook(to, "post_scriptlet", rm->name);
		if (!to->noscriptlet && !to->dbonly && inst_txt != NULL) {
			struct rp_err pe;

			if (rp_scriptlet_run(to->root, inst_txt, "post_remove",
			    saved_old.meta.version, NULL, to->logfile,
			    &warned_nochroot, &g_trans_sig, &pe) != 0)
				add_warn(warnings_out, rp_xprintf("%s: %s",
				    rm->name, pe.msg));
		}

		if (to->logfile != NULL)
			(void)rp_log_append(to->logfile, "end pkg remove %s %s",
			    rm->name, rm->version);
		summary_record(to->summary, RP_ACT_REMOVE, rm->name, NULL,
		    saved_old.meta.version);
		free(inst_txt);
		rp_local_pkg_free(&saved_old);
	}

	/* Step 7b: Upgrades and installations (in topological plan->install order). */
	for (i = 0; i < plan->ninstall; i++) {
		const struct rp_plan_pkg *it = &plan->install[i];
		long lidx = rp_localdb_find(ldb, it->meta.name);
		struct rp_local_pkg old_pkg, new_pkg;
		int has_old = 0, pkg_act = RP_ACT_INSTALL;
		const char *action_word = lidx >= 0 ? "upgrade" : "install";

		if (g_trans_sig != 0) {
			rc = -(128 + (int)g_trans_sig);
			goto interrupted;
		}
		rp_local_pkg_init(&old_pkg);
		if (lidx >= 0) {
			int vc;

			rp_local_pkg_copy(&old_pkg, &ldb->p[lidx]);
			has_old = 1;
			vc = rp_vercmp(it->meta.version, old_pkg.meta.version);
			if (vc > 0)
				pkg_act = RP_ACT_UPGRADE;
			else if (vc == 0)
				pkg_act = RP_ACT_REINSTALL;
			else
				pkg_act = RP_ACT_DOWNGRADE;
		}
		if (to->logfile != NULL)
			(void)rp_log_append(to->logfile, "begin pkg %s %s %s",
			    action_word, it->meta.name, it->meta.version);
		step_idx++;
		if (!to->quiet && to->progress != NULL)
			to->progress(step_idx, total_steps, pkg_act,
			    it->meta.name,
			    has_old ? old_pkg.meta.version : NULL,
			    it->meta.version, to->progress_ctx);

		/* a. pre_install / pre_upgrade */
		fire_hook(to, "pre_scriptlet", it->meta.name);
		if (!to->noscriptlet && !to->dbonly &&
		    pfs[i].install_text != NULL) {
			rc = rp_scriptlet_run(to->root, pfs[i].install_text,
			    has_old ? "pre_upgrade" : "pre_install",
			    it->meta.version,
			    has_old ? old_pkg.meta.version : NULL,
			    to->logfile, &warned_nochroot, &g_trans_sig, e);
			if (rc != 0) {
				rp_local_pkg_free(&old_pkg);
				goto out;
			}
		}

		/* Build new local DB record (needed for obsolete file diff too). */
		rp_local_pkg_from_pkgfile(&pfs[i], (int64_t)time(NULL),
		    it->reason, &validations[i], &new_pkg);

		/* b. Extract files (unless --dbonly) */
		fire_hook(to, "extract", it->meta.name);
		if (!to->dbonly) {
			rc = extract_pkg(conf, ldb, has_old ? &old_pkg : NULL,
			    &pfs[i], pkg_paths[i], to->root, &warned_nonroot,
			    warnings_out, e);
			if (rc != 0) {
				rp_local_pkg_free(&new_pkg);
				rp_local_pkg_free(&old_pkg);
				if (rc < -128)
					goto interrupted;
				goto out;
			}
			/* Remove obsolete files from old version on upgrade. */
			if (has_old)
				remove_pkg_files(conf, ldb, &old_pkg, &new_pkg,
				    to->root, to->nosave, warnings_out);
		}

		/* c. Write local database entry atomically. */
		fire_hook(to, "localdb", it->meta.name);
		rc = rp_localdb_write_pkg(ldb, to->dbpath, &new_pkg,
		    pfs[i].has_mtree ? pfs[i].mtree_gz : NULL,
		    pfs[i].has_mtree ? pfs[i].mtree_gz_len : 0,
		    pfs[i].install_text,
		    has_old ? old_pkg.dir_name : NULL, e);
		rp_local_pkg_free(&new_pkg);
		if (rc != 0) {
			rp_local_pkg_free(&old_pkg);
			goto out;
		}

		/* d. post_install / post_upgrade: warn and continue on failure. */
		fire_hook(to, "post_scriptlet", it->meta.name);
		if (!to->noscriptlet && !to->dbonly &&
		    pfs[i].install_text != NULL) {
			struct rp_err pe;

			if (rp_scriptlet_run(to->root, pfs[i].install_text,
			    has_old ? "post_upgrade" : "post_install",
			    it->meta.version,
			    has_old ? old_pkg.meta.version : NULL,
			    to->logfile, &warned_nochroot, &g_trans_sig,
			    &pe) != 0)
				add_warn(warnings_out, rp_xprintf("%s: %s",
				    it->meta.name, pe.msg));
		}

		if (to->logfile != NULL)
			(void)rp_log_append(to->logfile, "end pkg %s %s %s",
			    action_word, it->meta.name, it->meta.version);
		summary_record(to->summary, pkg_act, it->meta.name,
		    has_old ? old_pkg.meta.version : NULL, it->meta.version);
		rp_local_pkg_free(&old_pkg);
	}

	/* Step 8: Log end. */
	if (to->logfile != NULL)
		(void)rp_log_append(to->logfile, "end transaction");
	goto out;

interrupted:
	if (to->logfile != NULL)
		(void)rp_log_append(to->logfile, "interrupted (signal %d)",
		    (int)g_trans_sig);
	rp_err_set(e, rc, NULL, "transaction interrupted by signal %d",
	    (int)g_trans_sig);

out:
	if (sigs_installed) {
		sigaction(SIGINT, &sa_old_int, NULL);
		sigaction(SIGTERM, &sa_old_term, NULL);
	}
	if (pfs != NULL) {
		for (i = 0; i < npfs; i++)
			rp_pkgfile_free(&pfs[i]);
		free(pfs);
	}
	if (pkg_paths != NULL) {
		for (i = 0; i < plan->ninstall; i++)
			free(pkg_paths[i]);
		free(pkg_paths);
	}
	if (validations != NULL) {
		for (i = 0; i < plan->ninstall; i++)
			rp_sl_free(&validations[i]);
		free(validations);
	}
	if (have_lock)
		rp_lock_release(lock_path);
	free(lock_path);
	return rc;
}
