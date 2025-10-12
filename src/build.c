/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <archive.h>
#include <archive_entry.h>

#include "build.h"
#include "cmdcommon.h"
#include "fetch.h"
#include "kv.h"
#include "lint.h"
#include "lop.h"
#include "pkg.h"

static const char rp_phase_text[] =
#include "sh_phase.inc"
;

static volatile sig_atomic_t rp_phase_sig;

static void
on_phase_sig(int sig)
{
	rp_phase_sig = sig;
}

/* ---- filesystem helpers ---- */

int
rp_build_rm_tree(const char *path)
{
	struct stat st;

	if (lstat(path, &st) != 0)
		return errno == ENOENT ? 0 : -1;
	if (S_ISDIR(st.st_mode)) {
		DIR *d;
		struct dirent *de;
		int rc = 0;

		chmod(path, 0700);
		d = opendir(path);
		if (d == NULL)
			return -1;
		while ((de = readdir(d)) != NULL) {
			char *sub;

			if (strcmp(de->d_name, ".") == 0 ||
			    strcmp(de->d_name, "..") == 0)
				continue;
			sub = rp_xprintf("%s/%s", path, de->d_name);
			if (rp_build_rm_tree(sub) != 0)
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

static int
chmod_ro_tree(const char *path)
{
	struct stat st;

	if (lstat(path, &st) != 0)
		return -1;
	if (S_ISLNK(st.st_mode))
		return 0;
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
			if (chmod_ro_tree(sub) != 0)
				rc = -1;
			free(sub);
		}
		closedir(d);
		if (chmod(path, 0555) != 0)
			rc = -1;
		return rc;
	}
	return chmod(path, st.st_mode & ~(mode_t)0222);
}

static int
copy_file(const char *src, const char *dst, unsigned mode, struct rp_err *e)
{
	char buf[65536];
	int in, out, rc = 0;
	ssize_t n;

	in = open(src, O_RDONLY | O_CLOEXEC);
	if (in < 0)
		return rp_err_sys(e, RP_E_SYSTEM, src, "cannot open file");
	out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)mode);
	if (out < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, dst, "cannot create file");
		close(in);
		return rc;
	}
	while ((n = read(in, buf, sizeof buf)) > 0) {
		const char *p = buf;
		size_t left = (size_t)n;

		while (left > 0) {
			ssize_t w = write(out, p, left);

			if (w < 0) {
				if (errno == EINTR)
					continue;
				rc = rp_err_sys(e, RP_E_SYSTEM, dst,
				    "write error");
				break;
			}
			p += w;
			left -= (size_t)w;
		}
		if (rc != 0)
			break;
	}
	if (n < 0 && rc == 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, src, "read error");
	if (rc == 0 && fchmod(out, (mode_t)mode) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, dst, "cannot set mode");
	close(in);
	if (close(out) != 0 && rc == 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, dst, "close failed");
	if (rc != 0)
		unlink(dst);
	return rc;
}

static int
move_file(const char *src, const char *dst, struct rp_err *e)
{
	char *dir, *tmpl;
	int in, out, rc = 0;
	char buf[65536];
	ssize_t n;

	if (rename(src, dst) == 0)
		return 0;
	if (errno != EXDEV)
		return rp_err_sys(e, RP_E_SYSTEM, dst, "cannot move package");
	dir = rp_dirname(dst);
	tmpl = rp_xprintf("%s/.repoc-pkg-XXXXXX", dir);
	free(dir);
	out = mkstemp(tmpl);
	if (out < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, dst,
		    "cannot create temporary file");
		free(tmpl);
		return rc;
	}
	in = open(src, O_RDONLY | O_CLOEXEC);
	if (in < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, src, "cannot open file");
		close(out);
		unlink(tmpl);
		free(tmpl);
		return rc;
	}
	while ((n = read(in, buf, sizeof buf)) > 0) {
		const char *p = buf;
		size_t left = (size_t)n;

		while (left > 0) {
			ssize_t w = write(out, p, left);

			if (w < 0) {
				if (errno == EINTR)
					continue;
				rc = rp_err_sys(e, RP_E_SYSTEM, dst,
				    "write error");
				break;
			}
			p += w;
			left -= (size_t)w;
		}
		if (rc != 0)
			break;
	}
	if (n < 0 && rc == 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, src, "read error");
	if (rc == 0 && fchmod(out, 0644) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, dst, "cannot set mode");
	if (rc == 0 && fsync(out) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, dst, "fsync failed");
	close(in);
	if (close(out) != 0 && rc == 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, dst, "close failed");
	if (rc == 0 && rename(tmpl, dst) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, dst, "rename failed");
	if (rc != 0)
		unlink(tmpl);
	else
		unlink(src);
	free(tmpl);
	return rc;
}

static int
copy_dir_tree(const char *src, const char *dst, struct rp_err *e)
{
	DIR *d;
	struct dirent *de;
	int rc = 0;

	if (rp_mkdir_p(dst, 0755, e) != 0)
		return RP_E_SYSTEM;
	d = opendir(src);
	if (d == NULL)
		return rp_err_sys(e, RP_E_SYSTEM, src,
		    "cannot open directory");
	while (rc == 0 && (de = readdir(d)) != NULL) {
		char *sp, *dp;
		struct stat st;

		if (strcmp(de->d_name, ".") == 0 ||
		    strcmp(de->d_name, "..") == 0)
			continue;
		sp = rp_xprintf("%s/%s", src, de->d_name);
		dp = rp_xprintf("%s/%s", dst, de->d_name);
		if (lstat(sp, &st) != 0) {
			rc = rp_err_sys(e, RP_E_SYSTEM, sp, "cannot stat");
		} else if (S_ISDIR(st.st_mode)) {
			rc = copy_dir_tree(sp, dp, e);
		} else if (S_ISREG(st.st_mode)) {
			rc = copy_file(sp, dp,
			    (unsigned)st.st_mode & 0777u, e);
		} else if (S_ISLNK(st.st_mode)) {
			char tgt[4098];
			ssize_t n = readlink(sp, tgt, sizeof tgt - 1);

			if (n < 0) {
				rc = rp_err_sys(e, RP_E_SYSTEM, sp,
				    "cannot read symlink");
			} else {
				tgt[n] = '\0';
				if (symlink(tgt, dp) != 0)
					rc = rp_err_sys(e, RP_E_SYSTEM, dp,
					    "cannot create symlink");
			}
		}
		free(sp);
		free(dp);
	}
	closedir(d);
	return rc;
}

/* ---- source parsing, verification, unpacking ---- */

static int
basename_ok(const char *s)
{
	if (s == NULL || s[0] == '\0')
		return 0;
	if (strcmp(s, ".") == 0 || strcmp(s, "..") == 0)
		return 0;
	if (strchr(s, '/') != NULL)
		return 0;
	return 1;
}

int
rp_source_parse(const char *spec, char **filename, char **url,
    struct rp_err *e)
{
	const char *sep, *u;

	*filename = NULL;
	*url = NULL;
	if (spec == NULL || spec[0] == '\0')
		return rp_err_set(e, RP_E_VERIFY, "source",
		    "empty source entry");
	sep = strstr(spec, "::");
	if (sep != NULL) {
		char *fn = rp_xstrndup(spec, (size_t)(sep - spec));

		u = sep + 2;
		if (!basename_ok(fn) || strstr(u, "://") == NULL) {
			free(fn);
			return rp_err_set(e, RP_E_VERIFY, spec,
			    "malformed source entry");
		}
		*filename = fn;
		*url = rp_xstrdup(u);
		return 0;
	}
	if (strstr(spec, "://") != NULL) {
		const char *end = spec + strlen(spec);
		const char *q = strpbrk(spec, "?#");
		const char *slash;
		char *fn;

		if (q != NULL)
			end = q;
		slash = end;
		while (slash > spec && slash[-1] != '/')
			slash--;
		fn = rp_xstrndup(slash, (size_t)(end - slash));
		if (!basename_ok(fn)) {
			free(fn);
			return rp_err_set(e, RP_E_VERIFY, spec,
			    "cannot determine file name from URL");
		}
		*filename = fn;
		*url = rp_xstrdup(spec);
		return 0;
	}
	if (!basename_ok(spec))
		return rp_err_set(e, RP_E_VERIFY, spec,
		    "bad local source file name");
	*filename = rp_xstrdup(spec);
	return 0;
}

static int
locate_source(const struct rp_recipe *r, const struct rp_conf *conf,
    size_t idx, const char *filename, const char *url, int skip_checksums,
    char **hostpath, struct rp_err *e)
{
	struct stat st;

	*hostpath = NULL;
	if (url == NULL) {
		char *p = rp_xprintf("%s/%s", r->dir, filename);

		if (stat(p, &st) != 0 || !S_ISREG(st.st_mode)) {
			free(p);
			return rp_err_set(e, RP_E_BUILD, filename,
			    "local source file is missing from the recipe "
			    "directory");
		}
		*hostpath = p;
		return 0;
	}
	if (rp_starts(url, "file://")) {
		const char *p = url + 7;

		if (p[0] == '\0' || stat(p, &st) != 0 || !S_ISREG(st.st_mode))
			return rp_err_set(e, RP_E_BUILD, url,
			    "file:// source does not exist or is not a "
			    "regular file");
		*hostpath = rp_xstrdup(p);
		return 0;
	}
	if (rp_starts(url, "https://") || rp_starts(url, "http://")) {
		const char *srcdest = conf != NULL ?
		    rp_conf_build(conf, "SRCDEST") : NULL;
		const char *expected = idx < r->sha256sums.n ?
		    r->sha256sums.v[idx] : NULL;
		int check_sum = !skip_checksums && expected != NULL &&
		    strcmp(expected, "SKIP") != 0;
		struct rp_fetch_opts fo;
		char *p, *tmp = NULL;
		char sha[65];
		int rc;

		if (srcdest == NULL || srcdest[0] == '\0')
			srcdest = "/var/cache/repoc/src";
		if (expected != NULL && strcmp(expected, "SKIP") != 0 &&
		    basename_ok(expected)) {
			p = rp_xprintf("%s/%s", srcdest, expected);
			if (stat(p, &st) == 0 && S_ISREG(st.st_mode)) {
				*hostpath = p;
				return 0;
			}
			free(p);
		}
		p = rp_xprintf("%s/%s", srcdest, filename);
		if (stat(p, &st) == 0 && S_ISREG(st.st_mode)) {
			*hostpath = p;
			return 0;
		}
		free(p);

		rc = rp_mkdir_p(srcdest, 0755, e);
		if (rc != 0)
			return rc;
		memset(&fo, 0, sizeof fo);
		fo.max_bytes = RP_PKG_MAXFILE;
		rc = rp_fetch_to_temp(url, srcdest, &fo, &tmp, NULL, sha,
		    NULL, e);
		if (rc < 0)
			return rc;
		if (rc != RP_FETCH_OK || tmp == NULL) {
			if (tmp != NULL) {
				unlink(tmp);
				free(tmp);
			}
			return rp_err_set(e, RP_E_NETWORK, url,
			    "unexpected download response");
		}
		if (check_sum && strcmp(sha, expected) != 0) {
			unlink(tmp);
			free(tmp);
			return rp_err_set(e, RP_E_VERIFY, filename,
			    "SHA-256 mismatch: expected %s, got %s",
			    expected, sha);
		}
		p = rp_xprintf("%s/%s", srcdest, sha);
		if (rename(tmp, p) != 0) {
			rc = rp_err_sys(e, RP_E_SYSTEM, p,
			    "cannot move fetched source into SRCDEST");
			unlink(tmp);
			free(tmp);
			free(p);
			return rc;
		}
		free(tmp);
		*hostpath = p;
		return 0;
	}
	return rp_err_set(e, RP_E_VERIFY, url,
	    "unsupported source URL scheme");
}

int
rp_build_prepare_sources(const struct rp_recipe *r, const struct rp_conf *conf,
    const char *sources_dir, int skip_checksums, struct rp_err *e)
{
	size_t i;

	if (rp_mkdir_p(sources_dir, 0755, e) != 0)
		return RP_E_SYSTEM;
	for (i = 0; i < r->source.n; i++) {
		char *fn = NULL, *url = NULL, *src = NULL, *dst = NULL;
		char got[65];
		int rc;

		rc = rp_source_parse(r->source.v[i], &fn, &url, e);
		if (rc == 0)
			rc = locate_source(r, conf, i, fn, url, skip_checksums,
			    &src, e);
		if (rc == 0) {
			dst = rp_xprintf("%s/%s", sources_dir, fn);
			rc = copy_file(src, dst, 0644, e);
		}
		if (rc == 0 && !skip_checksums && i < r->sha256sums.n &&
		    strcmp(r->sha256sums.v[i], "SKIP") != 0) {
			rc = rp_sha256_file(dst, got, e);
			if (rc == 0 &&
			    strcmp(got, r->sha256sums.v[i]) != 0) {
				unlink(dst);
				rc = rp_err_set(e, RP_E_VERIFY, fn,
				    "SHA-256 mismatch: expected %s, got %s",
				    r->sha256sums.v[i], got);
			}
		}
		free(fn);
		free(url);
		free(src);
		free(dst);
		if (rc != 0)
			return rc;
	}
	return 0;
}

int
rp_build_geninteg(const struct rp_recipe *r, const struct rp_conf *conf,
    struct rp_buf *out, struct rp_err *e)
{
	size_t i;

	if (r->source.n == 0) {
		rp_buf_adds(out, "sha256sums=''\n");
		return 0;
	}
	rp_buf_adds(out, "sha256sums='");
	for (i = 0; i < r->source.n; i++) {
		char *fn = NULL, *url = NULL, *src = NULL;
		char sum[65];
		int rc;

		rc = rp_source_parse(r->source.v[i], &fn, &url, e);
		if (rc == 0)
			rc = locate_source(r, conf, i, fn, url, 1, &src, e);
		if (rc == 0)
			rc = rp_sha256_file(src, sum, e);
		free(fn);
		free(url);
		free(src);
		if (rc != 0)
			return rc;
		if (i > 0)
			rp_buf_addc(out, '\n');
		rp_buf_adds(out, sum);
	}
	rp_buf_adds(out, "'\n");
	return 0;
}

static int
extract_path_ok(const char *p)
{
	const char *s = p;

	if (p == NULL || p[0] == '\0' || p[0] == '/')
		return 0;
	while (*s != '\0') {
		const char *sl = strchr(s, '/');
		size_t n = sl != NULL ? (size_t)(sl - s) : strlen(s);

		if (n == 2 && s[0] == '.' && s[1] == '.')
			return 0;
		if (sl == NULL)
			break;
		s = sl + 1;
	}
	return 1;
}

static int
try_extract_archive(const char *archive_path, const char *srcdir,
    int *was_archive, struct rp_err *e)
{
	struct archive *a, *ext = NULL;
	struct archive_entry *ent;
	char *oldloc;
	int r, oldcwd = -1, rc = 0;
	size_t nents = 0;
	uint64_t total_bytes = 0;
	const uint64_t max_bytes = (uint64_t)64 << 30;

	*was_archive = 0;
	oldloc = rp_locale_push();
	a = archive_read_new();
	if (a == NULL) {
		rp_locale_pop(oldloc);
		return rp_err_set(e, RP_E_SYSTEM, archive_path,
		    "cannot initialize libarchive");
	}
	archive_read_support_filter_all(a);
	archive_read_support_format_all(a);
	if (archive_read_open_filename(a, archive_path, 65536) != ARCHIVE_OK) {
		archive_read_free(a);
		rp_locale_pop(oldloc);
		return 0; /* not an archive: caller copies unchanged */
	}
	r = archive_read_next_header(a, &ent);
	if (r != ARCHIVE_OK && r != ARCHIVE_EOF) {
		archive_read_free(a);
		rp_locale_pop(oldloc);
		return 0; /* not a recognized archive */
	}
	*was_archive = 1;
	if (r == ARCHIVE_EOF) {
		archive_read_free(a);
		rp_locale_pop(oldloc);
		return 0;
	}
	oldcwd = open(".", O_RDONLY | O_CLOEXEC);
	if (oldcwd < 0 || chdir(srcdir) != 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, srcdir,
		    "cannot change into srcdir");
		goto out;
	}
	ext = archive_write_disk_new();
	if (ext == NULL) {
		rc = rp_err_set(e, RP_E_SYSTEM, srcdir,
		    "cannot initialize libarchive disk writer");
		goto out;
	}
	/* No ARCHIVE_EXTRACT_OWNER: ownership comes from metadata/sandbox. */
	archive_write_disk_set_options(ext,
	    ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM |
	    ARCHIVE_EXTRACT_SECURE_NODOTDOT |
	    ARCHIVE_EXTRACT_SECURE_SYMLINKS |
	    ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS);
	for (;;) {
		const char *p = archive_entry_pathname(ent);
		mode_t ft = archive_entry_filetype(ent);

		nents++;
		if (nents > 1000000u) {
			rc = rp_err_set(e, RP_E_VERIFY, archive_path,
			    "source archive exceeds 1000000 entries");
			break;
		}
		if (!extract_path_ok(p)) {
			rc = rp_err_set(e, RP_E_VERIFY, p != NULL ? p : "",
			    "unsafe path in source archive");
			break;
		}
		if (ft != AE_IFREG && ft != AE_IFDIR && ft != AE_IFLNK) {
			rc = rp_err_set(e, RP_E_VERIFY, p,
			    "unsupported special file in source archive");
			break;
		}
		r = archive_write_header(ext, ent);
		if (r < ARCHIVE_OK) {
			rc = rp_err_set(e, RP_E_BUILD, p,
			    "cannot extract entry: %s",
			    archive_error_string(ext));
			break;
		}
		if (ft == AE_IFREG) {
			const void *blk;
			size_t sz;
			la_int64_t off;

			for (;;) {
				r = archive_read_data_block(a, &blk, &sz, &off);
				if (r == ARCHIVE_EOF)
					break;
				if (r < ARCHIVE_OK) {
					rc = rp_err_set(e, RP_E_BUILD, p,
					    "cannot read archive data: %s",
					    archive_error_string(a));
					break;
				}
				if (sz > max_bytes - total_bytes) {
					rc = rp_err_set(e, RP_E_VERIFY,
					    archive_path,
					    "source archive exceeds 64 GiB");
					break;
				}
				total_bytes += (uint64_t)sz;
				if (archive_write_data_block(ext, blk, sz,
				    off) < ARCHIVE_OK) {
					rc = rp_err_set(e, RP_E_BUILD, p,
					    "cannot write extracted file: %s",
					    archive_error_string(ext));
					break;
				}
			}
			if (rc != 0)
				break;
		}
		if (archive_write_finish_entry(ext) < ARCHIVE_OK) {
			rc = rp_err_set(e, RP_E_BUILD, p,
			    "cannot finish extracted entry: %s",
			    archive_error_string(ext));
			break;
		}
		r = archive_read_next_header(a, &ent);
		if (r == ARCHIVE_EOF)
			break;
		if (r != ARCHIVE_OK) {
			rc = rp_err_set(e, RP_E_BUILD, archive_path,
			    "corrupt source archive: %s",
			    archive_error_string(a));
			break;
		}
	}
out:
	if (ext != NULL)
		archive_write_free(ext);
	archive_read_free(a);
	if (oldcwd >= 0) {
		if (fchdir(oldcwd) != 0 && rc == 0)
			rc = rp_err_sys(e, RP_E_SYSTEM, ".",
			    "cannot restore working directory");
		close(oldcwd);
	}
	rp_locale_pop(oldloc);
	return rc;
}

int
rp_build_unpack_sources(const struct rp_recipe *r, const char *sources_dir,
    const char *srcdir, struct rp_err *e)
{
	size_t i;

	if (rp_mkdir_p(srcdir, 0755, e) != 0)
		return RP_E_SYSTEM;
	for (i = 0; i < r->source.n; i++) {
		char *fn = NULL, *url = NULL, *src, *dst;
		int rc, was_arc = 0;

		rc = rp_source_parse(r->source.v[i], &fn, &url, e);
		free(url);
		if (rc != 0) {
			free(fn);
			return rc;
		}
		src = rp_xprintf("%s/%s", sources_dir, fn);
		dst = rp_xprintf("%s/%s", srcdir, fn);
		if (!rp_sl_has(&r->noextract, fn))
			rc = try_extract_archive(src, srcdir, &was_arc, e);
		if (rc == 0 && !was_arc)
			rc = copy_file(src, dst, 0644, e);
		free(fn);
		free(src);
		free(dst);
		if (rc != 0)
			return rc;
	}
	return 0;
}

/* ---- sandboxed recipe evaluation (Podman) ---- */

int
rp_build_eval_podman(const struct rp_conf *conf, const char *dir,
    const char *podman_bin, struct rp_recipe *r, struct rp_err *e)
{
	char tmpl[] = "/tmp/repoc-eval-XXXXXX";
	char *file, *text = NULL, *rdir = NULL, *odir = NULL, *cid = NULL;
	char *recpath = NULL, *rec = NULL;
	size_t len = 0, reclen = 0;
	struct rp_podman_cfg pcfg;
	struct rp_sandbox_mounts m;
	struct rp_sandbox_env env;
	struct rp_sl cmd;
	struct rp_buf errcap;
	int exit_st = -1, rc;

	rp_recipe_init(r);
	if (conf == NULL || !rp_sandbox_image_ok(conf->image))
		return rp_err_set(e, RP_E_BUILD, "BuildImage",
		    conf == NULL || conf->image == NULL ?
		    "BuildImage is not set" : "BuildImage \"%s\" is not valid",
		    conf != NULL ? conf->image : "");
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
	if (mkdtemp(tmpl) == NULL) {
		free(text);
		return rp_err_sys(e, RP_E_SYSTEM, "/tmp",
		    "cannot create temporary evaluation directory");
	}
	rdir = rp_xprintf("%s/recipe", tmpl);
	odir = rp_xprintf("%s/out", tmpl);
	cid = rp_xprintf("%s/cid", tmpl);
	recpath = rp_xprintf("%s/eval.rec", odir);
	rp_sl_init(&cmd);
	rp_buf_init(&errcap);

	rc = copy_dir_tree(dir, rdir, e);
	if (rc == 0) {
		chmod_ro_tree(rdir);
		rc = rp_mkdir_p(odir, 0755, e);
	}
	if (rc == 0) {
		rp_podman_cfg_from_conf(&pcfg, conf);
		if (podman_bin != NULL)
			pcfg.podman = podman_bin;
		memset(&m, 0, sizeof m);
		m.cidfile = cid;
		m.recipe = rdir;
		m.out = odir;
		rp_sandbox_env_from_conf(&env, conf, 0, 0);
		rp_sl_add(&cmd, "/bin/sh");
		rp_sl_add(&cmd, "-c");
		rp_sl_add(&cmd,
		    "exec /bin/sh -c \"$1\" repoc-harness "
		    "/build/recipe/PKGBUILD override_ ownership varying "
		    ">/dev/null 3>/build/out/eval.rec");
		rp_sl_add(&cmd, "repoc-eval");
		rp_sl_add(&cmd, rp_recipe_harness());

		rc = rp_podman_run(&pcfg, &m, &env, &cmd, 0, &errcap,
		    &exit_st, e);
		if (rc != 0 && exit_st > 0 && exit_st != 124 &&
		    exit_st != 125 && exit_st != 126 && exit_st != 127 &&
		    exit_st != 137 && exit_st != 255) {
			/* Harness exited non-zero: syntax error or bad top-level cmd. */
			char *t = errcap.p != NULL ? errcap.p : "";
			char *nl = strchr(t, '\n');

			if (nl != NULL)
				*nl = '\0';
			rc = rp_err_set(e, RP_E_VERIFY, dir,
			    "evaluating the recipe failed (status %d): %s",
			    exit_st, t);
		}
	}
	if (rc == 0) {
		rc = rp_read_file(recpath, RP_RECIPE_MAXRECORDS, &rec,
		    &reclen, e);
		if (rc != 0) {
			rp_err_set(e, RP_E_VERIFY, dir,
			    "the recipe did not produce evaluation records");
			rc = RP_E_VERIFY;
		}
	}
	if (rc == 0)
		rc = rp_recipe_from_records(dir, text, len, rec, reclen, r, e);

	free(rec);
	free(text);
	free(rdir);
	free(odir);
	free(cid);
	free(recpath);
	rp_sl_free(&cmd);
	rp_buf_free(&errcap);
	rp_build_rm_tree(tmpl);
	return rc;
}

/* ---- running one build phase ---- */

static int
write_fd(int fd, const char *buf, size_t n)
{
	while (n > 0) {
		ssize_t w = write(fd, buf, n);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		buf += w;
		n -= (size_t)w;
	}
	return 0;
}

int
rp_build_run_phase(const char *recipe_dir, const char *srcdir,
    const char *pkgdir, const char *homedir, const char *func,
    const char *logfile, const struct rp_sandbox_env *env,
    int quiet, struct rp_err *e)
{
	int p1[2], p2[2], logfd = -1, status = 0, reaped = 0, rc = 0;
	int open1 = 1, open2 = 1, sig_caught = 0;
	pid_t pid;
	struct rp_sl envl;
	char **envp;
	char *recipe, *argv[9];
	const char *path;
	struct sigaction sa, old_int, old_term;

	logfd = open(logfile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (logfd < 0)
		return rp_err_sys(e, RP_E_SYSTEM, logfile,
		    "cannot create phase log");
	if (pipe(p1) != 0) {
		close(logfd);
		return rp_err_sys(e, RP_E_SYSTEM, func,
		    "cannot create a pipe");
	}
	if (pipe(p2) != 0) {
		close(logfd);
		close(p1[0]);
		close(p1[1]);
		return rp_err_sys(e, RP_E_SYSTEM, func,
		    "cannot create a pipe");
	}
	recipe = rp_xprintf("%s/PKGBUILD", recipe_dir);
	path = getenv("PATH");
	if (path == NULL || path[0] == '\0')
		path = "/usr/bin:/bin";

	rp_sl_init(&envl);
	rp_sl_addown(&envl, rp_xprintf("PATH=%s", path));
	rp_sl_addown(&envl, rp_xprintf("HOME=%s", homedir));
	rp_sl_add(&envl, "LC_ALL=C.UTF-8");
	rp_sl_add(&envl, "TZ=UTC");
	rp_sl_add(&envl, "TERM=dumb");
	if (env != NULL && env->has_sde)
		rp_sl_addown(&envl, rp_xprintf("SOURCE_DATE_EPOCH=%lld",
		    (long long)env->sde));
	rp_sl_addown(&envl, rp_xprintf("srcdir=%s", srcdir));
	rp_sl_addown(&envl, rp_xprintf("pkgdir=%s", pkgdir));
	rp_sl_addown(&envl, rp_xprintf("startdir=%s", recipe_dir));
	if (env != NULL && env->carch != NULL)
		rp_sl_addown(&envl, rp_xprintf("CARCH=%s", env->carch));
	if (env != NULL && env->cflags != NULL)
		rp_sl_addown(&envl, rp_xprintf("CFLAGS=%s", env->cflags));
	if (env != NULL && env->cxxflags != NULL)
		rp_sl_addown(&envl, rp_xprintf("CXXFLAGS=%s", env->cxxflags));
	if (env != NULL && env->ldflags != NULL)
		rp_sl_addown(&envl, rp_xprintf("LDFLAGS=%s", env->ldflags));
	if (env != NULL && env->makeflags != NULL)
		rp_sl_addown(&envl, rp_xprintf("MAKEFLAGS=%s", env->makeflags));

	envp = rp_xmalloc((envl.n + 1) * sizeof *envp);
	{
		size_t i;

		for (i = 0; i < envl.n; i++)
			envp[i] = envl.v[i];
		envp[envl.n] = NULL;
	}
	argv[0] = (char *)"sh";
	argv[1] = (char *)"-c";
	argv[2] = (char *)rp_phase_text;
	argv[3] = (char *)"repoc-phase";
	argv[4] = recipe;
	argv[5] = (char *)srcdir;
	argv[6] = (char *)pkgdir;
	argv[7] = (char *)func;
	argv[8] = NULL;

	rp_phase_sig = 0;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on_phase_sig;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;
	sigaction(SIGINT, &sa, &old_int);
	sigaction(SIGTERM, &sa, &old_term);

	pid = fork();
	if (pid < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, func, "cannot fork");
		close(logfd);
		close(p1[0]);
		close(p1[1]);
		close(p2[0]);
		close(p2[1]);
		sigaction(SIGINT, &old_int, NULL);
		sigaction(SIGTERM, &old_term, NULL);
		free(envp);
		rp_sl_free(&envl);
		free(recipe);
		return rc;
	}
	if (pid == 0) {
		int nul = open("/dev/null", O_RDONLY);
		struct sigaction d;

		memset(&d, 0, sizeof d);
		d.sa_handler = SIG_DFL;
		sigemptyset(&d.sa_mask);
		sigaction(SIGINT, &d, NULL);
		sigaction(SIGTERM, &d, NULL);
		close(logfd);
		close(p1[0]);
		close(p2[0]);
		if (nul >= 0) {
			dup2(nul, 0);
			if (nul > 2)
				close(nul);
		}
		dup2(p1[1], 1);
		dup2(p2[1], 2);
		if (p1[1] > 2)
			close(p1[1]);
		if (p2[1] > 2)
			close(p2[1]);
		execve("/bin/sh", argv, envp);
		_exit(127);
	}
	close(p1[1]);
	close(p2[1]);
	free(envp);
	rp_sl_free(&envl);
	free(recipe);

	while (open1 || open2) {
		struct pollfd pf[2];
		int n = 0, k;
		char buf[8192];

		if (rp_phase_sig != 0) {
			struct timespec ts;
			int t;

			sig_caught = (int)rp_phase_sig;
			kill(pid, SIGTERM);
			ts.tv_sec = 0;
			ts.tv_nsec = 100000000L;
			for (t = 0; t < 20; t++) {
				if (waitpid(pid, &status, WNOHANG) == pid) {
					reaped = 1;
					break;
				}
				nanosleep(&ts, NULL);
			}
			if (!reaped) {
				kill(pid, SIGKILL);
				while (waitpid(pid, &status, 0) < 0 &&
				    errno == EINTR)
					;
				reaped = 1;
			}
			break;
		}
		if (open1) {
			pf[n].fd = p1[0];
			pf[n].events = POLLIN;
			n++;
		}
		if (open2) {
			pf[n].fd = p2[0];
			pf[n].events = POLLIN;
			n++;
		}
		k = poll(pf, (nfds_t)n, 200);
		if (k < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (k == 0)
			continue;
		for (k = 0; k < n; k++) {
			ssize_t r;

			if (!(pf[k].revents & (POLLIN | POLLHUP | POLLERR)))
				continue;
			r = read(pf[k].fd, buf, sizeof buf);
			if (r <= 0) {
				if (pf[k].fd == p1[0])
					open1 = 0;
				else
					open2 = 0;
				continue;
			}
			write_fd(logfd, buf, (size_t)r);
			if (pf[k].fd == p1[0]) {
				if (!quiet)
					write_fd(1, buf, (size_t)r);
			} else {
				write_fd(2, buf, (size_t)r);
			}
		}
	}
	close(p1[0]);
	close(p2[0]);
	close(logfd);
	if (!reaped) {
		while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
			;
	}
	sigaction(SIGINT, &old_int, NULL);
	sigaction(SIGTERM, &old_term, NULL);

	if (sig_caught != 0)
		return rp_err_set(e, -(128 + sig_caught), func,
		    "interrupted by signal %d", sig_caught);
	if (WIFSIGNALED(status))
		return rp_err_set(e, RP_E_BUILD, func,
		    "phase %s() died of signal %d", func, WTERMSIG(status));
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		return rp_err_set(e, RP_E_BUILD, func,
		    "phase %s() failed with status %d", func,
		    WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	return 0;
}

/* ---- worker ---- */

static int
write_result_file(const char *outdir, const struct rp_sl *outfiles,
    struct rp_err *e)
{
	struct rp_buf b;
	char *path = rp_xprintf("%s/result", outdir);
	size_t i;
	int rc;

	rp_buf_init(&b);
	for (i = 0; i < outfiles->n; i++)
		rp_buf_printf(&b, "%s\n", rp_basename(outfiles->v[i]));
	rc = rp_write_atomic(path, b.p != NULL ? b.p : "", b.len, 0644, e);
	rp_buf_free(&b);
	free(path);
	return rc;
}

static void
worker_set_phase(const struct rp_worker_opts *wo, const char *phase)
{
	if (wo->timing != NULL && wo->timing->state_pid > 0)
		rp_lop_state_write(wo->timing->state_pid, wo->timing->pkgbase,
		    wo->timing->version, wo->timing->arch,
		    wo->timing->start_epoch, phase, (int64_t)time(NULL));
}

static void
write_timing_file(const char *outdir, double t_prep, double t_bld,
    double t_chk, double t_pkg)
{
	char *path, *buf;
	struct rp_err ignored;

	if (outdir == NULL)
		return;
	path = rp_xprintf("%s/.timing", outdir);
	buf = rp_xprintf("prepare = %.2f\nbuild = %.2f\ncheck = %.2f\npackage = %.2f\n",
	    t_prep, t_bld, t_chk, t_pkg);
	rp_write_atomic(path, buf, strlen(buf), 0644, &ignored);
	free(buf);
	free(path);
}

static void
read_timing_file(const char *outdir, struct rp_build_timing *t)
{
	char *path = rp_xprintf("%s/.timing", outdir);
	char *data = NULL;
	size_t len = 0;
	struct rp_err ignored;
	struct rp_kv kv;

	if (rp_read_file(path, 4096, &data, &len, &ignored) == 0) {
		if (rp_kv_parse(data, len, path, &kv, &ignored) == 0) {
			const char *v;

			if ((v = rp_kv_get(&kv, "prepare")) != NULL)
				t->prepare_sec = strtod(v, NULL);
			if ((v = rp_kv_get(&kv, "build")) != NULL)
				t->build_sec = strtod(v, NULL);
			if ((v = rp_kv_get(&kv, "check")) != NULL)
				t->check_sec = strtod(v, NULL);
			if ((v = rp_kv_get(&kv, "package")) != NULL)
				t->package_sec = strtod(v, NULL);
			rp_kv_free(&kv);
		}
		free(data);
	}
	unlink(path);
	free(path);
}

int
rp_build_worker(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_recipe *r, const struct rp_worker_opts *wo,
    struct rp_sl *outfiles, struct rp_sl *warnings, struct rp_err *e)
{
	struct rp_sandbox_env env;
	struct rp_build_params bp;
	struct rp_sl installed;
	const char *pk;
	size_t i;
	int rc = 0;
	double t_prep = 0.0, t_bld = 0.0, t_chk = 0.0, t_pkg = 0.0, t0;

	if (rp_mkdir_p(wo->srcdir, 0755, e) != 0 ||
	    rp_mkdir_p(wo->pkgroot, 0755, e) != 0 ||
	    rp_mkdir_p(wo->outdir, 0755, e) != 0 ||
	    rp_mkdir_p(wo->homedir, 0755, e) != 0)
		return RP_E_SYSTEM;

	if (!wo->noextract && !wo->repackage && r->source.n > 0) {
		worker_set_phase(wo, "unpack");
		rc = rp_build_unpack_sources(r, wo->sources_dir, wo->srcdir, e);
		if (rc != 0)
			goto wout;
	}

	rp_sandbox_env_from_conf(&env, conf, 1, wo->sde);
	env.srcdir = wo->srcdir;
	env.pkgdir = wo->pkgroot;
	env.startdir = wo->recipe_dir;

	if (!wo->noextract && !wo->noprepare && !wo->repackage &&
	    r->has_prepare) {
		char *log = rp_xprintf("%s/prepare.log", wo->outdir);

		worker_set_phase(wo, "prepare");
		t0 = rp_lop_mono_now();
		rc = rp_build_run_phase(wo->recipe_dir, wo->srcdir,
		    wo->pkgroot, wo->homedir, "prepare", log, &env,
		    wo->quiet, e);
		t_prep = rp_lop_mono_now() - t0;
		free(log);
		if (rc != 0)
			goto wout;
	}
	if (wo->nobuild)
		goto wout;

	if (!wo->repackage && r->has_build) {
		char *log = rp_xprintf("%s/build.log", wo->outdir);

		worker_set_phase(wo, "build");
		t0 = rp_lop_mono_now();
		rc = rp_build_run_phase(wo->recipe_dir, wo->srcdir,
		    wo->pkgroot, wo->homedir, "build", log, &env,
		    wo->quiet, e);
		t_bld = rp_lop_mono_now() - t0;
		free(log);
		if (rc != 0)
			goto wout;
	}
	if (!wo->repackage && !wo->nocheck && r->has_check) {
		char *log = rp_xprintf("%s/check.log", wo->outdir);

		worker_set_phase(wo, "check");
		t0 = rp_lop_mono_now();
		rc = rp_build_run_phase(wo->recipe_dir, wo->srcdir,
		    wo->pkgroot, wo->homedir, "check", log, &env,
		    wo->quiet, e);
		t_chk = rp_lop_mono_now() - t0;
		free(log);
		if (rc != 0)
			goto wout;
	}

	worker_set_phase(wo, "package");
	t0 = rp_lop_mono_now();
	for (i = 0; i < r->npkgs; i++) {
		const struct rp_rpkg *pk_r = &r->pkgs[i];
		const char *fn = (r->split || pk_r->has_func) ?
		    pk_r->fn : "package";
		char *pdir = rp_xprintf("%s/%s", wo->pkgroot, pk_r->name);
		char *log = rp_xprintf("%s/%s.log", wo->outdir, fn);

		rp_build_rm_tree(pdir);
		rc = rp_mkdir_p(pdir, 0755, e);
		if (rc == 0)
			rc = rp_build_run_phase(wo->recipe_dir, wo->srcdir,
			    pdir, wo->homedir, fn, log, &env, wo->quiet, e);
		free(pdir);
		free(log);
		if (rc != 0) {
			t_pkg = rp_lop_mono_now() - t0;
			goto wout;
		}
	}
	t_pkg = rp_lop_mono_now() - t0;

	if (wo->noarchive)
		goto wout;

	worker_set_phase(wo, "archive");
	memset(&bp, 0, sizeof bp);
	bp.sde = wo->sde;
	pk = rp_conf_build(conf, "PACKAGER");
	if (pk == NULL)
		pk = getenv("PACKAGER");
	bp.packager = pk;
	bp.carch = rp_conf_build(conf, "CARCH");
	bp.conf = conf;
	bp.walk_flags = wo->walk_flags;
	bp.image_digest = wo->image_digest;
	rp_sl_init(&installed);
	if (wo->dbpath != NULL) {
		rc = rp_cmd_installed(wo->dbpath, &installed, e);
		if (rc != 0) {
			rp_sl_free(&installed);
			goto wout;
		}
		bp.installed = &installed;
		bp.dbpath = wo->dbpath;
	}
	if (pol_loaded && pol != NULL) {
		bp.pol = pol;
		bp.repo = wo->repo;
		bp.is_core = wo->repo != NULL && strcmp(wo->repo, "core") == 0;
		bp.allow = conf->allow.n > 0 ? &conf->allow : NULL;
	}
	rc = rp_build_all(r, wo->pkgroot, wo->outdir, &bp, outfiles, warnings,
	    e);
	rp_sl_free(&installed);
	if (rc == 0)
		rc = write_result_file(wo->outdir, outfiles, e);
wout:
	if (wo->timing != NULL) {
		wo->timing->prepare_sec = t_prep;
		wo->timing->build_sec = t_bld;
		wo->timing->check_sec = t_chk;
		wo->timing->package_sec = t_pkg;
	}
	write_timing_file(wo->outdir, t_prep, t_bld, t_chk, t_pkg);
	return rc;
}

/* ---- worker job file (driver -> in-container worker) ---- */

void
rp_worker_job_free(struct rp_worker_job *j)
{
	free(j->sources_dir);
	free(j->srcdir);
	free(j->outdir);
	free(j->homedir);
	free(j->dbpath);
	free(j->repo);
	free(j->digest);
	memset(j, 0, sizeof *j);
}

static int
kv_flag(const struct rp_kv *kv, const char *key)
{
	const char *v = rp_kv_get(kv, key);

	return v != NULL && strcmp(v, "1") == 0;
}

int
rp_worker_job_read(const char *path, struct rp_worker_job *j,
    struct rp_err *e)
{
	char *data = NULL;
	size_t len = 0;
	struct rp_kv kv;
	const char *v;
	int rc;

	memset(j, 0, sizeof *j);
	rc = rp_read_file(path, 65536, &data, &len, e);
	if (rc != 0)
		return rc;
	rc = rp_kv_parse(data, len, path, &kv, e);
	free(data);
	if (rc != 0)
		return rc;
	v = rp_kv_get(&kv, "sources");
	j->sources_dir = rp_xstrdup(v != NULL ? v : "/build/sources");
	v = rp_kv_get(&kv, "srcdir");
	j->srcdir = rp_xstrdup(v != NULL ? v : "/build/src");
	v = rp_kv_get(&kv, "outdir");
	j->outdir = rp_xstrdup(v != NULL ? v : "/build/out");
	v = rp_kv_get(&kv, "homedir");
	j->homedir = rp_xstrdup(v != NULL ? v : "/build/home");
	v = rp_kv_get(&kv, "dbpath");
	if (v != NULL && v[0] != '\0')
		j->dbpath = rp_xstrdup(v);
	v = rp_kv_get(&kv, "repo");
	if (v != NULL && v[0] != '\0')
		j->repo = rp_xstrdup(v);
	v = rp_kv_get(&kv, "image_digest");
	if (v != NULL && v[0] != '\0')
		j->digest = rp_xstrdup(v);

	j->opts.sources_dir = j->sources_dir;
	j->opts.srcdir = j->srcdir;
	j->opts.outdir = j->outdir;
	j->opts.homedir = j->homedir;
	j->opts.dbpath = j->dbpath;
	j->opts.repo = j->repo;
	j->opts.image_digest = j->digest;
	j->opts.walk_flags = kv_flag(&kv, "fs_owner") ? RP_WALK_FS_OWNER : 0;
	j->opts.noextract = kv_flag(&kv, "noextract");
	j->opts.noprepare = kv_flag(&kv, "noprepare");
	j->opts.nobuild = kv_flag(&kv, "nobuild");
	j->opts.nocheck = kv_flag(&kv, "nocheck");
	j->opts.repackage = kv_flag(&kv, "repackage");
	j->opts.noarchive = kv_flag(&kv, "noarchive");
	j->opts.quiet = kv_flag(&kv, "quiet");
	rp_kv_free(&kv);
	return 0;
}

static int
write_worker_files(const struct rp_conf *conf, const char *policy_src,
    const char *outdir, const char *repo, const char *digest,
    const struct rp_driver_opts *o, struct rp_err *e)
{
	struct rp_buf cf, jb;
	char *cfp = rp_xprintf("%s/.worker.conf", outdir);
	char *jbp = rp_xprintf("%s/.worker.job", outdir);
	char *pp = rp_xprintf("%s/.policy.conf", outdir);
	size_t i;
	int have_pol = 0, rc = 0;

	if (policy_src != NULL && access(policy_src, R_OK) == 0) {
		rc = copy_file(policy_src, pp, 0644, e);
		if (rc == 0)
			have_pol = 1;
	}
	if (rc == 0) {
		rp_buf_init(&cf);
		rp_buf_adds(&cf, "[options]\nSandbox = current\n");
		if (have_pol)
			rp_buf_adds(&cf, "PolicyFile = /build/out/.policy.conf\n");
		for (i = 0; i < conf->allow.n; i++)
			rp_buf_printf(&cf, "AllowLicense = %s\n",
			    conf->allow.v[i]);
		rp_buf_adds(&cf, "[build]\n");
		for (i = 0; i < conf->build.n; i++) {
			if (strcmp(conf->build.e[i].key, "PKGDEST") == 0)
				continue;
			rp_buf_printf(&cf, "%s = %s\n", conf->build.e[i].key,
			    conf->build.e[i].val);
		}
		if (rp_conf_build(conf, "PACKAGER") == NULL) {
			const char *pk = getenv("PACKAGER");

			if (pk != NULL && pk[0] != '\0' &&
			    strchr(pk, '\n') == NULL)
				rp_buf_printf(&cf, "PACKAGER = %s\n", pk);
		}
		rp_buf_adds(&cf, "PKGDEST = /build/out\n");
		rc = rp_write_atomic(cfp, cf.p, cf.len, 0644, e);
		rp_buf_free(&cf);
	}
	if (rc == 0) {
		rp_buf_init(&jb);
		rp_buf_adds(&jb, "sources = /build/sources\n");
		rp_buf_adds(&jb, "srcdir = /build/src\n");
		rp_buf_adds(&jb, "outdir = /build/out\n");
		rp_buf_adds(&jb, "homedir = /build/home\n");
		if (repo != NULL && repo[0] != '\0')
			rp_buf_printf(&jb, "repo = %s\n", repo);
		if (digest != NULL && digest[0] != '\0')
			rp_buf_printf(&jb, "image_digest = %s\n", digest);
		if (o->dbpath != NULL && o->dbpath[0] != '\0')
			rp_buf_printf(&jb, "dbpath = %s\n", o->dbpath);
		/* Podman sandbox has a full rootless sub-ID map. */
		rp_buf_adds(&jb, "fs_owner = 1\n");
		rp_buf_printf(&jb, "noextract = %d\n", o->noextract ? 1 : 0);
		rp_buf_printf(&jb, "noprepare = %d\n", o->noprepare ? 1 : 0);
		rp_buf_printf(&jb, "nobuild = %d\n", o->nobuild ? 1 : 0);
		rp_buf_printf(&jb, "nocheck = %d\n", o->nocheck ? 1 : 0);
		rp_buf_printf(&jb, "repackage = %d\n", o->repackage ? 1 : 0);
		rp_buf_printf(&jb, "noarchive = %d\n", o->noarchive ? 1 : 0);
		rp_buf_printf(&jb, "quiet = %d\n", o->quiet ? 1 : 0);
		rc = rp_write_atomic(jbp, jb.p, jb.len, 0644, e);
		rp_buf_free(&jb);
	}
	free(cfp);
	free(jbp);
	free(pp);
	return rc;
}

static void
remove_worker_files(const char *outdir)
{
	char *p;

	p = rp_xprintf("%s/.worker.conf", outdir);
	unlink(p);
	free(p);
	p = rp_xprintf("%s/.worker.job", outdir);
	unlink(p);
	free(p);
	p = rp_xprintf("%s/.policy.conf", outdir);
	unlink(p);
	free(p);
}

static const char *
resolve_policy_path(const struct rp_conf *conf, const char *override)
{
	if (override != NULL)
		return override;
	if (conf->policy_file != NULL)
		return conf->policy_file;
	return RP_DEFAULT_POLICY_DIR "/license-policy.conf";
}

/* ---- driver ---- */

static int
verify_and_deliver(const struct rp_recipe *r, const struct rp_conf *conf,
    const struct rp_policy *pol, int pol_loaded, const char *repo,
    const char *outdir, const char *pkgdest, struct rp_sl *outfiles,
    struct rp_sl *warnings, struct rp_err *e)
{
	char *respath = rp_xprintf("%s/result", outdir);
	char *resdata = NULL;
	size_t reslen = 0, i;
	struct rp_sl names, expected;
	const char *carch = rp_conf_build(conf, "CARCH");
	int is_core = repo != NULL && strcmp(repo, "core") == 0;
	int rc;

	rp_sl_init(&names);
	rp_sl_init(&expected);
	rc = rp_read_file(respath, 1 << 20, &resdata, &reslen, e);
	free(respath);
	if (rc != 0) {
		rp_err_set(e, RP_E_BUILD, outdir,
		    "worker did not write its result file");
		return RP_E_BUILD;
	}
	rp_sl_split_lines(&names, resdata);
	free(resdata);

	for (i = 0; i < r->npkgs; i++) {
		struct rp_pmeta tmp;

		rp_pmeta_copy(&tmp, &r->pkgs[i].meta);
		free(tmp.arch);
		tmp.arch = rp_xstrdup(rp_recipe_pkgarch(r, carch));
		rp_sl_addown(&expected, rp_pmeta_filename(&tmp));
		rp_pmeta_free(&tmp);
	}
	if (names.n != expected.n) {
		rp_err_set(e, RP_E_VERIFY, outdir,
		    "worker produced %lu package(s), expected %lu",
		    (unsigned long)names.n, (unsigned long)expected.n);
		rp_sl_free(&names);
		rp_sl_free(&expected);
		return RP_E_VERIFY;
	}
	for (i = 0; i < names.n; i++) {
		char *p;
		struct rp_pkgfile pf;

		if (!basename_ok(names.v[i]) ||
		    !rp_sl_has(&expected, names.v[i])) {
			rp_err_set(e, RP_E_VERIFY, names.v[i],
			    "unexpected package name from worker");
			rc = RP_E_VERIFY;
			break;
		}
		p = rp_xprintf("%s/%s", outdir, names.v[i]);
		/* Strict -Qk verification: driver does not trust worker. */
		rc = rp_pkg_read(p, RP_PKG_STRICT,
		    pol_loaded ? rp_cmd_keep_cb : NULL,
		    pol_loaded ? (void *)pol : NULL, &pf, e);
		if (rc != 0) {
			free(p);
			break;
		}
		if (pol_loaded && pol != NULL) {
			struct rp_sl errs, warns;
			struct rp_verdict v;
			size_t k;

			rp_sl_init(&errs);
			rp_sl_init(&warns);
			rp_verdict_init(&v);
			rc = rp_lint_package(pol, &pf.meta, &pf.ents,
			    rp_cmd_head_pkg, &pf,
			    conf->allow.n > 0 ? &conf->allow : NULL,
			    is_core, &errs, &warns, &v);
			for (k = 0; k < warns.n; k++)
				rp_sl_add(warnings, warns.v[k]);
			if (rc != 0)
				rp_err_set(e, RP_E_POLICY, names.v[i], "%s",
				    errs.n > 0 ? errs.v[0] :
				    "package policy check failed");
			rp_sl_free(&errs);
			rp_sl_free(&warns);
			rp_verdict_free(&v);
		}
		rp_pkgfile_free(&pf);
		free(p);
		if (rc != 0)
			break;
	}
	if (rc == 0)
		rc = rp_mkdir_p(pkgdest, 0755, e);
	for (i = 0; rc == 0 && i < names.n; i++) {
		char *src = rp_xprintf("%s/%s", outdir, names.v[i]);
		char *dst = rp_xprintf("%s/%s", pkgdest, names.v[i]);

		rc = move_file(src, dst, e);
		if (rc == 0)
			rp_sl_addown(outfiles, dst);
		else
			free(dst);
		free(src);
	}
	rp_sl_free(&names);
	rp_sl_free(&expected);
	return rc;
}

static void
copy_logs(const struct rp_recipe *r, const char *outdir, const char *pkgdest)
{
	DIR *d = opendir(outdir);
	struct dirent *de;

	if (d == NULL)
		return;
	while ((de = readdir(d)) != NULL) {
		char *src, *dst;

		if (!rp_ends(de->d_name, ".log"))
			continue;
		src = rp_xprintf("%s/%s", outdir, de->d_name);
		dst = rp_xprintf("%s/%s-%s-%s", pkgdest, r->pkgbase,
		    r->fullver, de->d_name);
		copy_file(src, dst, 0644, NULL);
		free(src);
		free(dst);
	}
	closedir(d);
}

int
rp_build_driver(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_driver_opts *o, struct rp_sl *outfiles,
    struct rp_sl *warnings, struct rp_err *e)
{
	int use_podman = 0, rc = 0, tracking = 0;
	char real_dir[PATH_MAX], real_work[PATH_MAX];
	char *repo = NULL, *work = NULL;
	char *w_recipe = NULL, *w_sources = NULL, *w_src = NULL;
	char *w_out = NULL, *w_cid = NULL, *w_pkg = NULL, *w_home = NULL;
	struct rp_recipe r;
	struct rp_build_timing timing;
	const char *carch, *pkgdest, *builddir, *pkgarch = NULL;
	double mono_start = 0.0;
	size_t i;

	memset(&timing, 0, sizeof timing);

	rp_recipe_init(&r);
	if (conf->sandbox == NULL)
		return rp_err_set(e, RP_E_BUILD, "Sandbox",
		    "evaluating a recipe runs its code; set Sandbox to "
		    "podman or current");
	if (strcmp(conf->sandbox, "podman") == 0) {
		use_podman = 1;
		if (!rp_sandbox_image_ok(conf->image))
			return rp_err_set(e, RP_E_BUILD, "BuildImage",
			    conf->image == NULL ? "BuildImage is not set" :
			    "BuildImage \"%s\" is not valid", conf->image);
	} else if (strcmp(conf->sandbox, "current") == 0) {
		use_podman = 0;
	} else if (strcmp(conf->sandbox, "userns") == 0) {
		return rp_err_set(e, RP_E_BUILD, "userns",
		    "the user-namespace sandbox backend is not yet "
		    "implemented");
	} else {
		return rp_err_set(e, RP_E_BUILD, conf->sandbox,
		    "unknown Sandbox backend");
	}

	if (realpath(o->recipe_dir, real_dir) == NULL)
		return rp_err_sys(e, RP_E_SYSTEM, o->recipe_dir,
		    "cannot resolve recipe directory");
	repo = rp_cmd_repo_of_dir(real_dir);

	/* Step 2: evaluate recipe inside the selected sandbox. */
	if (use_podman)
		rc = rp_build_eval_podman(conf, real_dir, o->podman_bin,
		    &r, e);
	else
		rc = rp_recipe_eval(real_dir, NULL, &r, e);
	if (rc != 0)
		goto out;

	/* Architecture check unless -A. */
	carch = rp_conf_build(conf, "CARCH");
	if (carch == NULL)
		carch = "x86_64";
	if (!o->ignorearch && !rp_sl_has(&r.arch, carch) &&
	    !rp_sl_has(&r.arch, "any")) {
		rc = rp_err_set(e, RP_E_BUILD, r.pkgbase,
		    "recipe does not support architecture %s (use -A to "
		    "override)", carch);
		goto out;
	}

	/* Step 3: early check for existing target packages unless -f. */
	pkgdest = rp_conf_build(conf, "PKGDEST");
	if (pkgdest == NULL)
		pkgdest = ".";
	if (!o->force && !o->nobuild && !o->noarchive && !o->verifysource) {
		for (i = 0; i < r.npkgs; i++) {
			struct rp_pmeta tmp;
			char *fn, *p;

			rp_pmeta_copy(&tmp, &r.pkgs[i].meta);
			free(tmp.arch);
			tmp.arch = rp_xstrdup(rp_recipe_pkgarch(&r, carch));
			fn = rp_pmeta_filename(&tmp);
			p = rp_xprintf("%s/%s", pkgdest, fn);
			rp_pmeta_free(&tmp);
			free(fn);
			if (access(p, F_OK) == 0) {
				rc = rp_err_set(e, RP_E_FAIL, p,
				    "the package exists; use -f");
				free(p);
				goto out;
			}
			free(p);
		}
	}

	/* Step 1: set up work directory (BUILDDIR/<pkgbase> or private tmp). */
	builddir = rp_conf_build(conf, "BUILDDIR");
	if (builddir != NULL) {
		char *wp = rp_xprintf("%s/%s", builddir, r.pkgbase);

		rc = rp_mkdir_p(wp, 0755, e);
		if (rc != 0) {
			free(wp);
			goto out;
		}
		if (realpath(wp, real_work) == NULL) {
			rc = rp_err_sys(e, RP_E_SYSTEM, wp,
			    "cannot resolve work directory");
			free(wp);
			goto out;
		}
		free(wp);
		work = rp_xstrdup(real_work);
	} else {
		char tmpl[] = "/tmp/repoc-build-XXXXXX";

		if (mkdtemp(tmpl) == NULL) {
			rc = rp_err_sys(e, RP_E_SYSTEM, "/tmp",
			    "cannot create work directory");
			goto out;
		}
		work = rp_xstrdup(tmpl);
	}

	w_recipe = rp_xprintf("%s/recipe", work);
	w_sources = rp_xprintf("%s/sources", work);
	w_src = rp_xprintf("%s/src", work);
	w_out = rp_xprintf("%s/out", work);
	w_cid = rp_xprintf("%s/cid", work);

	/* Stage a fresh read-only copy of the recipe directory. */
	rp_build_rm_tree(w_recipe);
	rc = copy_dir_tree(real_dir, w_recipe, e);
	if (rc != 0)
		goto out;
	chmod_ro_tree(w_recipe);

	if (o->cleanbuild)
		rp_build_rm_tree(w_src);
	if (rp_mkdir_p(w_src, 0755, e) != 0) {
		rc = RP_E_SYSTEM;
		goto out;
	}
	rp_build_rm_tree(w_out);
	if (rp_mkdir_p(w_out, 0755, e) != 0) {
		rc = RP_E_SYSTEM;
		goto out;
	}

	/* Step 4: prepare and verify sources. */
	rp_build_rm_tree(w_sources);
	if (rp_mkdir_p(w_sources, 0755, e) != 0) {
		rc = RP_E_SYSTEM;
		goto out;
	}
	if (!o->repackage && !o->noextract) {
		rc = rp_build_prepare_sources(&r, conf, w_sources,
		    o->skipchecksums, e);
		if (rc != 0)
			goto out;
	}
	chmod_ro_tree(w_sources);
	if (o->verifysource)
		goto out;

	pkgarch = rp_recipe_pkgarch(&r, carch);
	if (!o->nobuild) {
		tracking = 1;
		mono_start = rp_lop_mono_now();
		timing.state_pid = getpid();
		timing.pkgbase = r.pkgbase;
		timing.version = r.fullver;
		timing.arch = pkgarch;
		timing.start_epoch = (int64_t)time(NULL);
		rp_lop_state_write(timing.state_pid, timing.pkgbase,
		    timing.version, timing.arch, timing.start_epoch,
		    use_podman ? "build" : "unpack", timing.start_epoch);
	}

	/* Step 6: run the worker inside the sandbox (podman or current). */
	if (use_podman) {
		struct rp_podman_cfg pcfg;
		struct rp_sandbox_mounts m;
		struct rp_sandbox_env env;
		struct rp_sl cmd;
		char digest[256];
		unsigned rflags = RP_PODMAN_RELAY |
		    (o->quiet ? RP_PODMAN_QUIET : 0);

		rp_podman_cfg_from_conf(&pcfg, conf);
		if (o->podman_bin != NULL)
			pcfg.podman = o->podman_bin;
		rc = rp_podman_image_digest(&pcfg, digest, sizeof digest, e);
		if (rc != 0)
			goto out;
		rc = write_worker_files(conf,
		    pol_loaded ? resolve_policy_path(conf, o->policy_path) : NULL,
		    w_out, repo, digest, o, e);
		if (rc != 0)
			goto out;
		memset(&m, 0, sizeof m);
		m.cidfile = w_cid;
		m.recipe = w_recipe;
		m.sources = w_sources;
		m.src = w_src;
		m.out = w_out;
		if (conf->cachedir != NULL && conf->cachedir[0] == '/' &&
		    access(conf->cachedir, R_OK) == 0)
			m.pkgcache = conf->cachedir;
		rp_sandbox_env_from_conf(&env, conf, 1, o->sde);
		rp_sl_init(&cmd);
		rp_sl_add(&cmd, "repoc-build");
		rp_sl_add(&cmd, "-D");
		rp_sl_add(&cmd, "/build/recipe");
		rp_sl_add(&cmd, "--config");
		rp_sl_add(&cmd, "/build/out/.worker.conf");
		rp_sl_add(&cmd, "--worker");
		rp_sl_add(&cmd, "/build/pkg");
		rp_sl_add(&cmd, "-f");
		rc = rp_podman_run(&pcfg, &m, &env, &cmd, rflags, NULL, NULL,
		    e);
		rp_sl_free(&cmd);
		read_timing_file(w_out, &timing);
		remove_worker_files(w_out);
		if (rc != 0)
			goto out;
	} else {
		struct rp_worker_opts wo;
		struct rp_sl wout;

		w_pkg = rp_xprintf("%s/pkg", work);
		w_home = rp_xprintf("%s/home", work);
		memset(&wo, 0, sizeof wo);
		wo.recipe_dir = w_recipe;
		wo.sources_dir = w_sources;
		wo.srcdir = w_src;
		wo.pkgroot = w_pkg;
		wo.outdir = w_out;
		wo.homedir = w_home;
		wo.dbpath = o->dbpath;
		wo.repo = repo;
		wo.timing = tracking ? &timing : NULL;
		wo.sde = o->sde;
		wo.walk_flags = o->fs_owner ? RP_WALK_FS_OWNER : 0;
		wo.noextract = o->noextract;
		wo.noprepare = o->noprepare;
		wo.nobuild = o->nobuild;
		wo.nocheck = o->nocheck;
		wo.repackage = o->repackage;
		wo.noarchive = o->noarchive;
		wo.quiet = o->quiet;
		rp_sl_init(&wout);
		rc = rp_build_worker(conf, pol, pol_loaded, &r, &wo, &wout,
		    warnings, e);
		rp_sl_free(&wout);
		if (rc != 0)
			goto out;
	}

	if (o->log)
		copy_logs(&r, w_out, pkgdest);

	/* Step 7 & 8: driver verifies worker output strictly, moves to PKGDEST. */
	if (!o->nobuild && !o->noarchive)
		rc = verify_and_deliver(&r, conf, pol, pol_loaded, repo,
		    w_out, pkgdest, outfiles, warnings, e);

out:
	if (tracking) {
		struct rp_lop_rec rec;

		rp_lop_state_remove(timing.state_pid);
		memset(&rec, 0, sizeof rec);
		rec.start_epoch = timing.start_epoch;
		rec.end_epoch = (int64_t)time(NULL);
		rec.pkgbase = r.pkgbase;
		rec.version = r.fullver;
		rec.arch = (char *)(pkgarch != NULL ? pkgarch : "x86_64");
		rec.status = (char *)(rc == 0 ? "ok" : "failed");
		rec.total_sec = rp_lop_mono_now() - mono_start;
		rec.prepare_sec = timing.prepare_sec;
		rec.build_sec = timing.build_sec;
		rec.check_sec = timing.check_sec;
		rec.package_sec = timing.package_sec;
		rp_lop_append(&rec);
	}
	if (o->clean && work != NULL)
		rp_build_rm_tree(work);
	free(w_home);
	free(w_pkg);
	free(w_cid);
	free(w_out);
	free(w_src);
	free(w_sources);
	free(w_recipe);
	free(work);
	free(repo);
	rp_recipe_free(&r);
	return rc;
}
