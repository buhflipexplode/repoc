/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fetch.h"
#include "pkg.h"
#include "sync.h"

int
rp_sync_effective_siglevel(const struct rp_conf *conf, const char *repo,
    int kind, int is_local)
{
	const char *spec = NULL;

	if (is_local) {
		spec = conf->localfilesiglevel;
	} else {
		if (repo != NULL) {
			const struct rp_repo_conf *rc = rp_conf_repo(conf, repo);

			if (rc != NULL && rc->siglevel != NULL)
				spec = rc->siglevel;
		}
		if (spec == NULL)
			spec = conf->siglevel;
	}
	return rp_siglevel_for(spec, kind);
}

static int
hex_digit(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static char *
expand_server(const char *server, const char *repo, const char *arch)
{
	struct rp_buf b;
	const char *p = server;

	rp_buf_init(&b);
	while (*p != '\0') {
		if (rp_starts(p, "$repo")) {
			rp_buf_adds(&b, repo);
			p += 5;
		} else if (rp_starts(p, "$arch")) {
			rp_buf_adds(&b, arch);
			p += 5;
		} else {
			rp_buf_addc(&b, *p++);
		}
	}
	return rp_buf_steal(&b);
}

static char *
percent_decode(const char *s)
{
	struct rp_buf b;

	rp_buf_init(&b);
	for (; *s != '\0'; s++) {
		if (*s == '%' && s[1] != '\0' && s[2] != '\0') {
			int hi = hex_digit((unsigned char)s[1]);
			int lo = hex_digit((unsigned char)s[2]);

			if (hi >= 0 && lo >= 0 && ((hi << 4) | lo) != 0) {
				rp_buf_addc(&b, (hi << 4) | lo);
				s += 2;
				continue;
			}
		}
		rp_buf_addc(&b, *s);
	}
	return rp_buf_steal(&b);
}

static char *
percent_encode_colon(const char *s)
{
	struct rp_buf b;

	rp_buf_init(&b);
	for (; *s != '\0'; s++) {
		if (*s == ':')
			rp_buf_adds(&b, "%3A");
		else
			rp_buf_addc(&b, *s);
	}
	return rp_buf_steal(&b);
}

int
rp_sync_server_parse(const char *server, const char *repo, const char *arch,
    int *is_remote_out, char **base_out, struct rp_err *e)
{
	char *exp = expand_server(server, repo, arch);
	const char *scheme = strstr(exp, "://");
	char *res;
	size_t n;

	*base_out = NULL;
	*is_remote_out = 0;
	if (scheme != NULL) {
		if (rp_starts(exp, "http://") || rp_starts(exp, "https://")) {
			*is_remote_out = 1;
			res = exp;
		} else if (rp_starts(exp, "file://")) {
			res = percent_decode(exp + 7);
			free(exp);
		} else {
			int rc = rp_err_set(e, RP_E_NETWORK, exp,
			    "unsupported Server URL scheme (supported: local "
			    "path, file://, http://, https://)");

			free(exp);
			return rc;
		}
	} else {
		res = exp;
	}
	n = strlen(res);
	while (n > 1 && res[n - 1] == '/') {
		if (*is_remote_out && n >= 3 && res[n - 2] == '/' &&
		    res[n - 3] == ':')
			break;
		res[--n] = '\0';
	}
	*base_out = res;
	return 0;
}

int
rp_sync_server_dir(const char *server, const char *repo, const char *arch,
    char **dir_out, struct rp_err *e)
{
	int is_remote = 0;
	char *base = NULL;
	int rc = rp_sync_server_parse(server, repo, arch, &is_remote, &base, e);

	*dir_out = NULL;
	if (rc != 0)
		return rc;
	if (is_remote) {
		rc = rp_err_set(e, RP_E_NETWORK, base,
		    "expected a local directory or file:// URL");
		free(base);
		return rc;
	}
	*dir_out = base;
	return 0;
}

/* Copies src to a temporary file in dst_dir, computing size and SHA-256. */
static int
copy_to_temp(const char *src, const char *dst_dir, char **tmp_out,
    uint64_t *size_out, char sha256_out[65], struct rp_err *e)
{
	int sfd, dfd, rc = 0;
	char *tmpl;
	char buf[65536];
	ssize_t n;
	uint64_t total = 0;
	struct rp_sha256 *h = NULL;

	*tmp_out = NULL;
	sfd = open(src, O_RDONLY | O_CLOEXEC);
	if (sfd < 0)
		return rp_err_sys(e, RP_E_SYSTEM, src,
		    "cannot open source file");

	tmpl = rp_xprintf("%s/.repoc-fetch-XXXXXX", dst_dir);
	dfd = mkstemp(tmpl);
	if (dfd < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, dst_dir,
		    "cannot create temporary file");
		close(sfd);
		free(tmpl);
		return rc;
	}
	if (sha256_out != NULL)
		h = rp_sha256_new();
	while ((n = read(sfd, buf, sizeof buf)) > 0) {
		const char *p = buf;
		size_t rem = (size_t)n;

		if (h != NULL)
			rp_sha256_update(h, buf, (size_t)n);
		total += (uint64_t)n;
		while (rem > 0) {
			ssize_t w = write(dfd, p, rem);

			if (w < 0) {
				if (errno == EINTR)
					continue;
				rc = rp_err_sys(e, RP_E_SYSTEM, tmpl,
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
		rc = rp_err_sys(e, RP_E_SYSTEM, src, "read error");
	if (rc == 0 && fchmod(dfd, 0644) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, tmpl, "cannot set mode");
	if (rc == 0 && fsync(dfd) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, tmpl, "fsync failed");
	close(sfd);
	if (close(dfd) != 0 && rc == 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, tmpl, "close failed");
	if (h != NULL)
		rp_sha256_final_hex(h, sha256_out);
	if (rc != 0) {
		unlink(tmpl);
		free(tmpl);
		return rc;
	}
	if (size_out != NULL)
		*size_out = total;
	*tmp_out = tmpl;
	return 0;
}

static int
refresh_one_repo(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_truststore *ts, const char *sync_dir,
    const char *arch, const struct rp_repo_conf *rcfg, int files_db, int force,
    struct rp_sl *notes, struct rp_err *e)
{
	const char *repo = rcfg->name;
	const char *ext = files_db ? "files" : "db";
	char *dst = rp_xprintf("%s/%s.%s", sync_dir, repo, ext);
	char *dst_sig = rp_xprintf("%s.sig", dst);
	char *tmp_db = NULL, *tmp_sig = NULL;
	int siglvl = rp_sync_effective_siglevel(conf, repo, RP_SIG_DATABASE, 0);
	int sigst = RP_SIG_SKIPPED;
	int fetched = 0, not_mod = 0, rc = 0;
	size_t s;
	struct rp_err last_e;
	struct stat dst_st;
	time_t ims = 0;

	rp_err_clear(&last_e);
	if (rcfg->servers.n == 0) {
		free(dst);
		free(dst_sig);
		return rp_err_set(e, RP_E_CONFIG, repo,
		    "repository has no Server configured");
	}
	if (!force && stat(dst, &dst_st) == 0 && S_ISREG(dst_st.st_mode))
		ims = dst_st.st_mtime;

	for (s = 0; s < rcfg->servers.n; s++) {
		int is_remote = 0;
		char *base = NULL;

		rc = rp_sync_server_parse(rcfg->servers.v[s], repo, arch,
		    &is_remote, &base, &last_e);
		if (rc != 0)
			continue;

		if (is_remote) {
			struct rp_fetch_opts fo;
			char *url = rp_xprintf("%s/%s.%s", base, repo, ext);
			int frc;

			memset(&fo, 0, sizeof fo);
			fo.max_bytes = RP_DB_MAXFILE;
			fo.if_modified_since = ims;
			frc = rp_fetch_to_temp(url, sync_dir, &fo, &tmp_db,
			    NULL, NULL, NULL, &last_e);
			if (frc == RP_FETCH_NOT_MODIFIED) {
				free(url);
				free(base);
				not_mod = 1;
				fetched = 1;
				break;
			}
			if (frc == RP_FETCH_OK) {
				if (siglvl != RP_SIG_NEVER) {
					struct rp_fetch_opts sfo;
					char *surl = rp_xprintf("%s.sig", url);
					int sfrc;

					memset(&sfo, 0, sizeof sfo);
					sfo.max_bytes = 4096;
					sfo.allow_404 = 1;
					sfrc = rp_fetch_to_temp(surl, sync_dir,
					    &sfo, &tmp_sig, NULL, NULL, NULL,
					    &last_e);
					free(surl);
					if (sfrc < 0) {
						unlink(tmp_db);
						free(tmp_db);
						tmp_db = NULL;
						free(url);
						free(base);
						continue;
					}
				}
				free(url);
				free(base);
				fetched = 1;
				break;
			}
			free(url);
			free(base);
		} else {
			char *src_db = rp_xprintf("%s/%s.%s", base, repo, ext);
			char *src_sig = NULL;

			if (access(src_db, R_OK) != 0) {
				/* Fallback to .<ext>.tar.zst if alias symlink absent. */
				free(src_db);
				src_db = rp_xprintf("%s/%s.%s.tar.zst", base,
				    repo, ext);
			}
			rc = copy_to_temp(src_db, sync_dir, &tmp_db, NULL, NULL,
			    &last_e);
			if (rc == 0) {
				src_sig = rp_xprintf("%s.sig", src_db);
				if (access(src_sig, R_OK) == 0)
					(void)copy_to_temp(src_sig, sync_dir,
					    &tmp_sig, NULL, NULL, NULL);
				free(src_sig);
				free(src_db);
				free(base);
				fetched = 1;
				break;
			}
			free(src_db);
			free(base);
		}
	}
	if (!fetched) {
		if (e != NULL)
			*e = last_e;
		free(dst);
		free(dst_sig);
		return last_e.code != 0 ? last_e.code : RP_E_NETWORK;
	}
	if (not_mod) {
		if (notes != NULL)
			rp_sl_addown(notes, rp_xprintf("%s.%s is up to date",
			    repo, ext));
		free(dst);
		free(dst_sig);
		return 0;
	}

	/* Verify database signature before parsing anything. */
	if (siglvl != RP_SIG_NEVER) {
		char *check_sig = tmp_sig != NULL ? tmp_sig :
		    rp_xprintf("%s.sig", tmp_db);

		rc = rp_sig_check_file(ts, siglvl, tmp_db, check_sig, repo, 0,
		    &sigst, e);
		if (tmp_sig == NULL)
			free(check_sig);
		if (rc != 0)
			goto fail;
		if (sigst == RP_SIG_ABSENT && notes != NULL)
			rp_sl_addown(notes, rp_xprintf(
			    "%s.%s: no signature (SigLevel Optional)",
			    repo, ext));
	}

	/* Parse the database to verify its structure, rollback and closure. */
	{
		struct rp_db new_db;

		rc = rp_db_read(tmp_db, repo, 0, &new_db, e);
		if (rc != 0)
			goto fail;

		/* Rollback check against existing synced DB. */
		if (!files_db && access(dst, R_OK) == 0) {
			struct rp_db old_db;
			struct rp_err oe;

			if (rp_db_read(dst, repo, 0, &old_db, &oe) == 0) {
				rc = rp_db_check_rollback(&old_db, &new_db, e);
				rp_db_free(&old_db);
				if (rc != 0) {
					rp_db_free(&new_db);
					goto fail;
				}
			}
		}

		/* Core closure check (ADR 0031). */
		if (!files_db && strcmp(repo, "core") == 0 && pol_loaded) {
			struct rp_sl report;
			size_t k;

			rp_sl_init(&report);
			rc = rp_db_verify_core(&new_db, pol, NULL, 0, &report,
			    e);
			if (rc != 0) {
				if (notes != NULL) {
					for (k = 0; k < report.n; k++)
						rp_sl_addown(notes,
						    rp_xprintf("closure: %s",
						    report.v[k]));
				}
				rp_sl_free(&report);
				rp_db_free(&new_db);
				goto fail;
			}
			rp_sl_free(&report);
		}
		rp_db_free(&new_db);
	}

	/* Atomically move into place. */
	if (rename(tmp_db, dst) != 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, dst,
		    "cannot move synced database into place");
		goto fail;
	}
	free(tmp_db);
	tmp_db = NULL;
	if (tmp_sig != NULL) {
		if (rename(tmp_sig, dst_sig) != 0)
			unlink(tmp_sig);
		free(tmp_sig);
		tmp_sig = NULL;
	} else {
		unlink(dst_sig);
	}
	free(dst);
	free(dst_sig);
	return 0;

fail:
	if (tmp_db != NULL) {
		unlink(tmp_db);
		free(tmp_db);
	}
	if (tmp_sig != NULL) {
		unlink(tmp_sig);
		free(tmp_sig);
	}
	free(dst);
	free(dst_sig);
	return rc;
}

int
rp_sync_refresh(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_truststore *ts, const char *dbpath,
    const char *arch, int files_db, int force, struct rp_sl *notes,
    struct rp_err *e)
{
	char *sync_dir = rp_xprintf("%s/sync", dbpath);
	size_t i;
	int rc;

	rc = rp_mkdir_p(sync_dir, 0755, e);
	if (rc != 0) {
		free(sync_dir);
		return rc;
	}
	for (i = 0; i < conf->nrepos; i++) {
		if (files_db && pol_loaded &&
		    rp_policy_repo_kind(pol, conf->repos[i].name) ==
		    RP_REPO_RECIPES)
			continue;
		rc = refresh_one_repo(conf, pol, pol_loaded, ts, sync_dir,
		    arch, &conf->repos[i], files_db, force, notes, e);
		if (rc != 0) {
			free(sync_dir);
			return rc;
		}
	}
	free(sync_dir);
	return 0;
}

int
rp_sync_load_dbs(const struct rp_conf *conf, const char *dbpath, int files_db,
    struct rp_db **dbs_out, size_t *ndbs_out, struct rp_sl *warnings,
    struct rp_err *e)
{
	const char *ext = files_db ? "files" : "db";
	struct rp_db *dbs = NULL;
	size_t i;

	*dbs_out = NULL;
	*ndbs_out = 0;
	if (conf->nrepos == 0)
		return 0;
	dbs = rp_xcalloc(conf->nrepos, sizeof *dbs);
	for (i = 0; i < conf->nrepos; i++) {
		const char *repo = conf->repos[i].name;
		char *p = rp_xprintf("%s/sync/%s.%s", dbpath, repo, ext);
		int rc;

		if (access(p, R_OK) != 0) {
			rp_db_init(&dbs[i], repo);
			if (warnings != NULL)
				rp_sl_addown(warnings, rp_xprintf(
				    "database file for '%s' does not exist "
				    "(use '-%cy' to refresh)", repo,
				    files_db ? 'F' : 'S'));
			free(p);
			continue;
		}
		rc = rp_db_read(p, repo, 0, &dbs[i], e);
		free(p);
		if (rc != 0) {
			rp_sync_free_dbs(dbs, i);
			return rc;
		}
	}
	*dbs_out = dbs;
	*ndbs_out = conf->nrepos;
	return 0;
}

void
rp_sync_free_dbs(struct rp_db *dbs, size_t ndbs)
{
	size_t i;

	for (i = 0; i < ndbs; i++)
		rp_db_free(&dbs[i]);
	free(dbs);
}

static int
verify_pkg_artifact(const struct rp_truststore *ts, int siglvl,
    const char *repo, const struct rp_dbent *ent, const char *file_path,
    const char *sig_path, uint64_t fsize, const char sha256[65],
    struct rp_sl *validation_out, struct rp_err *e)
{
	int sigst = RP_SIG_SKIPPED;
	int rc;

	if (siglvl != RP_SIG_NEVER) {
		rc = rp_sig_check_file(ts, siglvl, file_path, sig_path, repo,
		    0, &sigst, e);
		if (rc != 0)
			return rc;
	}
	if (ent->has_csize && fsize != ent->csize)
		return rp_err_set(e, RP_E_VERIFY, ent->filename,
		    "file size mismatch: got %llu, expected %llu",
		    (unsigned long long)fsize, (unsigned long long)ent->csize);
	if (ent->has_sha256 && strcmp(sha256, ent->sha256sum) != 0)
		return rp_err_set(e, RP_E_VERIFY, ent->filename,
		    "SHA-256 mismatch: got %s, expected %s",
		    sha256, ent->sha256sum);
	if (validation_out != NULL) {
		if (ent->has_sha256 && !rp_sl_has(validation_out, "sha256"))
			rp_sl_add(validation_out, "sha256");
		if (sigst == RP_SIG_VERIFIED &&
		    !rp_sl_has(validation_out, RP_VALIDATION_ED25519))
			rp_sl_add(validation_out, RP_VALIDATION_ED25519);
		if (validation_out->n == 0)
			rp_sl_add(validation_out, "none");
	}
	return 0;
}

int
rp_sync_fetch_pkg(const struct rp_conf *conf, const struct rp_truststore *ts,
    const char *cachedir, const char *arch, const char *repo,
    const struct rp_dbent *ent, char **cache_path_out,
    struct rp_sl *validation_out, struct rp_err *e)
{
	const struct rp_repo_conf *rcfg;
	char *dst, *dst_sig;
	int siglvl = rp_sync_effective_siglevel(conf, repo, RP_SIG_PACKAGE, 0);
	int rc;
	size_t s;
	struct rp_err last_e;

	*cache_path_out = NULL;
	if (ent->filename == NULL || ent->filename[0] == '\0')
		return rp_err_set(e, RP_E_VERIFY, ent->meta.name,
		    "database entry has no %%FILENAME%%");
	rc = rp_mkdir_p(cachedir, 0755, e);
	if (rc != 0)
		return rc;

	dst = rp_xprintf("%s/%s", cachedir, ent->filename);
	dst_sig = rp_xprintf("%s.sig", dst);

	/* Check existing cache file first. */
	{
		struct stat st;

		if (stat(dst, &st) == 0 && S_ISREG(st.st_mode)) {
			char sum[65];
			struct rp_err ce;

			if (rp_sha256_file(dst, sum, &ce) == 0 &&
			    verify_pkg_artifact(ts, siglvl, repo, ent, dst,
			    dst_sig, (uint64_t)st.st_size, sum, validation_out,
			    &ce) == 0) {
				*cache_path_out = dst;
				free(dst_sig);
				return 0;
			}
			/* Corrupt cached file: delete and re-fetch. */
			unlink(dst);
			unlink(dst_sig);
		}
	}

	rcfg = rp_conf_repo(conf, repo);
	if (rcfg == NULL || rcfg->servers.n == 0) {
		free(dst);
		free(dst_sig);
		return rp_err_set(e, RP_E_CONFIG, repo,
		    "no Server configured for repository");
	}

	rp_err_clear(&last_e);
	for (s = 0; s < rcfg->servers.n; s++) {
		int is_remote = 0;
		char *base = NULL;
		char *tmp_pkg = NULL, *tmp_sig = NULL;
		uint64_t fsize = 0;
		char sha[65];

		rc = rp_sync_server_parse(rcfg->servers.v[s], repo, arch,
		    &is_remote, &base, &last_e);
		if (rc != 0)
			continue;

		if (is_remote) {
			struct rp_fetch_opts fo;
			char *enc = percent_encode_colon(ent->filename);
			char *url = rp_xprintf("%s/%s", base, enc);
			int frc;

			free(enc);
			free(base);
			memset(&fo, 0, sizeof fo);
			fo.max_bytes = RP_PKG_MAXFILE;
			frc = rp_fetch_to_temp(url, cachedir, &fo, &tmp_pkg,
			    &fsize, sha, NULL, &last_e);
			if (frc != RP_FETCH_OK) {
				free(url);
				continue;
			}
			if (siglvl != RP_SIG_NEVER) {
				struct rp_fetch_opts sfo;
				char *surl = rp_xprintf("%s.sig", url);
				int sfrc;

				memset(&sfo, 0, sizeof sfo);
				sfo.max_bytes = 4096;
				sfo.allow_404 = 1;
				sfrc = rp_fetch_to_temp(surl, cachedir, &sfo,
				    &tmp_sig, NULL, NULL, NULL, &last_e);
				free(surl);
				if (sfrc < 0) {
					unlink(tmp_pkg);
					free(tmp_pkg);
					free(url);
					continue;
				}
			}
			free(url);
		} else {
			char *src = rp_xprintf("%s/%s", base, ent->filename);
			char *src_sig = NULL;

			if (access(src, R_OK) != 0 &&
			    strchr(ent->filename, ':') != NULL) {
				char *enc = percent_encode_colon(ent->filename);

				free(src);
				src = rp_xprintf("%s/%s", base, enc);
				free(enc);
			}
			rc = copy_to_temp(src, cachedir, &tmp_pkg, &fsize, sha,
			    &last_e);
			if (rc != 0) {
				free(src);
				free(base);
				continue;
			}
			src_sig = rp_xprintf("%s.sig", src);
			if (access(src_sig, R_OK) == 0)
				(void)copy_to_temp(src_sig, cachedir, &tmp_sig,
				    NULL, NULL, NULL);
			free(src_sig);
			free(src);
			free(base);
		}

		{
			char *check_sig = tmp_sig != NULL ? tmp_sig :
			    rp_xprintf("%s.sig", tmp_pkg);

			rc = verify_pkg_artifact(ts, siglvl, repo, ent,
			    tmp_pkg, check_sig, fsize, sha, validation_out, e);
			if (tmp_sig == NULL)
				free(check_sig);
		}
		if (rc != 0) {
			unlink(tmp_pkg);
			free(tmp_pkg);
			if (tmp_sig != NULL) {
				unlink(tmp_sig);
				free(tmp_sig);
			}
			free(dst);
			free(dst_sig);
			return rc;
		}
		if (rename(tmp_pkg, dst) != 0) {
			rc = rp_err_sys(e, RP_E_SYSTEM, dst,
			    "cannot move verified package into cache");
			unlink(tmp_pkg);
			free(tmp_pkg);
			if (tmp_sig != NULL) {
				unlink(tmp_sig);
				free(tmp_sig);
			}
			free(dst);
			free(dst_sig);
			return rc;
		}
		free(tmp_pkg);
		if (tmp_sig != NULL) {
			if (rename(tmp_sig, dst_sig) != 0)
				unlink(tmp_sig);
			free(tmp_sig);
		} else {
			unlink(dst_sig);
		}
		*cache_path_out = dst;
		free(dst_sig);
		return 0;
	}

	if (e != NULL)
		*e = last_e;
	free(dst);
	free(dst_sig);
	return last_e.code != 0 ? last_e.code : RP_E_NETWORK;
}
