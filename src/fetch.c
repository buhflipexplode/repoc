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

#include <curl/curl.h>

#include "fetch.h"
#include "version.h"

static int g_curl_inited = 0;

static void
curl_ensure_init(void)
{
	if (!g_curl_inited) {
		curl_global_init(CURL_GLOBAL_DEFAULT);
		g_curl_inited = 1;
	}
}

struct dl_slot {
	struct rp_fetch_item *item;
	CURL *easy;
	int fd;
	char *tmpl;
	uint64_t written;
	uint64_t max_bytes;
	struct rp_sha256 *sha;
	int io_err;
	int over_limit;
	int saved_errno;
	char errbuf[CURL_ERROR_SIZE];
};

static size_t
write_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
	struct dl_slot *sl = userdata;
	size_t total = size * nmemb;
	const char *p = ptr;
	size_t rem = total;

	if (size != 0 && nmemb > ((size_t)-1) / size) {
		sl->over_limit = 1;
		return 0;
	}
	if (total == 0)
		return 0;
	if (sl->written + (uint64_t)total > sl->max_bytes ||
	    sl->written + (uint64_t)total < sl->written) {
		sl->over_limit = 1;
		return 0;
	}
	if (sl->sha != NULL)
		rp_sha256_update(sl->sha, ptr, total);
	while (rem > 0) {
		ssize_t w = write(sl->fd, p, rem);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			sl->io_err = 1;
			sl->saved_errno = errno;
			return 0;
		}
		p += w;
		rem -= (size_t)w;
	}
	sl->written += (uint64_t)total;
	return total;
}

static int
slot_start(struct dl_slot *sl, struct rp_fetch_item *it, CURLM *multi)
{
	char ua[64];
	long cto, lst;

	memset(sl, 0, sizeof *sl);
	sl->item = it;
	sl->fd = -1;
	sl->max_bytes = it->opts.max_bytes != 0 ? it->opts.max_bytes :
	    ((uint64_t)64 << 20);

	if (!rp_starts(it->url, "http://") && !rp_starts(it->url, "https://")) {
		it->rc = rp_err_set(&it->err, RP_E_NETWORK, it->url,
		    "unsupported URL scheme (only http:// and https:// are "
		    "allowed)");
		return it->rc;
	}

	sl->tmpl = rp_xprintf("%s/.repoc-fetch-XXXXXX", it->dst_dir);
	sl->fd = mkstemp(sl->tmpl);
	if (sl->fd < 0) {
		it->rc = rp_err_sys(&it->err, RP_E_SYSTEM, it->dst_dir,
		    "cannot create temporary download file");
		free(sl->tmpl);
		sl->tmpl = NULL;
		return it->rc;
	}
	if (it->compute_sha256)
		sl->sha = rp_sha256_new();

	sl->easy = curl_easy_init();
	if (sl->easy == NULL) {
		it->rc = rp_err_set(&it->err, RP_E_NETWORK, it->url,
		    "curl_easy_init failed");
		close(sl->fd);
		sl->fd = -1;
		unlink(sl->tmpl);
		free(sl->tmpl);
		sl->tmpl = NULL;
		if (sl->sha != NULL) {
			char dummy[65];

			rp_sha256_final_hex(sl->sha, dummy);
			sl->sha = NULL;
		}
		return it->rc;
	}

	snprintf(ua, sizeof ua, "repoc/%s", REPOC_VERSION);
	cto = it->opts.connect_timeout > 0 ? it->opts.connect_timeout : 30L;
	lst = it->opts.low_speed_time > 0 ? it->opts.low_speed_time : 60L;

	curl_easy_setopt(sl->easy, CURLOPT_URL, it->url);
	curl_easy_setopt(sl->easy, CURLOPT_USERAGENT, ua);
	curl_easy_setopt(sl->easy, CURLOPT_PROTOCOLS_STR, "http,https");
	curl_easy_setopt(sl->easy, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
	curl_easy_setopt(sl->easy, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(sl->easy, CURLOPT_MAXREDIRS, 10L);
	curl_easy_setopt(sl->easy, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(sl->easy, CURLOPT_CONNECTTIMEOUT, cto);
	curl_easy_setopt(sl->easy, CURLOPT_LOW_SPEED_LIMIT, 1L);
	curl_easy_setopt(sl->easy, CURLOPT_LOW_SPEED_TIME, lst);

	/*
	 * TLS verification is unconditionally enabled: verify peer certificate
	 * chain and host name against OpenSSL's system store.  There is no
	 * option in repoc to disable these checks.
	 */
	curl_easy_setopt(sl->easy, CURLOPT_SSL_VERIFYPEER, 1L);
	curl_easy_setopt(sl->easy, CURLOPT_SSL_VERIFYHOST, 2L);
	curl_easy_setopt(sl->easy, CURLOPT_SSLVERSION,
	    (long)CURL_SSLVERSION_TLSv1_2);

	/* Conditional request for sync databases. */
	if (it->opts.if_modified_since > 0) {
		curl_easy_setopt(sl->easy, CURLOPT_TIMECONDITION,
		    (long)CURL_TIMECOND_IFMODSINCE);
		curl_easy_setopt(sl->easy, CURLOPT_TIMEVALUE_LARGE,
		    (curl_off_t)it->opts.if_modified_since);
	}

	curl_easy_setopt(sl->easy, CURLOPT_ERRORBUFFER, sl->errbuf);
	curl_easy_setopt(sl->easy, CURLOPT_WRITEFUNCTION, write_cb);
	curl_easy_setopt(sl->easy, CURLOPT_WRITEDATA, sl);
	curl_easy_setopt(sl->easy, CURLOPT_PRIVATE, sl);

	if (curl_multi_add_handle(multi, sl->easy) != CURLM_OK) {
		it->rc = rp_err_set(&it->err, RP_E_NETWORK, it->url,
		    "curl_multi_add_handle failed");
		curl_easy_cleanup(sl->easy);
		sl->easy = NULL;
		close(sl->fd);
		sl->fd = -1;
		unlink(sl->tmpl);
		free(sl->tmpl);
		sl->tmpl = NULL;
		if (sl->sha != NULL) {
			char dummy[65];

			rp_sha256_final_hex(sl->sha, dummy);
			sl->sha = NULL;
		}
		return it->rc;
	}
	return 0;
}

static void
slot_finish(struct dl_slot *sl, CURLcode cres, CURLM *multi)
{
	struct rp_fetch_item *it = sl->item;
	long code = 0;
	long unmet = 0;
	int keep = 0;

	curl_easy_getinfo(sl->easy, CURLINFO_RESPONSE_CODE, &code);
	curl_easy_getinfo(sl->easy, CURLINFO_CONDITION_UNMET, &unmet);
	it->http_code = code;

	curl_multi_remove_handle(multi, sl->easy);
	curl_easy_cleanup(sl->easy);
	sl->easy = NULL;

	if (sl->sha != NULL) {
		rp_sha256_final_hex(sl->sha, it->sha256);
		sl->sha = NULL;
	}

	if (sl->over_limit) {
		it->rc = rp_err_set(&it->err, RP_E_VERIFY, it->url,
		    "download exceeds size limit of %llu bytes",
		    (unsigned long long)sl->max_bytes);
	} else if (sl->io_err) {
		errno = sl->saved_errno;
		it->rc = rp_err_sys(&it->err, RP_E_SYSTEM, sl->tmpl,
		    "write error during download");
	} else if (cres != CURLE_OK) {
		const char *detail = sl->errbuf[0] != '\0' ? sl->errbuf :
		    curl_easy_strerror(cres);

		it->rc = rp_err_set(&it->err, RP_E_NETWORK, it->url,
		    "download failed: %s", detail);
	} else if (code == 304 || (unmet != 0 && sl->written == 0)) {
		it->rc = RP_FETCH_NOT_MODIFIED;
	} else if (code == 404 && it->opts.allow_404) {
		it->rc = RP_FETCH_NOT_FOUND;
	} else if (code >= 400 || (code != 0 && code < 200)) {
		it->rc = rp_err_set(&it->err, RP_E_NETWORK, it->url,
		    "HTTP error %ld", code);
	} else {
		if (fchmod(sl->fd, 0644) != 0)
			it->rc = rp_err_sys(&it->err, RP_E_SYSTEM, sl->tmpl,
			    "cannot set mode");
		else if (fsync(sl->fd) != 0)
			it->rc = rp_err_sys(&it->err, RP_E_SYSTEM, sl->tmpl,
			    "fsync failed");
		else
			keep = 1;
	}

	if (close(sl->fd) != 0 && keep) {
		it->rc = rp_err_sys(&it->err, RP_E_SYSTEM, sl->tmpl,
		    "close failed");
		keep = 0;
	}
	sl->fd = -1;

	if (keep) {
		it->rc = RP_FETCH_OK;
		it->tmp_path = sl->tmpl;
		it->size = sl->written;
		sl->tmpl = NULL;
	} else {
		unlink(sl->tmpl);
		free(sl->tmpl);
		sl->tmpl = NULL;
	}
}

int
rp_fetch_multi(struct rp_fetch_item *items, size_t nitems, long max_parallel)
{
	CURLM *multi;
	struct dl_slot *slots;
	size_t next = 0, active = 0, i;
	int first_err = 0;

	if (nitems == 0)
		return 0;
	if (max_parallel < 1)
		max_parallel = 1;
	if (max_parallel > 64)
		max_parallel = 64;

	curl_ensure_init();
	multi = curl_multi_init();
	if (multi == NULL) {
		for (i = 0; i < nitems; i++)
			items[i].rc = rp_err_set(&items[i].err, RP_E_NETWORK,
			    items[i].url, "curl_multi_init failed");
		return RP_E_NETWORK;
	}
	slots = rp_xcalloc(nitems, sizeof *slots);

	while (next < nitems || active > 0) {
		int running = 0;
		CURLMsg *msg;
		int msgs_left = 0;

		while (next < nitems && (long)active < max_parallel) {
			if (slot_start(&slots[next], &items[next], multi) == 0)
				active++;
			else if (first_err == 0)
				first_err = items[next].rc;
			next++;
		}
		if (active == 0)
			break;

		curl_multi_perform(multi, &running);
		while ((msg = curl_multi_info_read(multi, &msgs_left)) != NULL) {
			if (msg->msg == CURLMSG_DONE) {
				char *priv = NULL;
				struct dl_slot *sl;

				curl_easy_getinfo(msg->easy_handle,
				    CURLINFO_PRIVATE, &priv);
				sl = (struct dl_slot *)priv;
				if (sl != NULL) {
					slot_finish(sl, msg->data.result, multi);
					if (sl->item->rc < 0 && first_err == 0)
						first_err = sl->item->rc;
					active--;
				}
			}
		}
		if (running > 0)
			curl_multi_poll(multi, NULL, 0, 200, NULL);
	}

	free(slots);
	curl_multi_cleanup(multi);
	return first_err;
}

int
rp_fetch_to_temp(const char *url, const char *dst_dir,
    const struct rp_fetch_opts *opts, char **tmp_out, uint64_t *size_out,
    char sha256_out[65], long *http_code_out, struct rp_err *e)
{
	struct rp_fetch_item it;

	memset(&it, 0, sizeof it);
	it.url = url;
	it.dst_dir = dst_dir;
	if (opts != NULL)
		it.opts = *opts;
	it.compute_sha256 = (sha256_out != NULL);

	rp_fetch_multi(&it, 1, 1);

	if (http_code_out != NULL)
		*http_code_out = it.http_code;
	if (tmp_out != NULL)
		*tmp_out = it.tmp_path;
	else if (it.tmp_path != NULL) {
		unlink(it.tmp_path);
		free(it.tmp_path);
	}
	if (size_out != NULL)
		*size_out = it.size;
	if (sha256_out != NULL && it.rc == RP_FETCH_OK)
		memcpy(sha256_out, it.sha256, 65);
	if (it.rc < 0 && e != NULL)
		*e = it.err;
	return it.rc;
}
