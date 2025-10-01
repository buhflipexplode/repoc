/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * HTTP and HTTPS downloads via libcurl (curl_multi, single thread).
 * TLS certificate chain and host-name verification are always enabled with no
 * option to disable them (docs/repoc-design.rst, "Signatures and keys").
 */
#ifndef RP_FETCH_H
#define RP_FETCH_H

#include <stdint.h>
#include <time.h>

#include "util.h"

/* Result codes returned by rp_fetch_to_temp (in addition to negative RP_E_*). */
enum {
	RP_FETCH_OK = 0,
	RP_FETCH_NOT_MODIFIED = 1,  /* HTTP 304 when if_modified_since > 0 */
	RP_FETCH_NOT_FOUND = 2      /* HTTP 404 when allow_404 != 0 */
};

struct rp_fetch_opts {
	uint64_t max_bytes;         /* hard byte limit (0 = default 64 MiB) */
	time_t if_modified_since;   /* >0: send If-Modified-Since */
	int allow_404;              /* 1: return RP_FETCH_NOT_FOUND on 404 */
	long connect_timeout;       /* seconds (0 = default 30) */
	long low_speed_time;        /* seconds (0 = default 60) */
};

/*
 * Downloads url (http:// or https:// only) to a temporary file inside dst_dir.
 * Computes byte count and SHA-256 (when sha256_out != NULL) while streaming,
 * fsyncs, and returns the temporary path in *tmp_out on RP_FETCH_OK.
 * On any error, HTTP >= 400 (except 404 with allow_404), TLS certificate or
 * host-name failure, or size limit exceeded, removes the temporary file and
 * returns RP_E_NETWORK (or RP_E_VERIFY on size limit / RP_E_SYSTEM on I/O).
 */
int rp_fetch_to_temp(const char *url, const char *dst_dir,
    const struct rp_fetch_opts *opts, char **tmp_out, uint64_t *size_out,
    char sha256_out[65], long *http_code_out, struct rp_err *e);

/* Batch item for rp_fetch_multi (ParallelDownloads). */
struct rp_fetch_item {
	const char *url;
	const char *dst_dir;
	struct rp_fetch_opts opts;
	/* outputs */
	int rc;
	long http_code;
	char *tmp_path;
	uint64_t size;
	char sha256[65];
	int compute_sha256;
	struct rp_err err;
};

/*
 * Runs up to max_parallel concurrent transfers in a single thread using
 * curl_multi.  Returns 0 if every item completed with RP_FETCH_OK /
 * RP_FETCH_NOT_MODIFIED / RP_FETCH_NOT_FOUND, or the first negative error.
 */
int rp_fetch_multi(struct rp_fetch_item *items, size_t nitems,
    long max_parallel);

#endif
