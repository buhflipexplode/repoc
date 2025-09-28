/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Rootless Podman build sandbox backend.
 * docs/repoc-design.rst, "Build sandbox" -> "Podman backend".
 */
#ifndef RP_SANDBOX_PODMAN_H
#define RP_SANDBOX_PODMAN_H

#include "conf.h"
#include "util.h"

struct rp_podman_cfg {
	const char *podman;     /* binary name/path; NULL -> "podman" */
	const char *image;      /* BuildImage (required) */
	const char *cpus;       /* BuildCpus (optional) */
	const char *memory;     /* BuildMemory (optional; sets --memory and --memory-swap) */
	const char *pids;       /* BuildPids (optional) */
	const char *timeout;    /* BuildTimeout in seconds (optional) */
	const char *tmpfs_size; /* /tmp tmpfs size; NULL -> memory or "512m" */
	int selinux;            /* -1 auto (/sys/fs/selinux/enforce), 0 off, 1 on */
};

struct rp_sandbox_mounts {
	const char *cidfile;    /* <work>/cid (required) */
	const char *recipe;     /* host dir -> /build/recipe:ro (required) */
	const char *sources;    /* host dir -> /build/sources:ro (optional) */
	const char *src;        /* host dir -> /build/src:rw (optional) */
	const char *out;        /* host dir -> /build/out:rw (required) */
	const char *pkgcache;   /* host dir -> /build/pkgcache:ro (optional) */
};

struct rp_sandbox_env {
	int64_t sde;            /* SOURCE_DATE_EPOCH */
	int has_sde;            /* 1 if SOURCE_DATE_EPOCH is passed */
	const char *srcdir;     /* NULL -> "/build/src" */
	const char *pkgdir;     /* NULL -> "/build/pkg" */
	const char *startdir;   /* NULL -> "/build/recipe" */
	const char *carch;      /* [build] CARCH (optional) */
	const char *cflags;     /* [build] CFLAGS (optional) */
	const char *cxxflags;   /* [build] CXXFLAGS (optional) */
	const char *ldflags;    /* [build] LDFLAGS (optional) */
	const char *makeflags;  /* [build] MAKEFLAGS (optional) */
};

enum {
	RP_PODMAN_RELAY = 1u << 0,  /* relay container stdout/stderr to terminal */
	RP_PODMAN_QUIET = 1u << 1   /* suppress stdout relay */
};

void rp_podman_cfg_from_conf(struct rp_podman_cfg *cfg,
    const struct rp_conf *c);
void rp_sandbox_env_from_conf(struct rp_sandbox_env *env,
    const struct rp_conf *c, int has_sde, int64_t sde);

/* Validation helpers for BuildImage, BuildCpus, BuildMemory, BuildPids, BuildTimeout. */
int rp_sandbox_image_ok(const char *s);
int rp_sandbox_cpus_ok(const char *s);
int rp_sandbox_memory_ok(const char *s);
int rp_sandbox_posint_ok(const char *s, uint64_t *out);

/* Returns 1 if SELinux is enforcing (/sys/fs/selinux/enforce starts with '1'). */
int rp_podman_selinux_enforcing(void);

/*
 * Builds the argv for "podman run" into out.  Validates cfg, mounts and cmd.
 * Does not execute podman.
 */
int rp_podman_build_argv(const struct rp_podman_cfg *cfg,
    const struct rp_sandbox_mounts *mounts, const struct rp_sandbox_env *env,
    const struct rp_sl *cmd, struct rp_sl *out, struct rp_err *e);

/*
 * Inspects cfg->image locally (--pull=never semantics) and writes its digest
 * into out.  Fails with RP_E_BUILD naming the image if it is missing.
 */
int rp_podman_image_digest(const struct rp_podman_cfg *cfg, char *out,
    size_t outsz, struct rp_err *e);

/*
 * Removes the container named in cidfile via "podman rm -f <id>" and unlinks
 * cidfile.  Safe to call when cidfile does not exist.
 */
void rp_podman_cleanup(const char *podman_bin, const char *cidfile);

/*
 * Runs cmd in a rootless podman container and cleans up by cidfile afterwards.
 * Captures up to 8 KiB of stderr into err_capture when non-NULL.
 */
int rp_podman_run(const struct rp_podman_cfg *cfg,
    const struct rp_sandbox_mounts *mounts, const struct rp_sandbox_env *env,
    const struct rp_sl *cmd, unsigned flags, struct rp_buf *err_capture,
    int *exit_status, struct rp_err *e);

#endif
