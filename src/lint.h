/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Package checks: the license verdict, the notices and the license directory
 * ("Package checks"), and the rows of the license table.
 */
#ifndef RP_LINT_H
#define RP_LINT_H

#include "elf.h"
#include "meta.h"
#include "pkg.h"
#include "policy.h"

/* Reads the head (up to 1 MiB) of a regular file entry; malloc'ed result. */
typedef int (*rp_head_fn)(void *ctx, const struct rp_ent *ent, char **data,
    size_t *len);

/* Which entries need their head read: those that a notice record names. */
int rp_lint_wants_head(const struct rp_policy *pol, const char *pkg,
    const char *path);

/* The same for any package of the policy (a package file is read once). */
int rp_lint_wants_head_any(const struct rp_policy *pol, const char *path);

/*
 * The notice records of pkg: each file exists, is a regular file and is not
 * empty, and holds the marker if one is given.  Messages are appended.
 */
void rp_lint_notices(const struct rp_policy *pol, const char *pkg,
    const struct rp_ents *ents, rp_head_fn rd, void *ctx,
    struct rp_sl *errors);

/*
 * The license directory rule: a package with data files has at least one
 * non-empty regular file under usr/share/licenses/<pkg>/.  Returns 1 when the
 * rule holds.
 */
int rp_lint_license_dir(const char *pkg, const struct rp_ents *ents);

/*
 * All the package-level checks.  is_core selects the rules of core (the
 * license dir is an error, the allow-list is not used).  Returns 0 when there
 * is no error; errors and warnings get the messages and v the verdict.
 */
int rp_lint_package(const struct rp_policy *pol, const struct rp_pmeta *m,
    const struct rp_ents *ents, rp_head_fn rd, void *ctx,
    const struct rp_sl *allow, int is_core, struct rp_sl *errors,
    struct rp_sl *warnings, struct rp_verdict *v);

/*
 * Soname consistency check ("Package checks"): every DT_NEEDED of every ELF
 * file in elfs must either be provided by another ELF of the same package
 * (DT_SONAME) or appear in m->depends.  In core a mismatch or malformed ELF is
 * an error; outside core it is a warning.
 */
int rp_lint_sonames(const struct rp_pmeta *m, const struct rp_elf_list *elfs,
    int is_core, struct rp_sl *errors, struct rp_sl *warnings);

/* One row of the license table; header with machine = 0 or 1. */
void rp_lint_table_header(struct rp_buf *out, int machine);
void rp_lint_table_row(struct rp_buf *out, int machine, const struct rp_pmeta *m,
    const char *repo, const struct rp_verdict *v, int accepted);

#endif
