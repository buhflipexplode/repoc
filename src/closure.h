/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * The closure walk (ADR 0031) over package metadata.
 * docs/repoc-design.rst, "Closure walk".
 */
#ifndef RP_CLOSURE_H
#define RP_CLOSURE_H

#include "meta.h"
#include "policy.h"
#include "util.h"

/*
 * pkgs[0..n) is every package of the databases that take part, each with
 * its repo field set.  core is the name of the base repository.  start (or
 * NULL for every package of core) names the packages to walk from.
 *
 * Every violation is a line in report.  Returns 0 when there is none,
 * RP_E_POLICY otherwise.  allow is never used here: the closure rule is
 * about core and ignores the user's allow-list.
 */
int rp_closure_check(const struct rp_pmeta *pkgs, size_t n,
    const struct rp_policy *pol, const char *core, const struct rp_sl *start,
    struct rp_sl *report, struct rp_err *e);

#endif
