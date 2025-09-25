/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Comparison of two packages ("Comparison" under "Reproducibility").
 */
#ifndef RP_COMPARE_H
#define RP_COMPARE_H

#include "util.h"

enum {
	RP_CMP_EQUAL = 0,       /* equal, apart from files named as varying */
	RP_CMP_DIFFER = 1,
	RP_CMP_BYTES_ONLY = 2   /* equal in everything but the compressed bytes */
};

/*
 * Compares package a and package b.  varying lists paths that are skipped in
 * the content comparison.  The report gets one line per difference (the first
 * of each kind) and one per skipped path.  Returns RP_CMP_*, or a negative
 * error code when a package cannot be read.
 */
int rp_compare(const char *a, const char *b, const struct rp_sl *varying,
    struct rp_buf *report, struct rp_err *e);

#endif
