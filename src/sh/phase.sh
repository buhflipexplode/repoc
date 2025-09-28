# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# Runs one build phase function of a recipe under /bin/sh.
#   $1  path to PKGBUILD
#   $2  srcdir
#   $3  pkgdir
#   $4  phase function name
__rp_recipe=$1
__rp_srcdir=$2
__rp_pkgdir=$3
__rp_func=$4
srcdir=$__rp_srcdir
pkgdir=$__rp_pkgdir
export srcdir pkgdir
set -e
. "$__rp_recipe"
cd "$srcdir"
"$__rp_func"
