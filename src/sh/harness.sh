# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# The recipe harness.  It is passed to /bin/sh with -c.
#   $1  absolute path of the recipe (PKGBUILD)
#   $2  prefix of the per-package override variables
#   $3  name of the ownership variable
#   $4  name of the variable that lists files known to vary
#
# It sources the recipe with an empty PATH (a top-level command that starts a
# program fails and ends the evaluation), then prints records on file
# descriptor 3, each field ended by a NUL byte:
#   V name value     a variable that is set
#   F name           a function that is defined
#   E                the end; a run without it did not finish
# The harness never runs a function of the recipe.
__rp_recipe=$1
__rp_ovr=$2
__rp_own=$3
__rp_vary=$4
__rp_path=$PATH
__rp_base=
if __rp_t=$(typeset +f 2>/dev/null); then
	__rp_base=$__rp_t
	__rp_have_typeset=1
else
	__rp_have_typeset=0
fi
PATH=/nonexistent
set -e
. "$__rp_recipe"
set +e
PATH=$__rp_path
for __rp_n in pkgname pkgbase pkgver pkgrel epoch pkgdesc url arch license \
    depends makedepends checkdepends optdepends provides conflicts replaces \
    groups backup options source sha256sums noextract install md5sums \
    sha1sums sha224sums sha384sums sha512sums b2sums "$__rp_own" \
    "$__rp_vary"; do
	eval "__rp_s=\${$__rp_n+set}"
	if [ "$__rp_s" = set ]; then
		eval "__rp_v=\$$__rp_n"
		printf 'V\000%s\000%s\000' "$__rp_n" "$__rp_v" >&3
	fi
done
for __rp_w in $pkgname; do
	__rp_m=$(printf '%s' "$__rp_w" | tr -c 'A-Za-z0-9_' '_')
	for __rp_b in pkgdesc url license depends optdepends provides \
	    conflicts replaces backup groups install; do
		__rp_n=$__rp_ovr${__rp_b}_$__rp_m
		eval "__rp_s=\${$__rp_n+set}"
		if [ "$__rp_s" = set ]; then
			eval "__rp_v=\$$__rp_n"
			printf 'V\000%s\000%s\000' "$__rp_n" "$__rp_v" >&3
		fi
	done
	__rp_m=
done
if [ "$__rp_have_typeset" = 1 ]; then
	for __rp_f in $(typeset +f); do
		case $__rp_f in
		__rp_*) ;;
		*)
			__rp_in=0
			for __rp_g in $__rp_base; do
				[ "$__rp_g" = "$__rp_f" ] && __rp_in=1
			done
			[ "$__rp_in" = 0 ] && printf 'F\000%s\000' "$__rp_f" >&3
			;;
		esac
	done
else
	for __rp_f in prepare build check package pkgver; do
		if command -v "$__rp_f" >/dev/null 2>&1; then
			printf 'F\000%s\000' "$__rp_f" >&3
		fi
	done
	for __rp_w in $pkgname; do
		__rp_m=$(printf '%s' "$__rp_w" | tr -c 'A-Za-z0-9_' '_')
		if command -v "package_$__rp_m" >/dev/null 2>&1; then
			printf 'F\000%s\000' "package_$__rp_m" >&3
		fi
	done
fi
printf 'E\000' >&3
