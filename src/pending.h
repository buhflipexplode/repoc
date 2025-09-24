/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Names that the design leaves to the owner ("<name pending owner>").
 *
 * Every one is a temporary identifier that starts with PENDING_NAME.  None of
 * them is a decision.  The owner picks the final names; each is used through
 * the macro below, so that a rename is a change in this file (and in the test
 * data and the documents that quote the temporary spelling).
 *
 * The label (P3, P4, ...) is the row of "Pending names" in
 * docs/repoc-design.rst.
 */
#ifndef RP_PENDING_H
#define RP_PENDING_H

/* P3: the operation that compares two packages. */
#define PN_OP_COMPARE "PENDING_NAME_compare"

/* P4: the license check operation. */
#define PN_OP_LICENSE_CHECK "PENDING_NAME_license_check"

/* P5a: the ownership declaration of a recipe (a variable). */
#define PN_VAR_OWNERSHIP "PENDING_NAME_ownership"

/*
 * P5b: the prefix of the per-package override variables of a split recipe.
 * A variable is PN_VAR_OVERRIDE_PREFIX, the base variable name, "_" and the
 * mapped package name, for example "<prefix>license_credere_diff".
 */
#define PN_VAR_OVERRIDE_PREFIX "PENDING_NAME_override_"

/* P5c: the variable that lists files known to vary between builds. */
#define PN_VAR_VARYING "PENDING_NAME_varying_files"

/* P7: configuration key, the license allow-list. */
#define PN_CONF_ALLOW "PENDING_NAME_AllowLicense"

/* P8: configuration key of the policy file path, and the file's own name. */
#define PN_CONF_POLICY "PENDING_NAME_PolicyFile"
#define PN_POLICY_FILE_NAME "PENDING_NAME_policy_file"

/* P9: configuration keys of the sandbox, the build image and the limits. */
#define PN_CONF_SANDBOX "PENDING_NAME_Sandbox"
#define PN_CONF_IMAGE "PENDING_NAME_BuildImage"
#define PN_CONF_CPUS "PENDING_NAME_BuildCpus"
#define PN_CONF_MEMORY "PENDING_NAME_BuildMemory"
#define PN_CONF_PIDS "PENDING_NAME_BuildPids"
#define PN_CONF_TIMEOUT "PENDING_NAME_BuildTimeout"

/* P10: xdata keys of .PKGINFO. */
#define PN_XDATA_ORIGIN "PENDING_NAME_xdata_origin"
#define PN_XDATA_RECIPE_DIGEST "PENDING_NAME_xdata_recipe_digest"

/* P10: keys of .BUILDINFO. */
#define PN_BI_IMAGE "PENDING_NAME_buildinfo_image"
#define PN_BI_LIBARCHIVE "PENDING_NAME_buildinfo_libarchive"
#define PN_BI_ZSTD "PENDING_NAME_buildinfo_zstd"

/*
 * P9 (related): the value of the sandbox key that runs the worker in the
 * current process tree.  The other values (the container and the user
 * namespace backends) belong to work item W6.
 */
#define PN_SANDBOX_CURRENT "PENDING_NAME_sandbox_current"

/* P11: the internal operation that runs the worker (finalize from a tree). */
#define PN_OP_WORKER "PENDING_NAME_worker"

/*
 * P11 (related): the option of repoc-build that names a prepared tree, the
 * mode that W5 offers in place of a sandbox.
 */
#define PN_OPT_PREPARED "PENDING_NAME_prepared"

/*
 * P13: LicenseRef identifiers of the Lucent notice and of the Caldera notice.
 * They are idstrings, so only letters, digits, "." and "-" may appear.
 */
#define PN_LICENSEREF_LUCENT "LicenseRef-PENDING-NAME-Lucent"
#define PN_LICENSEREF_CALDERA "LicenseRef-PENDING-NAME-Caldera"

/* P14: the %VALIDATION% value for a verified Ed25519 signature (W8). */
#define PN_VALIDATION_SIG "PENDING_NAME_validation_sig"

#endif
