.. SPDX-License-Identifier: 0BSD

=============
Pending names
=============

The design (``docs/repoc-design.rst``, "Pending names") leaves some names to
the owner. The code uses a temporary identifier that starts with
``PENDING_NAME`` for each of them. None of these is a decision. They are all
defined in ``src/pending.h``; a rename is a change there and in the test data
and documents that quote the temporary spelling (``grep -r PENDING_NAME``
lists them).

The names that the owner has approved are used as they are: ``repoc``,
``repoc-build``, ``repoc-add``, ``repoc-remove``, ``repoc-key``,
``curve-keyring``, ``.repocnew``, ``.repocsave``, ``LicenseRef-Public-Domain``
and the pacman letter options. The conventional names of the design
(``repoc.conf``, ``var/lib/repoc/``, ``PKGBUILD``, ``.PKGINFO`` and the others)
are used as written.

.. list-table::
   :header-rows: 1
   :widths: 6 28 28 38

   * - Label
     - Temporary identifier
     - What it names
     - Precedent in the design
   * - P3
     - ``PENDING_NAME_compare`` (operation)
     - The operation that compares two packages.
     - None in pacman. ``diffoscope`` (recalled).
   * - P4
     - ``PENDING_NAME_license_check`` (operation)
     - The license check of recipes, packages and databases.
     - None in pacman. ``namcap``, ``lintian``, ``rpmlint``, ``reuse lint``
       (recalled).
   * - P5a
     - ``PENDING_NAME_ownership`` (recipe variable)
     - The ownership declaration: lines ``<path-pattern> <uid>:<gid>
       [<mode>]``, the last match wins.
     - mtree has ``uid`` and ``gid`` keywords; xbps-src has ``make_dirs``
       (recalled).
   * - P5b
     - ``PENDING_NAME_override_`` (variable prefix)
     - Per-package overrides in a split recipe: the prefix, the variable name,
       ``_`` and the mapped package name, for example
       ``PENDING_NAME_override_license_credere_diff``. Variables: ``pkgdesc``,
       ``url``, ``license``, ``depends``, ``optdepends``, ``provides``,
       ``conflicts``, ``replaces``, ``backup``, ``groups``, ``install``.
     - Arch assigns inside ``package_<name>()``; Alpine and Void use
       subpackage functions (recalled).
   * - P5c
     - ``PENDING_NAME_varying_files`` (recipe variable)
     - Files known to vary between builds (ADR 0034 item 5). Parsed and
       checked as paths; the comparison takes the list as ``--vary`` options,
       the build driver (W6) will hand it over.
     - None known; ``diffoscope`` has ignore options.
   * - P6
     - not used yet
     - The signature file magic and the keyring directory and file names
       (``repoc-key`` and signatures are work item W7).
     - ``signify`` and ``minisign``; the layout of ``archlinux-keyring``
       (observed).
   * - P7
     - ``PENDING_NAME_AllowLicense`` (configuration key)
     - The license allow-list: atom patterns with ``*``, repeated or
       space-separated.
     - Gentoo ``ACCEPT_LICENSE``; Nix ``allowUnfreePredicate`` (recalled).
   * - P8
     - ``PENDING_NAME_policy_file`` (file name),
       ``PENDING_NAME_PolicyFile`` (configuration key)
     - The policy file name (default location
       ``/usr/share/repoc/<name>``) and the key that overrides its path. The
       draft is ``data/PENDING_NAME_policy_file``.
     - Gentoo ``license_groups`` (recalled).
   * - P9
     - ``PENDING_NAME_Sandbox``, ``PENDING_NAME_BuildImage``,
       ``PENDING_NAME_BuildCpus``, ``PENDING_NAME_BuildMemory``,
       ``PENDING_NAME_BuildPids``, ``PENDING_NAME_BuildTimeout``
       (configuration keys), ``PENDING_NAME_sandbox_current`` (a value)
     - The sandbox backend, the build image and the limits. This tree reads
       and stores them; only the value ``PENDING_NAME_sandbox_current`` (the
       recipe runs in the process tree of ``repoc``, because that is already
       the sandbox) has an effect. The other backends are W6.
     - The podman flags ``--cpus``, ``--memory``, ``--pids-limit`` and
       ``--timeout``.
   * - P10
     - ``PENDING_NAME_xdata_origin``, ``PENDING_NAME_xdata_recipe_digest``
       (``xdata`` keys of ``.PKGINFO``);
       ``PENDING_NAME_buildinfo_image``, ``PENDING_NAME_buildinfo_libarchive``,
       ``PENDING_NAME_buildinfo_zstd`` (``.BUILDINFO`` keys)
     - The repository kind that a package was built for (written when the
       policy lists the repository), the digest of the recipe archive (written
       when the caller gives it), the digest of the build image (when given),
       and the versions of libarchive and zstd.
     - ``xdata = pkgtype=...`` and the ``.BUILDINFO`` keys of makepkg.
   * - P11
     - ``PENDING_NAME_worker`` (operation, defined, not used),
       ``PENDING_NAME_prepared`` (option of ``repoc-build``)
     - The internal worker operation; the option that points
       ``repoc-build`` at a prepared tree, which stands in for the worker in
       this work item.
     - None observed.
   * - P13
     - ``LicenseRef-PENDING-NAME-Lucent``, ``LicenseRef-PENDING-NAME-Caldera``
     - The license identifiers of the Lucent awk notice (ADR 0014) and of the
       Caldera notice (ADR 0026). Only letters, digits, ``.`` and ``-`` are
       allowed in an identifier, so the spelling differs from the others.
     - ``LicenseRef-<idstring>``; SPDX has ``Caldera`` and
       ``Caldera-no-preamble``, and no identifier for the Lucent notice.
   * - P14
     - ``PENDING_NAME_validation_sig`` (defined, not used)
     - The ``%VALIDATION%`` value for a verified Ed25519 signature (local
       database, work item W8).
     - pacman writes ``pgp`` and ``none``.
