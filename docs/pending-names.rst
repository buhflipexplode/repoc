.. SPDX-License-Identifier: 0BSD

=============
Pending names
=============

The design (``docs/repoc-design.rst``, "Pending names") left some names to the
owner. The owner has approved all of them except P6. This tree uses the
approved names as plain strings; there is no temporary identifier left in the
code or the tests.

Still pending
=============

.. list-table::
   :header-rows: 1
   :widths: 6 40 54

   * - Label
     - What needs a name
     - Precedent in the design
   * - P6
     - The signature file magic and the keyring directory and file names
       (``repoc-key`` and signatures are work item W7). Not used yet. When W7
       needs them, it should start with temporary identifiers that begin with
       ``PENDING_NAME``, so that ``grep -r PENDING_NAME`` finds them.
     - ``signify`` and ``minisign``; the layout of ``archlinux-keyring``
       (observed).

Approved names
==============

Used as written, in the sources, the tests and the documents.

.. list-table::
   :header-rows: 1
   :widths: 6 34 60

   * - Label
     - Name
     - What it names
   * - P3
     - ``repoc-compare`` (program)
     - Compares two packages. Its own ``src/cmd/compare_main.c`` and Makefile
       target, like ``repoc-build``. Status 0: equal; 1: different; 11: only
       the compressed bytes differ.
   * - P4
     - ``repoc-lint`` (program)
     - The license check of recipes, packages and databases
       (``src/cmd/lint_main.c``). The checks themselves are in the library
       modules ``lint.c``, ``policy.c`` and ``closure.c``.
   * - P5a
     - ``ownership`` (recipe variable)
     - The ownership declaration: lines ``<path-pattern> <uid>:<gid>
       [<mode>]``, the last match wins.
   * - P5b
     - ``override_`` (variable prefix)
     - Per-package overrides in a split recipe: the prefix, the variable name,
       ``_`` and the mapped package name, for example
       ``override_license_credere_diff``. Variables: ``pkgdesc``, ``url``,
       ``license``, ``depends``, ``optdepends``, ``provides``, ``conflicts``,
       ``replaces``, ``backup``, ``groups``, ``install``.
   * - P5c
     - ``varying`` (recipe variable)
     - Files known to vary between builds (ADR 0034 item 5). Parsed and
       checked as paths; ``repoc-compare`` takes the list as ``--vary``
       options, the build driver (W6) will hand it over.
   * - P7
     - ``AllowLicense`` (configuration key)
     - The license allow-list: atom patterns with ``*``, repeated or
       space-separated.
   * - P8
     - ``/usr/share/repoc/license-policy.conf`` (file),
       ``PolicyFile`` (configuration key)
     - The policy file (the draft is ``data/license-policy.conf``) and the key
       that overrides its path.
   * - P9
     - ``Sandbox``, ``BuildImage``, ``BuildCpus``, ``BuildMemory``,
       ``BuildPids``, ``BuildTimeout`` (configuration keys); ``current`` (a
       value of ``Sandbox``)
     - The sandbox backend, the build image and the limits. This tree reads
       and stores them; only the value ``current`` (the recipe runs in the
       process tree of ``repoc``, because that is already the sandbox) has an
       effect. The other backends are W6.
   * - P10
     - ``origin``, ``recipedigest`` (``xdata`` keys of ``.PKGINFO``);
       ``buildimage``, ``libarchive``, ``zstd`` (``.BUILDINFO`` keys)
     - The repository kind that a package was built for (written when the
       policy lists the repository), the digest of the recipe archive (written
       when the caller gives it), the digest of the build image (when given),
       and the versions of libarchive and zstd.
   * - P11
     - ``repoc-build --worker`` (option)
     - The internal worker operation. In this tree it is the finalize step on
       a prepared tree: ``repoc-build --worker TREE``. The option that W5
       first called "prepared" was the same thing, and is folded into it.
       The sandbox and the rest of the worker are W6.
   * - P13
     - ``Caldera-no-preamble`` (an SPDX identifier, not a ``LicenseRef``);
       ``LicenseRef-Lucent-awk``
     - The license identifiers of the Caldera notice (ADR 0026) and of the
       Lucent awk notice (ADR 0014). The license engine has no built-in list of
       SPDX identifiers (it checks the syntax of an identifier and compares
       atoms with the policy file), so ``Caldera-no-preamble`` needs no entry.
   * - P14
     - ``ed25519`` (the ``%VALIDATION%`` value)
     - The value for a verified Ed25519 signature in the local database (work
       item W8). Not used yet.

The other names that the owner approved earlier are ``repoc``, ``repoc-build``,
``repoc-add``, ``repoc-remove``, ``repoc-key``, ``curve-keyring``,
``.repocnew``, ``.repocsave``, ``LicenseRef-Public-Domain`` and the pacman
letter options. The conventional names of the design (``repoc.conf``,
``var/lib/repoc/``, ``PKGBUILD``, ``.PKGINFO`` and the others) are used as
written.
