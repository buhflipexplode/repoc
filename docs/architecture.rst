.. SPDX-License-Identifier: 0BSD

============
Architecture
============

This note describes what the tree implements. The design is
``docs/repoc-design.rst`` in the Curve repository; section names in quotation
marks refer to it.

Rules of the code
=================

* C99 with ``-std=c99 -Wall -Wextra -Werror -pedantic``, plus the POSIX 2008
  interfaces that ``src/posix.h`` enables. One thread. ``fork`` and ``exec``
  for children, no ``system`` or ``popen`` with a composed string in the
  library.
* Library functions return ``0`` or a negative code and fill a ``struct
  rp_err``. The negated code is the exit status of the command line
  (``util.h``). Library code never prints or exits, except the allocation
  wrappers, which stop the program with status 10.
* Every reader has limits (sizes, counts, nesting, line length) and reports the
  one that was exceeded.
* Linked libraries: ``libarchive``, ``libzstd``, ``zlib``, ``libcrypto``
  (OpenSSL, Apache-2.0; SHA-256 and Ed25519), and ``libcurl`` (``curl``
  license, SPDX ``curl``, an MIT-style license with a no-advertising clause;
  audited and permitted by Curve's license policy). ``libcurl`` is built with
  OpenSSL TLS (``libssl``/``libcrypto``) and ``zlib``, with all optional
  libraries and non-HTTP protocols disabled (see ``SOURCES.rst``). No
  ``libelf``.

Modules
=======

.. list-table::
   :header-rows: 1
   :widths: 18 82

   * - File
     - Content
   * - ``util.c``
     - Error record, allocation wrappers, buffer, string list, path rules and
       the sorting rule, UTF-8 check, SHA-256, atomic file write, lock file,
       log line, the locale switch for libarchive.
   * - ``vercmp.c``
     - ``[epoch:]pkgver[-pkgrel]`` comparison, relation parse and match,
       character rules for names and versions.
   * - ``kv.c``
     - ``key = value`` files (``.PKGINFO``, ``.BUILDINFO``) and ``%SECTION%``
       files (``desc``, ``files``).
   * - ``mtree.c``
     - The mtree subset of ``.MTREE``: reader with ``/set`` and ``/unset``,
       writer, path escapes, gzip with the header of the observed packages.
   * - ``spdx.c``
     - Expression parser (limits: 4,096 bytes, nesting 32, 1,024 nodes),
       normalization table of the deprecated GPL, LGPL, AGPL and GFDL
       identifiers, printing, ranks.
   * - ``policy.c``
     - Policy file reader, atom ranks, exceptions by package and scope,
       allow-list patterns, the verdict of a package, the notice records.
   * - ``conf.c``
     - The configuration file in the syntax of ``pacman.conf``, with
       ``Include``.
   * - ``meta.c``
     - The package metadata record that recipes, packages and database entries
       share; the ``.PKGINFO`` reader and writer order.
   * - ``elf.c``
     - Direct ELF64 parser for ``DT_SONAME`` and ``DT_NEEDED`` (no ``libelf``).
   * - ``sig.c``
     - Ed25519 signing and verification (signature magic ``CS``) and trust-store
       loading under ``etc/repoc.d/keyrings``.
   * - ``pkg.c``
     - Entries, the ownership table, the tree walk, the archive writer and the
       verifying reader.
   * - ``recipe.c``
     - The harness runner, the record parser, the recipe model, the lint and
       ``--printsrcinfo``.
   * - ``closure.c``
     - The closure walk over package metadata.
   * - ``lint.c``
     - Package checks: license verdict, notices, license directory, table rows.
   * - ``finalize.c``
     - Packaging from a prepared tree: options, ownership, ``.BUILDINFO``, the
       archive and the read-back.
   * - ``compare.c``
     - Comparison of two packages.
   * - ``dbread.c``
     - Read-only access to sync databases (used by the closure walk and tests).
   * - ``db.c``
     - Sync database reader and atomic writer (``.db.tar.zst`` and
       ``.files.tar.zst``), with rollback tracking and signature verification.
   * - ``sandbox_podman.c``
     - Rootless Podman sandbox backend: argv builder, SELinux ``:Z`` detection,
       image digest inspection, ``--cidfile`` cleanup, signal/timeout/OOM
       handling and clean ``env -i`` execution.
   * - ``build.c``
     - Build driver and in-sandbox worker: sandboxed recipe evaluation, host-side
       ``http://`` and ``https://`` source fetching into ``SRCDEST`` via
       ``rp_fetch_to_temp`` (lookup by SHA-256 then file name, streaming
       SHA-256 verification), libarchive extraction, phase execution with logs,
       driver-side strict verification and ``PKGDEST`` delivery.
   * - ``localdb.c``
     - Atomic local database reader/writer (``desc``, ``files``, ``mtree``,
       ``install``) under the database lock.
   * - ``fetch.c``
     - Single-threaded ``curl_multi`` HTTP/HTTPS downloader: protocols locked to
       ``http,https``, unconditional TLS certificate chain and host-name
       verification (TLS 1.2+), bounded transfers, streaming SHA-256,
       ``If-Modified-Since`` (HTTP 304) and atomic temporary-file handling.
   * - ``sync.c``
     - Sync server resolution (local directory, ``file://``, ``http://``,
       ``https://`` with ``$repo``/``$arch`` expansion), database refresh,
       package download and cache verification (``SigLevel``, ``csize``,
       ``sha256sum``, rollback and ``core`` closure checks).
   * - ``resolve.c``
     - Dependency resolver supporting versioned ``depends``, ``provides``,
       ``conflicts`` and ``replaces``, topological ordering and reverse
       dependency closure for removal.
   * - ``scriptlet.c``
     - Package install scriptlet execution with the design's arguments,
       chroot/root working directory and failure semantics.
   * - ``trans.c``
     - Install (``-S``, ``-U``) and remove (``-R``) transactions: resolve,
       file-conflict check, extraction with ``.repocnew``/``.repocsave`` backup
       handling, scriptlets and atomic local database update.
   * - ``query.c``
     - Query and database operations (``-Q``, ``-F``, ``-D``, ``-T``).
   * - ``cli.c``, ``cmdcommon.c``
     - Option parser, diagnostics, exit status; configuration and policy
       loading shared by the programs.
   * - ``cmd/``
     - ``repoc``, ``repoc-build``, ``repoc-lint``, ``repoc-compare``,
       ``repoc-add``, ``repoc-remove`` and ``repoc-key``.

The package writer
==================

``rp_pkg_write`` builds a package from a list of entries (``pkg.h``):

1. Every regular file is read once for its size and SHA-256 sum, the entries
   are checked (path rules, sorted, no repeat, no name that starts with
   ``.``).
2. ``.PKGINFO`` is written in the order of ``makepkg`` with ``size`` as the
   sum of the regular files and ``builddate`` as ``SOURCE_DATE_EPOCH``.
3. ``.MTREE`` is written from the same entries, one ``/set`` line, keywords in
   a fixed order, defaults omitted, and compressed with gzip level 9 and the
   header ``1f 8b 08 00 00 00 00 00 00 03``.
4. The tar (``pax`` restricted) gets the entries in the order ``.BUILDINFO``,
   ``.INSTALL``, ``.MTREE``, ``.PKGINFO``, then the data entries sorted by the
   bytes of the path. Time is ``SOURCE_DATE_EPOCH`` everywhere, owner and
   group are numeric (``root`` for 0, empty otherwise), no other attribute is
   set. Compression is one zstd frame, level 19, one thread.
5. The file is written under a temporary name, synchronized and renamed.

Owner and group come from the ownership table only (the recipe's declaration
applied to the entries), never from names. No ``fakeroot`` and no ``bsdtar``
process is used. The file system owner is read only on request
(``RP_WALK_FS_OWNER``), for a sandbox with a full ID map.

The reader (``rp_pkg_read``) applies the checks of "Verification of a package
file". A foreign package (for example one of Arch Linux) is read leniently
where the design allows it: metadata in any order, a missing ``.MTREE``,
hard-link entries (they take the content of their target), a backup file that
is not in the archive (a warning). A package of repoc is read with
``RP_PKG_STRICT``, which also requires the order, the sorting, the build date
as the time of every entry and an ``.MTREE`` with size and digest for every
file.

libarchive converts path names through the locale. The writer and the reader
therefore switch ``LC_CTYPE`` to ``C.UTF-8`` while they work, so that a package
does not depend on the environment of the caller.

Recipes
=======

The harness (``src/sh/harness.sh``) is passed to ``/bin/sh -c``. It sources
the recipe with an empty ``PATH`` and ``set -e``, restores ``PATH`` and prints
NUL-separated records on file descriptor 3 (``V name value``, ``F name``,
``E``). It never runs a function of the recipe. Evaluating a recipe is code
execution, so ``repoc-lint`` and ``repoc-build`` evaluate only inside a
configured sandbox: ``Sandbox = podman`` runs the harness inside a rootless
Podman container with no network and a read-only ``/build/recipe`` mount;
``Sandbox = current`` evaluates directly in the current process tree when
``repoc`` already runs inside a sandbox. The user-namespace sandbox backend
(``Sandbox = userns``) is deferred.

Per-package overrides of a split recipe are variables named
``override_<variable>_<mapped package name>``, for example
``override_license_credere_diff``. The recipe variables ``ownership`` and
``varying`` declare the owners of files and the files that vary between builds.

License engine
==============

* ``spdx.c`` parses an expression; ``policy.c`` ranks each atom 0 to 4
  (permitted, excepted, allowed, unknown, copyleft) in the order 0, 1, 2, 4, 3;
  ``AND`` takes the highest rank and ``OR`` the lowest.
* The scope of an evaluation (shipped or build-time) selects the exception
  records that count. A ``core`` package is acceptable at rank 1 or lower in
  the shipped scope, or in the build-time scope for a build tool.
* The allow-list applies to every repository except ``core``. There is no
  prompt anywhere.
* ``closure.c`` walks ``depends``, ``makedepends``, ``checkdepends`` and
  ``optdepends`` (soname relations are ordinary relations) with the context of
  each edge. A package reached through a build edge is judged in the
  build-time scope, and so are its own dependencies. A violation line carries
  the path from the start package.

Deviations from the design
==========================

* The ``.MTREE`` is compressed with zlib directly (``rp_gzip``), not through
  the libarchive gzip filter. zlib is a listed dependency, the header bytes are
  then exactly those of the probe packages, and the output does not depend on
  the libarchive version.
* The ``strip`` option is accepted but not applied (it needs the tools of the
  build image); a warning is printed. ``zipman``, ``docs``, ``libtool``,
  ``staticlibs``, ``emptydirs`` and ``purge`` are applied. ``staticlibs``
  removes only a static library that has a shared library beside it.
* A recipe's function names are checked only when the shell can list its
  functions (``typeset +f``, which oksh has). Otherwise the phase names are
  looked up one by one.
* ``repoc-compare`` returns status 11 when the packages are equal in
  everything but the bytes of the compressed file; the design does not give the
  number.
* In a package of repoc a hard link would be stored as a second regular file
  (design); the tree walk therefore never produces a hard-link entry, and a
  strict read refuses one.
