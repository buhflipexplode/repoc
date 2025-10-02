.. SPDX-License-Identifier: 0BSD

=====
repoc
=====

``repoc`` is the package builder and package manager of Curve, a
permissive-first Linux distribution. It reads and writes packages in the
``.pkg.tar.zst`` layout (``.PKGINFO``, ``.BUILDINFO``, ``.MTREE``), evaluates
recipes that resemble PKGBUILDs but need only POSIX ``sh``, and decides with a
license engine which packages may enter the base repository. It is written in
C99 and licensed 0BSD.

The design is ``docs/repoc-design.rst`` in the Curve repository. This tree
holds work items W5 (the core: license engine and package builder), W6 (the
build driver and rootless Podman sandbox backend), W7 (ELF scan, Ed25519
signatures, repository databases and ``repoc-add``/``repoc-remove``/``repoc-key``)
and W8 (the ``repoc`` client with local, ``file://``, ``http://`` and
``https://`` sync, dependency resolver, transactions, local database, backup
files and scriptlets). The user-namespace sandbox backend (``Sandbox = userns``)
is deferred.

What works
==========

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Program or operation
     - State
   * - ``repoc -S``, ``-U``, ``-R``, ``-Q``, ``-F``, ``-D``, ``-T``
     - Client operations: sync from local directories, ``file://``, ``http://``
       and ``https://`` servers (with TLS certificate and host-name
       verification via libcurl), versioned dependency / ``provides`` /
       ``conflicts`` / ``replaces`` resolver, atomic local database with lock,
       ``.repocnew``/``.repocsave`` backup handling, scriptlets, file/database
       queries and ``-Qk`` package verification.
   * - ``repoc-add``, ``repoc-remove``, ``repoc-key``
     - Repository database creation/updates (``.db.tar.zst`` and
       ``.files.tar.zst``), Ed25519 signing/verification (signature magic ``CS``)
       and trust-store management under ``etc/repoc.d/keyrings``.
   * - ``repoc-lint``
     - Checks recipes and package files against the policy file: verdicts,
       notices, the license table, and with ``--closure`` the closure walk
       against databases.
   * - ``repoc-compare``
     - Compares two packages (reproducibility check).
   * - ``repoc-build``
     - Full build driver (``Sandbox = podman`` or ``Sandbox = current``):
       evaluates recipes inside the sandbox, verifies local/``file://``/cached
       sources, runs phases and ``repoc-build --worker``, verifies outputs
       strictly and delivers to ``PKGDEST``. Also ``--printsrcinfo``,
       ``--packagelist``, ``-g``/``--geninteg`` and ``--verifysource``.
   * - ``repoc-build --worker TREE``
     - The in-sandbox worker: unpacks sources, runs build phases and finalizes
       into reproducible packages when invoked by the driver, or runs the
       finalize step directly on a prepared tree ``TREE``.

``docs/pending-names.rst`` tracks the approved and pending names.

Building
========

A C99 compiler, POSIX ``make`` and these libraries are needed:

* ``libarchive``
* ``libzstd``
* ``zlib``
* ``libcrypto`` (OpenSSL, Apache-2.0)
* ``libcurl`` (8.23.0, built with OpenSSL TLS and all optional libraries
  disabled; licensed under the ``curl`` license, an MIT-style license with a
  no-advertising clause, audited and permitted by Curve's license policy).

Nothing else is linked. See ``SOURCES.rst`` for the pinned ``libcurl`` source
URL, SHA-256 digest and build options.

.. code-block:: sh

   make              # builds all seven programs and librepoc.a
   make check        # builds and runs every test
   make clean && make check CFLAGS='-g -O1 -fsanitize=address,undefined'

The tests run in a container, never on the host; see ``docs/testing.rst``.

Layout
======

``src/``
   The library modules (``util``, ``vercmp``, ``kv``, ``mtree``, ``spdx``,
   ``policy``, ``conf``, ``meta``, ``elf``, ``sig``, ``pkg``, ``recipe``,
   ``closure``, ``lint``, ``compare``, ``finalize``, ``dbread``, ``db``,
   ``sandbox_podman``, ``build``, ``localdb``, ``fetch``, ``sync``,
   ``resolve``, ``scriptlet``, ``trans``, ``query``, ``cli``, ``cmdcommon``).
``src/cmd/``
   The seven programs: ``repoc``, ``repoc-build``, ``repoc-lint``,
   ``repoc-compare``, ``repoc-add``, ``repoc-remove`` and ``repoc-key``.
``src/sh/``
   The recipe harness (``harness.sh``) and phase runner (``phase.sh``), shell
   files that the build turns into C strings.
``test/``
   Unit tests (``t_*.c``), command-line tests (``s_*.sh``), and the oracle
   scripts in ``test/oracle/``.
``data/``
   The draft of the policy file (``license-policy.conf``).
``docs/``
   Architecture, testing, clean-room record and the list of pending names.
``SOURCES.rst``
   Pinned external source tarballs, SHA-256 checksums and build configuration.

Licenses
========

Everything in this tree is 0BSD (``COPYING``). The clean-room rules, the
references that were read and the notice for code derived from permissively
licensed sources are in ``docs/clean-room.rst``.
