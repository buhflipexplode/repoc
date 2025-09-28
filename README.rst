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
holds work items W5 (the core: license engine and package builder) and W6 (the
build driver and rootless Podman sandbox backend). The repository index, the
ELF scan and signatures (W7), the user-namespace sandbox and the client (W8)
are not here.

What works
==========

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Program or operation
     - State
   * - ``repoc -Qk <file>...``
     - Verifies package files: structure, ``.PKGINFO``, ``.MTREE`` against the
       content, sizes, paths. Reads packages of Arch Linux as well.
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
   * - ``repoc -S``, ``-U``, ``-R``, ``-F``, ``-D``, ``-T``, other ``-Q``
     - Not implemented (work items W7 and W8).

The owner has approved every name that this tree uses except one group: the
signature file magic and the keyring names (P6), which belong to work item W7
and are not used yet. ``docs/pending-names.rst`` lists what is still pending and
the names that were approved.

Building
========

A C99 compiler, POSIX ``make`` and these libraries are needed:
libarchive, libzstd, zlib and libcrypto (OpenSSL). Nothing else is linked.

.. code-block:: sh

   make              # repoc, repoc-build, repoc-lint, repoc-compare, librepoc.a
   make check        # builds and runs every test
   make clean && make check CFLAGS='-g -O1 -fsanitize=address,undefined'

The tests run in a container, never on the host; see ``docs/testing.rst``.

Layout
======

``src/``
   The library modules (``util``, ``vercmp``, ``kv``, ``mtree``, ``spdx``,
   ``policy``, ``conf``, ``meta``, ``pkg``, ``recipe``, ``closure``,
   ``lint``, ``compare``, ``finalize``, ``dbread``, ``sandbox_podman``,
   ``build``, ``cli``).
``src/cmd/``
   The four programs: ``repoc``, ``repoc-build``, ``repoc-lint`` and
   ``repoc-compare``.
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

Licenses
========

Everything in this tree is 0BSD (``COPYING``). The clean-room rules, the
references that were read and the notice for code derived from permissively
licensed sources are in ``docs/clean-room.rst``.
