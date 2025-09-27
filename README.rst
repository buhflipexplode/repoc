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
holds work item W5 of that design, the core: the license engine and the
package builder. The build driver and sandbox (W6), the repository index, the
ELF scan and signatures (W7) and the client (W8) are not here.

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
   * - ``repoc-build --printsrcinfo``, ``--packagelist``
     - Evaluates a recipe and prints it.
   * - ``repoc-build --worker TREE``
     - The finalize step of the worker: packages a prepared tree (the result
       of the package functions) into reproducible packages. The build driver that fetches sources, enters a
       sandbox and runs the phases is work item W6.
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
   ``lint``, ``compare``, ``finalize``, ``dbread``, ``cli``).
``src/cmd/``
   The four programs: ``repoc``, ``repoc-build``, ``repoc-lint`` and
   ``repoc-compare``.
``src/sh/``
   The recipe harness, a shell file that the build turns into a C string.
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
