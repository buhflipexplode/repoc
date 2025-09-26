.. SPDX-License-Identifier: 0BSD

==========================
Clean-room record
==========================

ADR 0004 and ADR 0029 of the Curve repository govern how ``repoc`` is written.
This note records what was used for work item W5.

What was not read
=================

No source code and no documentation of pacman, libalpm, makepkg, fakeroot,
GNU tar, dpkg or rpm was read for this work. No text of the CC-BY-SA-4.0
specification of the ALPM formats was read or copied.

What was read
=============

* The Arch Linux ALPM Rust crates, code under Apache-2.0 OR MIT, at git
  commit ``64e2b20f33375b27a19ba7dc371a57c39c813f2c``, as listed in the design
  note ("Permissive code consulted"). For this tree the file
  ``alpm-types/src/version/comparison.rs`` was read again for the segment
  comparison of ``src/vercmp.c``; the other facts about formats come from the
  design note and from the probes below. Only ``.rs`` files were read.
* The black-box behavior of real tools and real files, run in a container as
  test oracles (ADR 0029 item 5): real packages and databases of Arch Linux;
  ``pacman -U``, ``-Qk``, ``-Qkk``, ``-Qi``, ``-Qip``; ``vercmp`` (a corpus of
  99,220 generated pairs); the output of ``makepkg`` and its
  ``--printsrcinfo`` for the probe recipe; ``bsdtar -tvf``. The ALPM
  validators ``alpm-pkginfo``, ``alpm-buildinfo`` and ``alpm-mtree`` were
  built from the crates and run on the packages of ``repoc``. None of these is
  shipped or linked.
* The libarchive, zlib, zstd and OpenSSL programming interfaces, through their
  installed headers.

NOTICE
======

``src/vercmp.c``
   The comparison of two upstream version strings (``rp_pkgver_cmp``) is a
   rewriting in C of the algorithm of ``alpm-types``
   (``src/version/comparison.rs``): the split into segments and sub-segments
   with the count of leading delimiters, and the rules for the end of a
   version. Origin: the ALPM project, ``alpm-types`` crate, license
   ``Apache-2.0 OR MIT``, ``Copyright (c) ALPM Contributors``. The C code was
   written from that algorithm, with one difference found by the oracle: a
   segment that comes first in a string, with no delimiter before it, is judged
   like a sub-segment, and an empty epoch counts as 0. The license texts are in
   the ``LICENSES`` directory of the ALPM repository. The file keeps this
   notice as a comment.

No other file of this tree is derived from code under another license.

Test-time tools
===============

The pacman family (``pacman``, ``makepkg``, ``vercmp``) is GPL and is used only
as a black box in the Arch Linux reference container. The ALPM validators
(Apache-2.0 OR MIT) are built in a Rust container. ``bsdtar``, ``readelf`` and
the GCC sanitizer runtime come from the build image. ``docs/license-policy.rst``
of the Curve repository needs test-time entries for the pacman family
(open question of the design note). Nothing here is installed in the Curve
root file system.
