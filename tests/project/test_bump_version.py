# -*- coding: utf-8 -*-
"""Tests for :file:`util/bump_version.py`, the version bump the vendor cron runs.

The script moves ``__version__`` in :file:`pcapkit/__init__.py` on and, as the owner
asked on #625 (no issue exists for it), the ``version`` and ``date-released`` fields
of :file:`CITATION.cff` with it.

Every test builds a minimal Citation File Format 1.2.0 document in a temporary
directory and never touches the repository's :file:`CITATION.cff`: a test that
rewrites a tracked file passes once and then fails, having left the version bumped
in the working tree. The fixture also reaches shapes the real file lacks and should
not be contorted into -- no ``date-released``, no ``version``, CRLF endings, a
nested ``version`` in a ``references`` entry.

:class:`RepositoryCitationTests` reads the real file but never writes it. It is a
gate rather than a unit test, failing when :file:`CITATION.cff` drifts from
``pcapkit.__version__`` or dates it otherwise than its changelog entry, or when
:file:`SECURITY.md`'s ``current stable`` row names another line, as a hand-made
version change, which never runs this script, would leave them. It reads
:file:`pcapkit/__init__.py` as text rather than importing :mod:`pcapkit`, since an
installed copy elsewhere on ``sys.path`` would answer for a different file.

:func:`~bump_version.main` is called with ``--init`` and ``--citation`` naming
scratch files and the working directory moved into the scratch tree, because it
writes ``conda/build`` relative to the working directory; otherwise it would rewrite
the checkout running the tests. Those calls pin what a bump writes into
``date-released`` (#2163), the ``version`` output the workflow commits under, and
that a refused bump writes nothing (#2800). The pieces it wires together are each
tested directly.

"""

from __future__ import annotations

import ast
import contextlib
import datetime
import io
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from packaging.version import Version

from tests._support import load_source, scale_timeout

#: Test tier (#1958): drives util/bump_version.py, which runs on one interpreter.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: A minimal document that ``cffconvert --validate`` accepts, carrying the two
#: traps the rewrite has to survive: ``cff-version`` at column zero, which shares
#: the ``version`` suffix but must never move, and an indented ``version`` under a
#: ``references`` entry, which belongs to that reference and not to this software.
FIXTURE = """\
# A comment that has to survive the rewrite.
cff-version: 1.2.0
message: If you use this software, please cite it as below.
title: Fixture
abstract: A citation file that exists only to be rewritten.
type: software
authors:
  - given-names: Ada
    family-names: Lovelace
license: BSD-3-Clause
version: 1.5.0b4
date-released: '2026-09-20'
keywords:
  - fixture
references:
  - type: software
    title: Some Dependency
    version: 9.9.9
    authors:
      - name: Anonymous
"""


#: The tail of :file:`pcapkit/__init__.py`, where statements follow the
#: ``__version__`` assignment. A rewrite that drops the assignment's terminator
#: joins the next line onto it on every bump: from ``1.6.1``, ``.post1`` took the
#: blank line, ``.post2`` the comment and ``.post3`` the ``lazy_exports`` call, a
#: syntax error.
INIT_TAIL = """\
from pcapkit.utilities.importlib import lazy_exports

#: version number
__version__ = '1.6.1'

# Protocols are imported the first time they are reached (#2730).
__getattr__, __dir__ = lazy_exports(__name__, globals(), packages=('protocols',))
"""


#: :file:`util/bump_version.py`. Its bump runs under a ``__main__`` guard, so
#: loading it rewrites nothing.
bump_version = load_source(ROOT / 'util' / 'bump_version.py', 'bump_version')


class CitationTreeMixin:
    """Gives each test a scratch directory and a fixture citation file."""

    def setUp(self) -> None:
        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-bump-version-')
        self.addCleanup(tmpdir.cleanup)
        self.tmp_path = pathlib.Path(tmpdir.name)

    def write_citation(self, text: str = FIXTURE, name: str = 'CITATION.cff') -> pathlib.Path:
        """Write ``text`` to the scratch directory and return its path."""
        path = self.tmp_path / name
        path.write_text(text, encoding='utf-8')
        return path


class CitationVersionTests(CitationTreeMixin, unittest.TestCase):
    """The ``version`` field, which is the field the owner asked about."""

    def test_the_version_field_moves_to_the_new_release(self) -> None:
        rewritten = bump_version.plan_citation(FIXTURE, '1.5.0b5', '2026-09-22')

        self.assertIn('\nversion: 1.5.0b5\n', rewritten,
                      f'expected the bumped version at column zero, got '
                      f'{[ln for ln in rewritten.splitlines() if ln.startswith("version:")]!r}')
        self.assertNotIn('\nversion: 1.5.0b4\n', rewritten)

    def test_the_format_version_is_not_mistaken_for_the_release_version(self) -> None:
        # ``cff-version`` names the Citation File Format revision, not the
        # software's. It sits at column zero and ends in ``version:``, so a
        # substring match rather than a prefix match would rewrite it and produce
        # a file no validator accepts.
        rewritten = bump_version.plan_citation(FIXTURE, '1.5.0b5', '2026-09-22')

        self.assertIn('cff-version: 1.2.0', rewritten,
                      'the Citation File Format version was rewritten as if it were '
                      'the software version')

    def test_an_indented_version_key_belongs_to_its_own_reference(self) -> None:
        # ``references[0].version`` is the cited dependency's version. It is
        # indented, so anchoring at column zero is what leaves it alone.
        rewritten = bump_version.plan_citation(FIXTURE, '1.5.0b5', '2026-09-22')

        self.assertIn('    version: 9.9.9', rewritten,
                      "a reference's own version was overwritten with this project's")

    def test_a_file_with_no_version_field_is_refused(self) -> None:
        # A file that is *present* and has no field to update means the shape has
        # changed underneath the script. Rewriting nothing while reporting success
        # is the staleness this check exists to stop, so it raises instead.
        without = '\n'.join(line for line in FIXTURE.splitlines()
                           if not line.startswith('version:')) + '\n'

        with self.assertRaises(bump_version.CitationFieldError) as error:
            bump_version.plan_citation(without, '1.5.0b5', '2026-09-22')

        self.assertIn('version:', str(error.exception))

    def test_a_space_before_the_colon_is_refused_rather_than_missed(self) -> None:
        # ``version : 1.5.0b4`` is legal YAML that this rewrite does not recognise,
        # and the refusal is what makes that safe: it fails loudly instead of
        # passing over the file having silently changed nothing.
        spaced = FIXTURE.replace('version: 1.5.0b4', 'version : 1.5.0b4')
        self.assertIn('version : 1.5.0b4', spaced, 'the fixture edit did not apply')

        with self.assertRaises(bump_version.CitationFieldError):
            bump_version.plan_citation(spaced, '1.5.0b5', '2026-09-22')

    def test_the_refusal_is_a_runtime_error(self) -> None:
        # Anything catching the ``cannot find version`` RuntimeError this script
        # raises catches this one too.
        self.assertTrue(issubclass(bump_version.CitationFieldError, RuntimeError))


class CitationDateTests(CitationTreeMixin, unittest.TestCase):
    """The ``date-released`` field, which is the judgement call rather than the ask."""

    def test_the_release_date_moves_with_the_version(self) -> None:
        rewritten = bump_version.plan_citation(FIXTURE, '1.5.0b5', '2026-09-22')

        self.assertIn("date-released: '2026-09-22'", rewritten)
        self.assertNotIn("date-released: '2026-09-20'", rewritten)

    def test_the_release_date_defaults_to_today_in_utc(self) -> None:
        # Not ``date.today()``. A bump made late evening in US-Eastern has a local
        # date a day behind the UTC date of the commit the field is describing.
        opened = datetime.datetime.now(datetime.timezone.utc).date()
        rewritten = bump_version.plan_citation(FIXTURE, '1.5.0b5')
        closed = datetime.datetime.now(datetime.timezone.utc).date()

        # Both bounds, so a run straddling UTC midnight does not flake.
        wanted = {f"date-released: '{day.isoformat()}'" for day in (opened, closed)}
        self.assertTrue(
            any(candidate in rewritten for candidate in wanted),
            f'expected one of {sorted(wanted)}, got '
            f'{[ln for ln in rewritten.splitlines() if ln.startswith("date-released:")]!r}',
        )

        # Where the runner's local date differs from UTC -- which is the case the
        # choice of clock exists for -- the local one must not be what was written.
        local = datetime.datetime.now().date()
        if local not in (opened, closed):
            self.assertNotIn(f"date-released: '{local.isoformat()}'", rewritten,
                             'the local date was written where UTC was required')

    def test_a_bump_dates_the_release_by_the_bump_itself(self) -> None:
        # #2163: ``date-released`` is the date of the commit that bumps the
        # version, not the date the release is distributed. So the bump writes the
        # run's own UTC date into the field, in the same write that moves
        # ``version``, rather than leaving it for a release step to fill in.
        citation = self.write_citation()
        package = self.tmp_path / 'pcapkit'
        package.mkdir()
        init = package / '__init__.py'
        init.write_text("__version__ = '1.5.0b4'\n", encoding='utf-8')
        (self.tmp_path / 'conda').mkdir()

        # ``main`` writes ``conda/build`` relative to the working directory, so
        # it runs in the scratch tree to keep the checkout running the tests
        # untouched.
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.tmp_path)

        opened = datetime.datetime.now(datetime.timezone.utc).date()
        self.assertEqual(bump_version.main(['--init', str(init), '--citation', str(citation)]), 0)
        closed = datetime.datetime.now(datetime.timezone.utc).date()

        written = citation.read_text(encoding='utf-8')
        self.assertIn('\nversion: 1.5.0b5\n', written)
        # Both bounds, so a run straddling UTC midnight does not flake.
        wanted = {f"\ndate-released: '{day.isoformat()}'\n" for day in (opened, closed)}
        self.assertTrue(
            any(candidate in written for candidate in wanted),
            f'expected the bump to date the release {sorted(wanted)}, got '
            f'{[ln for ln in written.splitlines() if ln.startswith("date-released:")]!r}',
        )
        self.assertIn("__version__ = '1.5.0b5'", init.read_text(encoding='utf-8'))

    def test_a_file_without_a_release_date_does_not_gain_one(self) -> None:
        # The field is optional in Citation File Format 1.2.0. Inventing one would
        # assert a release date the repository never recorded.
        without = '\n'.join(line for line in FIXTURE.splitlines()
                            if not line.startswith('date-released:')) + '\n'

        rewritten = bump_version.plan_citation(without, '1.5.0b5', '2026-09-22')

        self.assertNotIn('date-released', rewritten)
        self.assertIn('\nversion: 1.5.0b5\n', rewritten)

    def test_the_rewritten_date_is_a_string_and_not_a_yaml_date(self) -> None:
        # The quoting is why. Bare ``2026-09-22`` loads as a ``datetime.date``,
        # which is the cast the field was quoted to prevent in the first place.
        try:
            import yaml
        except ImportError:  # pragma: no cover
            self.skipTest('PyYAML, from the test extra, is not installed; the textual form is '
                          'asserted by test_the_release_date_moves_with_the_version')

        rewritten = bump_version.plan_citation(FIXTURE, '1.5.0b5', '2026-09-22')
        loaded = yaml.safe_load(rewritten)

        self.assertIsInstance(loaded['date-released'], str)
        self.assertIsInstance(loaded['version'], str)
        self.assertEqual(loaded['version'], '1.5.0b5')
        self.assertEqual(loaded['cff-version'], '1.2.0')


class CitationFormattingTests(CitationTreeMixin, unittest.TestCase):
    """Everything the rewrite must leave exactly as it found it."""

    def test_only_the_two_fields_change(self) -> None:
        rewritten = bump_version.plan_citation(FIXTURE, '1.5.0b5', '2026-09-22')

        before = FIXTURE.splitlines()
        after = rewritten.splitlines()
        self.assertEqual(len(before), len(after), 'the line count moved')

        moved = [(a, b) for a, b in zip(before, after) if a != b]
        self.assertEqual(moved, [
            ('version: 1.5.0b4', 'version: 1.5.0b5'),
            ("date-released: '2026-09-20'", "date-released: '2026-09-22'"),
        ], f'unexpected lines moved: {moved!r}')

    def test_the_comment_header_survives(self) -> None:
        # The real file opens with a comment block explaining why it omits ``doi``
        # and ``orcid``. A YAML load-and-dump round trip would drop all of it,
        # which is why the rewrite is line-oriented.
        rewritten = bump_version.plan_citation(FIXTURE, '1.5.0b5', '2026-09-22')

        self.assertTrue(rewritten.startswith('# A comment that has to survive'),
                        f'lost the comment header: {rewritten[:60]!r}')

    def test_existing_quoting_is_preserved_for_each_field(self) -> None:
        # The committed file spells one of each: ``version`` bare and
        # ``date-released`` quoted. Preserving the style keeps the automated
        # commit's diff down to the value that actually moved.
        rewritten = bump_version.plan_citation(FIXTURE, '1.5.0b5', '2026-09-22')

        self.assertIn('\nversion: 1.5.0b5\n', rewritten, 'a bare value gained quotes')
        self.assertIn("\ndate-released: '2026-09-22'\n", rewritten,
                      'a quoted value lost its quotes')

    def test_a_quoted_version_keeps_its_quotes(self) -> None:
        quoted = FIXTURE.replace('version: 1.5.0b4', "version: '1.5.0b4'")

        rewritten = bump_version.plan_citation(quoted, '1.5.0b5', '2026-09-22')

        self.assertIn("\nversion: '1.5.0b5'\n", rewritten)

    def test_a_double_quoted_value_keeps_the_same_quote_character(self) -> None:
        quoted = FIXTURE.replace("date-released: '2026-09-20'",
                                 'date-released: "2026-09-20"')

        rewritten = bump_version.plan_citation(quoted, '1.5.0b5', '2026-09-22')

        self.assertIn('\ndate-released: "2026-09-22"\n', rewritten)

    def test_a_bare_value_starting_and_ending_alike_stays_bare(self) -> None:
        # Only a quote character opens a quoted value, so ``1.5.0b1``'s two ``1``s are none.
        bare = FIXTURE.replace('version: 1.5.0b4', 'version: 1.5.0b1')

        rewritten = bump_version.plan_citation(bare, '1.5.0b5', '2026-09-22')

        self.assertIn('\nversion: 1.5.0b5\n', rewritten)

    def test_a_quoted_value_with_a_trailing_comment_keeps_its_quotes(self) -> None:
        # A comment after a quoted value leaves its closing quote short of the line's
        # end (#4361), so the quote is matched anywhere after the opening one.
        rows = (
            ('version: 1.5.0b4', 'version: "1.5.0b4"  # the release',
             '\nversion: "1.5.0b5"\n'),
            ("date-released: '2026-09-20'", "date-released: '2026-09-20'  # the day",
             "\ndate-released: '2026-09-22'\n"),
        )
        for field, spelling, wanted in rows:
            with self.subTest(spelling=spelling):
                rewritten = bump_version.plan_citation(
                    FIXTURE.replace(field, spelling), '1.5.0b5', '2026-09-22')

                self.assertIn(wanted, rewritten)

    def test_a_quoted_value_holding_its_own_quote_keeps_its_quotes(self) -> None:
        # YAML doubles a single quote inside a single-quoted scalar and escapes a
        # double one, so the quote character can recur before the closing quote.
        rows = (
            ("version: '1.5''0b4'", "\nversion: '1.5.0b5'\n"),
            ("version: '1.5''0b4'  # it's quoted", "\nversion: '1.5.0b5'\n"),
            ('version: "1.5\\"0b4"  # say "quoted"', '\nversion: "1.5.0b5"\n'),
        )
        for spelling, wanted in rows:
            with self.subTest(spelling=spelling):
                rewritten = bump_version.plan_citation(
                    FIXTURE.replace('version: 1.5.0b4', spelling), '1.5.0b5', '2026-09-22')

                self.assertIn(wanted, rewritten)

    def test_a_bare_value_with_a_quote_in_its_comment_stays_bare(self) -> None:
        # Only a quote opening the value makes it quoted, not one in a comment.
        commented = FIXTURE.replace('version: 1.5.0b4', 'version: 1.5.0b4  # "bare"')

        rewritten = bump_version.plan_citation(commented, '1.5.0b5', '2026-09-22')

        self.assertIn('\nversion: 1.5.0b5\n', rewritten)

    def test_a_value_with_a_trailing_comment_loses_the_comment(self) -> None:
        # An acknowledged limit rather than a defect. Telling an inline ``#``
        # comment from a ``#`` inside a quoted scalar needs the YAML round trip this
        # rewrite exists to avoid; neither line in the real file carries one, all of
        # its commentary being whole-line; and the loss would be visible in the
        # diff. Pinned here so the behaviour stays a decision rather than becoming
        # a surprise.
        commented = FIXTURE.replace('version: 1.5.0b4',
                                    'version: 1.5.0b4  # from pcapkit/__init__.py')

        rewritten = bump_version.plan_citation(commented, '1.5.0b5', '2026-09-22')

        self.assertIn('\nversion: 1.5.0b5\n', rewritten)
        self.assertNotIn('# from pcapkit/__init__.py', rewritten)

    def test_crlf_line_endings_survive(self) -> None:
        rewritten = bump_version.plan_citation(
            FIXTURE.replace('\n', '\r\n'), '1.5.0b5', '2026-09-22')

        self.assertIn('\r\nversion: 1.5.0b5\r\n', rewritten)
        self.assertNotIn('version: 1.5.0b5\n\r', rewritten)
        self.assertEqual(rewritten.count('\r\n'), rewritten.count('\n'),
                         'a bare newline was introduced into a CRLF file')

    def test_a_missing_final_newline_is_not_added(self) -> None:
        # ``version`` is the last line here, so a rewrite that appended a
        # terminator would change a byte nobody asked it to.
        truncated = 'cff-version: 1.2.0\nversion: 1.5.0b4'

        rewritten = bump_version.plan_citation(truncated, '1.5.0b5', '2026-09-22')

        self.assertEqual(rewritten, 'cff-version: 1.2.0\nversion: 1.5.0b5')


class AbsentCitationFileTests(CitationTreeMixin, unittest.TestCase):
    """The absent-file case, which is a reported skip rather than a failure.

    Not fatal on purpose. :file:`.github/workflows/cron-vendor.yml` runs the script
    in its ``Bump Version`` step, *before* ``Commit changes``, so a non-zero exit there discards
    the whole vendor crawl the run existed to produce and the release that would
    have followed. Announced rather than swallowed, because a bump that quietly
    skips a file it maintains is how the staleness starts.

    """

    def test_an_absent_file_is_reported_and_skipped(self) -> None:
        missing = self.tmp_path / 'CITATION.cff'
        stderr = io.StringIO()

        with contextlib.redirect_stderr(stderr):
            text = bump_version.read_citation(missing)

        self.assertIsNone(text)
        self.assertIn('is absent', stderr.getvalue())
        self.assertIn(str(missing), stderr.getvalue())

    def test_an_absent_file_is_not_silent(self) -> None:
        stderr = io.StringIO()

        with contextlib.redirect_stderr(stderr):
            bump_version.read_citation(self.tmp_path / 'CITATION.cff')

        self.assertNotEqual(stderr.getvalue().strip(), '',
                            'an absent citation file was skipped without a word')

    def test_a_present_file_is_returned_verbatim(self) -> None:
        path = self.write_citation()
        stderr = io.StringIO()

        with contextlib.redirect_stderr(stderr):
            text = bump_version.read_citation(path)

        self.assertEqual(text, FIXTURE)
        self.assertEqual(stderr.getvalue(), '', f'unexpected notice: {stderr.getvalue()!r}')

    def test_a_file_without_a_release_date_is_reported(self) -> None:
        without = '\n'.join(line for line in FIXTURE.splitlines()
                            if not line.startswith('date-released:')) + '\n'
        path = self.write_citation(without)
        stderr = io.StringIO()

        with contextlib.redirect_stderr(stderr):
            text = bump_version.read_citation(path)

        self.assertEqual(text, without)
        self.assertIn('date-released', stderr.getvalue())


class VersionBumpTests(unittest.TestCase):
    """:func:`~bump_version.bump`, the version arithmetic itself."""

    def test_a_prerelease_bumps_its_counter(self) -> None:
        self.assertEqual(bump_version.bump('1.5.0b4'), '1.5.0b5')
        self.assertEqual(bump_version.bump('1.5.0a1'), '1.5.0a2')
        self.assertEqual(bump_version.bump('1.5.0rc1'), '1.5.0rc2')

    def test_a_development_release_bumps_its_counter(self) -> None:
        self.assertEqual(bump_version.bump('1.5.0.dev1'), '1.5.0.dev2')

    def test_a_development_release_with_a_prerelease_segment_keeps_it(self) -> None:
        # #2459: bumping the dev counter on ``1.6.0rc1.dev2`` was dropping the
        # ``rc1`` segment, returning ``1.6.0.dev3``. Under PEP 440 a bare dev
        # release sorts *before* one carrying ``rc1``, so that "bump" actually
        # moved the version backwards.
        bumped = bump_version.bump('1.6.0rc1.dev2')
        self.assertEqual(bumped, '1.6.0rc1.dev3')

        parsed = Version(bumped)
        self.assertEqual(parsed.pre, ('rc', 1))
        self.assertEqual(parsed.dev, 3)

        # And the ordering regression the bug produced is gone: the bumped
        # version must sort after the one it was bumped from.
        self.assertGreater(parsed, Version('1.6.0rc1.dev2'))

    def test_a_development_release_with_an_alpha_or_beta_segment_keeps_it(self) -> None:
        self.assertEqual(bump_version.bump('1.6.0a1.dev1'), '1.6.0a1.dev2')
        self.assertEqual(bump_version.bump('1.6.0b2.dev5'), '1.6.0b2.dev6')

    def test_a_development_release_with_a_post_release_segment_keeps_it(self) -> None:
        # The same #2459 bug, for post-releases rather than pre-releases: the
        # dev branch rebuilt its output from ``base_version`` (major.minor.micro
        # only) plus the preserved pre-release string plus ``.devN``, but never
        # carried ``post`` forward, so ``1.6.0.post1.dev0`` bumped to
        # ``1.6.0.dev1`` -- which sorts *before* the version it was bumped from.
        bumped = bump_version.bump('1.6.0.post1.dev0')
        self.assertEqual(bumped, '1.6.0.post1.dev1')

        parsed = Version(bumped)
        self.assertEqual(parsed.post, 1)
        self.assertEqual(parsed.dev, 1)
        self.assertGreater(parsed, Version('1.6.0.post1.dev0'))

    def test_a_development_release_with_both_pre_and_post_segments_keeps_both(self) -> None:
        bumped = bump_version.bump('1.6.0rc1.post1.dev2')
        self.assertEqual(bumped, '1.6.0rc1.post1.dev3')

        parsed = Version(bumped)
        self.assertEqual(parsed.pre, ('rc', 1))
        self.assertEqual(parsed.post, 1)
        self.assertEqual(parsed.dev, 3)
        self.assertGreater(parsed, Version('1.6.0rc1.post1.dev2'))

    def test_every_dev_bump_sorts_after_its_input(self) -> None:
        # #2459 twice over: dropping ``pre`` and dropping ``post`` both produce
        # a "bumped" version that sorts *before* the input under PEP 440. Sweep
        # a grid of shapes -- plain dev, pre+dev, post+dev, pre+post+dev, each
        # with and without an epoch -- so a third dropped segment would be
        # caught here rather than requiring another hand-picked case.
        pres = (None, 'a1', 'b2', 'rc1')
        posts = (None, 'post1')
        epochs = (None, '1!')
        for epoch in epochs:
            for pre in pres:
                for post in posts:
                    epoch_str = epoch or ''
                    pre_str = pre or ''
                    post_str = ('.' + post) if post else ''
                    current = f'{epoch_str}1.6.0{pre_str}{post_str}.dev2'
                    with self.subTest(current=current):
                        bumped = bump_version.bump(current)
                        self.assertGreater(
                            Version(bumped), Version(current),
                            f'{current!r} bumped to {bumped!r}, which does not sort after it',
                        )

    def test_a_post_release_bumps_its_counter(self) -> None:
        self.assertEqual(bump_version.bump('1.3.5.post42'), '1.3.5.post43')

    def test_a_final_release_gains_post1(self) -> None:
        self.assertEqual(bump_version.bump('1.4.1'), '1.4.1.post1')

    def test_every_bumped_version_carries_a_non_numeric_suffix(self) -> None:
        # This is what makes leaving ``version`` unquoted safe in YAML: a bare
        # ``2.0`` would load as a float, and no value this function returns can.
        for current in ('1.5.0b4', '1.5.0a1', '1.5.0rc1', '1.5.0.dev1',
                        '1.3.5.post42', '1.4.1', '2.0', '3'):
            bumped = bump_version.bump(current)
            self.assertRegex(bumped, r'[a-z]',
                             f'{current!r} bumped to {bumped!r}, which YAML would '
                             f'read as a number rather than a string')


class InitRewriteTests(CitationTreeMixin, unittest.TestCase):
    """:file:`pcapkit/__init__.py`, which must be rewritten in place, its other lines kept."""

    def write_init(self, version: str = '1.5.0b4') -> pathlib.Path:
        """Write a stand-in :file:`pcapkit/__init__.py` and return its path."""
        package = self.tmp_path / 'pcapkit'
        package.mkdir(exist_ok=True)
        path = package / '__init__.py'
        path.write_text(
            '# -*- coding: utf-8 -*-\n'
            "__all__ = ['Foo']\n"
            '\n'
            '#: version number\n'
            f'__version__ = {version!r}\n',
            encoding='utf-8',
        )
        return path

    def test_the_version_assignment_is_replaced(self) -> None:
        path = self.write_init()

        bump_version.rewrite_init(str(path), '1.5.0b5')

        self.assertEqual(
            path.read_text(encoding='utf-8'),
            '# -*- coding: utf-8 -*-\n'
            "__all__ = ['Foo']\n"
            '\n'
            '#: version number\n'
            "__version__ = '1.5.0b5'\n",
        )

    def test_nothing_but_the_assignment_moves(self) -> None:
        path = self.write_init()
        before = path.read_text(encoding='utf-8').splitlines()

        bump_version.rewrite_init(str(path), '1.5.0b5')

        after = path.read_text(encoding='utf-8').splitlines()
        self.assertEqual(before[:-1], after[:-1])

    def bump_tail(self, ending: str) -> tuple[bytes, bytes]:
        """Bump :data:`INIT_TAIL`, with ``ending`` terminators, to ``1.6.1.post3``.

        Returns:
            The file's bytes before and after.

        """
        path = self.tmp_path / 'init.py'
        before = INIT_TAIL.replace('\n', ending).encode('utf-8')
        path.write_bytes(before)

        for version in ('1.6.1.post1', '1.6.1.post2', '1.6.1.post3'):
            bump_version.rewrite_init(str(path), version)

        return before, path.read_bytes()

    def test_the_lines_after_the_assignment_are_unchanged(self) -> None:
        for ending in ('\n', '\r\n'):
            with self.subTest(ending=ending):
                before, after = self.bump_tail(ending)

                expected = [
                    f"__version__ = '1.6.1.post3'{ending}".encode('utf-8')
                    if line.startswith(b'__version__') else line
                    for line in before.splitlines(keepends=True)
                ]
                self.assertEqual(after.splitlines(keepends=True), expected)

    def test_the_rewritten_file_parses(self) -> None:
        for ending in ('\n', '\r\n'):
            with self.subTest(ending=ending):
                _, after = self.bump_tail(ending)

                try:
                    ast.parse(after)
                except SyntaxError as error:
                    self.fail(f'the bumped file no longer parses: {error}')

    def test_the_file_ends_as_it_began(self) -> None:
        for ending in ('\n', '\r\n'):
            with self.subTest(ending=ending):
                before, after = self.bump_tail(ending)

                self.assertEqual(after.splitlines(keepends=True)[-1],
                                 before.splitlines(keepends=True)[-1])

    def test_a_missing_final_newline_is_not_added(self) -> None:
        path = self.tmp_path / 'init.py'
        path.write_bytes(b"#: version number\n__version__ = '1.5.0b4'")

        bump_version.rewrite_init(str(path), '1.5.0b5')

        self.assertEqual(path.read_bytes(), b"#: version number\n__version__ = '1.5.0b5'")

    def assertRefused(self, text: str, fragment: str) -> None:
        """Bumping a file holding ``text`` raises naming ``fragment``, and leaves it as it was."""
        path = self.tmp_path / 'init.py'
        path.write_bytes(text.encode('utf-8'))

        with self.assertRaises(RuntimeError) as error:
            bump_version.rewrite_init(path, '1.6.1.post1')

        self.assertIn(fragment, str(error.exception))
        self.assertEqual(path.read_bytes(), text.encode('utf-8'))

    def test_a_rewrite_that_would_not_parse_is_refused(self) -> None:
        # #2800: the line rewrite keeps only the assignment's first line, so the
        # rest of a value spanning lines is left dangling.
        self.assertRefused("__version__ = (\n    '1.6.1'\n)\n", 'would not read back')

    def test_a_rewrite_that_would_not_hold_the_version_is_refused(self) -> None:
        # Not at the start of its line, so the rewrite never reaches it.
        self.assertRefused("__all__ = []; __version__ = '1.6.1'\n", "would assign '1.6.1'")


class VersionReadTests(CitationTreeMixin, unittest.TestCase):
    """:func:`~bump_version.current_version`, which reads the file through :mod:`ast` (#2800)."""

    def read(self, text: str) -> str:
        path = self.tmp_path / 'init.py'
        path.write_text(text, encoding='utf-8')
        return bump_version.current_version(path)

    def test_a_plain_assignment_is_read(self) -> None:
        self.assertEqual(self.read(INIT_TAIL), '1.6.1')
        self.assertEqual(bump_version.CITATION, ROOT / 'CITATION.cff')

    def test_any_target_of_an_assignment(self) -> None:
        # Beside assignments to an attribute, an item and several names, and one naming it among other names.
        self.assertEqual(self.read("import os\nos.sep = '/'\nos.environ['X'] = '1'\nfirst, second = 1, 2\n"
                                   "__version__ = VERSION = '1.6.1'\n"), '1.6.1')

    def test_the_last_assignment_counts(self) -> None:
        """As on import, so a later one is read, and refused if it is no string literal."""
        self.assertEqual(self.read("__version__ = '1.6.0'\n__version__ = '1.6.1'\n"), '1.6.1')
        with self.assertRaisesRegex(RuntimeError, 'assigns __version__ VERSION, not a string literal'):
            self.read("__version__ = '1.6.1'\n__version__ = VERSION\n")

    def test_a_trailing_comment_is_not_read_as_the_version(self) -> None:
        # The line 762f283ed bumped from, a comment joined onto it.
        version = self.read("__version__ = '1.6.1.post2'# Protocols are imported (#2730).\n")

        self.assertEqual(version, '1.6.1.post2')
        self.assertEqual(bump_version.bump(version), '1.6.1.post3')

    def test_a_file_without_the_assignment_is_refused(self) -> None:
        for text in ('# nothing here\n', "def f():\n    __version__ = '1.6.1'\n",
                     "__version_info__ = (1, 6, 1)\n"):
            with self.subTest(text=text):
                with self.assertRaises(RuntimeError) as error:
                    self.read(text)
                self.assertIn('cannot find version', str(error.exception))
                self.assertIn('no module-level __version__ assignment', str(error.exception))

    def test_a_value_that_is_not_a_string_is_refused(self) -> None:
        for text in ('__version__ = VERSION\n', '__version__ = 1.6\n'):
            with self.subTest(text=text):
                with self.assertRaises(RuntimeError) as error:
                    self.read(text)
                self.assertIn('not a string literal', str(error.exception))

    def test_a_file_that_does_not_parse_is_refused(self) -> None:
        # What the bump behind 762f283ed wrote.
        with self.assertRaises(SyntaxError):
            self.read("__version__ = '1.6.1.post3'__getattr__, __dir__ = lazy_exports(__name__)\n")


class BumpRunTests(CitationTreeMixin, unittest.TestCase):
    """:func:`~bump_version.main` over a scratch tree: what it exports and what a refusal leaves."""

    def setUp(self) -> None:
        super().setUp()
        self.citation = self.write_citation()
        package = self.tmp_path / 'pcapkit'
        package.mkdir()
        self.init = package / '__init__.py'
        self.init.write_text(INIT_TAIL, encoding='utf-8')
        (self.tmp_path / 'conda').mkdir()
        self.build = self.tmp_path / 'conda' / 'build'
        self.output = self.tmp_path / 'github-output'
        self.output.write_text('', encoding='utf-8')

        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.tmp_path)

    def main(self, *extra: str) -> int:
        with mock.patch.dict(os.environ, {'GITHUB_OUTPUT': str(self.output)}):
            return bump_version.main(['--init', str(self.init), '--citation', str(self.citation), *extra])

    def assertUntouched(self, init: str = INIT_TAIL) -> None:
        self.assertEqual(self.init.read_text(encoding='utf-8'), init)
        self.assertEqual(self.citation.read_text(encoding='utf-8'), FIXTURE)
        self.assertFalse(self.build.exists(), 'conda/build was written')
        self.assertEqual(self.output.read_text(encoding='utf-8'), '')

    def test_the_new_version_is_a_step_output(self) -> None:
        self.assertEqual(self.main('--github-output'), 0)

        self.assertEqual(self.output.read_text(encoding='utf-8'), 'version=1.6.1.post1\n')
        self.assertEqual(bump_version.current_version(self.init), '1.6.1.post1')

    def test_print_version_prints_and_writes_nothing(self) -> None:
        # What `Commit documentation changes` names in its message.
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(self.main('--print-version'), 0)

        self.assertEqual(stdout.getvalue(), '1.6.1\n')
        self.assertUntouched()

    def test_no_output_is_written_unasked(self) -> None:
        self.assertEqual(self.main(), 0)

        self.assertEqual(self.output.read_text(encoding='utf-8'), '')

    def test_github_output_outside_a_workflow_is_refused_before_any_write(self) -> None:
        with mock.patch.dict(os.environ), contextlib.redirect_stderr(io.StringIO()) as stderr:
            os.environ.pop('GITHUB_OUTPUT', None)
            with self.assertRaises(SystemExit):
                bump_version.main(['--init', str(self.init), '--citation', str(self.citation),
                                   '--github-output'])

        self.assertIn('GITHUB_OUTPUT', stderr.getvalue())
        self.assertUntouched()

    def test_a_refused_bump_writes_nothing(self) -> None:
        spanning = "__version__ = (\n    '1.6.1'\n)\n"
        self.init.write_text(spanning, encoding='utf-8')

        with self.assertRaises(RuntimeError):
            self.main('--github-output')

        self.assertUntouched(spanning)

    def test_the_script_runs_as_the_step_runs_it(self) -> None:
        # `python util/bump_version.py --github-output`, from outside the checkout.
        env = dict(os.environ, GITHUB_OUTPUT=str(self.output))
        result = subprocess.run(
            [sys.executable, '-B', str(ROOT / 'util' / 'bump_version.py'), '--init', str(self.init),
             '--citation', str(self.citation), '--github-output'],
            cwd=self.tmp_path, env=env, capture_output=True, text=True, check=False, timeout=scale_timeout(60))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_text(encoding='utf-8'), 'version=1.6.1.post1\n')
        self.assertEqual(self.build.read_text(encoding='utf-8'), '0')
        self.assertIn('\nversion: 1.6.1.post1\n', self.citation.read_text(encoding='utf-8'))


class RepositoryCitationTests(unittest.TestCase):
    """A gate: the committed :file:`CITATION.cff` must name and date the packaged version, and SECURITY.md its line.

    This is the half the script cannot guarantee on its own. Measured at
    ``a41137716`` (#625): of the 159 commits that had moved ``__version__`` on
    ``main``, 40 were hand-authored and so never ran :file:`util/bump_version.py`
    -- a quarter over the project's life, and 11 of the latest 25, which is where
    ``1.4.0``, ``1.4.1``, ``1.5.0a1`` and the ``1.5.0b1`` through ``b3`` run all
    came from. Without a check here the citation metadata goes stale through
    exactly such releases.

    """

    def test_the_citation_file_names_the_packaged_version(self) -> None:
        citation = ROOT / 'CITATION.cff'
        init = ROOT / 'pcapkit' / '__init__.py'
        if not citation.is_file() or not init.is_file():
            self.skipTest('CITATION.cff is not shipped in the source distribution')

        declared = re.search(r"^__version__ = '([^']+)'",
                             init.read_text(encoding='utf-8'), re.MULTILINE)
        self.assertIsNotNone(declared, f'no __version__ assignment in {init}')

        cited = re.search(r'^version:[ \t]*[\'"]?([^\'"\s]+)',
                          citation.read_text(encoding='utf-8'), re.MULTILINE)
        self.assertIsNotNone(cited, f'no top-level version field in {citation}')

        assert declared is not None and cited is not None
        self.assertEqual(
            cited.group(1), declared.group(1),
            f'CITATION.cff cites {cited.group(1)} but pcapkit/__init__.py declares '
            f'{declared.group(1)}. util/bump_version.py keeps these in step when it '
            f'runs; a hand-made version bump has to update both.',
        )

    def test_the_citation_dates_its_version_as_the_changelog_does(self) -> None:
        """The commit naming a final release dates its changelog entry with the ``date-released`` it gives."""
        citation = ROOT / 'CITATION.cff'
        if not citation.is_file():
            self.skipTest('CITATION.cff is not shipped in the source distribution')
        text = citation.read_text(encoding='utf-8')
        cited = re.search(r'^version:[ \t]*[\'"]?([^\'"\s]+)', text, re.MULTILINE)
        released = re.search(r'^date-released:[ \t]*[\'"]?([^\'"\s]+)', text, re.MULTILINE)
        self.assertIsNotNone(cited, 'no top-level version field in CITATION.cff')
        self.assertIsNotNone(released, 'no top-level date-released field in CITATION.cff')
        assert cited is not None and released is not None
        entry = ROOT / 'docs' / 'source' / 'changelog' / f'{cited.group(1)}.rst'
        if not entry.is_file():
            self.skipTest(f'{cited.group(1)} has no changelog page, so there is no entry to compare the date with')
        title = entry.read_text(encoding='utf-8').partition('\n')[0]
        self.assertEqual(title, f'{cited.group(1)} -- {released.group(1)}',
                         f'CITATION.cff dates {cited.group(1)} {released.group(1)}, and its changelog entry otherwise')

    def test_security_names_the_packaged_line_current_stable(self) -> None:
        """SECURITY.md's ``current stable`` row names the ``X.Y.x`` line of ``__version__``."""
        security = ROOT / 'SECURITY.md'
        if not security.is_file():
            self.skipTest('SECURITY.md is not shipped in the source distribution')
        declared = re.search(r"^__version__ = '([^']+)'",
                             (ROOT / 'pcapkit' / '__init__.py').read_text(encoding='utf-8'), re.MULTILINE)
        assert declared is not None
        version = Version(declared.group(1))
        if version.is_prerelease:
            self.skipTest(f'{version} is a pre-release, whose line is stable only from its final release')
        rows = re.findall(r'^\|\s*(\S+)\s*\|[^|\n]*\|\s*current stable\s*\|$', security.read_text(encoding='utf-8'),
                          re.MULTILINE)
        self.assertEqual(rows, [f'{version.major}.{version.minor}.x'], 'SECURITY.md names another current stable line')


if __name__ == '__main__':
    unittest.main()
