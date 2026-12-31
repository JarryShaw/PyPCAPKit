# -*- coding: utf-8 -*-
"""#4412: :file:`util/benchmark_tables.py` rewrites the engines page's benchmark tables.

:file:`.github/workflows/benchmark.yml`'s ``pr`` job runs it over the run's
``benchmark-out`` artifact; :mod:`tests.project.test_benchmark_workflow_2125` pins
the job. Small inline snippets stand in for ``report.py``'s, and a stand-in for
:program:`git` and :program:`gh` for the publishing.

* :class:`TestRender`: the three sections are replaced and nothing else, the page's
  Test Environment lead stays and a row names the run, the footnotes go in as
  ``report.py`` wrote them, a literal row marker is refused, a second run of the
  same tables changes nothing, and a label or comment leading the next heading stays.
* :class:`TestCheck`: ``--check`` prints the drift, writes nothing and exits 1.
* :class:`TestClaims`: a claim the ratios no longer bear out is reported, each claim
  the script holds is on the tree, and one on a page the tree lacks is skipped.
* :class:`TestPublishing`: what the open pull request already proposes is not
  pushed again, a new run's tables are pushed and named in its body, and an older
  run's are not.
* :class:`TestTheBranch`: against a scratch ``origin``, a commit pushed to the branch
  by hand is never overwritten or deleted while its pull request is open, and a
  merge of ``main`` into it is not counted as one.

"""

from __future__ import annotations

import contextlib
import io
import os
import pathlib
import shutil
import subprocess  # nosec B404
import sys
import tempfile
import textwrap
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import disable_git_maintenance, scale_timeout
from util import benchmark_tables

if TYPE_CHECKING:
    from typing import Callable, Optional

#: Test tier (#1958): runs the script on inline snippets and reads the tree's prose.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: A page holding the three sections between prose the script must leave alone.
PAGE = textwrap.dedent('''\
    Engine Comparison
    =================

    :mod:`pcapkit`'s own
    engine is slower than every third-party engine below except `PyShark`_, as
    measured.

    Test Environment
    ----------------

    The page's own lead.

    .. list-table::

       * - Run
         - Engine Benchmark run `1
           <https://github.com/JarryShaw/PyPCAPKit/actions/runs/1>`__, on
           GitHub's hosted ``ubuntu-26.04-arm`` runner
       * - Image
         - ``GitHub-hosted ubuntu-26.04-arm, image old``

    Test Results
    ------------

    Old figures.

    Test Results (Relative)
    -----------------------

    Old ratios.

    .. _libpcap: https://www.tcpdump.org
''')

#: ``report.py``'s ``table.rst``, its rows marked with footnotes.
RATIOS = textwrap.dedent('''\
    Test Environment
    ----------------

    .. list-table::

       * - Image
         - ``GitHub-hosted ubuntu-26.04-arm, image ubuntu26-arm64 20261213.214.1``
       * - Python
         - CPython 3.14.11

    Test Results (Relative)
    -----------------------

    ========================== ============= ============== =======
    Engine                     Relative time Observed range Samples
    ========================== ============= ============== =======
    ``pypcapfile`` [#overlap]_ 0.0449        0.0426-0.0483  12
    ``pypcap`` [#overlap]_     0.0514        0.0481-0.0542  6
    ``pcap_ct``                0.0709        0.0642-0.0764  18
    ``dpkt``                   0.0778        0.0760-0.111   24
    ``scapy``                  0.289         0.270-0.314    24
    ``pcapkit``                1             *baseline*     24
    ``pyshark`` [*]_           37.1          31.2-42.5      18
    ========================== ============= ============== =======

    .. [#overlap] This run does not separate these rows: their observed ranges
       overlap, so the order their medians suggest is not established.

    .. [*] Measured, but on less evidence than the rows beside it.
''')

#: ``report.py``'s ``table-versions.rst``.
VERSIONS = textwrap.dedent('''\
    Test Results
    ------------

    =================== =======
    Engine              3.14
    =================== =======
    ``pcapkit``          0.3519
    ``pyshark`` [*]_         --
    =================== =======

    .. [*] Not measured, for the reason recorded at the time:

       * on 3.14 -- pyshark does not support Python 3.14
''')


#: A comment whose body holds a blank line, as reST allows.
COMMENT = '.. A comment,\n   on two lines.\n\n   And a second paragraph.\n'

#: #4408's page, on develop until the next minor or major release.
CHOOSING = 'docs/source/choosing.rst'

#: The ratio table's ``scapy`` and ``pyshark`` rows.
SCAPY = '``scapy``                  0.289         0.270-0.314    24'
PYSHARK = '``pyshark`` [*]_           37.1          31.2-42.5      18'


def results(directory: 'pathlib.Path', ratios: 'str' = RATIOS) -> 'pathlib.Path':
    """``directory``, holding the two snippets, ``ratios`` as ``table.rst``."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / benchmark_tables.RATIOS).write_text(ratios, encoding='utf-8')
    (directory / benchmark_tables.VERSIONS).write_text(VERSIONS, encoding='utf-8')
    return directory


class _Scratch(unittest.TestCase):

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-4412-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        self.results = results(self.tmp / 'benchmark-out')
        self.page = self.tmp / 'engines.rst'
        self.page.write_text(PAGE, encoding='utf-8')

    def main(self, *argv: 'str') -> 'tuple[int, str, str]':
        """The script's exit status and its output, over :attr:`results` and :attr:`page`."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = benchmark_tables.main([str(self.results), '--run-id', '52733071236',
                                            '--page', str(self.page), *argv])
        return status, out.getvalue(), err.getvalue()


class TestRender(_Scratch):

    def test_the_three_sections_are_replaced_and_nothing_else(self) -> None:
        text = benchmark_tables.render(PAGE, self.results, '52733071236')
        head, tail = PAGE[:PAGE.index('Test Environment\n')], PAGE[PAGE.index('.. _libpcap:'):]
        self.assertTrue(text.startswith(head + 'Test Environment\n----------------\n\nThe page\'s own lead.\n\n'))
        self.assertTrue(text.endswith('\n\n' + tail))
        environment, versions, relative = benchmark_tables.split(text, ('Test Environment', 'Test Results',
                                                                        'Test Results (Relative)'))
        self.assertIn(benchmark_tables.run_row('52733071236', 'ubuntu-26.04-arm', 'JarryShaw/PyPCAPKit')
                      + '   * - Image\n     - ``GitHub-hosted ubuntu-26.04-arm, image ubuntu26-arm64', environment)
        self.assertNotIn('image old', text)
        self.assertNotIn('runs/1>', text)
        # A section ends at its last line; the blank lines after it lead the next.
        self.assertEqual(versions, VERSIONS)
        self.assertEqual(relative, RATIOS[RATIOS.index('Test Results (Relative)'):])

    def test_the_footnotes_go_in_as_report_py_wrote_them(self) -> None:
        """``[*]_`` and ``[#overlap]_`` and their bodies, beside their own tables (#2142)."""
        text = benchmark_tables.render(PAGE, self.results, '52733071236')
        _, versions, relative = benchmark_tables.split(text, ('Test Environment', 'Test Results',
                                                              'Test Results (Relative)'))
        self.assertIn('``pyshark`` [*]_         --\n', versions)
        self.assertIn('\n.. [*] Not measured, for the reason recorded at the time:\n', versions)
        self.assertIn('``pypcapfile`` [#overlap]_ 0.0449', relative)
        self.assertIn('\n.. [#overlap] This run does not separate these rows', relative)

    def test_a_literal_row_marker_is_refused(self) -> None:
        """What ``report.py`` wrote before #2142: a symbol and a hand legend, not a footnote."""
        legacy = RATIOS.replace('``pyshark`` [*]_  ', '``pyshark`` ¶     ').replace('.. [*] Measured', '``¶`` measured')
        results(self.results, legacy)
        status, _, err = self.main()
        self.assertEqual(status, 2)
        self.assertIn('literal symbol, as report.py did before #2142', err)
        self.assertEqual(self.page.read_text(encoding='utf-8'), PAGE)

    def test_a_second_run_of_the_same_tables_changes_nothing(self) -> None:
        once = benchmark_tables.render(PAGE, self.results, '52733071236')
        self.assertNotEqual(once, PAGE)
        self.assertEqual(benchmark_tables.render(once, self.results, '52733071236'), once)

    def test_a_page_missing_a_section_is_refused(self) -> None:
        page = PAGE.replace('Test Results\n------------\n', '')
        self.page.write_text(page, encoding='utf-8')
        status, _, err = self.main()
        self.assertEqual(status, 2)
        self.assertIn("no ['Test Results'] section", err)


    def test_a_label_or_comment_leading_the_next_heading_stays(self) -> None:
        """develop's ``.. _engine-test-results:`` (#4411) is the next heading's, not the section's."""
        page = PAGE.replace('Test Results\n------------\n',
                            '.. _engine-test-results:\n\nTest Results\n------------\n').replace(
            'Test Results (Relative)\n', f'{COMMENT}\nTest Results (Relative)\n')
        text = benchmark_tables.render(page, self.results, '52733071236')
        self.assertEqual(text.count('\n\n.. _engine-test-results:\n\nTest Results\n------------\n'), 1)
        self.assertEqual(text.count(f'\n\n{COMMENT}\nTest Results (Relative)\n'), 1)
        self.assertNotIn('Old figures', text)
        self.assertEqual(benchmark_tables.render(text, self.results, '52733071236'), text)

    def test_a_bare_label_bounds_the_last_section(self) -> None:
        """A ``:ref:`` label has nothing after its colon, and still ends Test Results (Relative)."""
        page = PAGE.replace('.. _libpcap:', '.. _after-the-tables:\n\nProse the script leaves.\n\n.. _libpcap:')
        text = benchmark_tables.render(page, self.results, '52733071236')
        self.assertNotIn('Old ratios', text)
        self.assertIn('overlap, so the order their medians suggest is not established.\n\n'
                      '.. [*] Measured, but on less evidence than the rows beside it.\n\n'
                      '.. _after-the-tables:\n\nProse the script leaves.\n\n.. _libpcap:', text)


class TestCheck(_Scratch):

    def test_drift_is_printed_and_nothing_written(self) -> None:
        status, out, _ = self.main('--check')
        self.assertEqual(status, 1)
        self.assertIn('+     - Engine Benchmark run `52733071236\n', out)
        self.assertIn('-     - ``GitHub-hosted ubuntu-26.04-arm, image old``\n', out)
        self.assertEqual(self.page.read_text(encoding='utf-8'), PAGE)

    def test_a_page_in_step_passes(self) -> None:
        self.assertEqual(self.main()[0], 0)
        written = self.page.read_text(encoding='utf-8')
        self.assertEqual(self.main('--check'), (0, '', ''))
        self.assertEqual(self.page.read_text(encoding='utf-8'), written)


class TestClaims(_Scratch):

    #: The page's claim, as the fixture states it.
    CLAIM = 'engine is slower than every third-party engine below except `PyShark`_'

    def test_every_claim_holds_on_a_run_that_bears_them_out(self) -> None:
        text = benchmark_tables.render(PAGE, self.results, '52733071236')
        self.assertEqual(benchmark_tables.broken(text, ROOT), [])
        self.assertEqual(self.main('--check')[1].count('claim no longer holds'), 0)

    def test_a_claim_that_stops_holding_is_reported(self) -> None:
        """scapy reaching pcapkit's speed on one pass, so its range is no longer below 1."""
        results(self.results, RATIOS.replace(SCAPY, '``scapy``                  0.912         0.850-1.04     24'))
        text = benchmark_tables.render(PAGE, self.results, '52733071236')
        found = benchmark_tables.broken(text, ROOT)
        scapy = [claim for claim in benchmark_tables.CLAIMS if 'scapy' in claim.faster]
        self.assertEqual(len(found), len(scapy))
        self.assertTrue(found[0].startswith(f'{benchmark_tables.PATH}: "{self.CLAIM}" -- '), found[0])
        for claim in found:
            with self.subTest(claim=claim):
                self.assertIn('`scapy` ran at 0.85-1.04 of `pcapkit`', claim)
        status, out, _ = self.main('--check')
        self.assertEqual(status, 1)
        self.assertEqual(out.count('claim no longer holds: '), len(scapy))

    def test_a_slower_engine_measured_faster_or_not_at_all_is_reported(self) -> None:
        for row, why in (('``pyshark`` [*]_           0.5           0.4-0.6        18', '`pyshark` ran at 0.4-0.6'),
                         ('``pyshark`` [*]_           *not measured* --             0', '`pyshark` was not measured')):
            with self.subTest(why=why):
                results(self.results, RATIOS.replace(PYSHARK, row))
                text = benchmark_tables.render(PAGE, self.results, '52733071236')
                found = benchmark_tables.broken(text, ROOT)
                self.assertTrue(found)
                self.assertTrue(all(why in claim for claim in found), found)

    def test_a_claim_no_longer_stated_is_reported(self) -> None:
        text = benchmark_tables.render(PAGE.replace('every third-party', 'each third-party'), self.results, '1')
        found = benchmark_tables.broken(text, ROOT, benchmark_tables.CLAIMS[:1])
        self.assertEqual(len(found), 1)
        self.assertIn('is no longer there', found[0])

    def test_a_claim_on_a_page_the_tree_lacks_is_skipped(self) -> None:
        """#4408's ``choosing.rst`` is on develop only, so main skips its claim."""
        text = benchmark_tables.render(PAGE, self.results, '52733071236')
        self.assertFalse((self.tmp / CHOOSING).exists())
        self.assertEqual(benchmark_tables.broken(text, self.tmp, (self.choosing(),)), [])

    def test_a_claim_reworded_on_a_page_the_tree_has_is_reported(self) -> None:
        text = benchmark_tables.render(PAGE, self.results, '52733071236')
        page = self.tmp / CHOOSING
        page.parent.mkdir(parents=True)
        page.write_text('The default engine is slower than DPKT.\n', encoding='utf-8')
        (found,) = benchmark_tables.broken(text, self.tmp, (self.choosing(),))
        self.assertTrue(found.startswith(f'{CHOOSING}: "'), found)
        self.assertIn('is no longer there', found)

    def test_the_choosing_claim_breaks_where_dpkt_is_not_faster(self) -> None:
        page = self.tmp / CHOOSING
        page.parent.mkdir(parents=True)
        page.write_text('The :term:`default engine` is slower\nper frame than DPKT because it builds\n',
                        encoding='utf-8')
        text = benchmark_tables.render(PAGE, self.results, '52733071236')
        self.assertEqual(benchmark_tables.broken(text, self.tmp, (self.choosing(),)), [])
        results(self.results, RATIOS.replace('0.0778        0.0760-0.111 ', '1.07          0.990-1.13   '))
        text = benchmark_tables.render(PAGE, self.results, '52733071236')
        (found,) = benchmark_tables.broken(text, self.tmp, (self.choosing(),))
        self.assertIn('`dpkt` ran at 0.99-1.13 of `pcapkit`', found)

    @staticmethod
    def choosing() -> 'benchmark_tables.Claim':
        (claim,) = [claim for claim in benchmark_tables.CLAIMS if claim.file == CHOOSING]
        return claim

    def test_each_claim_is_stated_on_the_tree(self) -> None:
        """A reworded claim updates CLAIMS in the same change; only #4408's page may be missing."""
        for claim in benchmark_tables.CLAIMS:
            with self.subTest(file=claim.file):
                if not (ROOT / claim.file).is_file():
                    self.assertEqual(claim.file, CHOOSING)
                    continue
                stated = ' '.join((ROOT / claim.file).read_text(encoding='utf-8').split())
                self.assertIn(claim.text, stated)
                self.assertTrue(set(claim.faster) | set(claim.slower) <= set(benchmark_tables.ratios_of(
                    (ROOT / benchmark_tables.PATH).read_text(encoding='utf-8'))))


def done(returncode: 'int' = 0, stdout: 'str' = '', stderr: 'str' = '') -> 'subprocess.CompletedProcess[str]':
    return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr=stderr)


class TestPublishing(_Scratch):
    """``--publish`` against stand-ins for :func:`util.benchmark_tables.run` and the branch's commits."""

    #: What :func:`update_python_versions.ahead` reads of the branch: its tip and each commit's run.
    BRANCH = ('abc123', ['7'])

    def publish(self, reply: 'Callable[[tuple[str, ...]], subprocess.CompletedProcess[str]]', text: 'str',
                branch: 'Optional[tuple[str, list[Optional[str]]]]' = BRANCH,
                ) -> 'tuple[list[tuple[str, ...]], str]':
        calls = []  # type: list[tuple[str, ...]]

        def fake(*argv: 'str', check: 'bool' = True) -> 'subprocess.CompletedProcess[str]':
            calls.append(argv)
            return reply(argv)

        out = io.StringIO()
        with mock.patch.object(benchmark_tables, 'run', fake), \
                mock.patch.object(benchmark_tables.update_python_versions, 'ahead', return_value=branch), \
                mock.patch.dict('os.environ', {'APP_SLUG': 'pypcapkit-release', 'APP_BOT_ID': '42'}), \
                contextlib.redirect_stdout(out):
            self.assertEqual(benchmark_tables.publish('owner/repository', text, '52733071236', ['claim, and why']), 0)
        return calls, out.getvalue()

    @staticmethod
    def reply(tables: 'str' = 'OLD TABLES', pushed: 'int' = 0, stderr: 'str' = '', main: 'Optional[str]' = PAGE,
              ) -> 'Callable[[tuple[str, ...]], subprocess.CompletedProcess[str]]':
        """A page with changes, pull request #9 open, its branch holding ``tables``, ``main`` holding ``main``."""
        def reply(argv: 'tuple[str, ...]') -> 'subprocess.CompletedProcess[str]':
            if argv[:3] == ('git', 'diff', '--cached'):
                return done(1)
            if argv[:3] == ('gh', 'pr', 'list'):
                return done(stdout='9\n')
            if argv[:2] == ('gh', 'api') and argv[-1].endswith('?ref=main'):
                return done(stdout=main) if main is not None else done(1, stderr='HTTP 502')
            if argv[:2] == ('gh', 'api'):
                return done(stdout=tables)
            if argv[:2] == ('git', 'push') and argv[-1] == 'HEAD:refs/heads/bot/engine-benchmark' \
                    and argv[2].endswith(':abc123'):
                return done(pushed, stderr=stderr)
            return done()
        return reply

    @staticmethod
    def writes(calls: 'list[tuple[str, ...]]') -> 'list[tuple[str, ...]]':
        return [call for call in calls if 'commit' in call or 'push' in call or call[:3] in {
            ('gh', 'pr', 'edit'), ('gh', 'pr', 'create')}]

    def test_what_the_open_pull_request_proposes_is_not_pushed_again(self) -> None:
        calls, _ = self.publish(self.reply('TABLES'), 'TABLES', branch=('abc123', ['52733071236']))
        self.assertEqual(self.writes(calls), [])

    def test_new_tables_are_pushed_and_named_in_the_open_pull_requests_body(self) -> None:
        calls, _ = self.publish(self.reply(), 'NEW TABLES')
        pushes = [call for call in calls if call[:2] == ('git', 'push')]
        self.assertEqual(pushes, [('git', 'push', '--force-with-lease=refs/heads/bot/engine-benchmark:abc123',
                                   'origin', 'HEAD:refs/heads/bot/engine-benchmark')])
        (commit,) = [call for call in calls if 'commit' in call]
        self.assertIn('user.email=42+pypcapkit-release[bot]@users.noreply.github.com', commit)
        self.assertEqual(commit[-1], 'Engine-Benchmark-Run: 52733071236')
        (edit,) = [call for call in calls if call[:3] == ('gh', 'pr', 'edit')]
        body = edit[edit.index('--body') + 1]
        self.assertIn('Engine Benchmark run https://github.com/owner/repository/actions/runs/52733071236', body)
        self.assertIn('- claim, and why', body)
        self.assertIn('- [x] `docs`', body)
        self.assertFalse([call for call in calls if call[:3] == ('gh', 'pr', 'create')])

    def test_a_commit_the_script_did_not_make_holds_the_branch(self) -> None:
        calls, out = self.publish(self.reply(), 'NEW TABLES', branch=('abc123', [None, '7']))
        self.assertEqual(self.writes(calls), [])
        self.assertIn('::warning title=Not updating bot/engine-benchmark::it holds commits this workflow did not '
                      'make; merge or close pull request #9', out)

    def test_an_older_run_is_not_proposed(self) -> None:
        """A re-run of an older run's ``pr`` job, over the branch or ``main``'s page proposing a newer one."""
        newer = PAGE.replace('runs/1>', 'runs/52733071237>').replace('run `1\n', 'run `52733071237\n')
        for why, main, branch in (('pull request #9 proposes run 52733071237', PAGE, ('abc123', ['52733071237'])),
                                  (f"{benchmark_tables.PATH} already holds run 52733071237's", newer, self.BRANCH)):
            with self.subTest(why=why):
                calls, out = self.publish(self.reply(main=main), 'NEW TABLES', branch)
                self.assertEqual(self.writes(calls), [])
                self.assertIn(why, out)

    def test_main_unread_proposes_nothing(self) -> None:
        with self.assertRaisesRegex(RuntimeError, 'cannot read docs/source/engines.rst on main: HTTP 502'):
            self.publish(self.reply(main=None), 'NEW TABLES')

    def test_a_workflow_change_recreates_the_branch_from_the_tip_it_read(self) -> None:
        refusal = 'refusing to allow a GitHub App to update workflow `x.yml` without `workflows` permission'
        calls, _ = self.publish(self.reply(pushed=1, stderr=refusal), 'NEW TABLES')
        pushes = [call[2:] for call in calls if call[:2] == ('git', 'push')]
        lease, ref = '--force-with-lease=refs/heads/bot/engine-benchmark:', 'refs/heads/bot/engine-benchmark'
        self.assertEqual(pushes, [(f'{lease}abc123', 'origin', f'HEAD:{ref}'), (f'{lease}abc123', 'origin', f':{ref}'),
                                  (lease, 'origin', f'HEAD:{ref}')])
        self.assertTrue([call for call in calls if call[:3] == ('gh', 'pr', 'create')])


#: A stand-in :program:`gh`: ``pr list`` prints the open pull request in ``$GH_STUB_OPEN``,
#: ``pr create`` opens #99 there, ``pr edit`` succeeds, and ``api`` serves a file from
#: ``$GH_STUB_ORIGIN``'s branch.
GH_STUB = """\
import json, os, pathlib, subprocess, sys
with open(os.environ['GH_STUB_LOG'], 'a', encoding='utf-8') as log:
    log.write(json.dumps(sys.argv[1:]) + '\\n')
state = pathlib.Path(os.environ['GH_STUB_OPEN'])
if sys.argv[1] == 'api':
    path, _, ref = sys.argv[-1].partition('/contents/')[2].partition('?ref=')
    sys.exit(subprocess.run(['git', '-C', os.environ['GH_STUB_ORIGIN'], 'show', f'{ref}:{path}']).returncode)
elif sys.argv[1:3] == ['pr', 'list']:
    print(state.read_text(encoding='utf-8') if state.exists() else '')
elif sys.argv[1:3] == ['pr', 'create']:
    state.write_text('99\\n', encoding='utf-8')
    print('https://github.com/JarryShaw/PyPCAPKit/pull/99')
elif sys.argv[1:3] != ['pr', 'edit']:
    sys.exit(3)
"""
#: ``origin``'s hooks: GitHub closing the pull request of a deleted branch, and
#: refusing a token without ``workflows`` a move of the branch that changes one.
HOOKS = {
    'post-receive': """\
#!/bin/sh
while read old new ref; do
  if [ "$ref" = refs/heads/bot/engine-benchmark ] && [ "$new" = 0000000000000000000000000000000000000000 ]; then
    : > "$GH_STUB_OPEN"
  fi
done
""",
    'pre-receive': """\
#!/bin/sh
zero=0000000000000000000000000000000000000000
while read old new ref; do
  if [ "$ref" = refs/heads/bot/engine-benchmark ] && [ "$old" != $zero ] && [ "$new" != $zero ] \\
      && ! git diff --quiet "$old" "$new" -- .github/workflows; then
    echo 'refusing to allow a GitHub App to update workflow `x.yml` without `workflows` permission' >&2
    exit 1
  fi
done
""",
}


class TestTheBranch(_Scratch):
    """``--publish`` against a scratch ``origin``, as the ``pr`` job runs it, with :program:`gh` stood in."""

    def setUp(self) -> None:
        super().setUp()
        if shutil.which('git') is None:  # pragma: no cover
            self.skipTest('git is needed')
        config = self.tmp / 'gitconfig'
        # #1644: no auto-repack racing the temporary directory's cleanup, in ahead()'s repository too.
        config.write_text('[user]\n\tname = Test\n\temail = test@example.invalid\n[init]\n\tdefaultBranch = main\n'
                          '[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n\tautoDetach = false\n'
                          '[commit]\n\tgpgsign = false\n', encoding='utf-8')
        bin_dir = self.tmp / 'bin'
        bin_dir.mkdir()
        (bin_dir / 'gh').write_text(f'#!{sys.executable}\n' + GH_STUB, encoding='utf-8')
        (bin_dir / 'gh').chmod(0o755)
        self.open = self.tmp / 'gh-open'
        patcher = mock.patch.dict(os.environ, {
            'GIT_CONFIG_GLOBAL': str(config), 'GIT_CONFIG_NOSYSTEM': '1', 'HOME': str(self.tmp),
            'PATH': f'{bin_dir}{os.pathsep}{os.environ["PATH"]}', 'GH_STUB_LOG': str(self.tmp / 'gh.log'),
            'GH_STUB_OPEN': str(self.open), 'GH_STUB_ORIGIN': str(self.tmp / 'origin.git'),
            'GITHUB_REPOSITORY': 'JarryShaw/PyPCAPKit',
            'APP_SLUG': 'pypcapkit-release', 'APP_BOT_ID': '42'})
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in ('GIT_AUTHOR_NAME', 'GIT_AUTHOR_EMAIL', 'GIT_COMMITTER_NAME', 'GIT_COMMITTER_EMAIL'):
            os.environ.pop(name, None)  # the App's identity is the -c user.* the script passes
        self.origin = self.tmp / 'origin.git'
        self.git(self.tmp, 'init', '--quiet', '--bare', str(self.origin))
        disable_git_maintenance(self.origin)
        self.git(self.origin, 'config', 'uploadpack.allowFilter', 'true')
        for name, hook in HOOKS.items():
            (self.origin / 'hooks' / name).write_text(hook, encoding='utf-8')
            (self.origin / 'hooks' / name).chmod(0o755)
        self.seed = self.checkout()
        for path, text in ((benchmark_tables.PATH, PAGE), ('.github/workflows/x.yml', 'on: push\n')):
            (self.seed / path).parent.mkdir(parents=True, exist_ok=True)
            (self.seed / path).write_text(text, encoding='utf-8')
        self.git(self.seed, 'add', '-A')
        self.git(self.seed, 'commit', '--quiet', '-m', 'seed')
        self.git(self.seed, 'push', '--quiet', 'origin', 'HEAD:refs/heads/main')

    def git(self, cwd: 'pathlib.Path', *argv: 'str') -> 'str':
        result = subprocess.run(['git', *argv], cwd=cwd, capture_output=True, text=True, check=False,
                                timeout=scale_timeout(60))
        self.assertEqual(result.returncode, 0, f'git {argv}: {result.stderr}')
        return result.stdout.strip()

    def checkout(self) -> 'pathlib.Path':
        work = self.tmp / f'work-{len(list(self.tmp.glob("work-*")))}'
        self.git(self.tmp, 'clone', '--quiet', str(self.origin), str(work))
        disable_git_maintenance(work)
        return work

    def tip(self) -> 'str':
        return self.git(self.origin, 'rev-parse', f'refs/heads/{benchmark_tables.BRANCH}')

    def run_pr_job(self, run_id: 'str', sha: 'str' = '') -> 'str':
        """``benchmark_tables.py --publish`` in a fresh checkout of ``main``, or of ``sha`` as a re-run keeps its
        run's commit; what it printed."""
        work = self.checkout()
        if sha:
            self.git(work, 'checkout', '--quiet', '--detach', sha)
        out = io.StringIO()
        with mock.patch.object(benchmark_tables, 'ROOT', work), contextlib.redirect_stdout(out):
            self.assertEqual(benchmark_tables.main([str(self.results), '--run-id', run_id, '--page',
                                                    str(work / benchmark_tables.PATH), '--publish']), 0)
        return out.getvalue()

    def on_the_branch(self, *argv: 'str') -> 'str':
        """``git <argv>`` in a checkout of the branch, then pushed; the new tip."""
        work = self.checkout()
        self.git(work, 'checkout', '--quiet', benchmark_tables.BRANCH)
        self.git(work, *argv)
        self.git(work, 'push', '--quiet', 'origin', f'HEAD:refs/heads/{benchmark_tables.BRANCH}')
        return self.git(work, 'rev-parse', 'HEAD')

    def hand_edit(self) -> 'str':
        return self.on_the_branch('-c', 'user.name=maintainer', 'commit', '--quiet', '--allow-empty',
                                  '-m', 'maintainer: fix claim')

    def move_main(self, path: 'str' = 'NEWS') -> None:
        self.git(self.seed, 'pull', '--quiet', '--ff-only', 'origin', 'main')
        (self.seed / path).write_text(self.git(self.seed, 'rev-list', '--count', 'HEAD') + '\n', encoding='utf-8')
        self.git(self.seed, 'add', path)
        self.git(self.seed, 'commit', '--quiet', '-m', 'meanwhile on main')
        self.git(self.seed, 'push', '--quiet', 'origin', 'HEAD:refs/heads/main')

    def proposes(self) -> 'str':
        return self.git(self.origin, 'log', '-1', '--format=%(trailers:key=Engine-Benchmark-Run,valueonly)',
                        f'refs/heads/{benchmark_tables.BRANCH}')

    def test_a_branch_holding_only_its_own_commit_is_updated(self) -> None:
        self.run_pr_job('7')
        self.assertEqual((self.proposes(), self.open.read_text(encoding='utf-8')), ('7', '99\n'))
        out = self.run_pr_job('8')
        self.assertIn('updated pull request #99', out)
        self.assertEqual(self.proposes(), '8')

    def test_a_merge_of_main_is_not_a_hand_edit(self) -> None:
        """GitHub's "Update branch", as :func:`update_python_versions.proposals` leaves it out."""
        self.run_pr_job('7')
        self.move_main()
        merged = self.on_the_branch('merge', '--quiet', '--no-ff', '-m', "Merge branch 'main'", 'origin/main')
        self.assertIn('updated pull request #99', self.run_pr_job('8'))
        self.assertNotEqual(self.tip(), merged)
        self.assertEqual(self.proposes(), '8')

    def test_a_hand_edit_is_never_overwritten(self) -> None:
        self.run_pr_job('7')
        hand = self.hand_edit()
        out = self.run_pr_job('8')
        self.assertIn('::warning title=Not updating bot/engine-benchmark::it holds commits this workflow did not '
                      'make', out)
        self.assertEqual(self.tip(), hand)

    def test_a_hand_edit_is_not_deleted_to_recreate_the_branch(self) -> None:
        """Where main moved a workflow file, so the branch would be recreated."""
        self.run_pr_job('7')
        hand = self.hand_edit()
        self.move_main('.github/workflows/x.yml')
        self.assertIn('Not updating', self.run_pr_job('8'))
        self.assertEqual(self.tip(), hand)
        self.assertEqual(self.open.read_text(encoding='utf-8'), '99\n')

    def test_its_own_commit_is_recreated_past_a_workflow_change(self) -> None:
        self.run_pr_job('7')
        self.move_main('.github/workflows/x.yml')
        out = self.run_pr_job('8')
        self.assertIn('recreating bot/engine-benchmark', out)
        self.assertIn('opened https://github.com/JarryShaw/PyPCAPKit/pull/99', out)
        self.assertEqual(self.proposes(), '8')

    def test_an_amended_hand_fix_holds_the_branch(self) -> None:
        """``--amend`` keeps the trailer, but the committer is the maintainer's, not the App's."""
        self.run_pr_job('7')
        work = self.checkout()
        self.git(work, 'checkout', '--quiet', benchmark_tables.BRANCH)
        (work / benchmark_tables.PATH).write_text(PAGE + '\nFixed by hand.\n', encoding='utf-8')
        self.git(work, '-c', 'user.email=maintainer@example.invalid', 'commit', '--quiet', '-a', '--amend',
                 '--no-edit')
        self.git(work, 'push', '--quiet', '--force', 'origin', f'HEAD:refs/heads/{benchmark_tables.BRANCH}')
        amended = self.git(work, 'rev-parse', 'HEAD')
        self.assertEqual(self.proposes(), '7')
        self.assertIn('it holds commits this workflow did not make', self.run_pr_job('8'))
        self.assertEqual(self.tip(), amended)

    def test_an_older_runs_re_run_after_a_newer_merged_is_not_proposed(self) -> None:
        """No pull request is open, and the re-run's checkout is its own, older, commit."""
        old = self.git(self.origin, 'rev-parse', 'refs/heads/main')
        self.run_pr_job('8')
        self.git(self.origin, 'update-ref', 'refs/heads/main', self.tip())  # merged
        self.open.write_text('', encoding='utf-8')
        merged = self.tip()
        self.assertIn("already holds run 8's tables, newer than run 7's", self.run_pr_job('7', old))
        self.assertEqual((self.tip(), self.open.read_text(encoding='utf-8')), (merged, ''))

    def test_a_re_run_after_its_pull_request_merged_proposes_nothing(self) -> None:
        old = self.git(self.origin, 'rev-parse', 'refs/heads/main')
        self.run_pr_job('8')
        self.git(self.origin, 'update-ref', 'refs/heads/main', self.tip())  # merged
        self.open.write_text('', encoding='utf-8')
        merged, calls = self.tip(), (self.tmp / 'gh.log').read_text(encoding='utf-8')
        self.assertIn('main already holds these tables; nothing to propose', self.run_pr_job('8', old))
        self.assertEqual((self.tip(), self.open.read_text(encoding='utf-8')), (merged, ''))
        self.assertNotIn('"create"', (self.tmp / 'gh.log').read_text(encoding='utf-8')[len(calls):])

    def test_an_older_runs_re_run_is_not_proposed(self) -> None:
        self.run_pr_job('8')
        first = self.tip()
        self.assertIn('pull request #99 proposes run 8, newer than run 7', self.run_pr_job('7'))
        self.assertEqual(self.tip(), first)

if __name__ == '__main__':
    unittest.main()
