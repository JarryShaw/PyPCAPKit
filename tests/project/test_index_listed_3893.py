# -*- coding: utf-8 -*-
"""#3893: :file:`util/index_listed.py` fails a ``pypi`` leg whose file PyPI does not list.

* :class:`TestTheCheck` runs :func:`~util.index_listed.main` over a stand-in
  index, its ``fetch`` replaced and its waits skipped: a file listed, one listed
  only after the index's lag, one never listed, an index that cannot be read, a
  re-run, whose file the index holds with other bytes, and an index that stalls
  past the check's deadline (#3938), which a stalled read's thread outlives
  without holding the exit.
* :class:`TestFetch` reads the page, and a failure, through :mod:`urllib`.
* :class:`TestTheStep` holds the ``pypi`` steps of
  :file:`.github/workflows/create-release.yml`, which ``pypi-ktlo`` shares, to a
  check after the uploads, capped inside each job's cap beside the TestPyPI
  upload's own (#3938). Its annotation level is
  :mod:`tests.project.test_ktlo_legs_stay_green_1672`'s.

"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import json
import os
import pathlib
import socket
import subprocess  # nosec: B404
import sys
import tempfile
import threading
import time
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests import _workflows
from tests._support import scale_timeout
from util import index_listed

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): reads the workflow files, a question about the tree.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
URL = 'https://pypi.org/simple/pypcapkit/'
WHEEL = 'pypcapkit-1.12.1-cp314-none-any.whl'
SDIST = 'pypcapkit-1.12.1.tar.gz'
CHECK = "Check PyPI lists this leg's files"
#: Minutes each ``pypi`` job keeps beside the check's and the TestPyPI upload's caps for its other steps: the
#: slowest leg of every Create Release run took 7.2 (job 152017814666), rounded up.
REST = 8
#: Seconds the slowest TestPyPI upload of the Create Release runs took (job 136923694222); the step's cap is 10
#: times it, rounded up to a whole minute.
SLOWEST_UPLOAD = 9
#: :func:`~util.index_listed.main` of the :file:`util/index_listed.py` under ``argv[1]``, its ``DEADLINE`` one second.
CHILD = ('import importlib.util, sys; sys.path.insert(0, sys.argv[1]); '
         "spec = importlib.util.spec_from_file_location('index_listed', sys.argv[1] + '/index_listed.py'); "
         'module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); '
         'module.DEADLINE = 1; sys.exit(module.main([]))')


def page(*names: 'str') -> 'dict[str, Any]':
    """The project's page as the simple API's JSON form gives it, listing ``names``."""
    return {'meta': {'api-version': '1.4'}, 'name': 'pypcapkit',
            'files': [{'filename': name, 'hashes': {'sha256': '0f3a3b4cb34e034e'}} for name in names]}


class TestTheCheck(unittest.TestCase):
    """:func:`~util.index_listed.main` as the step runs it, over the replies ``fetch`` is given."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-3893-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        (self.root / 'dist').mkdir()
        for name in (WHEEL, SDIST):
            (self.root / 'dist' / name).write_bytes(name.encode())
        cwd = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, cwd)

    def check(self, *replies: 'tuple[int, Any]', files: 'str' = 'dist/*', level: 'str' = 'error',
              index: 'str' = 'https://pypi.org/simple/') -> 'tuple[int, str, list[str], int]':
        """The exit status, the output, the URLs read and the waits, with ``fetch`` answering ``replies``."""
        printed = io.StringIO()
        env = {'PCAPKIT_INDEX_URL': index, 'PCAPKIT_FILES': files, 'ANNOTATION_LEVEL': level}
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(printed), \
                mock.patch.object(index_listed, 'fetch', side_effect=replies) as fetch, \
                mock.patch.object(index_listed.time, 'sleep') as sleep:
            status = index_listed.main([])
        for call in sleep.call_args_list:
            self.assertEqual(call, mock.call(index_listed.DELAY))
        return status, printed.getvalue(), [call.args[0] for call in fetch.call_args_list], sleep.call_count

    def against_the_clock(self, cost: 'float') -> 'tuple[int, str, list[float], list[float], float]':
        """The exit status, the output, each read's and each wait's seconds, and the clock at the end.

        A stand-in clock moves ``cost`` seconds a read, each unread, as one the deadline cuts off is, and a
        wait's own seconds.

        """
        clock = [0.0]

        def lagging(url: 'str') -> 'tuple[int, Any]':  # pylint: disable=unused-argument
            clock[0] += cost
            return 0, None

        def wait(seconds: 'float') -> 'None':
            clock[0] += seconds

        printed = io.StringIO()
        env = {'PCAPKIT_INDEX_URL': 'https://pypi.org/simple/', 'PCAPKIT_FILES': 'dist/*.whl',
               'ANNOTATION_LEVEL': 'error'}
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(printed), \
                mock.patch.object(index_listed, 'fetch', side_effect=lagging), \
                mock.patch.object(index_listed, 'read', wraps=index_listed.read) as read, \
                mock.patch.object(index_listed.time, 'monotonic', side_effect=lambda: clock[0]), \
                mock.patch.object(index_listed.time, 'sleep', side_effect=wait) as sleep:
            status = index_listed.main([])
        return (status, printed.getvalue(), [call.args[1] for call in read.call_args_list],
                [call.args[0] for call in sleep.call_args_list], clock[0])

    def test_files_listed_pass_at_the_first_read(self) -> None:
        status, printed, urls, waits = self.check((200, page(SDIST, WHEEL)))
        self.assertEqual((status, urls, waits), (0, [URL], 0))
        self.assertEqual(printed.splitlines(), [f'{WHEEL} is on pypi.org', f'{SDIST} is on pypi.org'])

    def test_a_file_never_listed_fails_after_every_read(self) -> None:
        # #3720's shape: PyPI holds this wheel's bytes as another leg's, so it never lists this one.
        listing = (200, page('pypcapkit-1.12.1-cp315-none-any.whl', SDIST))
        status, printed, urls, waits = self.check(*[listing] * index_listed.ATTEMPTS)
        self.assertEqual((status, urls, waits), (1, [URL] * index_listed.ATTEMPTS, index_listed.ATTEMPTS - 1))
        self.assertIn(f'::error title={WHEEL} is not on pypi.org::{URL} does not list it after '
                      f'{index_listed.ATTEMPTS} reads', printed)
        self.assertIn(f'{SDIST} is on pypi.org', printed)
        self.assertEqual(printed.count('::error'), 1)

    def test_a_ktlo_leg_warns_instead(self) -> None:
        listing = (200, page(SDIST))
        status, printed, _, _ = self.check(*[listing] * index_listed.ATTEMPTS, level='warning')
        self.assertEqual(status, 1)
        self.assertIn(f'::warning title={WHEEL} is not on pypi.org::', printed)
        self.assertNotIn('::error', printed)

    def test_an_unknown_level_stops_before_any_read(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            status, printed, urls, _ = self.check(level='notice')
        self.assertEqual((status, printed, urls), (2, '', []))
        self.assertIn("ANNOTATION_LEVEL is 'notice'", stderr.getvalue())

    def test_a_lagging_index_passes_once_it_lists_the_files(self) -> None:
        # A reply other than a 200 lists nothing, though its page parses.
        replies = ((200, page()), (503, None), (203, page(WHEEL, SDIST)), (200, page(WHEEL)), (200, page(WHEEL, SDIST)))
        status, printed, urls, waits = self.check(*replies)
        self.assertEqual((status, urls, waits), (0, [URL] * 5, 4))
        self.assertIn(f'{URL}: HTTP 503, 2 of 2 files not listed (read 2 of {index_listed.ATTEMPTS})', printed)
        self.assertIn(f'{URL}: HTTP 203, 2 of 2 files not listed (read 3 of {index_listed.ATTEMPTS})', printed)
        self.assertIn(f'{URL}: HTTP 200, 1 of 2 files not listed (read 4 of {index_listed.ATTEMPTS})', printed)
        self.assertNotIn('::error', printed)

    def test_an_unreadable_index_leaves_the_files_unchecked(self) -> None:
        status, printed, urls, _ = self.check(*[(0, None)] * index_listed.ATTEMPTS, files='dist/*.whl',
                                              index='https://test.pypi.org/simple')
        self.assertEqual((status, urls), (1, ['https://test.pypi.org/simple/pypcapkit/'] * index_listed.ATTEMPTS))
        self.assertIn(f'::error title={WHEEL} unchecked on test.pypi.org::https://test.pypi.org/simple/pypcapkit/ '
                      f'answered HTTP nothing to the last of {index_listed.ATTEMPTS} reads', printed)
        self.assertIn('https://test.pypi.org/simple/pypcapkit/: HTTP unread, 1 of 1 files not listed '
                      f'(read 1 of {index_listed.ATTEMPTS})', printed)
        # A status read, if not a 200, is the one named.
        status, printed, _, _ = self.check(*[(503, None)] * index_listed.ATTEMPTS, files='dist/*.whl')
        self.assertEqual(status, 1)
        self.assertIn(f'::error title={WHEEL} unchecked on pypi.org::{URL} answered HTTP 503 to the last of '
                      f'{index_listed.ATTEMPTS} reads', printed)

    def test_a_re_run_passes_on_the_files_already_there(self) -> None:
        # The rebuild's bytes are not the earlier upload's, which skip-existing kept.
        listing = page(WHEEL, SDIST)
        rebuilt = hashlib.sha256((self.root / 'dist' / WHEEL).read_bytes()).hexdigest()
        self.assertNotEqual(rebuilt, listing['files'][0]['hashes']['sha256'])
        self.assertEqual(self.check((200, listing))[0], 0)

    def test_a_read_past_the_deadline_ends_the_check(self) -> None:
        # #3938: a read's timeout holds per address, so a stalled index held each of the reads that long.
        status, printed, reads, waits, _ = self.against_the_clock(3600)
        self.assertEqual((status, reads, waits), (1, [index_listed.DEADLINE], []))
        self.assertIn(f"::error title={WHEEL} unchecked on pypi.org::{URL}: the check's {index_listed.DEADLINE} s "
                      f'ran out after 1 of {index_listed.ATTEMPTS} reads, so whether it lists the file is unknown.',
                      printed)

    def test_the_reads_and_the_waits_stop_at_the_deadline(self) -> None:
        # Each read takes the index's lag; the deadline falls inside the second wait, which is cut short.
        deadline, delay = index_listed.DEADLINE, index_listed.DELAY
        cost = (deadline - 1.5 * delay) / 2
        status, printed, reads, waits, end = self.against_the_clock(cost)
        self.assertEqual((reads, waits), ([deadline, deadline - cost - delay], [delay, deadline - 2 * cost - delay]))
        self.assertEqual((status, end), (1, deadline))
        self.assertIn(f"::{URL}: the check's {deadline} s ran out after 2 of {index_listed.ATTEMPTS} reads", printed)

    def test_the_deadline_passing_during_the_last_read_is_reported(self) -> None:
        # Every wait is whole and the last read starts half a wait before the deadline, so every read ran.
        deadline, delay, attempts = index_listed.DEADLINE, index_listed.DELAY, index_listed.ATTEMPTS
        status, printed, reads, waits, end = self.against_the_clock((deadline - delay / 2) / (attempts - 1) - delay)
        self.assertEqual((status, len(reads), reads[-1], waits), (1, attempts, delay / 2, [delay] * (attempts - 1)))
        self.assertGreater(end, deadline)
        self.assertIn(f"::{URL}: the check's {deadline} s ran out after {attempts} of {attempts} reads", printed)
        self.assertNotIn('answered HTTP', printed)

    def test_a_stalled_read_does_not_hold_the_exit(self) -> None:
        # The read's thread is a daemon: any other would keep the script alive for the read's 60 s timeout.
        server = socket.create_server(('127.0.0.1', 0))  # listens, and never answers
        self.addCleanup(server.close)
        root = f'http://127.0.0.1:{server.getsockname()[1]}/simple/'
        env = dict(os.environ, PCAPKIT_INDEX_URL=root, PCAPKIT_FILES='dist/*.whl', ANNOTATION_LEVEL='error')
        start = time.monotonic()
        result = subprocess.run([sys.executable, '-B', '-c', CHILD, str(ROOT / 'util')],  # nosec: B603
                                cwd=self.root, env=env, capture_output=True, text=True, check=False,
                                timeout=scale_timeout(20))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertLess(time.monotonic() - start, scale_timeout(10))
        self.assertIn(f"::{root}pypcapkit/: the check's 1 s ran out after 1 of {index_listed.ATTEMPTS} reads",
                      result.stdout)

    def test_a_read_waits_for_its_answer_and_gives_none_past_its_seconds(self) -> None:
        """#4360: :func:`read` waits up to its seconds for :func:`fetch`'s answer, and gives ``(0, None)`` past them."""
        release = threading.Event()
        self.addCleanup(release.set)

        def slow(url: 'str') -> 'tuple[int, Any]':  # pylint: disable=unused-argument
            time.sleep(0.2)
            return 200, page(WHEEL)

        def stalled(url: 'str') -> 'tuple[int, Any]':  # pylint: disable=unused-argument
            release.wait(60)
            return 200, page(WHEEL)

        with mock.patch.object(index_listed, 'fetch', side_effect=slow):
            self.assertEqual(index_listed.read(URL, 10), (200, page(WHEEL)))
        with mock.patch.object(index_listed, 'fetch', side_effect=stalled):
            self.assertEqual(index_listed.read(URL, 0.05), (0, None))

    def test_a_stalled_read_is_given_up_at_the_deadline(self) -> None:
        # The read would list both files, had the check waited for it.
        release = threading.Event()
        self.addCleanup(release.set)

        def stalled(url: 'str') -> 'tuple[int, Any]':  # pylint: disable=unused-argument
            release.wait(60)
            return 200, page(WHEEL, SDIST)

        printed = io.StringIO()
        env = {'PCAPKIT_INDEX_URL': 'https://pypi.org/simple/', 'PCAPKIT_FILES': 'dist/*', 'ANNOTATION_LEVEL': 'error'}
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(printed), \
                mock.patch.object(index_listed, 'fetch', side_effect=stalled) as fetch, \
                mock.patch.object(index_listed, 'DEADLINE', 0.5):
            start = time.monotonic()
            status = index_listed.main([])
            elapsed = time.monotonic() - start
        self.assertEqual((status, fetch.call_count), (1, 1))
        self.assertLess(elapsed, 10)
        self.assertEqual(printed.getvalue().count(f"::{URL}: the check's 0.5 s ran out after 1 of "
                                                  f'{index_listed.ATTEMPTS} reads'), 2)

    def test_nothing_to_check_fails_before_any_read(self) -> None:
        for files, message in (('nowhere/*', "'nowhere/*' matches no file"), ('', 'PCAPKIT_FILES names no file')):
            with self.subTest(files=files):
                status, printed, urls, _ = self.check(files=files)
                self.assertEqual((status, urls), (1, []))
                self.assertIn(f'::error title=Nothing to check::{message}', printed)

    def test_only_file_names_are_read_from_the_page(self) -> None:
        for reply in (None, [], {'files': None}, {'files': [None, {}, {'filename': 3}]}):
            with self.subTest(reply=reply):
                self.assertEqual(index_listed.listed(reply), set())
        self.assertEqual(index_listed.listed(page(WHEEL)), {WHEEL})

    def test_the_script_runs_as_the_step_runs_it(self) -> None:
        result = subprocess.run([sys.executable, '-B', str(ROOT / 'util' / 'index_listed.py'), '--help'],  # nosec: B603
                                capture_output=True, text=True, check=False, timeout=scale_timeout(60))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('usage: index_listed.py', result.stdout)


class TestFetch(unittest.TestCase):
    """:func:`~util.index_listed.fetch` through :mod:`urllib`."""

    def test_it_asks_for_the_json_form_afresh(self) -> None:
        reply = mock.MagicMock(status=200)
        reply.__enter__.return_value = reply
        reply.read.return_value = json.dumps(page(WHEEL)).encode()
        with mock.patch.object(index_listed.urllib.request, 'urlopen', return_value=reply) as urlopen:
            self.assertEqual(index_listed.fetch(URL), (200, page(WHEEL)))
        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, URL)
        self.assertEqual(request.get_header('Accept'), 'application/vnd.pypi.simple.v1+json')
        self.assertEqual(request.get_header('Cache-control'), 'max-age=0')

    @staticmethod
    def reply(**read: 'Any') -> 'mock.MagicMock':
        """A ``200`` reply, its ``read`` configured with ``read``."""
        answer = mock.MagicMock(status=200)
        answer.__enter__.return_value = answer
        answer.read.configure_mock(**read)
        return answer

    def test_a_failure_reads_as_its_status_or_nothing(self) -> None:
        refused = index_listed.urllib.error.HTTPError(URL, 404, 'Not Found', {}, None)  # type: ignore[arg-type]
        cut = self.reply(side_effect=http.client.IncompleteRead(b'{"files', 89))
        reset = self.reply(side_effect=ConnectionResetError(104, 'Connection reset by peer'))
        # #4010: a reply cut short and a garbled status line raise HTTPExceptions, which are no OSErrors.
        for error, urlopen, expected in (('HTTPError', {'side_effect': refused}, (404, None)),
                                         ('URLError', {'side_effect': index_listed.urllib.error.URLError('down')},
                                          (0, None)),
                                         ('TimeoutError', {'side_effect': TimeoutError()}, (0, None)),
                                         ('IncompleteRead', {'return_value': cut}, (0, None)),
                                         ('BadStatusLine', {'side_effect': http.client.BadStatusLine('garbage')},
                                          (0, None)),
                                         ('ConnectionResetError', {'return_value': reset}, (0, None)),
                                         ('JSONDecodeError', {'return_value': self.reply(return_value=b'<html>')},
                                          (0, None))):
            with self.subTest(error=error):
                with mock.patch.object(index_listed.urllib.request, 'urlopen', **urlopen):
                    self.assertEqual(index_listed.fetch(URL), expected)
        with tempfile.TemporaryDirectory(prefix='pcapkit-3893-') as tmp:
            garbled = pathlib.Path(tmp) / 'page'
            garbled.write_text('<html>', encoding='utf-8')
            self.assertEqual(index_listed.fetch(garbled.as_uri())[1], None)


class TestTheStep(unittest.TestCase):
    """The check in the ``pypi`` steps: after the GitHub upload, blocking on a supported leg alone."""

    def setUp(self) -> None:
        if not _workflows.WORKFLOWS.is_dir():
            self.skipTest('.github/ is not shipped in the source distribution')
        self.steps = _workflows.steps('create-release.yml', 'pypi')
        self.names = [step.get('name') for step in self.steps]

    def step(self, name: 'str') -> 'dict[str, Any]':
        return self.steps[self.names.index(name)]

    def test_the_check_follows_the_uploads(self) -> None:
        publish = self.step('Publish to PyPI')
        upload = self.step('Upload package to GitHub Release')
        check = self.step(CHECK)
        self.assertIs(publish['with']['skip-existing'], True)
        self.assertEqual(self.names.index(check['name']), self.names.index(upload['name']) + 1)
        self.assertEqual(check['run'], 'python3 util/index_listed.py')
        self.assertEqual(check['env'], {'PCAPKIT_INDEX_URL': 'https://pypi.org/simple/',
                                        'PCAPKIT_FILES': upload['env']['PCAPKIT_ASSETS']})
        self.assertEqual(check['if'], f"${{{{ steps.{publish['id']}.outcome == 'success' }}}}")
        self.assertEqual(check['continue-on-error'], '${{ matrix.ktlo == true }}')
        self.assertEqual(_workflows.steps('create-release.yml', 'pypi-ktlo'), self.steps)

    def test_the_check_ends_inside_its_cap_and_each_jobs(self) -> None:
        # #3938: the script's deadline a minute inside the check's cap, which fails the step and not the job.
        cap = self.step(CHECK)['timeout-minutes']
        upload = self.step('Publish package to TestPyPI')['timeout-minutes']
        self.assertGreaterEqual(cap * 60 - index_listed.DEADLINE, 60)
        for job in ('pypi', 'pypi-ktlo'):
            with self.subTest(job=job):
                minutes = _workflows.job('create-release.yml', job)['timeout-minutes']
                self.assertGreaterEqual(minutes - cap - upload, REST)

    def test_a_stalled_testpypi_upload_fails_before_the_github_upload(self) -> None:
        # #3938: a job past its cap is cancelled, which continue-on-error does not contain; a step past its own fails.
        step = self.step('Publish package to TestPyPI')
        cap = step.get('timeout-minutes')
        self.assertIsInstance(cap, int)
        self.assertGreaterEqual(cap * 60, 10 * SLOWEST_UPLOAD)
        self.assertIs(step.get('continue-on-error'), True)
        self.assertLess(self.names.index(step['name']), self.names.index('Upload package to GitHub Release'))
        others = [entry for entry in self.steps if entry is not step and entry.get('name') != CHECK]
        self.assertEqual([entry.get('name') for entry in others if 'timeout-minutes' in entry], [])


if __name__ == '__main__':
    unittest.main()
