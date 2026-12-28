# -*- coding: utf-8 -*-
"""Tests for :file:`util/ci_timing.py`, the weekly CI timing review, and its inputs.

#1538 added the review and the per-test timings it reads. Checked offline, since
this tier has no network and no token:

* :class:`TestArithmetic` and :class:`TestWorkflowText` -- the quantiles, the
  projection to a cap, and the indentation reader the caps come from, on the real
  workflow files as well as on the excerpt below.
* :class:`TestClient`, :class:`TestEndToEnd` and the classes after it -- the script
  against a fake API serving the fixtures in :file:`tests/project/ci_timing_fixtures/`,
  and its :mod:`requests` transport (#1894) against servers on ``127.0.0.1``.
  :class:`TestStrictJUnit` checks the hardened lxml parser the JUnit artifacts
  are read with (#1894); it and what reads an artifact skip without lxml.
  The run listing and the job listings are real responses from 2026-10-05 and
  2026-10-09, trimmed to the fields the script reads; run 37323913186 is the push
  run that reads ``cancelled`` because its ``protocols`` ordering job hit the 45-minute
  cap, a leg split by the newest push run. ``artifacts-37998639834.json`` is that push
  run's real listing with two **synthetic** entries added, ``junit-unit-3.13`` and an
  expired ``junit-unit-3.14``: the run predates the upload, so it has no JUnit
  artifact of its own. ``junit-unit-3.13.xml`` is hand-written in pytest's JUnit
  format, with times chosen to trip the test-level checks, and the workflow file is
  an excerpt. Expected figures are re-derived from the fixtures here rather than
  restated.
* :class:`TestThresholds` -- every threshold, at its boundary, on a report held
  just short of all of them.
* :class:`TestNoLongerRun` -- no cap finding on a job the workflow no longer runs
  (#2904), and the runs that decide which those are.
* :class:`TestTableCells` -- a ``|`` in a job, step or test name escaped, so the
  summary's tables keep their cells (#3054).
* :class:`TestLikeForLike` -- a job's trend fitted only on the runs that reached its
  test step, and H3's baseline taken only from a report of the same window (#2915).
* :class:`TestBurstIsNoRegression` -- H3's rise held to each window's p90 without its
  worst day, so that one day's burst of queued jobs is W9 (#3370).
* :class:`TestEveryRun` -- H3's p90s each read from every pull-request run that
  succeeded or failed, which are read first, not from a sample of them (#3466).
* :class:`TestUnfinishedRuns` -- runs listed without the ``status`` filter, which
  lags behind runs already completed (#2906), and those still in flight dropped.
* :class:`TestTransientReads` -- a 5xx or a broken connection retried for minutes,
  though not past the budget, and a run whose jobs stay unread left out and named
  rather than ending the report (#3329).
* :class:`TestTimingArtifacts` and :class:`TestReviewWorkflow` -- what the script
  relies on in :file:`unit-tests.yml` (artifact names, the coverage leg, upload
  steps that cannot fail a required leg) and the review workflow's own triggers and
  permissions, which have to stay read-only but for posting its report (#2030).

"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import http.server
import importlib.util
import io
import json
import os
import pathlib
import re
import statistics
import tempfile
import threading
import unittest
import urllib.parse
import zipfile
from unittest import mock

import requests

from tests import _tiers, _workflows
from tests._support import load_source
from tests.project.test_job_summary_tables_3054 import problems
from tests.project.test_ktlo_legs_stay_green_1672 import interpolate
from tests.project.test_python_versions_1660 import NO_TOMLLIB
from tests.project.test_python_versions_1660 import legs as matrix_legs
from tests.project.test_python_versions_1660 import matrix, tomllib
from tests.project.test_requires_python_floor_2051 import executes

# util/ci_timing.py reads .github/python-versions.toml with tomllib on import
# (#1660), and runs on ``latest`` only (ci-timing.yml); on 3.8-3.10 nothing here can.
if tomllib is None:
    raise unittest.SkipTest(NO_TOMLLIB)

#: Whether lxml, which the script parses JUnit with (#1894), is installed. The
#: test extra installs it on CPython alone; with no laxer parser to fall back
#: to, what reads a JUnit artifact skips elsewhere.
HAS_LXML = importlib.util.find_spec('lxml') is not None
NO_LXML = 'lxml, from the test extra, is not installed'

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = pathlib.Path(__file__).resolve().parent / 'ci_timing_fixtures'
WORKFLOWS = ROOT / '.github' / 'workflows'
UNIT_TESTS = WORKFLOWS / 'unit-tests.yml'
REVIEW = WORKFLOWS / 'ci-timing.yml'
DOC = ROOT / 'docs' / 'source' / 'contributing' / 'workflows.rst'

REPO = 'JarryShaw/PyPCAPKit'
NOW = datetime.datetime(2026, 10, 10, tzinfo=datetime.timezone.utc)
#: Where the real ``Link`` header points a run listing's next page: at the
#: repository by id, not by name.
LINK_ROOT = 'https://api.github.com/repositories/109791841/actions/workflows/unit-tests.yml/runs'
#: Runs per fake page, small so the paging is exercised.
PAGE = 2
PR_RUN, CANCELLED_RUN, PUSH_RUN, TIMEOUT_RUN = 38001768735, 38002005234, 37998639834, 37323913186
#: The coverage leg, and the legs paired with it, when the fixtures were recorded.
#: The script's own are ``latest``'s and the supported tier's (#1661), legs no
#: fixture run has.
FIXTURE_COVERAGE_JOB = 'Python 3.14'
FIXTURE_PAIRED_JOBS = ('Python 3.11', 'Python 3.12', 'Python 3.13')
JUNIT_ARTIFACT_ID = 11648726901
#: The day slices a 7-day window ending at :data:`NOW` is listed in.
SLICES = [f'2026-10-{day:02d}T00:00:00Z..2026-10-{day:02d}T23:59:59Z' for day in range(9, 2, -1)]


ci_timing = load_source(ROOT / 'util' / 'ci_timing.py', 'ci_timing')


def fixture(name: 'str') -> 'bytes':
    return (FIXTURES / name).read_bytes()


def jobs_of(run_id: 'int') -> 'list[dict]':
    return json.loads(fixture(f'jobs-{run_id}.json'))['jobs']


def all_runs() -> 'list[dict]':
    return json.loads(fixture('runs-unit-tests.json'))['workflow_runs']


def stamp(value: 'str') -> 'datetime.datetime':
    """An API timestamp, parsed here independently of the script's own parser."""
    return datetime.datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ')


def span(start: 'str', end: 'str') -> 'float':
    return (stamp(end) - stamp(start)).total_seconds() / 60


def http_error(url: 'str', status: 'int') -> 'requests.HTTPError':
    """The error the script's transport raises for an error status."""
    response = requests.Response()
    response.status_code, response.url = status, url
    return requests.HTTPError(f'{status} Error for url: {url}', response=response)


class FakeAPI:
    """Serves the fixtures by URL, recording every request.

    Args:
        inflate: Added to every listing's ``total_count``, to model the API's
            1,000-run cap on a filtered listing.
        broken: Request paths whose body is replaced by bytes no parser accepts.

    """

    def __init__(self, inflate: 'int' = 0, broken: 'tuple[str, ...]' = ()) -> 'None':
        self.requests = []  # type: list[tuple[str, str]]
        self.inflate = inflate
        self.broken = broken

    def __call__(self, url: 'str', accept: 'str') -> 'tuple[bytes, dict[str, str]]':
        self.requests.append((url, accept))
        parts = urllib.parse.urlsplit(url)
        path, query = parts.path, urllib.parse.parse_qs(parts.query)
        if any(path.endswith(end) for end in self.broken):
            return b'\x00 neither JSON nor a zip archive', {}
        if path.endswith('/actions/workflows/unit-tests.yml/runs'):
            return self.listing(all_runs(), query)
        if path.endswith('/runs') and '/actions/workflows/' in path:
            return self.listing([], query)
        match = re.search(r'/actions/runs/(\d+)/(attempts/1/jobs|artifacts)$', path)
        if match:
            kind = 'jobs' if match.group(2).endswith('jobs') else 'artifacts'
            return fixture(f'{kind}-{match.group(1)}.json'), {'x-ratelimit-remaining': '4321'}
        if path.endswith(f'/actions/artifacts/{JUNIT_ARTIFACT_ID}/zip'):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, 'w') as archive:
                archive.writestr('junit.xml', fixture('junit-unit-3.13.xml'))
            return buffer.getvalue(), {}
        if '/contents/.github/workflows/unit-tests.yml' in path:
            assert accept == 'application/vnd.github.raw+json', accept
            return fixture('workflow-unit-tests.yml'), {}
        raise http_error(url, 404)

    def listing(self, runs: 'list[dict]', query: 'dict[str, list[str]]') -> 'tuple[bytes, dict[str, str]]':
        """The runs created inside the query's inclusive ``A..B`` range, a page at a time."""
        if 'created' in query:
            low, high = query['created'][0].split('..')
            runs = [run for run in runs if low <= run['created_at'] <= high]
        page = int(query.get('page', ['1'])[0])
        headers = {}
        if page * PAGE < len(runs):
            rest = {key: value[0] for key, value in query.items() if key != 'page'}
            headers['link'] = f'<{LINK_ROOT}?{urllib.parse.urlencode({**rest, "page": page + 1})}>; rel="next"'
        body = {'total_count': len(runs) + self.inflate, 'workflow_runs': runs[(page - 1) * PAGE:page * PAGE]}
        return json.dumps(body).encode(), headers


def run_main(*argv: 'str', api: 'FakeAPI', baseline: 'Optional[dict]' = None,
             stderr: 'Optional[io.StringIO]' = None, **options: 'Any') -> 'tuple[int, str, dict, str]':
    """``main`` against ``api``; returns the status, stdout, report.json and report.md.

    ``stderr``, if given, receives the progress lines; ``options`` go to ``main``.

    """
    with tempfile.TemporaryDirectory() as tmp:
        out, md = os.path.join(tmp, 'report.json'), os.path.join(tmp, 'report.md')
        before = os.path.join(tmp, 'baseline.json')
        if baseline is not None:
            pathlib.Path(before).write_text(json.dumps(baseline), encoding='utf-8')
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr or io.StringIO()):
            status = ci_timing.main(['--repo', REPO, '--out', out, '--summary', md,
                                     '--baseline', before, *argv], transport=api, now=NOW, **options)
        report = json.loads(pathlib.Path(out).read_text(encoding='utf-8')) if os.path.exists(out) else {}
        text = pathlib.Path(md).read_text(encoding='utf-8') if os.path.exists(md) else ''
    return status, stdout.getvalue(), report, text


class TestArithmetic(unittest.TestCase):
    """The statistics every threshold is judged on."""

    def test_quantile_interpolates_between_ranks(self) -> 'None':
        values = [float(v) for v in range(1, 11)]
        self.assertAlmostEqual(ci_timing.quantile(values, 0.9), 9.1)
        self.assertAlmostEqual(ci_timing.quantile(values, 0.5), 5.5)
        self.assertEqual(ci_timing.quantile([3.0], 0.9), 3.0)
        self.assertIsNone(ci_timing.quantile([], 0.5))

    def test_projection_reaches_the_cap_on_the_fitted_line(self) -> 'None':
        # 1 min/day from 10 min at day 0 to 12 min at day 2: 33 days to 45.
        points = [(day / 5, 10 + day / 5) for day in range(11)]
        fit = ci_timing.projection(points, 45)
        self.assertAlmostEqual(fit['slope_per_day'], 1.0)
        self.assertAlmostEqual(fit['days_to_cap'], 33.0)
        self.assertAlmostEqual(fit['days_to_half_cap'], 10.5)

    def test_projection_refuses_thin_or_flat_data(self) -> 'None':
        rising = [(day / 5, 10 + day / 5) for day in range(11)]
        self.assertIsNone(ci_timing.projection(rising[:ci_timing.MIN_FIT_SAMPLES - 1], 45)['days_to_cap'])
        narrow = [(day / 100, 10 + day) for day in range(20)]
        self.assertIsNone(ci_timing.projection(narrow, 45)['slope_per_day'])
        falling = [(day / 5, 20 - day / 5) for day in range(11)]
        self.assertIsNone(ci_timing.projection(falling, 45)['days_to_cap'])
        over = [(day / 5, 50 - day / 5) for day in range(11)]
        self.assertEqual(ci_timing.projection(over, 45)['days_to_cap'], 0.0)


class TestWorkflowText(unittest.TestCase):
    """The caps and ``needs:`` the script reads off the workflow files."""

    def test_the_excerpt(self) -> 'None':
        specs = ci_timing.parse_workflow(fixture('workflow-unit-tests.yml').decode())
        by_id = {spec['id']: spec for spec in specs}
        self.assertEqual(by_id['test']['timeout'], 45)
        self.assertEqual(by_id['required-checks']['needs'],
                         ['changes', 'test', 'integration', 'project-tests'])
        ordering = ci_timing.match_job(specs, 'Plain unittest ordering (protocols (rest))')
        self.assertEqual(ordering['id'], 'unittest-ordering')
        self.assertEqual(ci_timing.step_cap(
            ordering, 'Run tests/protocols and the root-level modules under plain unittest'), 20)
        self.assertIsNone(ci_timing.match_job(specs, 'Lint'))

    def test_the_real_unit_tests_workflow(self) -> 'None':
        """The job names the script keys on exist, so its tables are not empty."""
        specs = ci_timing.parse_workflow(UNIT_TESTS.read_text(encoding='utf-8'))
        required = ci_timing.match_job(specs, ci_timing.REQUIRED_JOB)
        self.assertIsNotNone(required)
        self.assertIn('test', required['needs'])
        for name in (ci_timing.COVERAGE_JOB,) + ci_timing.PAIRED_JOBS:
            with self.subTest(job=name):
                self.assertEqual(ci_timing.match_job(specs, name)['id'], 'test')
        test = next(spec for spec in specs if spec['id'] == 'test')
        self.assertIn(ci_timing.TESTS_STEP, [step['name'] for step in test['steps']])
        # #2899: each leg's name as the API lists it, a PyPy part's too, is its own job's, and only
        # the KTLO legs are non-blocking (#2230 was a rename the report then failed to match).
        for job_id in ('test', 'test-ktlo'):
            template = next(spec['name'] for spec in specs if spec['id'] == job_id)
            for leg in matrix_legs(matrix('unit-tests.yml', job_id)):
                name = interpolate(template, {'matrix': leg})
                with self.subTest(job=name):
                    self.assertEqual(ci_timing.match_job(specs, name)['id'], job_id)
                    self.assertIs(ci_timing.non_blocking(ci_timing.UNIT_TESTS, name), job_id == 'test-ktlo')
                    self.assertEqual(bool(leg.get('part')), name.startswith('Python pypy'))
        ordering = ci_timing.match_job(specs, 'Plain unittest ordering (protocols (rest, part 1))')
        self.assertEqual(ci_timing.step_cap(
            ordering, 'Run tests/protocols and the root-level modules under plain unittest'), 20)
        caps = {spec['id']: spec['timeout'] for spec in specs}
        self.assertEqual((caps['test'], caps['integration'], caps['engine-tests']), (45, 45, 30))
        # #1732: the experimental legs are experimental.yml's, with caps of their own.
        self.assertIsNone(ci_timing.step_cap(test, ci_timing.TESTS_STEP))
        self.assertNotIn('experimental', [spec['id'] for spec in specs])
        own = ci_timing.parse_workflow((WORKFLOWS / 'experimental.yml').read_text(encoding='utf-8'))
        # #3320: GraalPy's leg is a job per part.
        for name in ('Python graalpy-25.4 (part 1) (experimental)', 'Python graalpy-25.4 (part 2) (experimental)',
                     'Python 3.14t (experimental)'):
            with self.subTest(job=name):
                experimental = ci_timing.match_job(own, name)
                self.assertEqual((experimental['id'], experimental['timeout'],
                                  ci_timing.step_cap(experimental, ci_timing.TESTS_STEP)), ('experimental', 170, 150))

    def test_every_step_of_interest_names_a_real_step(self) -> 'None':
        """#2230: each alternative of :data:`STEPS_OF_INTEREST` matches a step some workflow has.

        A pattern, or one alternative of a ``(?:...)`` group in it, that no step
        matches is dead, and makes the steps reported look wider than they are.
        A dead one of :data:`TEST_STEPS` (#2915) leaves its job fitted on every run.

        """
        names = {step['name'] for path in sorted(WORKFLOWS.glob('*.yml'))
                 for spec in ci_timing.parse_workflow(path.read_text(encoding='utf-8'))
                 for step in spec['steps']}
        self.assertTrue(names)
        for pattern in ci_timing.STEPS_OF_INTEREST + ci_timing.TEST_STEPS:
            groups = list(re.finditer(r'\(\?:([^()]*)\)', pattern))
            # Only a group's alternatives are split out, so a bare one would go unchecked.
            self.assertNotIn('|', re.sub(r'\(\?:[^()]*\)', '', pattern), pattern)
            variants = [pattern[:group.start()] + option + pattern[group.end():]
                        for group in groups for option in group.group(1).split('|')] or [pattern]
            for variant in variants:
                with self.subTest(pattern=pattern, alternative=variant):
                    self.assertTrue([name for name in names if re.fullmatch(variant, name)])

    def test_a_cap_by_leg_reads_as_none(self) -> 'None':
        """An expression is no one cap; a literal beside it still reads."""
        specs = ci_timing.parse_workflow(
            'jobs:\n  test:\n    timeout-minutes: 45\n    steps:\n'
            '      - name: Run unit tests\n        timeout-minutes: ${{ matrix.experimental && 25 || 360 }}\n'
            '      - name: Report coverage\n        timeout-minutes: 15\n')
        self.assertEqual([(step['name'], step['timeout']) for step in specs[0]['steps']],
                         [('Run unit tests', None), ('Report coverage', 15)])

    def test_every_other_workflow_reads(self) -> 'None':
        """Including CodeQL's four-space step list, and a literal name over a template."""
        for workflow in ci_timing.OTHER_WORKFLOWS:
            with self.subTest(workflow=workflow):
                self.assertTrue(ci_timing.parse_workflow((WORKFLOWS / workflow).read_text(encoding='utf-8')))
        codeql = ci_timing.parse_workflow((WORKFLOWS / 'codeql-analysis.yml').read_text(encoding='utf-8'))
        self.assertTrue(codeql[0]['steps'])
        compat = ci_timing.parse_workflow((WORKFLOWS / 'python-compatibility.yml').read_text(encoding='utf-8'))
        self.assertEqual(ci_timing.match_job(compat, 'Compat Python 3.10 (KTLO)')['id'],
                         'compatibility')
        self.assertEqual(ci_timing.match_job(compat, 'Compat Python 3.12')['id'], 'compatibility')
        # python-compatibility.yml has no literal job name beside its template
        # (#1633), so the literal-over-template rule is checked on a stand-in.
        both = ci_timing.parse_workflow(
            'jobs:\n  matrixed:\n    name: Compat Python ${{ matrix.python-version }}\n'
            '  pinned:\n    name: Compat Python 3.15 (scheduled)\n')
        self.assertEqual(ci_timing.match_job(both, 'Compat Python 3.15 (scheduled)')['id'], 'pinned')
        self.assertEqual(ci_timing.match_job(both, 'Compat Python 3.12')['id'], 'matrixed')


class TestClient(unittest.TestCase):
    """Paging, the call budget, retries, and where the token goes."""

    def test_paging_follows_the_link_header_verbatim(self) -> 'None':
        api = FakeAPI()
        client = ci_timing.Client('t', transport=api)
        runs = list(client.paginate(f'/repos/{REPO}/actions/workflows/unit-tests.yml/runs',
                                    'workflow_runs', status='completed'))
        self.assertEqual([run['id'] for run in runs], [CANCELLED_RUN, PR_RUN, PUSH_RUN, TIMEOUT_RUN])
        self.assertTrue(api.requests[1][0].startswith(f'{LINK_ROOT}?'), api.requests[1][0])
        self.assertEqual(client.calls, 2)

    def test_the_budget_stops_the_run(self) -> 'None':
        client = ci_timing.Client('t', transport=FakeAPI(), max_calls=1)
        with self.assertRaises(ci_timing.BudgetExceeded):
            list(client.paginate(f'/repos/{REPO}/actions/workflows/unit-tests.yml/runs', 'workflow_runs'))

    def test_a_server_error_is_retried_and_a_client_error_is_not(self) -> 'None':
        """A requests ``HTTPError`` is an ``OSError`` too, so its status decides, not its type."""
        replies = [http_error('u', 502), requests.ConnectionError('connection reset'),
                   (b'{"ok": 1}', {})]

        def flaky(url: 'str', accept: 'str') -> 'tuple[bytes, dict[str, str]]':
            reply = replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply

        waits = []  # type: list[float]
        client = ci_timing.Client('t', transport=flaky, sleep=waits.append)
        self.assertEqual(client.get('/x'), {'ok': 1})
        self.assertEqual((client.calls, waits), (3, list(ci_timing.RETRY_WAITS[:2])))
        missing = ci_timing.Client('t', transport=FakeAPI(), sleep=waits.append)
        with self.assertRaises(requests.HTTPError):
            missing.get('/nowhere')
        self.assertEqual(missing.calls, 1)

    def test_the_link_header_is_read_as_requests_reads_it(self) -> 'None':
        """GitHub's own shape: every relation in one header, ``next`` among them."""
        first = 'https://api.github.com/repositories/1/actions/runs?page=1'
        header = (f'<{first.replace("1", "2", 1)}>; rel="prev", <{LINK_ROOT}?page=3>; rel="next", '
                  f'<{LINK_ROOT}?page=9>; rel="last", <{first}>; rel="first"')
        self.assertEqual(ci_timing.next_link(header), f'{LINK_ROOT}?page=3')
        self.assertIsNone(ci_timing.next_link(f'<{first}>; rel="first"'))
        self.assertIsNone(ci_timing.next_link(''))


class _Recorder(http.server.BaseHTTPRequestHandler):
    """Records each request's headers on its server and answers from ``server.reply``."""

    def do_GET(self) -> 'None':  # noqa: N802 -- the name http.server calls
        self.server.seen.append((self.path, dict(self.headers.items())))  # type: ignore[attr-defined]
        status, headers, body = self.server.reply(self.path)  # type: ignore[attr-defined]
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: 'str', *args: 'object') -> 'None':  # pylint: disable=redefined-builtin
        """Quiet: the test reads what it needs from ``server.seen``."""


def local_server(case: 'unittest.TestCase', reply: 'Any') -> 'Any':
    """A :class:`_Recorder` server on ``127.0.0.1`` answering ``reply(path)``, shut down after ``case``."""
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Recorder)
    server.seen = []  # type: ignore[attr-defined]
    server.reply = reply  # type: ignore[attr-defined]
    server.root = f'http://127.0.0.1:{server.server_address[1]}'  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    case.addCleanup(thread.join, 30)
    case.addCleanup(server.server_close)
    case.addCleanup(server.shutdown)
    return server


class TestTransport(unittest.TestCase):
    """The default transport, :mod:`requests`, against servers on ``127.0.0.1`` (#1894).

    :meth:`Client.fetch` refuses anything but https, so these call the transport
    itself, which is what ``fetch`` calls.

    """

    def serve(self, reply: 'Any') -> 'str':
        """A server answering with ``reply(path)``; its root URL."""
        server = local_server(self, reply)
        self.servers.append(server)
        return server.root

    def setUp(self) -> 'None':
        self.servers = []  # type: list[Any]
        self.client = ci_timing.Client('secret')
        # No proxy between the test and its own servers, whatever the host has set.
        proxies = mock.patch.dict(os.environ, {'NO_PROXY': '127.0.0.1', 'no_proxy': '127.0.0.1'})
        proxies.start()
        self.addCleanup(proxies.stop)

    def test_a_reply_is_the_body_and_the_lower_cased_headers(self) -> 'None':
        root = self.serve(lambda path: (200, {'Link': '<https://next>; rel="next"',
                                              'X-RateLimit-Remaining': '7'}, b'{"ok": 1}'))
        body, headers = self.client.transport(f'{root}/x', 'application/vnd.github+json')
        self.assertEqual(body, b'{"ok": 1}')
        self.assertEqual((headers['link'], headers['x-ratelimit-remaining']), ('<https://next>; rel="next"', '7'))
        _, sent = self.servers[0].seen[0]
        self.assertEqual((sent['Accept'], sent['Authorization'], sent['User-Agent']),
                         ('application/vnd.github+json', 'Bearer secret', 'PyPCAPKit-ci-timing'))

    def test_an_error_status_raises_requests_httperror_with_the_status(self) -> 'None':
        """What :meth:`Client.fetch` retries on, and :func:`collect` reads a 404 from."""
        root = self.serve(lambda path: (404, {}, b'{"message": "Not Found"}'))
        with self.assertRaises(requests.HTTPError) as caught:
            self.client.transport(f'{root}/nowhere', 'application/vnd.github+json')
        self.assertEqual(ci_timing.status_of(caught.exception), 404)

    def test_the_token_is_not_forwarded_on_a_redirect(self) -> 'None':
        """An artifact download redirects to blob storage, which must not see it.

        The second server is another origin, as blob storage is another host;
        requests compares the port as well as the host.

        """
        blob = self.serve(lambda path: (200, {}, b'PK zip bytes'))
        api = self.serve(lambda path: (302, {'Location': f'{blob}/artifact.zip'}, b''))
        body, _ = self.client.transport(f'{api}/actions/artifacts/1/zip', 'application/vnd.github+json')
        self.assertEqual(body, b'PK zip bytes')
        (_, to_api), = self.servers[1].seen
        (path, to_blob), = self.servers[0].seen
        self.assertEqual(path, '/artifact.zip')
        self.assertEqual(to_api.get('Authorization'), 'Bearer secret')
        self.assertNotIn('Authorization', to_blob)

    def test_one_session_serves_every_call(self) -> 'None':
        root = self.serve(lambda path: (200, {}, b'{}'))
        self.client.transport(f'{root}/a', 'application/vnd.github+json')
        session = self.client.session
        self.client.transport(f'{root}/b', 'application/vnd.github+json')
        self.assertIsInstance(session, requests.Session)
        self.assertIs(self.client.session, session)


@unittest.skipUnless(HAS_LXML, NO_LXML)
class TestStrictJUnit(unittest.TestCase):
    """#1894: JUnit is parsed by lxml with a hardened parser, not by ElementTree."""

    CASE = b'<testcase classname="tests.a.TestA" name="test_a" time="0.5"/>'
    PARSED = [('tests.a.TestA', 'test_a', 0.5)]

    def setUp(self) -> 'None':
        from lxml import etree  # pylint: disable=import-outside-toplevel
        self.etree = etree

    def test_malformed_xml_is_refused(self) -> 'None':
        with self.assertRaises(self.etree.XMLSyntaxError):
            ci_timing.parse_junit(b'<testsuite tests="1"><testcase classname="c" name="n"></testsuite>')

    def test_nesting_past_the_depth_limit_is_refused(self) -> 'None':
        """``huge_tree=False`` keeps libxml2's limit on depth; ElementTree has none."""
        deep = b'<testsuite tests="1">' + b'<properties>' * 300 + b'</properties>' * 300 + self.CASE + b'</testsuite>'
        with self.assertRaisesRegex(self.etree.XMLSyntaxError, 'depth'):
            ci_timing.parse_junit(deep)

    def test_an_entity_is_neither_expanded_nor_read(self) -> 'None':
        """An internal one stays an entity node, and one naming a file or a URL is never opened.

        ElementTree expands the internal one, and refuses the document over the
        external ones; neither is what this asks of the parser.

        """
        server = local_server(self, lambda path: (200, {}, b'FETCHED'))
        with tempfile.TemporaryDirectory() as tmp:
            canary = pathlib.Path(tmp) / 'canary.txt'
            canary.write_text('READ', encoding='utf-8')
            document = (f'<!DOCTYPE testsuite [<!ENTITY inner "INJECTED">'
                        f'<!ENTITY outer SYSTEM "{canary.as_uri()}">'
                        f'<!ENTITY remote SYSTEM "{server.root}/remote.xml">]>'
                        '<testsuite tests="1"><testcase classname="tests.a.TestA" name="test_a" time="0.5">'
                        '&inner;&outer;&remote;</testcase></testsuite>').encode('utf-8')
            root = ci_timing.parse_xml(document)
            self.assertEqual(ci_timing.parse_junit(document), {'cases': self.PARSED, 'suite_tests': 1})
        case = root.find('testcase')
        self.assertIsNone(case.text)
        self.assertEqual([(child.tag is self.etree.Entity, child.name) for child in case],
                         [(True, 'inner'), (True, 'outer'), (True, 'remote')])
        text = self.etree.tostring(root)
        for marker in (b'INJECTED', b'READ', b'FETCHED'):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, text)
        self.assertEqual(server.seen, [])

    def test_an_attribute_naming_an_external_entity_is_refused(self) -> 'None':
        """An attribute cannot hold an entity node, so libxml2 refuses it rather than read the file."""
        document = (b'<!DOCTYPE testsuite [<!ENTITY outer SYSTEM "file:///nonexistent/canary.txt">]>'
                    b'<testsuite tests="1"><testcase classname="c" name="&outer;" time="1"/></testsuite>')
        with self.assertRaisesRegex(self.etree.XMLSyntaxError, 'external entity'):
            ci_timing.parse_junit(document)

    def test_comments_and_instructions_change_nothing(self) -> 'None':
        """lxml's ``iter()`` yields them, but ``iter('testcase')`` and ``findall`` do not."""
        plain = b'<testsuites><testsuite tests="2">' + self.CASE + b'</testsuite></testsuites>'
        noisy = (b'<?xml version="1.0" encoding="utf-8"?><!-- a --><testsuites><!-- b --><?pi x?>'
                 b'<testsuite tests="2"><!-- c -->' + self.CASE + b'<?pi y?></testsuite><!-- d --></testsuites>')
        alone = b'<testsuite tests="2"><!-- c -->' + self.CASE + b'</testsuite>'
        expected = {'cases': self.PARSED, 'suite_tests': 2}
        for label, document in (('plain', plain), ('noisy', noisy), ('a bare testsuite', alone)):
            with self.subTest(label):
                self.assertEqual(ci_timing.parse_junit(document), expected)


def counted(job: 'dict', cap: 'float') -> 'bool':
    """Whether a job is measured, by its own outcome: finished, or killed at its cap."""
    if not job['runner_name']:
        return False
    if job['conclusion'] in ('success', 'failure'):
        return True
    return job['conclusion'] == 'cancelled' and span(job['started_at'], job['completed_at']) >= 0.95 * cap


@unittest.skipUnless(HAS_LXML, NO_LXML)
class TestEndToEnd(unittest.TestCase):
    """``main`` over the recorded fixtures, the JUnit artifact included."""

    @classmethod
    def setUpClass(cls) -> 'None':
        cls.api = FakeAPI()
        # One or two runs per event in the fixtures, so the sample floor comes down.
        with mock.patch.object(ci_timing, 'MIN_SAMPLES', 1), \
                mock.patch.object(ci_timing, 'COVERAGE_JOB', FIXTURE_COVERAGE_JOB), \
                mock.patch.object(ci_timing, 'PAIRED_JOBS', FIXTURE_PAIRED_JOBS):
            cls.status, cls.stdout, cls.report, cls.summary = run_main(api=cls.api)

    def ids(self) -> 'list[str]':
        return [item['id'] for item in self.report['findings']]

    def test_a_timed_out_job_in_a_cancelled_run_is_measured(self) -> 'None':
        """Run 37323913186 reads ``cancelled`` only because this job hit its 45-minute cap."""
        run = next(run for run in all_runs() if run['id'] == TIMEOUT_RUN)
        job = next(job for job in jobs_of(TIMEOUT_RUN) if job['name'] == 'Plain unittest ordering (protocols)')
        self.assertEqual((run['conclusion'], job['conclusion']), ('cancelled', 'cancelled'))
        took = span(job['started_at'], job['completed_at'])
        self.assertGreaterEqual(took, 0.95 * 45)
        row = next(row for row in self.report['jobs'] if row['name'] == job['name'])
        self.assertEqual(row['n'], 1)
        self.assertAlmostEqual(row['max'], took)
        # The step running at the timeout was cut off by the job's cap, so it counts too.
        cut = next(s for s in job['steps'] if s['name'].startswith('Run tests/'))
        step = next(row for row in self.report['steps']
                    if row['job'] == job['name'] and row['name'] == cut['name'])
        self.assertEqual(cut['conclusion'], 'cancelled')
        self.assertAlmostEqual(step['max'], span(cut['started_at'], cut['completed_at']))
        # Whether it fires is TestNoLongerRun's: the leg was split before the newest push.

    def test_a_superseded_job_is_not_measured(self) -> 'None':
        """The cancelled pull-request run's ``Python 3.14`` stopped at 6 minutes, not at its cap."""
        stopped = next(job for job in jobs_of(CANCELLED_RUN) if job['name'] == 'Python 3.14')
        self.assertFalse(counted(stopped, 45))
        legs = [job for run in (PR_RUN, CANCELLED_RUN, PUSH_RUN, TIMEOUT_RUN) for job in jobs_of(run)
                if job['name'] == 'Python 3.14' and counted(job, 45)]
        row = next(row for row in self.report['jobs'] if row['name'] == 'Python 3.14')
        self.assertEqual((row['n'], row['cap']), (len(legs), 45))
        self.assertEqual(row['n'], 3)
        self.assertAlmostEqual(row['max'], max(span(job['started_at'], job['completed_at']) for job in legs))
        self.assertAlmostEqual(row['p90_share_of_cap'], row['p90'] / 45)

    def test_without_a_baseline_a_slow_queue_only_warns(self) -> 'None':
        """Created 22:55:11, ``Required checks passed`` done 23:35:00: W9, not H3."""
        required = next(job for job in jobs_of(PR_RUN) if job['name'] == ci_timing.REQUIRED_JOB)
        want = span('2026-10-09T22:55:11Z', required['completed_at'])
        self.assertAlmostEqual(self.report['runs']['pull_request']['mergeable']['median'], want)
        self.assertGreaterEqual(want, ci_timing.MERGEABLE_P90)
        self.assertIn('W9', self.ids())
        self.assertNotIn('H3', self.ids())

    def test_a_regression_on_the_baseline_is_hard(self) -> 'None':
        """On two days, so that it holds without either (#3370)."""
        before = {'window': {'days': 7.0},
                  'runs': {'pull_request': {'mergeable': {'n': 1, 'p90': 20.0, 'every_run': True}}}}
        with mock.patch.object(ci_timing, 'MIN_SAMPLES', 1):
            _, stdout, report, _ = run_main(api=_DayBefore(), baseline=before)
        self.assertEqual(report['runs']['pull_request']['mergeable']['n'], 2)
        ids = [item['id'] for item in report['findings']]
        self.assertIn('H3', ids)
        self.assertNotIn('W9', ids)
        self.assertIn('::error title=CI timing H3::', stdout)

    def test_counts_come_from_the_whole_listing(self) -> 'None':
        runs = self.report['runs']
        self.assertEqual([runs['pull_request'][key] for key in ('listed', 'cancelled', 'runs')], [2, 1, 1])
        # The timed-out push run is measured; only a superseded run is not.
        self.assertEqual([runs['push'][key] for key in ('listed', 'cancelled', 'runs')], [2, 1, 2])
        superseded = self.report['superseded']
        self.assertEqual((superseded['runs'], superseded['of'], superseded['read']), (1, 2, 1))
        # The never-started ``Python 3.10`` (empty runner_name, 25 minutes queued)
        # is not runner time.
        self.assertTrue(any(not job['runner_name'] for job in jobs_of(CANCELLED_RUN)))
        self.assertAlmostEqual(superseded['runner_min'], sum(
            span(job['started_at'], job['completed_at']) for job in jobs_of(CANCELLED_RUN) if job['runner_name']))

    def test_skipped_jobs_are_dropped(self) -> 'None':
        names = {row['name'] for row in self.report['jobs']}
        self.assertNotIn('Project tests (docs-only)', names)
        self.assertIn('Plain unittest ordering (protocols (rest))', names)

    def test_the_ordering_step_is_judged_against_its_step_cap(self) -> 'None':
        row = next(row for row in self.report['steps']
                   if row['job'] == 'Plain unittest ordering (protocols (rest))'
                   and row['name'].startswith('Run tests/'))
        self.assertEqual((row['cap'], row['n']), (20, 1))

    def test_the_critical_path_is_the_last_needed_job(self) -> 'None':
        needed = re.compile(r'(Classify changed files|(Integration )?Python .*|Project tests.*)')
        for event, runs in (('pull_request', (PR_RUN,)), ('push', (PUSH_RUN, TIMEOUT_RUN))):
            leaders, slack = [], []
            for run in runs:
                ended = sorted((job['completed_at'], job['name']) for job in jobs_of(run)
                               if job['runner_name'] and needed.fullmatch(job['name']))
                leaders.append(ended[-1][1])
                if len(ended) > 1:
                    slack.append(span(ended[-2][0], ended[-1][0]))
            with self.subTest(event=event):
                path = self.report['critical_path'][event]
                self.assertEqual(path['runs'], len(runs))
                self.assertEqual(path['leader'], max(set(leaders), key=leaders.count))
                self.assertAlmostEqual(path['slack_median'], statistics.median(slack))

    def test_the_coverage_ratio_pairs_legs_within_a_run(self) -> 'None':
        ratios = []
        for run in (PR_RUN, PUSH_RUN, TIMEOUT_RUN):
            steps = {job['name']: next(span(s['started_at'], s['completed_at']) for s in job['steps']
                                       if s['name'] == ci_timing.TESTS_STEP)
                     for job in jobs_of(run) if re.fullmatch(r'Python 3\.1\d', job['name'])}
            paired = [steps[name] for name in FIXTURE_PAIRED_JOBS if name in steps]
            if len(paired) >= 2:
                ratios.append(steps[FIXTURE_COVERAGE_JOB] / statistics.median(paired))
        self.assertEqual(len(ratios), 2)
        self.assertAlmostEqual(self.report['derived']['coverage_ratio']['median'], statistics.median(ratios))

    def test_ms_per_test_counts_testcases_not_the_suite_total(self) -> 'None':
        job = next(job for job in jobs_of(PUSH_RUN) if job['name'] == 'Python 3.13')
        step = next(s for s in job['steps'] if s['name'] == ci_timing.TESTS_STEP)
        self.assertAlmostEqual(self.report['derived']['ms_per_test']['median'],
                               span(step['started_at'], step['completed_at']) * 60000 / 12)
        self.assertEqual(self.report['derived']['test_counts'],
                         [{'run_id': PUSH_RUN, 'tests': 12, 'suite_tests': 25}])

    def test_the_test_level_checks(self) -> 'None':
        """An expired artifact is skipped; the module, slow-test and uniform checks fire."""
        self.assertEqual(list(self.report['tests']), ['3.13'])
        leg = self.report['tests']['3.13']
        self.assertEqual(leg['top_modules'][0], ['tests.foundation.test_delta_unit', 32.519])
        self.assertEqual([name for name, _ in leg['slow_tests']],
                         ['tests.foundation.test_delta_unit.TestDelta::test_slow',
                          'tests.foundation.test_delta_unit.TestDelta::test_slower'])
        # TestGamma's first test carries its setup and the rest are cheap: not flagged.
        self.assertEqual(leg['uniform_classes'], ['tests.protocols.test_beta_unit.TestBeta'])
        self.assertEqual(self.ids().count('W7'), 3)

    def test_the_whole_window_is_listed_a_day_at_a_time(self) -> 'None':
        self.assertEqual(self.report['api'], {'calls': len(self.api.requests), 'remaining': 4321})
        for url, _ in self.api.requests:
            self.assertTrue(url.startswith('https://api.github.com/'), url)
        listings = [urllib.parse.urlsplit(url) for url, _ in self.api.requests
                    if urllib.parse.urlsplit(url).path.endswith('/runs')]
        unit = [urllib.parse.parse_qs(part.query) for part in listings if 'unit-tests.yml' in part.path]
        # 10-09 holds three runs, two fake pages; every other day is one page.
        self.assertEqual(len(unit), len(SLICES) + 1)
        self.assertEqual(sorted({query['created'][0] for query in unit}), sorted(SLICES))
        for query in unit:
            self.assertNotIn('status', query)
        self.assertEqual(len(listings), len(unit) + len(SLICES) * len(ci_timing.OTHER_WORKFLOWS))
        # The caps come from the newest and oldest push runs' shas, one read each.
        refs = [urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['ref'][0]
                for url, _ in self.api.requests if '/contents/' in url]
        self.assertEqual(refs, [run['head_sha'] for run in all_runs() if run['event'] == 'push'])

    def test_the_summary_says_what_was_read(self) -> 'None':
        self.assertIn('- **WARN W9:**', self.summary)
        self.assertIn('| pull_request | 2 | 1 | 1 |', self.summary)
        self.assertIn('unit-tests.yml 4 of 4 (2026-10-05T14:20Z to 2026-10-09T22:57Z)', self.summary)
        self.assertEqual(self.report['window']['read']['unit-tests.yml'],
                         {'listed': 4, 'read': 4, 'left_out': 0, 'first': '2026-10-05T14:20:30Z',
                          'last': '2026-10-09T22:57:57Z'})
        self.assertTrue(any('No baseline' in note for note in self.report['notes']))
        self.assertIn(self.summary.strip(), self.stdout)
        self.assertEqual(problems(self.summary), [])

    def test_a_quiet_window_passes(self) -> 'None':
        class Empty(FakeAPI):
            def __call__(self, url: 'str', accept: 'str') -> 'tuple[bytes, dict[str, str]]':
                return b'{"total_count": 0, "workflow_runs": []}', {}

        status, _, report, summary = run_main(api=Empty())
        self.assertEqual((status, report['findings']), (0, []))
        self.assertIn('No threshold fired.', summary)
        self.assertTrue(any('no test-level timings' in note for note in report['notes']))

    def test_no_token_is_a_usage_error(self) -> 'None':
        with mock.patch.dict(os.environ, {'GH_TOKEN': '', 'GITHUB_TOKEN': ''}), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ci_timing.main(['--repo', REPO]), ci_timing.EXIT_API)

    def test_a_cap_moving_inside_the_window_is_noted(self) -> 'None':
        text = fixture('workflow-unit-tests.yml').decode()
        older = text.replace('timeout-minutes: 45', 'timeout-minutes: 40', 1)
        data = {'repo': REPO, 'since': '2026-10-03T00:00:00Z', 'until': '2026-10-10T00:00:00Z',
                'days': 7, 'junit': [], 'workflows': {'unit-tests.yml': {'runs': [], 'specs': {
                    'newest': ('b', text), 'oldest': ('a', older)}}}}
        notes = ci_timing.analyse(data)['notes']
        self.assertEqual(len(notes), 1)
        self.assertIn('moved from 40 to 45', notes[0])


class _Relisted(FakeAPI):
    """Serves :data:`PUSH_RUN`'s jobs passed through ``change``, a function of the list."""

    def __init__(self, change: 'Callable[[list[dict]], list[dict]]') -> 'None':
        super().__init__()
        self.change = change

    def __call__(self, url: 'str', accept: 'str') -> 'tuple[bytes, dict[str, str]]':
        body, headers = super().__call__(url, accept)
        if urllib.parse.urlsplit(url).path.endswith(f'/runs/{PUSH_RUN}/attempts/1/jobs'):
            page = json.loads(body)
            page['jobs'] = self.change(page['jobs'])
            body = json.dumps(page).encode()
        return body, headers


def shifted(value: 'Any', delta: 'datetime.timedelta') -> 'Any':
    """``value`` with every API timestamp in it moved by ``delta``."""
    if isinstance(value, dict):
        return {key: shifted(item, delta) for key, item in value.items()}
    if isinstance(value, list):
        return [shifted(item, delta) for item in value]
    if isinstance(value, str) and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', value):
        return (stamp(value) + delta).strftime('%Y-%m-%dT%H:%M:%SZ')
    return value


class _DayBefore(FakeAPI):
    """Lists :data:`PR_RUN` twice: as recorded, and a day earlier with its jobs, as :attr:`COPY`."""

    COPY = PR_RUN + 1
    DELTA = datetime.timedelta(days=-1)

    def __call__(self, url: 'str', accept: 'str') -> 'tuple[bytes, dict[str, str]]':
        parts = urllib.parse.urlsplit(url)
        if parts.path.endswith('/actions/workflows/unit-tests.yml/runs'):
            self.requests.append((url, accept))
            copy = {**shifted(next(run for run in all_runs() if run['id'] == PR_RUN), self.DELTA), 'id': self.COPY}
            return self.listing(all_runs() + [copy], urllib.parse.parse_qs(parts.query))
        if parts.path.endswith(f'/runs/{self.COPY}/attempts/1/jobs'):
            self.requests.append((url, accept))
            return json.dumps({'jobs': shifted(jobs_of(PR_RUN), self.DELTA)}).encode(), {}
        return super().__call__(url, accept)


def listed(number: 'int', event: 'str', day: 'int', names: 'Iterable[str]',
           conclusion: 'str' = 'success', ran: 'bool' = True) -> 'dict':
    """A run created at noon on 2026-10-``day`` listing a 30-minute job per name."""
    begun, ended = f'2026-10-{day:02d}T12:00:00Z', f'2026-10-{day:02d}T12:30:00Z'
    return {'id': number, 'event': event, 'conclusion': conclusion, 'created_at': begun, 'jobs': [
        {'name': name, 'conclusion': 'success' if ran else 'skipped', 'run_attempt': 1,
         'runner_name': 'GitHub Actions 1' if ran else '', 'started_at': begun, 'completed_at': ended}
        for name in names]}


class TestTableCells(unittest.TestCase):
    """#3054: a job, step or test name holding a ``|`` stays one cell of its table."""

    def test_a_pipe_in_a_name_is_escaped(self) -> 'None':
        job, step = 'Engines (a | b)', 'Run a | b'
        report = {
            'window': {'since': '2026-10-03T00:00:00Z', 'until': '2026-10-10T00:00:00Z', 'days': 7.0},
            'jobs': [{'workflow': 'unit-tests.yml', 'name': job, 'n': 20, 'median': 10.0, 'p90': 22.4,
                      'max': 30.0, 'queue': {'p90': 1.0}, 'cap': 45, 'p90_share_of_cap': 0.5,
                      'slope_per_day': 0.5, 'days_to_half_cap': 3.0, 'days_to_cap': 14.1, 'still_run': False}],
            'steps': [{'workflow': 'unit-tests.yml', 'job': job, 'name': step, 'n': 20, 'median': 5.0,
                       'p90': 9.9, 'cap': 20, 'days_to_cap': 14.1}],
            'runs': {},
            'derived': {'coverage_ratio': {'n': 0, 'median': None, 'min': None, 'max': None},
                        'ms_per_test': {'n': 0, 'median': None}, 'test_counts': []},
            'tests': {'3.13': {'runs': 1, 'top_modules': [['tests.a|b', 3.0]],
                               'top_classes': [['tests.a|b.C', 2.0]]}},
            'critical_path': {'push': {'runs': 3, 'leader': job, 'shares': {job: 1.0}, 'slack_median': 2.0}},
            'notes': [],
        }
        summary = ci_timing.summary(report, [])
        self.assertEqual(problems(summary), [])
        self.assertIn('| unit-tests.yml | Engines (a \\| b) *(no longer run)* | 20 |', summary)
        self.assertIn('| Engines (a \\| b) | Run a \\| b | 20 |', summary)
        self.assertIn('| push | 3 | Engines (a \\| b) | 100% |', summary)
        self.assertIn('| `tests.a\\|b` | 3.0 |', summary)
        self.assertIn('| `tests.a\\|b.C` | 2.0 |', summary)


class TestNoLongerRun(unittest.TestCase):
    """#2904: no cap finding fires on a job its workflow no longer runs.

    A leg's old name still matches its job's template, so the names come from the
    newest runs' job lists. Recorded: run 37323913186's ``protocols`` ordering leg
    was split before the newest push, 37998639834, ran ``protocols (rest)``.

    """

    OLD = 'Plain unittest ordering (protocols)'
    SPLIT = 'Plain unittest ordering (protocols (rest))'
    #: #2899's split, against the real unit-tests.yml.
    PYPY = ('Python pypy3.11', 'Python pypy3.12')
    PARTS = tuple(f'{name} (part {part})' for name in PYPY for part in (1, 2))
    LIVE = 'Python 3.14'

    @classmethod
    def setUpClass(cls) -> 'None':
        cls.specs = ci_timing.parse_workflow(UNIT_TESTS.read_text(encoding='utf-8'))

    def run_on(self, api: 'FakeAPI') -> 'tuple[int, str, dict, str]':
        with mock.patch.object(ci_timing, 'MIN_SAMPLES', 1), \
                mock.patch.object(ci_timing, 'COVERAGE_JOB', FIXTURE_COVERAGE_JOB), \
                mock.patch.object(ci_timing, 'PAIRED_JOBS', FIXTURE_PAIRED_JOBS):
            return run_main(api=api)

    def gone(self, *runs: 'dict', specs: 'Optional[list[dict]]' = None) -> 'set[str]':
        return ci_timing.no_longer_run(list(runs), self.specs if specs is None else specs)

    @unittest.skipUnless(HAS_LXML, NO_LXML)
    def test_a_split_leg_fires_nothing_and_is_marked(self) -> 'None':
        status, _, report, summary = self.run_on(FakeAPI())
        row = next(row for row in report['jobs'] if row['name'] == self.OLD)
        steps = [step for step in report['steps'] if step['job'] == self.OLD]
        # Past H1's and H2's share, so only being no longer run keeps them quiet.
        self.assertGreaterEqual(row['p90'], ci_timing.HARD_CAP_SHARE * row['cap'])
        self.assertTrue(any(step['cap'] and step['p90'] >= ci_timing.HARD_CAP_SHARE * step['cap']
                            for step in steps))
        ids = [item['id'] for item in report['findings']]
        for code in ('H1', 'H2', 'H4'):
            self.assertNotIn(code, ids)
        self.assertEqual(status, 0)
        self.assertFalse(row['still_run'])
        self.assertEqual({step['still_run'] for step in steps}, {False})
        self.assertEqual({row['name'] for row in report['jobs'] if not row['still_run']}, {self.OLD})
        marked = f'{self.OLD} *(no longer run)*'
        self.assertIn(f'| unit-tests.yml | {marked} | 1 |', summary)
        self.assertIn(f'| {marked} | Run tests/protocols ', summary)
        self.assertNotIn(f'{self.SPLIT} *(no longer run)*', summary)
        self.assertIn(f'No longer run, so judged by no cap finding (H1, H2, H4): unit-tests.yml: {self.OLD}',
                      report['notes'])

    @unittest.skipUnless(HAS_LXML, NO_LXML)
    def test_a_leg_the_newest_push_still_runs_still_fires(self) -> 'None':
        def unsplit(jobs: 'list[dict]') -> 'list[dict]':
            return [{**job, 'name': self.OLD} if job['name'] == self.SPLIT else job for job in jobs]

        status, stdout, report, _ = self.run_on(_Relisted(unsplit))
        self.assertTrue(next(row for row in report['jobs'] if row['name'] == self.OLD)['still_run'])
        self.assertEqual({item['id'] for item in report['findings'] if item['level'] == 'hard'}, {'H1', 'H2'})
        self.assertIn('::error title=CI timing H1::', stdout)
        self.assertEqual(status, ci_timing.EXIT_HARD)

    @unittest.skipUnless(HAS_LXML, NO_LXML)
    def test_a_job_the_newest_push_did_not_run_is_judged_on_an_older_one(self) -> 'None':
        def drop(jobs: 'list[dict]') -> 'list[dict]':
            return [job for job in jobs if job['name'] != self.SPLIT]

        status, _, report, _ = self.run_on(_Relisted(drop))
        self.assertTrue(next(row for row in report['jobs'] if row['name'] == self.OLD)['still_run'])
        self.assertIn('H1', [item['id'] for item in report['findings']])
        self.assertEqual(status, ci_timing.EXIT_HARD)

    def test_a_renamed_leg_is_gone_and_its_successors_are_not(self) -> 'None':
        before = listed(1, 'push', 5, self.PYPY + (self.LIVE,))
        after = listed(2, 'push', 8, self.PARTS + (self.LIVE,))
        self.assertEqual(self.gone(before, after), set(self.PYPY))
        # Every old name still matches the template, which is why the runs decide.
        self.assertEqual({ci_timing.match_job(self.specs, name)['id'] for name in self.PYPY}, {'test'})
        self.assertEqual(self.gone(before), set())

    def test_a_leg_renamed_on_develop_stays_while_main_runs_it(self) -> 'None':
        """#2942: each branch runs its own workflow file, so a rename on ``develop`` alone retires nothing."""
        main = {**listed(1, 'push', 5, self.PYPY + (self.LIVE,)), 'head_branch': 'main'}
        develop = {**listed(2, 'push', 8, self.PARTS + (self.LIVE,)), 'head_branch': 'develop'}
        self.assertEqual(self.gone(main, develop), set())
        # Once main runs the new legs too, the old names are gone.
        merged = {**listed(3, 'push', 9, self.PARTS + (self.LIVE,)), 'head_branch': 'main'}
        self.assertEqual(self.gone(main, develop, merged), set(self.PYPY))

    def test_a_light_pull_request_exempts_nothing(self) -> 'None':
        """A newer pull-request run of the ``latest`` leg alone says nothing about the rest."""
        light = listed(3, 'pull_request', 9, (self.LIVE,))
        self.assertEqual(self.gone(listed(2, 'push', 8, self.PARTS + (self.LIVE,)), light), set())

    def test_a_name_listed_after_the_newest_finished_run_stays(self) -> 'None':
        """A pull request created after the merge, or a superseded push, runs the new legs."""
        before = listed(1, 'push', 5, self.PYPY + (self.LIVE,))
        for later in (listed(2, 'pull_request', 8, self.PARTS),
                      listed(2, 'push', 8, self.PARTS, conclusion='cancelled')):
            with self.subTest(event=later['event']):
                self.assertEqual(self.gone(before, later), set())

    def test_a_leg_of_one_event_is_judged_by_that_event(self) -> 'None':
        compat = ci_timing.parse_workflow('jobs:\n  compat:\n    name: Compat Python ${{ matrix.python-version }}\n')
        runs = (listed(1, 'schedule', 2, ('Compat Python 3.15',)),
                listed(2, 'schedule', 4, ('Compat Python 3.16', 'Compat Python 3.14')),
                listed(3, 'push', 8, ('Compat Python 3.14',)))
        self.assertEqual(self.gone(*runs, specs=compat), {'Compat Python 3.15'})

    def test_a_job_no_finished_run_ran_keeps_its_names(self) -> 'None':
        old = listed(1, 'pull_request', 5, self.PYPY)
        skipped = listed(2, 'push', 8, (self.LIVE,), ran=False)
        self.assertEqual(self.gone(old, skipped), set())
        self.assertEqual(self.gone(old, listed(2, 'push', 8, (self.LIVE,))), set(self.PYPY))
        self.assertEqual(self.gone(listed(1, 'push', 5, self.PYPY), listed(2, 'push', 8, self.PARTS), specs=[]),
                         set())

    def test_no_cap_finding_on_a_row_no_longer_run(self) -> 'None':
        def fired(still_run: 'Optional[bool]') -> 'list[str]':
            report, baseline = quiet()
            report['jobs'][0].update(p90=30.0, days_to_cap=0.0)
            report['steps'][0].update(p90=15.0, days_to_cap=0.0)
            if still_run is not None:
                report['jobs'][0]['still_run'] = report['steps'][0]['still_run'] = still_run
            return [item['id'] for item in ci_timing.evaluate(report, baseline)]

        self.assertEqual(fired(False), [])
        # A row without the flag, as a baseline from before it has, is judged.
        for flag in (True, None):
            with self.subTest(still_run=flag):
                self.assertEqual(fired(flag), ['H1', 'H4', 'H2', 'H4'])

    def test_the_rule_is_documented(self) -> 'None':
        page = ' '.join(DOC.read_text(encoding='utf-8').split())
        self.assertIn('No cap finding fires on a job the workflow no longer runs', page)
        self.assertIn(ci_timing._job_cell({'name': '', 'still_run': False}, 'name').strip(), page)


class TestSampling(unittest.TestCase):
    """Jobs are read for a sample spanning the window; the counts cover all of it."""

    def test_spread_is_even(self) -> 'None':
        self.assertEqual(ci_timing.spread(list(range(10)), 4), [0, 3, 6, 9])
        self.assertEqual(ci_timing.spread([1, 2, 3], 5), [1, 2, 3])
        self.assertEqual(ci_timing.spread([1, 2, 3], 1), [1])
        self.assertEqual(ci_timing.spread([1, 2, 3], 0), [])

    def test_a_smaller_sample_keeps_the_listing_counts(self) -> 'None':
        """No cancelled run read: every run that succeeded or failed still is (#3466)."""
        api = FakeAPI()
        _, _, report, _ = run_main('--cancelled-runs', '0', '--junit-runs', '0', api=api)
        self.assertEqual(set(job_reads(api)), {PR_RUN, PUSH_RUN})
        self.assertEqual(report['window']['read']['unit-tests.yml']['read'], 2)
        self.assertEqual(report['window']['read']['unit-tests.yml']['listed'], 4)
        self.assertEqual((report['superseded']['runs'], report['superseded']['of']), (1, 2))
        self.assertEqual((report['superseded']['read'], report['superseded']['runner_min']), (0, None))

    @unittest.skipUnless(HAS_LXML, NO_LXML)
    def test_a_day_past_the_listing_cap_is_reported(self) -> 'None':
        _, _, report, _ = run_main(api=FakeAPI(inflate=ci_timing.LISTING_CAP))
        self.assertTrue(any('of which the API returned 3' in note for note in report['notes']), report['notes'])

    def test_every_prefix_of_the_read_order_spans_the_window(self) -> 'None':
        """#1930: a read stopped part way through still covers the whole window."""
        for size in range(40):
            order = ci_timing.prefix_order(list(range(size)))
            with self.subTest(size=size):
                self.assertEqual(sorted(order), list(range(size)))
                self.assertEqual(order[:2], [0, size - 1][:size])
                for count in range(2, size + 1):
                    chosen = sorted(order[:count])
                    widest = max(high - low for low, high in zip(chosen, chosen[1:]))
                    # Each level of halving at most halves the widest gap.
                    self.assertLessEqual(widest, 2 * (size - 1) / (count - 1) + 1, (count, chosen))

    def test_the_groups_are_read_in_step(self) -> 'None':
        """At any point each sample has had about the same share read; ``first`` leads."""
        big = [{'id': n} for n in range(12)]
        small = [{'id': 100 + n} for n in range(4)]
        queue = ci_timing.read_order([big, small], first=[big[5], small[1]])
        ids = [run['id'] for run in queue]
        self.assertEqual(sorted(ids), sorted(run['id'] for run in big + small))
        self.assertEqual(ids[:2], [5, 101])
        for count in range(2, len(ids) + 1):
            read = ids[2:count]
            shares = [sum(1 for n in read if n in group) / len(group)
                      for group in ({n for n in range(12)} - {5}, {100, 102, 103})]
            self.assertLessEqual(abs(shares[0] - shares[1]), 0.5, (count, read))


#: Synthetic Unit Tests runs still in flight, newer than every fixture run.
UNFINISHED = [{'id': 38002100001, 'name': 'Unit Tests', 'event': 'pull_request', 'status': 'in_progress',
               'conclusion': None, 'run_attempt': 1, 'created_at': '2026-10-09T23:20:00Z', 'head_sha': 'a' * 40},
              {'id': 38002100002, 'name': 'Unit Tests', 'event': 'push', 'status': 'queued',
               'conclusion': None, 'run_attempt': 1, 'created_at': '2026-10-09T23:10:00Z', 'head_sha': 'b' * 40}]


class _Lagging(FakeAPI):
    """Unit Tests' listing as #2906 measured it: filtered by ``status``, it lags.

    Unfiltered, it also holds :data:`UNFINISHED`. Filtered, it holds the runs of that
    status but :data:`PUSH_RUN`, completed and still missing from the filtered listing.

    """

    def __call__(self, url: 'str', accept: 'str') -> 'tuple[bytes, dict[str, str]]':
        parts = urllib.parse.urlsplit(url)
        if not parts.path.endswith('/actions/workflows/unit-tests.yml/runs'):
            return super().__call__(url, accept)
        self.requests.append((url, accept))
        query = urllib.parse.parse_qs(parts.query)
        runs = UNFINISHED + all_runs()
        if 'status' in query:
            runs = [run for run in runs if run['status'] == query['status'][0] and run['id'] != PUSH_RUN]
        return self.listing(runs, query)


class TestUnfinishedRuns(unittest.TestCase):
    """#2906: a run the ``status=completed`` listing lags on is still read; one in flight is not."""

    def collect(self, api: 'FakeAPI') -> 'dict':
        return ci_timing.collect(ci_timing.Client('t', transport=api), REPO, now=NOW, days=7,
                                 junit_runs=0)['workflows'][ci_timing.UNIT_TESTS]

    def test_the_listing_is_read_as_if_nothing_lagged_or_ran(self) -> 'None':
        api = _Lagging()
        # The fake does lag, or what follows would pass on the filtered listing too.
        lagged = ci_timing.list_runs(ci_timing.Client('t', transport=api),
                                     f'/repos/{REPO}/actions/workflows/unit-tests.yml/runs',
                                     NOW - datetime.timedelta(days=7), NOW, [], status='completed')
        self.assertNotIn(PUSH_RUN, [run['id'] for run in lagged])
        unit, settled = self.collect(api), self.collect(FakeAPI())
        ids = [run['id'] for run in unit['runs']]
        self.assertIn(PUSH_RUN, ids)
        self.assertFalse({run['id'] for run in UNFINISHED} & set(ids))
        self.assertEqual(ids, [run['id'] for run in settled['runs']])
        self.assertEqual(unit['listed'], settled['listed'])
        # The newest finished push is the one the caps are read at.
        push = next(run for run in all_runs() if run['id'] == PUSH_RUN)
        self.assertEqual(unit['specs']['newest'][0], push['head_sha'])
        self.assertEqual(unit['specs'], settled['specs'])


class _Clocked(FakeAPI):
    """:class:`FakeAPI` with a clock that each job read moves on ``minutes``."""

    def __init__(self, minutes: 'float') -> 'None':
        super().__init__()
        self.minutes, self.now = minutes, 0.0

    def __call__(self, url: 'str', accept: 'str') -> 'tuple[bytes, dict[str, str]]':
        if '/attempts/1/jobs' in url:
            self.now += self.minutes * 60
        return super().__call__(url, accept)

    def clock(self) -> 'float':
        return self.now


def job_reads(api: 'FakeAPI') -> 'list[int]':
    return [int(m.group(1)) for url, _ in api.requests if (m := re.search(r'/runs/(\d+)/attempts/1/jobs', url))]


@unittest.skipUnless(HAS_LXML, NO_LXML)
class TestBudget(unittest.TestCase):
    """#1930: a run that runs out of time or calls reading jobs still writes a report."""

    def test_a_spent_time_budget_still_writes_a_report(self) -> 'None':
        # Ten minutes a read, 25 to spend: the third read starts at 20, the fourth would at 30.
        api = _Clocked(10)
        with mock.patch.object(ci_timing, 'MIN_SAMPLES', 1):
            status, stdout, report, summary = run_main(
                '--budget-minutes', '25', '--concurrency-hours', '1', api=api, clock=api.clock)
        self.assertNotIn(status, (ci_timing.EXIT_API, ci_timing.EXIT_CRASH))
        # The JUnit push leads, so ms per test keeps its jobs; then H3's population (#3466).
        self.assertEqual(job_reads(api), [PUSH_RUN, PR_RUN, CANCELLED_RUN])
        self.assertEqual(report['window']['read']['unit-tests.yml']['read'], 3)
        self.assertEqual(report['window']['read']['unit-tests.yml']['listed'], 4)
        self.assertEqual(report['derived']['test_counts'][0]['run_id'], PUSH_RUN)
        stopped = [note for note in report['notes'] if note.startswith('Jobs were read for 3 of the 4 runs')]
        self.assertEqual(len(stopped), 1, report['notes'])
        self.assertIn('25-minute budget (--budget-minutes) ran out', stopped[0])
        self.assertIn(stopped[0], summary)
        self.assertIn(f'::warning title=CI timing stopped early::{stopped[0]}', stdout)
        # The runner pool is not measured on what is left over.
        self.assertIsNone(report.get('concurrency'))
        self.assertTrue(any('runner-pool measurement was skipped' in note for note in report['notes']))
        self.assertFalse(any('/actions/runs?' in url for url, _ in api.requests))

    def test_running_out_of_calls_reading_jobs_still_writes_a_report(self) -> 'None':
        """Out of calls while listing, there is nothing to report; out while reading jobs, there is."""
        whole = FakeAPI()
        run_main(api=whole)
        before = next(n for n, (url, _) in enumerate(whole.requests) if '/attempts/1/jobs' in url)
        api = FakeAPI()
        with mock.patch.object(ci_timing, 'MIN_SAMPLES', 1):
            status, stdout, report, _ = run_main('--max-calls', str(before + 2), api=api)
        self.assertNotIn(status, (ci_timing.EXIT_API, ci_timing.EXIT_CRASH), stdout)
        self.assertEqual(len(api.requests), before + 2)
        self.assertEqual(report['window']['read']['unit-tests.yml']['read'], 2)
        self.assertTrue(any(note.startswith('Jobs were read for 2 of the 4 runs')
                            and '(--max-calls)' in note for note in report['notes']), report['notes'])

    def test_progress_goes_to_stderr(self) -> 'None':
        """A run killed by a cap leaves a trail of how far it got."""
        stderr = io.StringIO()
        run_main(api=FakeAPI(), stderr=stderr)
        lines = stderr.getvalue().splitlines()
        self.assertTrue(lines)
        self.assertTrue(all(line.startswith('[ci-timing ') for line in lines), lines)
        self.assertTrue(any(line.endswith('unit-tests.yml: 4 runs listed; jobs to read for all 2 that succeeded '
                                          'or failed, and 2 cancelled.') for line in lines), lines)
        self.assertTrue(any('JUnit: run 37998639834, junit-unit-3.13' in line for line in lines), lines)
        self.assertTrue(lines[-1].endswith('Jobs read for 4 of 4 runs.'), lines)


class TestExitStatus(unittest.TestCase):
    """1 is a HARD finding; a failure to read or to run says so with a status of its own."""

    def test_an_api_failure_is_not_reported_as_a_threshold(self) -> 'None':
        status, stdout, report, _ = run_main('--max-calls', '3', api=FakeAPI())
        self.assertEqual((status, report), (ci_timing.EXIT_API, {}))
        self.assertIn('No threshold was evaluated', stdout)

    def test_a_crash_is_not_reported_as_a_threshold(self) -> 'None':
        for broken in ('/attempts/1/jobs', f'/artifacts/{JUNIT_ARTIFACT_ID}/zip'):
            with self.subTest(broken=broken):
                status, stdout, report, _ = run_main(api=FakeAPI(broken=(broken,)))
                self.assertEqual((status, report), (ci_timing.EXIT_CRASH, {}))
                self.assertIn('::error title=CI timing crashed::', stdout)

    def test_a_connection_that_never_answers_is_an_api_failure(self) -> 'None':
        """requests' errors subclass ``OSError``, which ``main`` reports as an unreadable API."""
        def down(url: 'str', accept: 'str') -> 'tuple[bytes, dict[str, str]]':
            raise requests.ConnectionError('connection refused')

        with mock.patch.object(ci_timing, 'RETRY_WAITS', (0, 0)):
            status, stdout, report, _ = run_main(api=down)  # type: ignore[arg-type]
        self.assertEqual((status, report), (ci_timing.EXIT_API, {}))
        self.assertIn('::error title=CI timing could not read the API::connection refused', stdout)

    @unittest.skipUnless(HAS_LXML, NO_LXML)
    def test_a_workflow_missing_at_a_sha_is_a_note(self) -> 'None':
        """A 404 for the workflow file leaves its caps unknown and the run going."""
        class Missing(FakeAPI):
            def __call__(self, url: 'str', accept: 'str') -> 'tuple[bytes, dict[str, str]]':
                if '/contents/' in url:
                    raise http_error(url, 404)
                return super().__call__(url, accept)

        with mock.patch.object(ci_timing, 'MIN_SAMPLES', 1):
            status, _, report, _ = run_main(api=Missing())
        self.assertNotIn(status, (ci_timing.EXIT_API, ci_timing.EXIT_CRASH))
        missing = [note for note in report['notes'] if 'caps are unknown' in note]
        self.assertEqual(len(missing), 2, report['notes'])
        self.assertTrue(all(note.startswith('unit-tests.yml is not at ') for note in missing), missing)


#: The fixture's Unit Tests runs, in the order :meth:`TestTransientReads.left_out` fails them.
RUNS_BY_FAILURE = (PR_RUN, PUSH_RUN, CANCELLED_RUN, TIMEOUT_RUN)


class _Failing(FakeAPI):
    """:class:`FakeAPI` failing every request whose URL holds one of ``parts``.

    Args:
        parts: Matched against each request's URL.
        status: The error status each such request fails with.

    """

    def __init__(self, *parts: 'str', status: 'int' = 502) -> 'None':
        super().__init__()
        self.parts, self.status = parts, status

    def __call__(self, url: 'str', accept: 'str') -> 'tuple[bytes, dict[str, str]]':
        if any(part in url for part in self.parts):
            self.requests.append((url, accept))
            raise http_error(url, self.status)
        return super().__call__(url, accept)


class TestTransientReads(unittest.TestCase):
    """#3329: a 502 that outlasts a few retries costs one run, not the whole report."""

    #: No real waits, for a test that runs ``main``.
    NO_WAITS = (0,) * len(ci_timing.RETRY_WAITS)

    def test_an_outage_of_minutes_is_read_through(self) -> 'None':
        """Each retry is a call of its own, and the rate limit is still read off the reply."""
        clock = [0.0]

        def transport(url: 'str', accept: 'str') -> 'tuple[bytes, dict[str, str]]':
            if clock[0] < 180:
                raise http_error(url, 502)
            return b'{"ok": 1}', {'x-ratelimit-remaining': '7'}

        def sleep(seconds: 'float') -> 'None':
            clock[0] += seconds

        client = ci_timing.Client('t', transport=transport, sleep=sleep)
        self.assertEqual(client.get('/x'), {'ok': 1})
        attempts = 1 + next(n for n in range(len(ci_timing.RETRY_WAITS) + 1)
                            if sum(ci_timing.RETRY_WAITS[:n]) >= 180)
        self.assertEqual((client.calls, client.rate_remaining), (attempts, 7))

    def test_every_retry_counts_against_max_calls(self) -> 'None':
        client = ci_timing.Client('t', transport=_Failing('/x'), max_calls=3, sleep=lambda _: None)
        with self.assertRaises(ci_timing.BudgetExceeded):
            client.get('/x')
        self.assertEqual(client.calls, 3)

    def test_no_retry_waits_past_the_budget(self) -> 'None':
        """The last wait would end past ``budget``, so the run is left out, and the budget then stops the read.

        A cancelled run, as H3's population is read before it (#3466).

        """
        clock, sleeps = [0.0], []  # type: list[float], list[float]

        def sleep(seconds: 'float') -> 'None':
            sleeps.append(seconds)
            clock[0] += seconds

        api = _Failing(f'/runs/{CANCELLED_RUN}/attempts/1/jobs')
        budget = sum(ci_timing.RETRY_WAITS[:-1])
        data = ci_timing.collect(ci_timing.Client('t', transport=api, sleep=sleep), REPO, now=NOW, days=7,
                                 junit_runs=0, budget=budget, clock=lambda: clock[0])
        self.assertEqual(sleeps, list(ci_timing.RETRY_WAITS[:-1]))
        self.assertEqual(job_reads(api).count(CANCELLED_RUN), len(ci_timing.RETRY_WAITS))
        self.assertEqual([(item['workflow'], item['id']) for item in data['left_out']],
                         [('unit-tests.yml', CANCELLED_RUN)])
        # The runs read before it are counted as read; it is not.
        before = len(set(job_reads(api)[:job_reads(api).index(CANCELLED_RUN)]))
        self.assertTrue(data['stopped'].startswith(f'Jobs were read for {before} of the 4 runs sampled: '),
                        data['stopped'])
        self.assertNotIn(CANCELLED_RUN, [run['id'] for run in data['workflows']['unit-tests.yml']['runs']])

    def left_out(self, count: 'int') -> 'tuple[_Failing, tuple[int, str, dict, str]]':
        """``main`` with the first ``count`` of the fixture's four runs left out."""
        api = _Failing(*(f'/runs/{run_id}/attempts/1/jobs' for run_id in RUNS_BY_FAILURE[:count]))
        with mock.patch.object(ci_timing, 'RETRY_WAITS', self.NO_WAITS):
            return api, run_main('--junit-runs', '0', api=api)

    def test_only_a_server_or_network_failure_is_transient(self) -> 'None':
        errors = requests.exceptions
        for failure, retried in ((http_error('u', 502), True), (errors.ConnectionError('reset'), True),
                                 (errors.SSLError('eof'), True), (errors.ReadTimeout('slow'), True),
                                 (errors.ChunkedEncodingError('cut mid-read'), True),
                                 (http_error('u', 403), False), (requests.HTTPError('no response'), False),
                                 (PermissionError('denied'), False)):
            with self.subTest(failure=repr(failure)):
                self.assertIs(ci_timing.transient(failure), retried)

    def test_a_quarter_left_out_is_named_and_the_report_stands(self) -> 'None':
        count = int(ci_timing.LEFT_OUT_SHARE * len(RUNS_BY_FAILURE))
        self.assertEqual(count, ci_timing.LEFT_OUT_SHARE * len(RUNS_BY_FAILURE))  # the boundary itself
        api, (status, stdout, report, summary) = self.left_out(count)
        self.assertNotIn(status, (ci_timing.EXIT_API, ci_timing.EXIT_CRASH), stdout)
        self.assertEqual(job_reads(api).count(PR_RUN), len(self.NO_WAITS) + 1)
        read = report['window']['read']['unit-tests.yml']
        self.assertEqual((read['listed'], read['read'], read['left_out']), (4, 4 - count, count))
        notes = [note for note in report['notes'] if note.startswith(f'Jobs could not be read for {count} run(s)')]
        self.assertEqual(len(notes), 1, report['notes'])
        self.assertIn(f'unit-tests.yml run {PR_RUN} (502 Error for url: ', notes[0])
        self.assertIn(notes[0], summary)
        self.assertIn(f'::warning title=CI timing left runs out::{notes[0]}\n', stdout)
        self.assertEqual(report['findings'], [])
        self.assertIn('\nNo threshold fired on what was read; the notes below say what was not.\n', summary)
        self.assertNotIn('\nNo threshold fired.\n', summary)

    def test_past_a_quarter_left_out_the_report_fails(self) -> 'None':
        count = int(ci_timing.LEFT_OUT_SHARE * len(RUNS_BY_FAILURE)) + 1
        api, (status, stdout, report, _) = self.left_out(count)
        self.assertEqual((status, report), (ci_timing.EXIT_API, {}))
        first = next(run for run in job_reads(api) if run in RUNS_BY_FAILURE[:count])
        self.assertIn('::error title=CI timing could not read the API::Too little of the sample was read: '
                      f'{count} of the 4 runs sampled were left out, more than the '
                      f'{ci_timing.LEFT_OUT_SHARE:.0%} LEFT_OUT_SHARE allows; '
                      f'the first left out was unit-tests.yml run {first} (502 Error for url: ', stdout)
        self.assertNotIn('none of the', stdout)

    def test_every_run_left_out_the_report_fails(self) -> 'None':
        _, (status, stdout, report, _) = self.left_out(len(RUNS_BY_FAILURE))
        self.assertEqual((status, report), (ci_timing.EXIT_API, {}))
        self.assertIn('::error title=CI timing could not read the API::Too little of the sample was read: '
                      'none of the 4 unit-tests.yml runs sampled had its jobs read; 4 of the 4 runs sampled '
                      'were left out', stdout)
        self.assertIn('No threshold was evaluated.', stdout)

    def test_a_workflow_with_none_read_fails_whatever_the_cause(self) -> 'None':
        """Here no run is left out: the budget is spent before the first job read."""
        status, stdout, report, _ = run_main('--budget-minutes', '0', '--junit-runs', '0', api=FakeAPI())
        self.assertEqual((status, report), (ci_timing.EXIT_API, {}))
        self.assertIn('::error title=CI timing could not read the API::Too little of the sample was read: '
                      'none of the 4 unit-tests.yml runs sampled had its jobs read; Jobs were read for 0 of '
                      'the 4 runs sampled: the 0-minute budget (--budget-minutes) ran out', stdout)
        self.assertNotIn('the first left out', stdout)

    def test_a_budget_stop_qualifies_no_threshold_fired(self) -> 'None':
        api = _Clocked(10)
        status, _, report, summary = run_main('--budget-minutes', '25', '--junit-runs', '0', api=api,
                                              clock=api.clock)
        self.assertNotIn(status, (ci_timing.EXIT_API, ci_timing.EXIT_CRASH))
        self.assertEqual((report['window']['stopped'], report['findings']), (True, []))
        self.assertIn('\nNo threshold fired on what was read; the notes below say what was not.\n', summary)

    def test_what_else_stays_unread_still_fails_the_report(self) -> 'None':
        """A run listing past its retries, or a refusal such as a rate limit's 403, which is not retried."""
        listing, jobs = '/actions/workflows/unit-tests.yml/runs', f'/runs/{PR_RUN}/attempts/1/jobs'
        for part, status, calls in ((listing, 502, len(self.NO_WAITS) + 1), (jobs, 403, 1)):
            with self.subTest(part=part, status=status):
                api = _Failing(part, status=status)
                with mock.patch.object(ci_timing, 'RETRY_WAITS', self.NO_WAITS):
                    code, stdout, report, _ = run_main('--junit-runs', '0', api=api)
                self.assertEqual((code, report), (ci_timing.EXIT_API, {}))
                self.assertIn(f'::error title=CI timing could not read the API::{status} Error for url: ', stdout)
                self.assertEqual(sum(part in url for url, _ in api.requests), calls)

    def test_the_rule_is_documented(self) -> 'None':
        page = ' '.join(DOC.read_text(encoding='utf-8').split())
        waits = [f'{wait // 60} min' if wait % 60 == 0 else f'{wait} s' for wait in ci_timing.RETRY_WAITS]
        self.assertIn(f'is retried after {", ".join(waits[:-1])} and {waits[-1]}', page)
        self.assertIn('none waiting past the budget', page)
        self.assertIn('is left out of its sample, and named in a note and a warning annotation', page)
        self.assertIn("on a 4xx reading a run's jobs", page)
        self.assertEqual(ci_timing.LEFT_OUT_SHARE, 0.25)
        self.assertIn('a workflow none of whose sampled runs was read, or more than a quarter '
                      '(``LEFT_OUT_SHARE``) of all the runs sampled left out', page)


class TestRunningJobs(unittest.TestCase):
    """A job with no conclusion is still running, whatever its timestamps say."""

    def test_a_job_without_a_conclusion_is_not_counted(self) -> 'None':
        def job(name: 'str', conclusion: 'Optional[str]', end: 'Optional[str]') -> 'dict':
            return {'name': name, 'conclusion': conclusion, 'runner_name': 'GitHub Actions 1',
                    'run_attempt': 1, 'created_at': '2026-10-09T10:00:30Z',
                    'started_at': '2026-10-09T10:01:00Z', 'completed_at': end, 'steps': []}

        run = {'id': 1, 'event': 'pull_request', 'conclusion': 'success',
               'created_at': '2026-10-09T10:00:00Z', 'jobs': [
                   job('Python 3.14', 'success', '2026-10-09T10:13:00Z'),
                   # A check run's empty conclusion, with an end time all the same.
                   job('Python 3.13', '', '2026-10-09T10:31:00Z'),
                   job('Python 3.12', None, None)]}
        data = {'repo': REPO, 'since': '2026-10-03T00:00:00Z', 'until': '2026-10-10T00:00:00Z',
                'days': 7, 'junit': [], 'workflows': {'unit-tests.yml': {'runs': [run], 'specs': {
                    'newest': ('a', fixture('workflow-unit-tests.yml').decode())}}}}
        report = ci_timing.analyse(data)
        self.assertEqual([row['name'] for row in report['jobs']], ['Python 3.14'])
        pr = report['runs']['pull_request']
        self.assertEqual((pr['runner_min']['median'], pr['wall']['median']), (12.0, 13.0))


def quiet() -> 'tuple[dict, dict]':
    """A report and baseline held just short of every threshold."""
    modules = [[f'tests.m{i}', 30.0 - i] for i in range(10)]
    report = {
        'window': {'days': 7.0},
        'jobs': [{'workflow': 'unit-tests.yml', 'name': 'Python 3.14', 'n': 20, 'median': 10.0,
                  'p90': 22.4, 'cap': 45, 'slope_per_day': 0.5, 'days_to_cap': 14.1}],
        'steps': [{'workflow': 'unit-tests.yml', 'job': 'Plain unittest ordering (protocols (rest))',
                   'name': 'Run tests/protocols and the root-level modules under plain unittest',
                   'n': 20, 'p90': 9.9, 'cap': 20, 'days_to_cap': 14.1}],
        'runs': {'pull_request': {'mergeable': {'n': 20, 'median': 18.0, 'p90': 29.9,
                                                'p90_without_worst_day': 29.9, 'every_run': True},
                                  'queue': {'n': 20, 'p90': 5.0}},
                 'push': {'mergeable': {'n': 20, 'median': 20.0, 'p90': 40.0},
                          'queue': {'n': 20, 'p90': 15.0}}},
        'superseded': {'runs': 35, 'of': 100, 'share': 0.35, 'runner_min': 1000.0},
        'derived': {'coverage_ratio': {'n': 20, 'median': 1.8}, 'ms_per_test': {'n': 5, 'median': 114.9}},
        'tests': {'3.13': {'top_modules': modules, 'slow_tests': [], 'uniform_classes': []}},
        'critical_path': {'pull_request': {'leader': 'Python 3.14'}, 'push': {'leader': 'Python 3.14'}},
    }
    baseline = {
        'window': {'days': 7.0},
        'jobs': [{'workflow': 'unit-tests.yml', 'name': 'Python 3.14', 'n': 20, 'median': 8.4}],
        'runs': {'pull_request': {'mergeable': {'n': 20, 'p90': 25.0, 'p90_without_worst_day': 25.0,
                                                'every_run': True}}},
        'derived': {'ms_per_test': {'median': 100.0}},
        'tests': {'3.13': {'top_modules': [list(row) for row in modules]}},
        'critical_path': {'pull_request': {'leader': 'Python 3.14'}, 'push': {'leader': 'Python 3.14'}},
    }
    return report, baseline


class TestThresholds(unittest.TestCase):
    """Each threshold fires at its boundary and not short of it."""

    def fired(self, change: 'Callable[[dict, dict], None]') -> 'list[str]':
        report, baseline = quiet()
        change(report, baseline)
        return [item['id'] for item in ci_timing.evaluate(report, baseline)]

    def test_nothing_fires_just_short_of_every_threshold(self) -> 'None':
        self.assertEqual(self.fired(lambda report, baseline: None), [])

    def test_each_threshold_at_its_boundary(self) -> 'None':
        def job(report: 'dict') -> 'dict':
            return report['jobs'][0]

        def merge(report: 'dict') -> 'dict':
            return report['runs']['pull_request']['mergeable']

        cases = {
            'H1': lambda r, b: job(r).update(p90=22.5),
            'H2': lambda r, b: r['steps'][0].update(p90=10.0),
            # 30.0 is 1.25 times the baseline's 24.0, and at the floor, with or without the worst day.
            'H3': lambda r, b: (merge(r).update(p90=30.0, p90_without_worst_day=30.0),
                                merge(b).update(p90=24.0, p90_without_worst_day=24.0)),
            'W1': lambda r, b: b['jobs'][0].update(median=8.3),
            'W2': lambda r, b: merge(r).update(median=18.1),
            'W3': lambda r, b: r['derived']['coverage_ratio'].update(median=1.81),
            'W4': lambda r, b: r['derived']['ms_per_test'].update(median=115.0),
            'W5': lambda r, b: r['runs']['push']['queue'].update(p90=15.1),
            'W6': lambda r, b: r['superseded'].update(runs=36, share=0.36),
            'W8': lambda r, b: r['critical_path']['push'].update(leader='Python 3.13'),
            # At the floor but under 1.25 times the baseline's 25.0: no regression.
            'W9': lambda r, b: merge(r).update(p90=30.0),
        }
        for code, change in cases.items():
            with self.subTest(threshold=code):
                self.assertEqual(self.fired(change), [code])
        self.assertEqual(self.fired(lambda r, b: job(r).update(days_to_cap=14.0)), ['H4'])
        self.assertEqual(self.fired(lambda r, b: r['steps'][0].update(days_to_cap=14.0)), ['H4'])
        self.assertEqual(self.fired(lambda r, b: r['runs']['pull_request']['queue'].update(p90=5.1)), ['W5'])
        # A rise that stays under the floor is not H3 either.
        self.assertEqual(self.fired(lambda r, b: merge(b).update(p90=10.0)), [])

    def test_every_w7_signal(self) -> 'None':
        leg = lambda r: r['tests']['3.13']  # noqa: E731
        self.assertEqual(self.fired(lambda r, b: leg(r)['top_modules'][0].__setitem__(1, 30.1)), ['W7'])
        self.assertEqual(self.fired(lambda r, b: leg(r).update(slow_tests=[['t::x', 10.5]])), ['W7'])
        self.assertEqual(self.fired(lambda r, b: leg(r).update(uniform_classes=['tests.m.T'])), ['W7'])
        self.assertEqual(self.fired(lambda r, b: leg(r)['top_modules'].insert(0, ['tests.new', 29.5])),
                         ['W7'])

    def test_a_thin_sample_does_not_fire(self) -> 'None':
        def thin(report: 'dict', baseline: 'dict') -> 'None':
            report['jobs'][0].update(n=ci_timing.MIN_SAMPLES - 1, p90=40.0)
            report['runs']['pull_request']['mergeable'].update(n=ci_timing.MIN_SAMPLES - 1, p90=60.0)
            baseline['jobs'][0].update(n=ci_timing.WARN_MEDIAN_SAMPLES - 1, median=1.0)

        self.assertEqual(self.fired(thin), [])
        # A thin baseline cannot make a slow week HARD; it stays W9.
        self.assertEqual(self.fired(lambda r, b: (
            r['runs']['pull_request']['mergeable'].update(p90=60.0),
            b['runs']['pull_request']['mergeable'].update(n=ci_timing.MIN_SAMPLES - 1, p90=10.0))), ['W9'])

    def test_no_baseline_skips_the_week_over_week_checks(self) -> 'None':
        report, _ = quiet()
        report['critical_path']['push']['leader'] = 'Python 3.13'
        self.assertEqual(ci_timing.evaluate(report, None), [])
        report['runs']['pull_request']['mergeable']['p90'] = 60.0
        self.assertEqual([item['id'] for item in ci_timing.evaluate(report, None)], ['W9'])

    def test_the_documented_thresholds_are_the_evaluated_ones(self) -> 'None':
        source = (ROOT / 'util' / 'ci_timing.py').read_text(encoding='utf-8')
        codes = set(re.findall(r"fire\('([HW]\d)'", source))
        self.assertEqual(codes, {f'H{i}' for i in range(1, 5)} | {f'W{i}' for i in range(1, 10)})
        documented = set(re.findall(r'\* - ``([HW]\d)``', DOC.read_text(encoding='utf-8')))
        self.assertEqual(documented, codes)


class TestNonBlockingLegs(unittest.TestCase):
    """#1732: a cap finding on a leg nothing waits on is a warning, not HARD."""

    #: (workflow, job name, its cap in the real workflow file).
    EXPERIMENTAL = ('experimental.yml', 'Python graalpy-25.4 (part 1) (experimental)', 170)
    KTLO = ('unit-tests.yml', 'Python 3.10 (KTLO)', 45)
    BLOCKING = ('unit-tests.yml', 'Python 3.14', 45)

    def levels(self, change: 'Callable[[dict], None]') -> 'list[tuple[str, str]]':
        report, baseline = quiet()
        change(report)
        return [(item['id'], item['level']) for item in ci_timing.evaluate(report, baseline)]

    def test_each_cap_rule_only_warns_on_a_non_blocking_leg(self) -> 'None':
        for workflow, name, cap in (self.EXPERIMENTAL, self.KTLO):
            def leg(row: 'dict') -> 'None':
                row.update(workflow=workflow, name=name, cap=cap)

            def step(row: 'dict') -> 'None':
                row.update(workflow=workflow, job=name, name=ci_timing.TESTS_STEP, cap=cap)

            cases = {
                'H1': lambda r: (leg(r['jobs'][0]), r['jobs'][0].update(p90=cap / 2)),
                'H2': lambda r: (step(r['steps'][0]), r['steps'][0].update(p90=cap / 2)),
                'H4 (job)': lambda r: (leg(r['jobs'][0]), r['jobs'][0].update(days_to_cap=14.0)),
                'H4 (step)': lambda r: (step(r['steps'][0]), r['steps'][0].update(days_to_cap=14.0)),
            }
            for code, change in cases.items():
                with self.subTest(job=name, rule=code):
                    self.assertEqual(self.levels(change), [(code.split()[0], 'warn')])

    def test_a_blocking_leg_stays_hard(self) -> 'None':
        workflow, name, cap = self.BLOCKING
        self.assertFalse(ci_timing.non_blocking(workflow, name))
        self.assertEqual(self.levels(lambda r: r['jobs'][0].update(p90=cap / 2)), [('H1', 'hard')])
        self.assertEqual(self.levels(lambda r: r['steps'][0].update(p90=10.0)), [('H2', 'hard')])
        # The same name in experimental.yml would not be, and the KTLO suffix counts
        # only at the end.
        self.assertTrue(ci_timing.non_blocking('experimental.yml', name))
        self.assertFalse(ci_timing.non_blocking(workflow, 'Python 3.10 (KTLO) extra'))
        # #2230: an experimental leg is non-blocking by its workflow, not by its name.
        self.assertFalse(ci_timing.non_blocking(workflow, 'Python 3.14t (experimental)'))

    def run_report(self, workflow: 'str', name: 'str', took: 'float') -> 'tuple[int, str]':
        """``_report`` on ``ci_timing.MIN_SAMPLES`` runs of one job taking ``took`` minutes, against the real file."""
        start = datetime.datetime(2026, 10, 9, 10, tzinfo=datetime.timezone.utc)
        runs = []
        for number in range(ci_timing.MIN_SAMPLES):
            begun = start + datetime.timedelta(hours=3 * number)
            stamp_of = lambda moment: moment.strftime('%Y-%m-%dT%H:%M:%SZ')  # noqa: E731
            runs.append({'id': number, 'event': 'push', 'conclusion': 'success', 'head_sha': 'a',
                         'created_at': stamp_of(begun), 'jobs': [{
                             'name': name, 'conclusion': 'success', 'runner_name': 'GitHub Actions 1',
                             'run_attempt': 1, 'created_at': stamp_of(begun), 'started_at': stamp_of(begun),
                             'completed_at': stamp_of(begun + datetime.timedelta(minutes=took)),
                             'steps': []}]})
        data = {'repo': REPO, 'since': '2026-10-03T00:00:00Z', 'until': '2026-10-10T00:00:00Z',
                'days': 7, 'junit': [], 'workflows': {workflow: {'runs': runs, 'specs': {
                    'newest': ('a', (WORKFLOWS / workflow).read_text(encoding='utf-8'))}}}}
        args = argparse.Namespace(baseline=None, out=None, summary=None)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            status = ci_timing._report(args, ci_timing.Client('', transport=mock.Mock()), data)
        return status, stdout.getvalue()

    def test_the_run_stays_green_on_a_non_blocking_leg_past_its_share(self) -> 'None':
        for workflow, name, cap in (self.EXPERIMENTAL, self.KTLO):
            with self.subTest(job=name):
                status, stdout = self.run_report(workflow, name, cap / 2 + 1)
                self.assertEqual(status, 0)
                self.assertIn('::warning title=CI timing H1::', stdout)
                self.assertNotIn('::error', stdout)
                self.assertIn(f'**WARN H1:** `{name}` ({workflow})', stdout)
                self.assertIn(f'its {cap}-minute cap', stdout)

    def test_the_run_fails_on_a_blocking_leg_past_its_share(self) -> 'None':
        workflow, name, cap = self.BLOCKING
        status, stdout = self.run_report(workflow, name, cap / 2 + 1)
        self.assertEqual(status, ci_timing.EXIT_HARD)
        self.assertIn('::error title=CI timing H1::', stdout)

    def test_the_rule_is_documented(self) -> 'None':
        page = ' '.join(DOC.read_text(encoding='utf-8').split())
        self.assertIn('``H1``, ``H2`` and ``H4`` on a non-blocking job are warnings', page)
        self.assertIn('a job whose name ends in ``(KTLO)``', page)
        self.assertIn('``(experimental)`` counts by its workflow, not its name', page)


def leg_run(number: 'int', begun: 'datetime.datetime', took: 'float', tests: 'str' = 'success') -> 'dict':
    """A push run of one ``Python 3.14`` job of ``took`` minutes, its tests step concluding ``tests``.

    ``skipped`` is a leg that failed installing, as #2915's did, so its tests never ran.

    """
    at = lambda moment: moment.strftime('%Y-%m-%dT%H:%M:%SZ')  # noqa: E731
    ended, ran = begun + datetime.timedelta(minutes=took), tests != 'skipped'
    conclusion = {'success': 'success', 'failure': 'failure', 'skipped': 'failure', 'cancelled': 'cancelled'}[tests]
    steps = [{'name': 'Install package and test dependencies', 'conclusion': 'success' if ran else 'failure',
              'started_at': at(begun), 'completed_at': at(begun if ran else ended)},
             {'name': ci_timing.TESTS_STEP, 'conclusion': tests,
              'started_at': at(begun) if ran else None, 'completed_at': at(ended) if ran else None}]
    return {'id': number, 'event': 'push', 'conclusion': conclusion, 'head_sha': 'a', 'created_at': at(begun),
            'jobs': [{'name': 'Python 3.14', 'conclusion': conclusion, 'runner_name': 'GitHub Actions 1',
                      'run_attempt': 1, 'created_at': at(begun), 'started_at': at(begun),
                      'completed_at': at(ended), 'steps': steps}]}


def unit_data(runs: 'list[dict]') -> 'dict':
    """What :func:`collect` reads, for Unit Tests ``runs`` in a 7-day window, against the excerpt."""
    return {'repo': REPO, 'since': '2026-10-03T00:00:00Z', 'until': '2026-10-10T00:00:00Z', 'days': 7,
            'junit': [], 'workflows': {'unit-tests.yml': {'runs': runs, 'specs': {
                'newest': ('a', fixture('workflow-unit-tests.yml').decode())}}}}


class TestLikeForLike(unittest.TestCase):
    """#2915: a job's trend and H3 each compare like with like."""

    START = datetime.datetime(2026, 10, 3, tzinfo=datetime.timezone.utc)

    def test_a_run_that_never_reached_its_tests_is_no_trend_sample(self) -> 'None':
        hour = datetime.timedelta(hours=1)
        # Six legs failed installing as the window opened, as the vendor bumps' did.
        runs = [leg_run(n, self.START + 4 * n * hour, 0.2, 'skipped') for n in range(1, 7)]
        runs += [leg_run(10 + n, self.START + (36 + 8 * n) * hour, 20.0) for n in range(14)]
        report = ci_timing.analyse(unit_data(runs))
        findings = ci_timing.evaluate(report, None)
        row = next(row for row in report['jobs'] if row['name'] == 'Python 3.14')
        self.assertNotIn('H4', [item['id'] for item in findings])
        self.assertEqual((row['slope_per_day'], row['days_to_cap']), (0.0, None))
        # Fitted on every run, the line would reach the cap inside H4's window.
        jobs = [run['jobs'][0] for run in runs]
        every = [((stamp(job['started_at']) - stamp('2026-10-03T00:00:00Z')).total_seconds() / 86400,
                  span(job['started_at'], job['completed_at'])) for job in jobs]
        self.assertLessEqual(ci_timing.projection(every, 45)['days_to_cap'], ci_timing.HARD_PROJECTION_DAYS)
        # The tables keep every run, and a note says which were left out.
        self.assertEqual((row['n'], row['fit_n']), (20, 14))
        self.assertAlmostEqual(row['median'], statistics.median(took for _, took in every))
        self.assertIn('| unit-tests.yml | Python 3.14 | 20 |', ci_timing.summary(report, findings))
        self.assertIn('Runs that never reached their test step, left out of the job trends and H4: '
                      'unit-tests.yml: Python 3.14 (6)', report['notes'])

    def test_tests_that_ran_at_all_count(self) -> 'None':
        """Failed or cut off by a cap, they ran; skipped, or never listed, they did not."""
        specs = ci_timing.parse_workflow(fixture('workflow-unit-tests.yml').decode())
        test = ci_timing.match_job(specs, 'Python 3.14')

        def reached(job: 'dict', spec: 'Optional[dict]' = test) -> 'bool':
            return ci_timing._reached_tests(job, spec, spec['timeout'] if spec else ci_timing.DEFAULT_TIMEOUT)

        for tests, took, want in (('success', 20.0, True), ('failure', 3.0, True), ('skipped', 0.2, False),
                                  ('cancelled', 44.0, True), ('cancelled', 6.0, False)):
            with self.subTest(tests=tests, took=took):
                self.assertIs(reached(leg_run(1, self.START, took, tests)['jobs'][0]), want)
        # Stopped before the API listed its tests step: the spec says it has one.
        stopped = {**leg_run(1, self.START, 0.5, 'skipped')['jobs'][0],
                   'steps': [{'name': 'Set up job', 'conclusion': 'failure'}]}
        self.assertFalse(reached(stopped))
        self.assertTrue(reached(stopped, None))
        # A step cut off at its own cap ran.
        ordering = ci_timing.match_job(specs, 'Plain unittest ordering (protocols)')
        cut = {'name': 'Plain unittest ordering (protocols)', 'conclusion': 'failure', 'steps': [{
            'name': 'Run tests/protocols and the root-level modules under plain unittest', 'conclusion': 'cancelled',
            'started_at': '2026-10-03T00:00:00Z', 'completed_at': '2026-10-03T00:19:30Z'}]}
        self.assertTrue(reached(cut, ordering))
        self.assertFalse(reached({**cut, 'steps': [{**cut['steps'][0], 'completed_at': '2026-10-03T00:05:00Z'}]},
                                 ordering))
        # A job with no tests step is fitted on every run.
        classify = {'name': 'Classify changed files', 'steps': [{'name': 'Classify the diff', 'conclusion': 'failure'}]}
        self.assertTrue(reached(classify, ci_timing.match_job(specs, 'Classify changed files')))

    def test_every_job_that_runs_tests_has_a_test_step(self) -> 'None':
        """Or a run that failed before its tests would be fitted all the same."""
        for workflow in (ci_timing.UNIT_TESTS,) + ci_timing.OTHER_WORKFLOWS:
            for job_id, job in _workflows.load(workflow)['jobs'].items():
                steps = job.get('steps') or ()
                if not any(re.search(r'-m (?:pytest|unittest)\b', step.get('run') or '')
                           or executes(step.get('run'), 'util/run_unittest_leg.py') for step in steps):
                    continue
                with self.subTest(workflow=workflow, job=job_id):
                    self.assertTrue([step for step in steps if any(
                        re.fullmatch(pattern, step.get('name') or '') for pattern in ci_timing.TEST_STEPS)])

    def test_h3_takes_its_baseline_from_a_report_of_its_own_window(self) -> 'None':
        def fired(change: 'Callable[[dict], Any]') -> 'list[str]':
            report, baseline = quiet()
            report['runs']['pull_request']['mergeable'].update(p90=30.0, p90_without_worst_day=30.0)
            baseline['runs']['pull_request']['mergeable'].update(p90=24.0, p90_without_worst_day=24.0)
            change(baseline)
            return [item['id'] for item in ci_timing.evaluate(report, baseline)]

        self.assertEqual(fired(lambda b: None), ['H3'])
        # A one-day dispatch's: the same rise, on another window, is no regression.
        self.assertEqual(fired(lambda b: b['window'].update(days=1.0)), ['W9'])
        # It carries the newest weekly report's figures forward, and H3 reads those.
        weekly = {'n': 20, 'p90': 24.0, 'until': '2026-10-03T00:00:00Z', 'every_run': True}
        carried = {'1': {'n': 20, 'p90': 40.0, 'every_run': True}, '7': weekly}
        self.assertEqual(fired(lambda b: (b['window'].update(days=1.0), b.update(mergeable_by_window=carried))),
                         ['H3'])
        self.assertEqual(fired(lambda b: b.update(mergeable_by_window={'7': {**weekly, 'p90': 25.0}})), ['W9'])

    @unittest.skipUnless(HAS_LXML, NO_LXML)
    def test_a_one_day_dispatch_is_not_the_weekly_reports_baseline(self) -> 'None':
        """A one-day report is no 7-day report's H3 baseline, and passes the weekly figures on."""
        daily = {'window': {'days': 1.0, 'until': '2026-10-09T17:44:34Z'},
                 'runs': {'pull_request': {'mergeable': {'n': 1, 'p90': 20.0}}}}
        note = 'No earlier 7-day report to take H3\'s baseline from, so H3 was not evaluated.'
        with mock.patch.object(ci_timing, 'MIN_SAMPLES', 1):
            _, _, weekly, summary = run_main(api=FakeAPI(), baseline=daily)
            ids = [item['id'] for item in weekly['findings']]
            self.assertNotIn('H3', ids)
            self.assertIn('W9', ids)
            self.assertIn(note, weekly['notes'])
            self.assertIn(note, summary)
            own = weekly['runs']['pull_request']['mergeable']
            self.assertEqual(weekly['mergeable_by_window'], {
                '1': {'until': daily['window']['until'], 'n': 1, 'p90': 20.0},
                '7': {'until': weekly['window']['until'], **own}})
            # A one-day dispatch carries the weekly figures on to the next weekly report.
            _, _, dispatch, _ = run_main('--days', '1', api=FakeAPI(), baseline=weekly)
            self.assertEqual(dispatch['mergeable_by_window']['7'], weekly['mergeable_by_window']['7'])
            _, _, after, _ = run_main(api=FakeAPI(), baseline=dispatch)
            self.assertNotIn(note, after['notes'])

    def test_the_rules_are_documented(self) -> 'None':
        page = ' '.join(DOC.read_text(encoding='utf-8').split())
        self.assertIn('is fitted only on the runs that reached its test step (``TEST_STEPS`` in the script', page)
        self.assertIn('its baseline is the newest earlier report of the same ``days``', page)


def pr_run(number: 'int', created: 'datetime.datetime', took: 'float') -> 'dict':
    """A pull-request run whose ``Required checks passed`` finishes ``took`` minutes after it was created."""
    at = lambda moment: moment.strftime('%Y-%m-%dT%H:%M:%SZ')  # noqa: E731
    done = created + datetime.timedelta(minutes=took)
    begun = done - datetime.timedelta(seconds=5)
    return {'id': number, 'event': 'pull_request', 'conclusion': 'success', 'head_sha': 'a', 'created_at': at(created),
            'jobs': [{'name': ci_timing.REQUIRED_JOB, 'conclusion': 'success', 'runner_name': 'GitHub Actions 1',
                      'run_attempt': 1, 'created_at': at(begun), 'started_at': at(begun), 'completed_at': at(done)}]}


def p90(values: 'Iterable[float]') -> 'float':
    """The 90th percentile, interpolated between ranks, independently of the script's own."""
    return statistics.quantiles(values, n=10, method='inclusive')[8]


class TestBurstIsNoRegression(unittest.TestCase):
    """#3370: H3's rise must hold without the window's worst day, so one day's burst is W9."""

    UNTIL = datetime.datetime(2026, 10, 10, tzinfo=datetime.timezone.utc)
    #: Five pull-request runs a day, at these minutes to mergeable.
    TIMES = (30.0, 35.0, 40.0, 45.0, 50.0)

    def analysed(self, runs: 'list[dict]', days: 'float' = 7) -> 'dict':
        since = self.UNTIL - datetime.timedelta(days=days)
        return ci_timing.analyse({
            'repo': REPO, 'since': ci_timing.iso(since), 'until': ci_timing.iso(self.UNTIL), 'days': days,
            'junit': [], 'workflows': {'unit-tests.yml': {'runs': runs, 'specs': {
                'newest': ('a', fixture('workflow-unit-tests.yml').decode())}}}})

    def week(self, took: 'Callable[[int, float], float]') -> 'dict':
        """A 7-day report of :data:`TIMES` a day, each passed through ``took(day, minutes)``."""
        return self.analysed([pr_run(100 * day + rank, self.UNTIL - datetime.timedelta(days=day, hours=1 + rank),
                                     took(day, value))
                              for day in range(7) for rank, value in enumerate(self.TIMES)])

    def findings(self, report: 'dict', baseline: 'Optional[dict]') -> 'list[dict]':
        return [item for item in ci_timing.evaluate(report, baseline) if item['id'] in ('H3', 'W9')]

    def test_the_lowest_p90_with_any_one_day_left_out(self) -> 'None':
        points = [(day, value) for day in range(7) for value in self.TIMES] + [(3, 150.0)] * 5
        lowest, worst = ci_timing.without_worst_day(points)
        self.assertEqual(worst, 3)
        self.assertAlmostEqual(lowest, p90(value for day, value in points if day != 3))
        self.assertLess(lowest, p90(value for _, value in points))
        for day in set(range(7)) - {3}:
            with self.subTest(day=day):
                self.assertGreater(p90(value for other, value in points if other != day), lowest)
        # No other day can show a rise: no runs, one day alone, or too few runs outside one.
        thin = [(1, 40.0)] * (ci_timing.MIN_SAMPLES - 1)
        for case in ([], [(0, 40.0)] * 20, [(0, 40.0)] * 20 + thin):
            with self.subTest(runs=len(case)):
                self.assertEqual(ci_timing.without_worst_day(case), (None, None))
        self.assertEqual(ci_timing.without_worst_day([(0, 40.0)] * 20 + thin + [(1, 40.0)]), (40.0, 0))

    def test_a_day_is_counted_back_from_the_end_of_the_window(self) -> 'None':
        """As the listing slices it: a run created a day before the end exactly is the newest day's."""
        def worst(runs: 'list[dict]', days: 'float' = 7) -> 'tuple[float, str]':
            merge = self.analysed(runs, days)['runs']['pull_request']['mergeable']
            return merge['p90_without_worst_day'], merge['worst_day']

        quiet_days = [pr_run(10 * day + n, self.UNTIL - datetime.timedelta(days=day, hours=12), 30.0)
                      for day in range(7) for n in range(5)]
        burst = [pr_run(n, self.UNTIL - datetime.timedelta(days=1), 200.0) for n in range(5)]
        self.assertEqual(worst(burst + quiet_days), (30.0, '2026-10-09T00:00:00Z'))
        # The oldest day of a window of 6.5 days starts with the window.
        burst = [pr_run(n, self.UNTIL - datetime.timedelta(days=6, hours=6), 200.0) for n in range(5)]
        self.assertEqual(worst(burst + quiet_days, 6.5), (30.0, '2026-10-03T12:00:00Z'))

    def test_one_days_burst_warns_and_a_sustained_rise_is_hard(self) -> 'None':
        before = self.week(lambda day, value: value)
        burst = self.week(lambda day, value: 150.0 if day == 3 else value)
        sustained = self.week(lambda day, value: 1.3 * value)
        merge = lambda report: report['runs']['pull_request']['mergeable']  # noqa: E731
        # Each raises the window's p90 past the bar; only the sustained rise does so without day 3.
        bar = (1 + ci_timing.HARD_MERGEABLE_RISE) * merge(before)['p90']
        self.assertGreaterEqual(min(merge(burst)['p90'], merge(sustained)['p90']), bar)
        self.assertEqual((merge(burst)['p90_without_worst_day'], merge(burst)['worst_day']),
                         (merge(before)['p90'], '2026-10-06T00:00:00Z'))
        found = self.findings(burst, before)
        self.assertEqual([item['id'] for item in found], ['W9'])
        self.assertIn('It rose from 50.0, but not with its worst day (from 2026-10-06T00:00Z) left out: '
                      '50.0 against 50.0.', found[0]['message'])
        self.assertEqual([item['id'] for item in self.findings(sustained, before)], ['H3'])

    def test_each_side_is_read_without_its_worst_day(self) -> 'None':
        """The baseline's own figure where it has one, else its p90; the floor applies to both p90s."""
        def found(now: 'tuple[float, Optional[float]]', was: 'dict') -> 'list[dict]':
            report, baseline = quiet()
            report['runs']['pull_request']['mergeable'].update(p90=now[0], p90_without_worst_day=now[1])
            baseline['runs']['pull_request']['mergeable'] = {'n': 20, 'every_run': True, **was}
            return self.findings(report, baseline)

        def fired(now: 'tuple[float, Optional[float]]', was: 'dict') -> 'list[str]':
            return [item['id'] for item in found(now, was)]

        self.assertEqual(fired((31.25, 30.0), {'p90': 25.0, 'p90_without_worst_day': 24.0}), ['H3'])
        self.assertIn("and from 24.0 to 30.0 with each window's worst day left out: "
                      'at least 25% and over 30 on both.',
                      found((31.25, 30.0), {'p90': 25.0, 'p90_without_worst_day': 24.0})[0]['message'])
        self.assertEqual(fired((31.25, 29.9), {'p90': 25.0, 'p90_without_worst_day': 24.0}), ['W9'])
        # A baseline with none, or with none measurable, gives its p90.
        for was in ({'p90': 25.0}, {'p90': 25.0, 'p90_without_worst_day': None}):
            with self.subTest(baseline=was):
                self.assertEqual(fired((31.25, 31.25), was), ['H3'])
                self.assertIn('and from 25.0 to 31.2 with its worst day left out',
                              found((31.25, 31.25), was)[0]['message'])
                self.assertEqual(fired((31.25, 31.2), was), ['W9'])
        # Risen without the worst day, but under the floor: the slow runs are the burst's.
        self.assertEqual(fired((40.0, 13.0), {'p90': 10.0, 'p90_without_worst_day': 10.0}), ['W9'])
        self.assertEqual(fired((40.0, 30.0), {'p90': 10.0, 'p90_without_worst_day': 10.0}), ['H3'])
        # A window with no other day to show the rise.
        report, baseline = quiet()
        report['runs']['pull_request']['mergeable'].update(p90=60.0, p90_without_worst_day=None)
        found = self.findings(report, baseline)
        self.assertEqual([item['id'] for item in found], ['W9'])
        self.assertIn('It rose from 25.0, but too few runs fall outside its worst day to show that the rise held.',
                      found[0]['message'])

    def test_the_issues_window_warns(self) -> 'None':
        """CI Timing run 46926489638: a p90 of 142.4 min against 87.7, but 94.4 without its worst day."""
        report, _ = quiet()
        report['runs']['pull_request']['mergeable'].update(
            n=99, median=59.5, p90=142.4, p90_without_worst_day=94.4, worst_day='2026-11-30T16:57:45Z')
        baseline = {'window': {'days': 7.0}, 'mergeable_by_window': {'7': {
            'n': 99, 'median': 38.9, 'p90': 87.7, 'max': 127.5, 'until': '2026-11-30T07:29:43Z', 'every_run': True}}}
        found = self.findings(report, baseline)
        self.assertEqual([item['id'] for item in found], ['W9'])
        self.assertIn('It rose from 87.7, but not with its worst day (from 2026-11-30T16:57Z) left out: '
                      '94.4 against 87.7.', found[0]['message'])

    def test_a_rise_on_one_day_alone_only_warns(self) -> 'None':
        """The fixtures' one measured pull-request run: no other day shows its rise."""
        before = {'window': {'days': 7.0},
                  'runs': {'pull_request': {'mergeable': {'n': 1, 'p90': 20.0, 'every_run': True}}}}
        with mock.patch.object(ci_timing, 'MIN_SAMPLES', 1):
            _, stdout, report, _ = run_main(api=FakeAPI(), baseline=before)
        merge = report['runs']['pull_request']['mergeable']
        self.assertEqual((merge['n'], merge['p90_without_worst_day'], merge['worst_day']), (1, None, None))
        found = {item['id']: item['message'] for item in report['findings']}
        self.assertNotIn('H3', found)
        self.assertIn('It rose from 20.0, but too few runs fall outside its worst day', found['W9'])
        self.assertNotIn('::error title=CI timing H3::', stdout)
        # Carried forward, so that the next report compares like with like.
        self.assertEqual(report['mergeable_by_window']['7']['p90_without_worst_day'], None)

    def test_the_rule_is_documented(self) -> 'None':
        page = ' '.join(DOC.read_text(encoding='utf-8').split())
        self.assertIn("25% or more above the baseline's, and so is its p90 without the window's worst day", page)
        self.assertIn("``H3``'s rise must also hold without the window's worst day (:issue:`3370`)", page)


class _Busy(FakeAPI):
    """A week of Unit Tests runs: each day a push and :attr:`PER_DAY` pull-request runs.

    Every fourth pull-request run is cancelled 5 minutes in; the others succeed, and
    :attr:`took` holds each one's minutes to mergeable. :attr:`lint` holds another
    workflow's runs, two a day. Each job read moves :meth:`clock` on ``minutes``.

    """

    PER_DAY = 40

    def __init__(self, minutes: 'float' = 0) -> 'None':
        super().__init__()
        self.minutes, self.now = minutes, 0.0
        self.runs, self.jobs, self.took = [], {}, {}  # type: list[dict], dict[int, list[dict]], dict[int, float]
        self.lint = []  # type: list[dict]
        at = lambda moment: moment.strftime('%Y-%m-%dT%H:%M:%SZ')  # noqa: E731
        for day in range(7):
            for rank in range(2):
                created = NOW - datetime.timedelta(days=day, hours=2, minutes=30 * rank)
                lint = pr_run(900000 + 10 * day + rank, created, 5.0)
                lint['event'], lint['jobs'][0]['name'] = 'push', 'Lint'
                self.jobs[lint['id']] = lint.pop('jobs')
                self.lint.append(lint)
            for rank in range(self.PER_DAY + 1):
                number = 1000 * (day + 1) + rank
                created = NOW - datetime.timedelta(days=day, hours=3, minutes=30 * rank)
                run = pr_run(number, created, 20.0 + number * 37 % 160)
                if not rank:
                    run['event'] = 'push'
                elif rank % 4:
                    self.took[number] = 20.0 + number * 37 % 160
                else:
                    run['conclusion'] = 'cancelled'
                    run['jobs'] = [{'name': 'Python 3.14', 'conclusion': 'cancelled', 'run_attempt': 1,
                                    'runner_name': 'GitHub Actions 2', 'created_at': at(created),
                                    'started_at': at(created),
                                    'completed_at': at(created + datetime.timedelta(minutes=5))}]
                self.jobs[number] = run.pop('jobs')
                self.runs.append(run)

    def __call__(self, url: 'str', accept: 'str') -> 'tuple[bytes, dict[str, str]]':
        parts = urllib.parse.urlsplit(url)
        listing = re.search(r'/actions/workflows/(unit-tests|lint)\.yml/runs$', parts.path)
        if listing:
            self.requests.append((url, accept))
            low, high = urllib.parse.parse_qs(parts.query)['created'][0].split('..')
            runs = [run for run in (self.runs if listing.group(1) == 'unit-tests' else self.lint)
                    if low <= run['created_at'] <= high]
            return json.dumps({'total_count': len(runs), 'workflow_runs': runs}).encode(), {}
        match = re.search(r'/actions/runs/(\d+)/attempts/1/jobs$', parts.path)
        if match:
            self.requests.append((url, accept))
            self.now += self.minutes * 60
            return json.dumps({'jobs': self.jobs[int(match.group(1))]}).encode(), {}
        return super().__call__(url, accept)

    def clock(self) -> 'float':
        return self.now


class TestEveryRun(unittest.TestCase):
    """#3466: H3 compares p90s each read from every pull-request run that succeeded or failed."""

    #: The notes on a report that read only some of H3's population.
    SHORT = 'Jobs were not read for every pull-request run that succeeded or failed, so H3 was not evaluated, '
    CARRIED = SHORT + 'and the 7-day baseline carried forward to the next report is still the one to 2026-10-03.'
    UNCARRIED = SHORT + "and no earlier 7-day report is there to carry forward as the next one's baseline."

    def test_every_run_that_succeeded_or_failed_is_read_first(self) -> 'None':
        """After each other sample's newest and oldest run; the rest of the samples follow."""
        api = _Busy()
        status, _, report, _ = run_main('--junit-runs', '0', api=api)
        self.assertNotIn(status, (ci_timing.EXIT_API, ci_timing.EXIT_CRASH))
        reads = job_reads(api)
        lint = [run['id'] for run in api.lint]
        self.assertEqual(reads[:2], [lint[0], lint[-1]])
        census = {run['id'] for run in api.runs if run['conclusion'] != 'cancelled'}
        self.assertEqual(set(reads[2:2 + len(census)]), census)
        cancelled = [run['id'] for run in api.runs if run['conclusion'] == 'cancelled']
        self.assertEqual(len(cancelled), 70)
        self.assertEqual(sorted(reads[2 + len(census):]),
                         sorted(ci_timing.spread(cancelled, ci_timing.CANCELLED_RUNS) + lint[1:-1]))
        self.assertEqual(len(reads), len(set(reads)))
        merge = report['runs']['pull_request']['mergeable']
        self.assertEqual((merge['n'], merge['every_run']), (len(api.took), True))
        self.assertAlmostEqual(merge['p90'], p90(api.took.values()))
        self.assertEqual(report['superseded']['read'], ci_timing.CANCELLED_RUNS)
        self.assertTrue(report['mergeable_by_window']['7']['every_run'])

    def test_h3_compares_two_reads_of_every_run(self) -> 'None':
        """Either side read from a sample is W9, however far its p90 rose."""
        for now, was in ((True, True), (False, True), (True, False), (None, True), (True, None)):
            with self.subTest(report=now, baseline=was):
                report, baseline = quiet()
                merge = report['runs']['pull_request']['mergeable']
                merge.update(p90=60.0, p90_without_worst_day=60.0)
                for side, value in ((merge, now), (baseline['runs']['pull_request']['mergeable'], was)):
                    side.pop('every_run')
                    if value is not None:
                        side['every_run'] = value
                fired = [item['id'] for item in ci_timing.evaluate(report, baseline) if item['id'] in ('H3', 'W9')]
                self.assertEqual(fired, ['H3'] if now and was else ['W9'])

    def test_a_sampled_baseline_is_no_h3_baseline(self) -> 'None':
        """As every report before #3466 is: the next one says so, and carries its own."""
        before = {'window': {'days': 7.0}, 'runs': {'pull_request': {'mergeable': {'n': 1, 'p90': 20.0}}}}
        with mock.patch.object(ci_timing, 'MIN_SAMPLES', 1):
            _, stdout, report, _ = run_main(api=_DayBefore(), baseline=before)
        self.assertEqual([item['id'] for item in report['findings'] if item['id'] in ('H3', 'W9')], ['W9'])
        self.assertNotIn('::error title=CI timing H3::', stdout)
        self.assertIn('The earlier 7-day report read a sample of the pull-request runs, not every one that '
                      'succeeded or failed, so H3 was not evaluated.', report['notes'])
        self.assertTrue(report['mergeable_by_window']['7']['every_run'])

    def left_out(self, baseline: 'Optional[dict]' = None) -> 'tuple[int, str, dict, str]':
        """``main`` on the fixtures with :data:`PR_RUN`'s jobs left unread."""
        api = _Failing(f'/runs/{PR_RUN}/attempts/1/jobs')
        with mock.patch.object(ci_timing, 'RETRY_WAITS', TestTransientReads.NO_WAITS):
            return run_main('--junit-runs', '0', api=api, baseline=baseline)

    def test_a_run_left_out_is_no_h3_sample(self) -> 'None':
        report = self.left_out()[2]
        self.assertIs(report['runs']['pull_request']['mergeable'].get('every_run'), False)
        self.assertIn(self.UNCARRIED, report['notes'])

    def test_a_cut_inside_the_population_still_writes_a_report(self) -> 'None':
        """With every sample thinner and H3 not evaluated; a cut past it leaves H3 evaluated."""
        before = {'window': {'days': 7.0},
                  'runs': {'pull_request': {'mergeable': {'n': 50, 'p90': 20.0, 'every_run': True}}}}
        # A minute a read and 100 to spend: under half of the population read, and slow.
        api = _Busy(minutes=1)
        status, stdout, report, _ = run_main('--budget-minutes', '100', '--junit-runs', '0', api=api,
                                             baseline=before, clock=api.clock)
        self.assertNotIn(status, (ci_timing.EXIT_API, ci_timing.EXIT_CRASH), stdout)
        read = report['window']['read']
        self.assertEqual((read['lint.yml']['read'], read['unit-tests.yml']['read']), (2, 98))
        merge = report['runs']['pull_request']['mergeable']
        self.assertGreater(merge['p90'], (1 + ci_timing.HARD_MERGEABLE_RISE) * 20.0)
        self.assertIs(merge.get('every_run'), False)
        self.assertTrue(any(note.startswith(self.SHORT) for note in report['notes']), report['notes'])
        self.assertEqual([item['id'] for item in report['findings'] if item['id'] in ('H3', 'W9')], ['W9'])
        self.assertNotIn('::error title=CI timing H3::', stdout)
        # Spent just as the last of the population is read: the samples go short, not H3.
        api = _Busy(minutes=1)
        whole = 2 + sum(run['conclusion'] != 'cancelled' for run in api.runs)
        status, stdout, report, _ = run_main('--budget-minutes', str(whole), '--junit-runs', '0', api=api,
                                             baseline=before, clock=api.clock)
        self.assertEqual((status, len(job_reads(api))), (ci_timing.EXIT_HARD, whole))
        self.assertIs(report['runs']['pull_request']['mergeable']['every_run'], True)
        self.assertIn('::error title=CI timing H3::', stdout)

    def test_a_short_read_carries_the_earlier_baseline_on(self) -> 'None':
        """So the report after it is compared with the last whole read, not skipped as well."""
        last = {'n': 50, 'p90': 20.0, 'every_run': True, 'until': '2026-10-03T00:00:00Z'}
        other = {'n': 9, 'p90': 30.0, 'every_run': True, 'until': '2026-10-05T00:00:00Z'}
        before = {'window': {'days': 1.0}, 'mergeable_by_window': {'7': last, '1': other}}
        report = self.left_out(before)[2]
        self.assertEqual(report['mergeable_by_window'], {'7': last, '1': other})
        self.assertIn(self.CARRIED, report['notes'])
        # With no earlier one, its own goes forward, which is no H3 baseline.
        report = self.left_out()[2]
        carried = report['mergeable_by_window']['7']
        self.assertEqual((carried['until'], carried['every_run']), (report['window']['until'], False))
        self.assertIn(self.UNCARRIED, report['notes'])

    def test_the_summary_says_when_the_read_was_not_whole(self) -> 'None':
        read = ", and for an evenly spaced sample of each workflow's other completed runs: unit-tests.yml {} of 4"
        summary = self.left_out()[3]
        self.assertIn('Jobs read for only some of the Unit Tests runs that succeeded or failed, as the notes '
                      'below say' + read.format(3), summary)
        self.assertNotIn('Jobs read for every Unit Tests run', summary)
        self.assertIn(self.UNCARRIED, summary)
        summary = run_main('--junit-runs', '0', api=FakeAPI())[3]
        self.assertIn('Jobs read for every Unit Tests run that succeeded or failed' + read.format(4), summary)

    def test_a_cancelled_run_is_measured_but_no_part_of_the_population(self) -> 'None':
        """One a job's timeout cancelled is timed, as #1930 has it, but only sampled."""
        at = lambda moment: moment.strftime('%Y-%m-%dT%H:%M:%SZ')  # noqa: E731
        created = NOW - datetime.timedelta(hours=3)
        timed_out = pr_run(2, created, 50.0)
        timed_out['conclusion'] = 'cancelled'
        timed_out['jobs'].append({'name': 'Plain unittest ordering (protocols)', 'conclusion': 'cancelled',
                                  'run_attempt': 1, 'runner_name': 'GitHub Actions 2', 'created_at': at(created),
                                  'started_at': at(created),
                                  'completed_at': at(created + datetime.timedelta(minutes=44))})
        runs = [pr_run(1, NOW - datetime.timedelta(hours=5), 40.0), timed_out]
        pr = ci_timing.analyse({
            'repo': REPO, 'since': ci_timing.iso(NOW - datetime.timedelta(days=7)), 'until': ci_timing.iso(NOW),
            'days': 7, 'junit': [], 'workflows': {'unit-tests.yml': {'runs': runs, 'specs': {
                'newest': ('a', fixture('workflow-unit-tests.yml').decode())}}}})['runs']['pull_request']
        self.assertEqual(pr['runs'], 2)
        self.assertEqual((pr['mergeable']['n'], pr['mergeable']['p90'], pr['mergeable'].get('every_run')),
                         (1, 40.0, True))

    def test_the_rule_is_documented(self) -> 'None':
        page = ' '.join(DOC.read_text(encoding='utf-8').split())
        self.assertIn('``H3`` compares two reports only when each read every pull-request run that '
                      'succeeded or failed (:issue:`3466`)', page)
        self.assertIn('jobs of every Unit Tests run that succeeded or failed, and of an evenly spaced '
                      f'sample of the rest -- {ci_timing.CANCELLED_RUNS} of its cancelled runs per event', page)
        self.assertIn("so that a read cut short thins every sample and leaves ``H3``'s population whole if it "
                      'can', page)
        self.assertIn('Such a window carries the earlier baseline forward rather than its own', page)
        self.assertIn("Sampling Unit Tests' runs as well, before :issue:`3466`, one week's review made 677 calls "
                      '(:issue:`1930`', page)


def step_blocks(text: 'str', name: 'str') -> 'list[str]':
    """Every step called ``name``, from its ``- name:`` line to the next step or job."""
    return re.findall(rf'(?ms)^      - name: {re.escape(name)}\n(.*?)(?=^      - |^  \S|\Z)', text)


class TestTimingArtifacts(unittest.TestCase):
    """#1538's P3 in :file:`unit-tests.yml`, as the review and the gates need it."""

    def setUp(self) -> 'None':
        self.text = UNIT_TESTS.read_text(encoding='utf-8')

    def test_every_unit_and_integration_leg_uploads_its_timings(self) -> 'None':
        blocks = step_blocks(self.text, 'Upload test timings')
        names = [re.search(r'(?m)^          name: (.+)$', block).group(1) for block in blocks]
        # #2751: a half of the LATEST tier, which `test-latest-tier` runs by `test`'s steps, has its own;
        # #2899: and so has each part of a PyPy leg.
        unit = ("junit-unit-${{ matrix.python-version }}${{ matrix.half && '-latest-half-' || '' }}${{ matrix.half }}"
                "${{ matrix.part && '-part-' || '' }}${{ matrix.part }}")
        self.assertEqual(names, [unit, 'junit-integration-${{ matrix.python-version }}'])
        # A second upload of a name in one run fails, so no two legs sharing the steps share one.
        every = [interpolate(unit, {'matrix': leg}) for job in ('test', 'test-ktlo', 'test-latest-tier')
                 for leg in matrix_legs(matrix('unit-tests.yml', job))]
        self.assertEqual(len(every), len(set(every)), every)
        legs = [leg for job in ('test', 'test-latest-tier') for leg in matrix_legs(matrix('unit-tests.yml', job))
                if leg['python-version'] == ci_timing.LATEST_VERSION]
        self.assertEqual(sorted(interpolate(unit, {'matrix': leg}) for leg in legs),
                         [ci_timing.JUNIT_ARTIFACT.format(leg=ci_timing.LATEST_VERSION)]
                         + [ci_timing.JUNIT_HALF_ARTIFACT.format(leg=ci_timing.LATEST_VERSION, half=half)
                            for half in ci_timing.JUNIT_HALVES])
        self.assertEqual(ci_timing.JUNIT_HALVES, _tiers.LATEST_TIER_HALVES)
        # #2005: a PyPy unit leg writes a JUnit file per pytest run, junit.xml among them.
        paths = ('junit*.xml', 'junit.xml')
        self.assertEqual(len(blocks), len(paths))
        for block, path in zip(blocks, paths):
            with self.subTest(step=block.split('\n', 3)[:3]):
                # A failed upload of a diagnostic file must not fail a required leg.
                # It runs after failed tests too, but not after a failed install
                # (#1633), which leaves no file to upload.
                self.assertIn('continue-on-error: true', block)
                self.assertIn("if: ${{ !cancelled() && steps.install.outcome == 'success' }}", block)
                self.assertIn(f'path: ${{{{ runner.temp }}}}/{path}\n', block)
                # tests/_dependency_gates.py reads exactly one pytest step per job.
                self.assertNotIn('python -m pytest', block)

    def test_the_latest_tiers_halves_are_read_as_the_latest_legs(self) -> 'None':
        """#2751: a push run's ``latest`` leg and each half of the ``LATEST`` tier are one entry."""
        latest = ci_timing.LATEST_VERSION
        names = [ci_timing.JUNIT_ARTIFACT.format(leg=latest)] + [
            ci_timing.JUNIT_HALF_ARTIFACT.format(leg=latest, half=half) for half in ci_timing.JUNIT_HALVES]
        ids = {name: JUNIT_ARTIFACT_ID + 100 + index for index, name in enumerate(names)}
        base = 'https://api.github.com/repos/JarryShaw/PyPCAPKit/actions/artifacts'

        class HalvesAPI(FakeAPI):
            """The fixtures, with the ``latest`` leg's and its halves' files in the push run's artifacts."""

            def __call__(self, url: 'str', accept: 'str') -> 'tuple[bytes, dict[str, str]]':
                path = urllib.parse.urlsplit(url).path
                if path.endswith(f'/actions/runs/{PUSH_RUN}/artifacts'):
                    self.requests.append((url, accept))
                    listing = json.loads(fixture(f'artifacts-{PUSH_RUN}.json'))
                    listing['artifacts'] += [{'id': ident, 'name': name, 'expired': False,
                                              'archive_download_url': f'{base}/{ident}/zip'}
                                             for name, ident in ids.items()]
                    listing['total_count'] = len(listing['artifacts'])
                    return json.dumps(listing).encode(), {'x-ratelimit-remaining': '4321'}
                ident = next((ident for ident in ids.values() if path.endswith(f'/actions/artifacts/{ident}/zip')), None)
                if ident is None:
                    return super().__call__(url, accept)
                self.requests.append((url, accept))
                buffer = io.BytesIO()
                with zipfile.ZipFile(buffer, 'w') as archive:
                    archive.writestr('junit.xml', f'<testsuite tests="1"><testcase classname="tests.m{ident}.Case" '
                                                  f'name="test_it" time="1.5"/></testsuite>')
                return buffer.getvalue(), {}

        with mock.patch.object(ci_timing, 'MIN_SAMPLES', 1):
            _, _, report, _ = run_main(api=HalvesAPI())
        leg = report['tests'][latest]
        self.assertEqual(leg['runs'], 1)
        self.assertEqual(sorted(name for name, _ in leg['top_modules']), sorted(f'tests.m{ident}' for ident in ids.values()))

    def test_artifact_names_are_unique_in_a_run(self) -> 'None':
        names = [found.group(1) for found in
                 (re.match(r'\n? +with:\n +name: ([^\n]+)', self.text[pin.end():])
                  for pin in _workflows.PINNED.finditer(self.text) if pin['action'] == 'actions/upload-artifact')
                 if found is not None]
        self.assertGreaterEqual(len(names), 5)
        # #2030: a name holding the job's id is its job's alone, however many jobs write it.
        names = [name for name in names if '${{ github.job }}' not in name]
        self.assertEqual(len(names), len(set(names)), names)

    def test_both_pytest_runs_write_the_file_the_upload_reads(self) -> 'None':
        for job in ('test', 'integration'):
            section = re.search(rf'(?ms)^  {job}:\n(.*?)(?=^  [\w-]+:\n)', self.text).group(1)
            with self.subTest(job=job):
                self.assertIn('--junitxml="$RUNNER_TEMP/junit.xml"', section)
                self.assertIn('--durations=', section)

    def test_the_legs_the_review_reads_exist(self) -> 'None':
        """``test``'s legs, from .github/python-versions.toml (#1660)."""
        found = matrix_legs(matrix('unit-tests.yml', 'test'))
        for leg in ci_timing.JUNIT_LEGS:
            with self.subTest(leg=leg):
                self.assertIn(leg, [entry['python-version'] for entry in found if not entry.get('ktlo')])
        coverage = [entry['python-version'] for entry in found if entry.get('coverage')]
        self.assertEqual([f'Python {version}' for version in coverage], [ci_timing.COVERAGE_JOB])

    def test_the_review_reads_the_coverage_legs_timings(self) -> 'None':
        """#2571: the coverage leg, ``latest``, alone runs the ``LATEST`` tier, so its file is read too."""
        coverage = [entry['python-version'] for entry in matrix_legs(matrix('unit-tests.yml', 'test'))
                    if entry.get('coverage')]
        self.assertEqual(len(coverage), 1)
        self.assertIn(coverage[0], ci_timing.JUNIT_LEGS)
        # Each leg once, or its artifact is read and counted twice.
        self.assertEqual(len(set(ci_timing.JUNIT_LEGS)), len(ci_timing.JUNIT_LEGS))

    def test_the_reusable_workflow_asks_for_no_write_permission(self) -> 'None':
        """Its callers grant ``contents: read``, so a write scope would break them."""
        code = '\n'.join(line.split('#', 1)[0] for line in self.text.splitlines())
        self.assertNotRegex(code, r'(?m)^\s+[\w-]+:\s*write\s*$')


class TestReviewWorkflow(unittest.TestCase):
    """:file:`ci-timing.yml` stays read-only but for posting its report (#2030), weekly, and off Unit Tests' runs."""

    def setUp(self) -> 'None':
        self.text = REVIEW.read_text(encoding='utf-8')
        self.code = '\n'.join(line.split('#', 1)[0] for line in self.text.splitlines())

    def test_triggers(self) -> 'None':
        self.assertRegex(self.code, r"(?m)^    - cron: '\d+ \d+ \* \* \d'$")
        self.assertIn('workflow_dispatch:', self.code)
        for trigger in ('workflow_run', 'pull_request', 'push'):
            with self.subTest(trigger=trigger):
                self.assertNotRegex(self.code, rf'(?m)^  {trigger}:')

    def test_permissions_are_read_only(self) -> 'None':
        """No scope at the top (#3861), and no write but ``discussion``'s, pinned in test_discussion_report_2030."""
        self.assertRegex(self.code, r'(?m)^permissions: \{\}\s*$')
        self.assertEqual(re.findall(r'(?m)^\s+([\w-]+):\s*write\s*$', self.code), ['discussions'])

    def test_the_job(self) -> 'None':
        specs = ci_timing.parse_workflow(self.text)
        self.assertEqual([(spec['name'], spec['timeout']) for spec in specs],
                         [('CI timing report', 40), ('Post the CI timing report', 10)])
        self.assertIn('python util/ci_timing.py', self.code)
        # The upload and the baseline download name the same artifact, by attempt (#3970).
        self.assertIn('name: ci-timing-report-${{ github.run_attempt }}', self.code)
        self.assertIn("-p 'ci-timing-report-*'", self.code)

    def test_a_capped_run_still_publishes_its_report(self) -> 'None':
        """#1930: the script's budget sits under its step's cap, which sits under the job's."""
        job = ci_timing.parse_workflow(self.text)[0]
        step = next(step for step in job['steps'] if step['name'] == 'Report CI timing')
        budget = float(re.search(r'--budget-minutes (\d+)', self.code).group(1))
        self.assertLess(budget, step['timeout'])
        self.assertLess(step['timeout'], job['timeout'])
        # Neither the summary nor the upload is skipped when a cap stops the job.
        for name in ('Add the report to the job summary', 'Upload the report'):
            with self.subTest(step=name):
                # The upload's id names it for `report-attempt` (#3987).
                self.assertRegex(self.code, rf"- name: {name}\n(?:        id: upload-report\n)?"
                                            rf"        if: \$\{{\{{ always\(\) \}}\}}\n")
        self.assertNotIn('!cancelled()', self.code)

    def test_yaml_agrees(self) -> 'None':
        try:
            import yaml  # pylint: disable=import-outside-toplevel
        except ImportError:  # pragma: no cover
            self.skipTest('PyYAML, from the test extra, is not installed')
        data = yaml.safe_load(self.text)
        # PyYAML reads the bare key ``on`` as the boolean True.
        self.assertEqual(sorted(data[True]), ['schedule', 'workflow_dispatch'])
        self.assertEqual(data['permissions'], {})
        self.assertEqual(data['jobs']['report']['permissions'], {'actions': 'read', 'contents': 'read'})
        self.assertEqual(data['jobs']['report']['timeout-minutes'], 40)


if __name__ == '__main__':
    unittest.main()
