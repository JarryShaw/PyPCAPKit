# -*- coding: utf-8 -*-
"""#1660 Part B: a weekly job keeps :file:`.github/python-versions.toml` current.

:file:`util/update_python_versions.py` recomputes the tiers from python.org's
release cycle, PyPy's releases, setup-python's ``versions-manifest.json`` and the
runner-images README, rewrites the file and the prose the audit pins to it, and
lists the check runs a tier move renames. :file:`.github/workflows/cron-python-versions.yml`
runs it weekly: ``detect`` with no secret, ``pr`` in ``release-app`` with a
release App token of contents and pull requests write, pushing
``bot/python-versions`` alone. The owner's rulings on #1660: a pull request he
merges, never a push to ``main``; the release App, given Pull requests; the
renames in the body, never a ruleset edit.

Nothing here touches the network. The sources are the snapshots in
:file:`tests/project/python_versions_fixtures/`, trimmed from what each URL
served on 2026-10-13, and each scenario edits a copy of them; :class:`TestFetch`
stubs ``requests.get``, which the script fetches them with (#1894). The scenarios run
on a scratch copy of the files the script writes, with the tier file as it stood
then (the ``python-versions.toml`` there) and the prose regenerated to match it,
so a later tier change, this job's own included, leaves them as they are. The
publishing tests run :func:`update_python_versions.publish` against a scratch
``origin`` with ``gh`` stubbed, so what it pushes is read back from a real
repository.

"""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import subprocess  # nosec B404
import sys
import tempfile
import types
import unittest
from typing import TYPE_CHECKING
from unittest import mock

import requests

from tests import _workflows
from tests._support import disable_git_maintenance, scale_timeout
from tests.project import test_python_versions_1660
from tests.project.test_release_gates import evaluate_condition

try:
    import tomllib
except ImportError:  # Python 3.10 and older
    tomllib = None  # type: ignore[assignment]

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

if TYPE_CHECKING:
    from typing import Any, Callable, Optional

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'util' / 'update_python_versions.py'
FIXTURES = pathlib.Path(__file__).resolve().with_name('python_versions_fixtures')
#: The tier file as the snapshot found it, which ``as_of_the_file`` reproduces.
FROZEN = FIXTURES / 'python-versions.toml'
WORKFLOW = ROOT / '.github' / 'workflows' / 'cron-python-versions.yml'
NO_TOMLLIB = 'tomllib, which reads .github/python-versions.toml, needs Python 3.11+'

_UPDATER = []  # type: list[Any]


def updater() -> 'Any':
    """:file:`util/update_python_versions.py`, loaded once; skipped without :mod:`tomllib` or PyYAML."""
    if tomllib is None:
        raise unittest.SkipTest(NO_TOMLLIB)
    if yaml is None:  # pragma: no cover
        raise unittest.SkipTest('PyYAML, from the test extra, is not installed')
    if not SCRIPT.is_file():
        raise AssertionError(f'{SCRIPT.relative_to(ROOT)} is missing')
    if not _UPDATER:
        spec = importlib.util.spec_from_file_location('update_python_versions', SCRIPT)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # type: ignore[union-attr]
        _UPDATER.append(module)
    return _UPDATER[0]


def workflow() -> 'dict[str, Any]':
    return _workflows.load(WORKFLOW)


###############################################################################
# Sources and scratch trees
###############################################################################


def snapshot() -> 'dict[str, Any]':
    """The sources as saved on 2026-10-13, parsed."""
    return copy.deepcopy(updater().parse_sources(updater().read_sources(FIXTURES)))


def without_pypy(sources: 'dict[str, Any]', line: 'str') -> 'dict[str, Any]':
    """PyPy's releases with every one of Python ``line`` (``'3.12'``) removed."""
    sources['pypy'] = [release for release in sources['pypy']
                       if not release['python_version'].startswith(line + '.') and release['python_version'] != line]
    return sources


def as_of_the_file(sources: 'dict[str, Any]') -> 'dict[str, Any]':
    """The snapshot as it stood before PyPy 8.0.0 added 3.12 -- what the file encodes."""
    return without_pypy(sources, '3.12')


def set_status(sources: 'dict[str, Any]', version: 'str', status: 'str') -> 'dict[str, Any]':
    sources['release-cycle'].setdefault(version, {'branch': version})['status'] = status
    return sources


def add_build(sources: 'dict[str, Any]', version: 'str', stable: 'bool',
              targets: 'tuple[tuple[str, Optional[str], str], ...]') -> 'dict[str, Any]':
    """A setup-python release of ``version`` with a build for each ``(platform, platform_version, arch)``."""
    files = []
    for platform, platform_version, arch in targets:
        file = {'filename': f'python-{version}-{platform}-{arch}.tar.gz', 'arch': arch, 'platform': platform}
        if platform_version is not None:
            file['platform_version'] = platform_version
        files.append(file)
    sources['manifest'].insert(0, {'version': version, 'stable': stable, 'files': files})
    return sources


def drop_build(sources: 'dict[str, Any]', minor: 'str', platform_version: 'str') -> 'dict[str, Any]':
    for release in sources['manifest']:
        if release['version'].startswith(minor + '.'):
            release['files'] = [file for file in release['files'] if file.get('platform_version') != platform_version]
    return sources


def drop_image(sources: 'dict[str, Any]', label: 'str') -> 'dict[str, Any]':
    """The runner-images table without the row listing ``label``."""
    sources['runner-images'] = ''.join(line for line in sources['runner-images'].splitlines(True)
                                       if f'`{label}`' not in line)
    return sources


def move_latest(sources: 'dict[str, Any]', image: 'str') -> 'dict[str, Any]':
    """``ubuntu-latest`` moved to the Ubuntu ``image`` (``'26.04'``) row, as on 2026-10-19."""
    lines = []
    for line in sources['runner-images'].splitlines(True):
        line = line.replace('`ubuntu-latest` or ', '')
        if line.startswith(f'| Ubuntu {image}<br>'):
            line = line.replace(f'`ubuntu-{image}`', f'`ubuntu-latest` or `ubuntu-{image}`')
        lines.append(line)
    sources['runner-images'] = ''.join(lines)
    return sources


#: Stable builds of a new CPython for every image ``ubuntu-latest`` may mean, and macOS.
EVERYWHERE = (('linux', '22.04', 'x64'), ('linux', '24.04', 'x64'), ('linux', '26.04', 'x64'),
              ('darwin', None, 'arm64'), ('darwin', None, 'x64'))
#: Every build but Ubuntu 26.04's, one of the images ``ubuntu-latest`` may mean.
NO_26_04 = tuple(target for target in EVERYWHERE if target[1] != '26.04')


def three_eleven_ends_and_three_sixteen_ships(sources: 'dict[str, Any]') -> 'dict[str, Any]':
    """October 2027, roughly: 3.11 end-of-life, 3.16 released and built everywhere."""
    set_status(sources, '3.11', 'end-of-life')
    set_status(sources, '3.16', 'bugfix')
    return add_build(sources, '3.16.0', True, EVERYWHERE)


def frozen() -> 'dict[str, Any]':
    """:data:`FROZEN`, through :func:`python_versions.load`."""
    return updater().validate(FROZEN.read_text(encoding='utf-8'))


def scratch(test: 'unittest.TestCase', regenerate: 'bool' = True) -> 'pathlib.Path':
    """A copy of every file the script reads or writes, with :data:`FROZEN` as the tier file.

    With ``regenerate``, the prose is then rewritten to match :data:`FROZEN`, as a
    run on the snapshot it reproduces would, so it starts from what the
    checkout said on 2026-10-13 whatever the checkout says now.

    """
    tmp = tempfile.TemporaryDirectory(prefix='pcapkit-1660b-')  # pylint: disable=consider-using-with
    test.addCleanup(tmp.cleanup)
    root = pathlib.Path(tmp.name)
    for path in updater().TARGETS + (updater().TEMPLATE,):
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, root / path)
    shutil.copytree(ROOT / '.github' / 'workflows', root / '.github' / 'workflows')
    shutil.copyfile(FROZEN, root / updater().TIER_FILE)
    if regenerate:
        plan, texts = updater().compute_plan(root, as_of_the_file(snapshot()))
        test.assertEqual(plan['changes'], [])
        for path, text in texts.items():
            (root / path).write_bytes(text.encode('utf-8'))
    return root


def save_sources(test: 'unittest.TestCase', sources: 'dict[str, Any]') -> 'pathlib.Path':
    """``sources`` written as the files ``update --sources`` reads."""
    tmp = tempfile.TemporaryDirectory(prefix='pcapkit-1660b-sources-')  # pylint: disable=consider-using-with
    test.addCleanup(tmp.cleanup)
    directory = pathlib.Path(tmp.name)
    for name, source in updater().SOURCES.items():
        value = sources[name]
        (directory / source.filename).write_text(value if isinstance(value, str) else json.dumps(value),
                                                 encoding='utf-8')
    return directory


def run_main(root: 'pathlib.Path', argv: 'list[str]', output: 'Optional[pathlib.Path]' = None) -> 'tuple[int, str]':
    """The command line run in this process over ``root``, with its status and stdout."""
    environ = {key: value for key, value in os.environ.items() if key not in ('GITHUB_OUTPUT', 'GITHUB_STEP_SUMMARY')}
    if output is not None:
        environ['GITHUB_OUTPUT'] = str(output)
    stdout = io.StringIO()
    with mock.patch.dict(os.environ, environ, clear=True), contextlib.redirect_stdout(stdout):
        status = updater().main(argv, root=root)
    return status, stdout.getvalue()


def plan_for(test: 'unittest.TestCase', sources: 'dict[str, Any]',
             write: 'bool' = False) -> 'tuple[pathlib.Path, dict[str, Any], dict[str, str]]':
    root = scratch(test)
    plan, texts = updater().compute_plan(root, sources)
    if write:
        for path, text in texts.items():
            (root / path).write_bytes(text.encode('utf-8'))
    return root, plan, texts


def changes(plan: 'dict[str, Any]') -> 'dict[str, tuple[Any, Any]]':
    return {change['version']: (change['before'], change['after']) for change in plan['changes']}


def notes(plan: 'dict[str, Any]', kind: 'str') -> 'list[str]':
    return [note['text'] for note in plan['notes'] if note['kind'] == kind]


def context(sources: 'dict[str, Any]') -> 'Any':
    """The rules' :class:`Context` for ``sources``, with the labels the real workflows use."""
    module = updater()
    return module.Context(sources, module.parse_images(sources['runner-images']),
                          module.workflow_labels(module.load_workflows(ROOT)))


###############################################################################
# Fetching
###############################################################################


#: Where the stubbed source points: a reserved name, so nothing it reaches answers.
INVALID_URL = 'https://example.invalid/release-cycle.json'


def http_response(status: 'int', body: 'bytes' = b'') -> 'requests.Response':
    """A :class:`requests.Response` as ``requests.get`` returns it."""
    response = requests.Response()
    response.status_code = status
    response.url = INVALID_URL
    response.raw = io.BytesIO(body)
    return response


class TestFetch(unittest.TestCase):
    """#1894: :func:`fetch` reads each source through ``requests.get``."""

    def setUp(self) -> None:
        self.module = updater()
        self.sleeps = []  # type: list[float]
        self.calls = []  # type: list[tuple[str, dict[str, Any]]]
        self.outcomes = []  # type: list[Any]
        source = self.module.Source(INVALID_URL, 'release-cycle.json', 'json')
        for patcher in (mock.patch.dict(self.module.SOURCES, {'release-cycle': source}),
                        mock.patch.object(self.module, 'time', types.SimpleNamespace(sleep=self.sleeps.append)),
                        mock.patch('requests.get', self.get)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def get(self, url: 'str', **kwargs: 'Any') -> 'requests.Response':
        self.calls.append((url, kwargs))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def test_a_source_is_read_with_requests(self) -> None:
        self.outcomes = [http_response(200, '{"3.15": {"status": "bugfix"}}'.encode('utf-8'))]
        self.assertEqual(self.module.fetch('release-cycle'), '{"3.15": {"status": "bugfix"}}')
        self.assertEqual(self.calls, [(INVALID_URL, {
            'timeout': 60, 'headers': {'User-Agent': 'PyPCAPKit cron-python-versions (#1660)'}})])
        self.assertEqual(self.sleeps, [])

    def test_an_error_status_and_a_dropped_connection_are_retried(self) -> None:
        self.outcomes = [http_response(503), requests.ConnectionError('connection reset'),
                         http_response(200, b'{}')]
        self.assertEqual(self.module.fetch('release-cycle'), '{}')
        self.assertEqual(len(self.calls), 3)
        self.assertEqual(self.sleeps, [5, 10])

    def test_the_last_failure_is_an_oserror_naming_the_source(self) -> None:
        """``main`` reports an :exc:`OSError` as the run's error."""
        self.outcomes = [http_response(404)] * 3
        with self.assertRaises(OSError) as caught:
            self.module.fetch('release-cycle')
        self.assertTrue(str(caught.exception).startswith(f'{INVALID_URL}: 404 Client Error'), caught.exception)
        self.assertIsInstance(caught.exception.__cause__, requests.HTTPError)
        self.assertEqual(self.sleeps, [5, 10])

    def test_fetch_tries_as_many_times_as_it_is_given(self) -> None:
        self.outcomes = [http_response(503)] * 2
        with self.assertRaises(OSError):
            self.module.fetch('release-cycle', attempts=2)
        self.assertEqual((len(self.calls), self.sleeps), (2, [5]))

    def test_with_no_directory_every_source_is_fetched(self) -> None:
        with mock.patch.object(self.module, 'fetch', side_effect=lambda name: f'{name} text'):
            self.assertEqual(self.module.read_sources(), {name: f'{name} text' for name in self.module.SOURCES})

    def test_loading_the_script_imports_neither_requests_nor_markdown_it(self) -> None:
        """``pr`` runs ``publish`` on a bare ``python3``, so loading the script must not need them."""
        imported = "print(sorted({'requests', 'markdown_it'} & set(sys.modules)))\n"
        script = (
            'import importlib.util, pathlib, sys\n'
            + imported
            + f'spec = importlib.util.spec_from_file_location("update_python_versions", {str(SCRIPT)!r})\n'
            'module = importlib.util.module_from_spec(spec)\n'
            'spec.loader.exec_module(module)\n'
            f'module.read_sources(pathlib.Path({str(FIXTURES)!r}))\n'
            + imported
        )
        result = subprocess.run([sys.executable, '-B', '-c', script], capture_output=True, text=True, check=False,
                                timeout=scale_timeout(60))
        # Not imported at startup either, or the second answer would prove nothing.
        self.assertEqual((result.returncode, result.stdout), (0, '[]\n[]\n'), result.stderr)


#: The runner-images table's header and delimiter rows, as the README has them.
TABLE_HEAD = ('| Image | Architecture | YAML Label | Included Software |\n'
              '| --------------------|--------------|---------------------|------------------|\n')


class TestTheImageTable(unittest.TestCase):
    """#1894: the runner-images table is read as GitHub renders it, by markdown-it-py."""

    def test_an_escaped_pipe_stays_in_its_cell(self) -> None:
        """In a cell's text or in a code span; splitting the line on ``|`` shifted every column after it."""
        module = updater()
        text = TABLE_HEAD + (
            '| Ubuntu 24.04 \\| Noble<br>![Endpoint Badge](https://example.invalid/badge) | x64 '
            '| `ubuntu-latest` or `ubuntu-24.04` | [ubuntu-24.04] |\n'
            '| Ubuntu 22.04 | x64 | `ubuntu-22.04` or `ubuntu\\|22.04` | [ubuntu-22.04] |\n'
            '| macOS 15 Arm64 | arm64 | `macos-15`, or `macos-15-xlarge` | [macOS-15-arm64] |\n')
        self.assertEqual(module.parse_images(text), [
            module.Image('ubuntu', '24.04', 'x64', ('ubuntu-latest', 'ubuntu-24.04')),
            module.Image('ubuntu', '22.04', 'x64', ('ubuntu-22.04', 'ubuntu|22.04')),
            module.Image('macos', '15', 'arm64', ('macos-15', 'macos-15-xlarge')),
        ])

    def test_a_line_of_prose_with_a_pipe_is_not_the_table(self) -> None:
        """Only a table's header row names its columns, not any line that starts with ``|``."""
        module = updater()
        text = ('| The YAML Label column below is what `runs-on` takes.\n\n'
                + TABLE_HEAD + '| Ubuntu 24.04 | x64 | `ubuntu-24.04` | [ubuntu-24.04] |\n')
        self.assertEqual(module.parse_images(text), [module.Image('ubuntu', '24.04', 'x64', ('ubuntu-24.04',))])

    def test_outer_pipes_are_optional_and_a_lone_row_is_no_table(self) -> None:
        module = updater()
        tables = [module.markdown_tables(text) for text in ('|a|b|\n|-|-|\n', '| a | b\n| - | -\n')]
        self.assertEqual([[[cell.content for cell in row] for row in table] for found in tables for table in found],
                         [[['a', 'b']], [['a', 'b']]])
        self.assertEqual(module.markdown_tables('| a line, not a table\n'), [])

    def test_what_it_refuses(self) -> None:
        """What the table reader refuses, and the error each gets."""
        module = updater()
        cases = (
            ('no table', 'Images: `ubuntu-24.04`.\n', 'has no table with a "YAML Label" column'),
            ('no Architecture column', '| Image | YAML Label |\n| --- | --- |\n| Ubuntu 24.04 | `ubuntu-24.04` |\n',
             r"has columns \['Image', 'YAML Label'\]"),
            ('no Ubuntu image', TABLE_HEAD + '| macOS 15 | arm64 | `macos-15` | [macOS-15] |\n', 'lists no Ubuntu image'),
        )
        for label, text, message in cases:
            with self.subTest(label):
                with self.assertRaisesRegex(ValueError, message):
                    module.parse_images(text)

    def test_a_version_with_no_number_is_refused_by_name(self) -> None:
        module = updater()
        self.assertEqual((module.numeric('24.04'), module.numeric('7.3.12rc1')), ((24, 4), (7, 3, 12)))
        with self.assertRaisesRegex(ValueError, '^' + re.escape("not a version: 'abc'") + '$'):
            module.numeric('abc')


###############################################################################
# The tiers
###############################################################################


class TestTheTiers(unittest.TestCase):
    """The rules, each against the snapshot and an edit of it."""

    def test_the_labels_come_from_the_workflows(self) -> None:
        """``matrix.os || 'ubuntu-latest'``; a literal ``os`` axis; where ``latest`` is installed.

        No job has a literal ``os`` axis since the conda jobs build one noarch package (#3133), and
        none installs ``latest`` on macOS since ``deploy-pages`` and ``vendor-update`` moved off it (#4203).

        """
        found = context(snapshot()).labels
        self.assertEqual(found, {'default': ['ubuntu-latest'],
                                 'supported': ['ubuntu-latest'],
                                 'latest': ['ubuntu-latest']})

    def test_ubuntu_latest_counts_as_its_image_and_every_newer_one(self) -> None:
        module = updater()
        images = module.parse_images(snapshot()['runner-images'])
        self.assertEqual(module.label_targets('ubuntu-latest', images),
                         [module.Target('linux', '24.04', 'x64'), module.Target('linux', '26.04', 'x64')])
        self.assertEqual(module.label_targets('ubuntu-24.04', images), [module.Target('linux', '24.04', 'x64')])
        self.assertEqual(module.label_targets('macos-latest', images), [module.Target('darwin', None, 'arm64')])
        # #2060: the Windows Server image; the Arm64 Windows 11 one is no newer x64 image.
        self.assertEqual(module.label_targets('windows-latest', images), [module.Target('win32', None, 'x64')])
        moved = module.parse_images(move_latest(snapshot(), '26.04')['runner-images'])
        self.assertEqual(module.label_targets('ubuntu-latest', moved), [module.Target('linux', '26.04', 'x64')])
        with self.assertRaisesRegex(ValueError, 'does not list'):
            module.label_targets('ubuntu-20.04', images)

    def test_the_snapshot_reproduces_the_file_but_for_pypy_312(self) -> None:
        """PyPy 8.0.0 (2026-09-19) ships 3.11 and 3.12: the first run proposes pypy3.12."""
        _, plan, texts = plan_for(self, snapshot())
        self.assertEqual(changes(plan), {'pypy3.12': (None, {'tier': 'supported'})})
        self.assertEqual(plan['latest'], ['3.15', '3.15'])
        # The tier file, and SECURITY.md, which names each blocking PyPy version (#3048);
        # releasing.rst counts no wheels (#1811), so a new PyPy leaves it alone.
        self.assertEqual(sorted(texts), ['.github/python-versions.toml', 'SECURITY.md'])
        self.assertEqual(plan['required'], {'remove': [], 'add': []})
        # #1958: a supported PyPy gets a `test` and an `integration` leg too; #2899: `test`'s
        # a leg per part, each its own check run.
        self.assertEqual(plan['added'], ['PyPI distribution for Python pypy3.12', 'Integration Python pypy3.12',
                                         'Python pypy3.12 (part 1)', 'Python pypy3.12 (part 2)',
                                         'Python pypy3.12 (part 3)'])

    def test_as_of_the_file_nothing_changes(self) -> None:
        """Before PyPy 8.0.0, the sources gave the tier file exactly as #1677 wrote it."""
        plan, _ = updater().compute_plan(scratch(self, regenerate=False), as_of_the_file(snapshot()))
        self.assertEqual((plan['changes'], plan['latest'], plan['notes']), ([], ['3.15', '3.15'], []))
        _, plan, texts = plan_for(self, as_of_the_file(snapshot()))
        self.assertEqual((plan['changes'], texts, plan['notes']), ([], {}, []))

    def test_security_to_end_of_life_is_ktlo_on_ubuntu_latest(self) -> None:
        """3.11 has a 26.04 build, so its KTLO legs need no ``runner``; its Compat leg leaves the ruleset."""
        _, plan, _ = plan_for(self, set_status(as_of_the_file(snapshot()), '3.11', 'end-of-life'))
        self.assertEqual(changes(plan), {'3.11': ({'tier': 'supported'}, {'tier': 'ktlo'})})
        self.assertEqual(plan['required'], {'remove': ['Compat Python 3.11'], 'add': []})
        for old in ('Python 3.11', 'Integration Python 3.11', 'Compat Python 3.11',
                    'PyPCAP/PyPCAPFile parity Python 3.11', 'PyPI distribution for Python 3.11'):
            with self.subTest(leg=old):
                self.assertIn([old, f'{old} (KTLO)'], plan['renamed'])
        self.assertTrue(any('ktlo_311' in text for text in notes(plan, 'manual')), plan['notes'])

    def test_end_of_life_with_no_build_left_is_dropped(self) -> None:
        """ubuntu-22.04 retires (2027-04-17): 3.7, whose newest build is for it, leaves the matrices."""
        _, plan, texts = plan_for(self, drop_image(as_of_the_file(snapshot()), 'ubuntu-22.04'))
        self.assertEqual(changes(plan), {'3.7': ({'tier': 'ktlo', 'runner': 'ubuntu-22.04'}, None)})
        self.assertIn('no hosted Ubuntu image', plan['changes'][0]['reason'])
        self.assertIn('Python 3.7 (KTLO)', plan['removed'])
        self.assertNotIn('"3.7"', texts['.github/python-versions.toml'])

    def test_a_version_dropped_from_the_middle_of_the_ktlo_tier_needs_no_hand_edit(self) -> None:
        """3.7's image retires and 3.9 has no build left: the prose names the KTLO tier, so it stays true (#4492)."""
        sources = drop_image(as_of_the_file(snapshot()), 'ubuntu-22.04')
        for image in ('22.04', '24.04', '26.04'):
            drop_build(sources, '3.9', image)
        root, plan, texts = plan_for(self, sources)
        self.assertEqual(changes(plan), {'3.7': ({'tier': 'ktlo', 'runner': 'ubuntu-22.04'}, None),
                                         '3.9': ({'tier': 'ktlo', 'runner': 'ubuntu-24.04'}, None)})
        self.assertFalse([text for text in notes(plan, 'manual') if 'cannot state a tier' in text], plan['notes'])
        self.assertEqual(sorted(texts), ['.github/python-versions.toml'])
        for path, text in texts.items():
            (root / path).write_text(text, encoding='utf-8')
        result = run_prose_audit(root)
        self.assertEqual(result.failures + result.errors, [])

    def test_a_supported_tier_with_a_gap_is_left_for_a_hand_edit(self) -> None:
        """A span such as "3.11 to 3.15" says 3.13 is in the tier, so a tier without it is reported, not spanned."""
        module = updater()
        self.assertIsNone(module.span(['3.11', '3.12', '3.14', '3.15']))
        text = (ROOT / 'README.md').read_text(encoding='utf-8')
        facts = {'supported': ['3.11', '3.12', '3.14', '3.15']}
        rewritten, problems = module.apply_claims(text, module.CLAIMS['README.md'], facts)
        self.assertEqual(rewritten, text)
        self.assertEqual(problems, ['`CI supports (3\\.\\d+) to (3\\.\\d+)` cannot state a tier that is empty or has a gap'])

    def test_a_runner_is_the_newest_image_with_a_build(self) -> None:
        sources = drop_build(as_of_the_file(snapshot()), '3.10', '26.04')
        _, plan, texts = plan_for(self, sources)
        self.assertEqual(changes(plan), {'3.10': ({'tier': 'ktlo'}, {'tier': 'ktlo', 'runner': 'ubuntu-24.04'})})
        self.assertIn('"3.10" = { tier = "ktlo", runner = "ubuntu-24.04" }\n', texts['.github/python-versions.toml'])
        self.assertEqual((plan['renamed'], plan['required']), ([], {'remove': [], 'add': []}))

    def test_ubuntu_latest_moving_to_2604_changes_nothing(self) -> None:
        """The file already pins 3.8 and 3.9 to 24.04 for the move on 2026-10-19."""
        _, plan, texts = plan_for(self, move_latest(as_of_the_file(snapshot()), '26.04'))
        self.assertEqual((plan['changes'], texts), ([], {}))

    def test_a_feature_branch_without_a_build_is_not_listed(self) -> None:
        sources = as_of_the_file(snapshot())
        self.assertEqual(sources['release-cycle']['3.16']['status'], 'feature')
        result = updater().compute_cpython(frozen()['versions']['cpython'], context(sources))
        self.assertNotIn('3.16', result.entries)
        _, plan, _ = plan_for(self, sources)
        self.assertEqual(notes(plan, 'held'), [])

    def test_a_prerelease_with_a_build_is_held_back(self) -> None:
        """The tier :func:`python_versions.load` refuses, until a workflow runs pre-release legs."""
        sources = add_build(as_of_the_file(snapshot()), '3.16.0-alpha.1', False,
                            (('linux', '24.04', 'x64'), ('linux', '26.04', 'x64')))
        result = updater().compute_cpython(frozen()['versions']['cpython'], context(sources))
        self.assertEqual(result.entries['3.16'], {'tier': 'pre-release'})
        _, plan, texts = plan_for(self, sources)
        self.assertEqual((plan['changes'], texts), ([], {}))
        self.assertEqual(len(notes(plan, 'held')), 1)
        self.assertIn('3.16', notes(plan, 'held')[0])
        self.assertEqual(updater().HELD, ('pre-release',))
        listed = FROZEN.read_text(encoding='utf-8').replace(
            '"3.15" = { tier = "supported" }\n', '"3.15" = { tier = "supported" }\n"3.16" = { tier = "pre-release" }\n')
        with self.assertRaisesRegex(ValueError, 'no workflow runs pre-release legs'):
            updater().validate(listed)

    def test_a_prerelease_branch_is_held_as_a_feature_one_is(self) -> None:
        # python.org moves a branch from ``feature`` to ``prerelease`` at its first beta.
        sources = add_build(as_of_the_file(snapshot()), '3.16.0-beta.1', False,
                            (('linux', '24.04', 'x64'), ('linux', '26.04', 'x64')))
        sources['release-cycle']['3.16']['status'] = 'prerelease'
        result = updater().compute_cpython(frozen()['versions']['cpython'], context(sources))
        self.assertEqual(result.entries['3.16'], {'tier': 'pre-release'})
        _, plan, _ = plan_for(self, sources)
        self.assertEqual(len(notes(plan, 'held')), 1)
        self.assertIn('python.org status `prerelease`', notes(plan, 'held')[0])

    def test_latest_moves_to_the_newest_bugfix_branch(self) -> None:
        _, plan, texts = plan_for(self, three_eleven_ends_and_three_sixteen_ships(as_of_the_file(snapshot())))
        self.assertEqual(plan['latest'], ['3.15', '3.16'])
        self.assertEqual(changes(plan), {'3.11': ({'tier': 'supported'}, {'tier': 'ktlo'}),
                                         '3.16': (None, {'tier': 'supported'})})
        self.assertEqual(plan['required'], {'remove': ['Compat Python 3.11'], 'add': ['Compat Python 3.16']})
        self.assertIn('Compat Python 3.16', plan['added'])
        self.assertIn('latest moves to 3.16', plan['title'])
        self.assertIn('latest = "3.16"\n', texts['.github/python-versions.toml'])

    def test_latest_stays_while_the_newest_bugfix_branch_lacks_a_build_ubuntu_latest_may_mean(self) -> None:
        sources = set_status(as_of_the_file(snapshot()), '3.16', 'bugfix')
        add_build(sources, '3.16.0', True, NO_26_04)
        _, plan, _ = plan_for(self, sources)
        self.assertEqual(plan['latest'], ['3.15', '3.15'])
        self.assertEqual(changes(plan), {'3.16': (None, {'tier': 'supported'})})
        self.assertTrue(any('`latest` stays older' in text for text in notes(plan, 'warning')), plan['notes'])

    def test_a_missing_macos_build_holds_latest_back_nowhere(self) -> None:
        """#4203: no job that gates a run installs ``latest`` on macOS, so a build for Linux alone moves it."""
        sources = set_status(as_of_the_file(snapshot()), '3.16', 'bugfix')
        add_build(sources, '3.16.0', True, EVERYWHERE[:3])
        _, plan, _ = plan_for(self, sources)
        self.assertEqual(plan['latest'], ['3.15', '3.16'])
        self.assertFalse(any('`latest` stays older' in text for text in notes(plan, 'warning')), plan['notes'])
        # #3133: no supported leg runs on macOS, where the conda jobs' legs did.
        self.assertFalse(any('supported 3.16' in text for text in notes(plan, 'warning')), plan['notes'])

    def test_latest_waits_for_each_bugfix_branch_above_it(self) -> None:
        """Each newer bugfix branch without a ``latest`` build is passed over, newest first, with a warning; with
        none to fall back to, the plan is refused."""
        sources = set_status(set_status(as_of_the_file(snapshot()), '3.16', 'bugfix'), '3.17', 'bugfix')
        add_build(sources, '3.16.0', True, NO_26_04)
        result = updater().compute_cpython(frozen()['versions']['cpython'], context(sources))
        self.assertEqual(result.latest, '3.15')
        self.assertEqual([note.text.split(' ')[0] for note in result.notes if '`latest` stays older' in note.text],
                         ['3.17', '3.16'])
        for info in sources['release-cycle'].values():
            if info.get('status') == 'bugfix':
                info['status'] = 'security'
        set_status(sources, '3.17', 'bugfix')
        with self.assertRaisesRegex(ValueError, 'no bugfix branch has a stable build on every label that installs '
                                                'latest'):
            updater().compute_cpython(frozen()['versions']['cpython'], context(sources))

    def test_pypy_follows_its_newest_stable_release(self) -> None:
        """A line the newest release drops is KTLO; one only in a numbered pre-release is held; a nightly is not."""
        sources = snapshot()
        sources['pypy'] = [release for release in sources['pypy']
                           if not (release['pypy_version'] == '8.0.0' and release['python_version'].startswith('3.11'))]
        linux = [{'filename': 'pypy.tar.bz2', 'arch': 'x64', 'platform': 'linux'}]
        sources['pypy'] += [{'pypy_version': '8.1.0rc1', 'python_version': '3.13.1', 'stable': False, 'files': linux},
                            {'pypy_version': 'nightly', 'python_version': '3.14', 'stable': False, 'files': linux}]
        result = updater().compute_pypy(frozen()['versions']['pypy'], context(sources))
        self.assertEqual(result.entries, {'pypy3.10': {'tier': 'ktlo'}, 'pypy3.11': {'tier': 'ktlo'},
                                          'pypy3.12': {'tier': 'supported'}, 'pypy3.13': {'tier': 'pre-release'}})
        self.assertEqual(result.reasons['pypy3.11'], 'not in PyPy 8.0.0; its newest stable build is PyPy 7.3.23')
        _, plan, _ = plan_for(self, sources)
        self.assertEqual(changes(plan), {'pypy3.11': ({'tier': 'supported'}, {'tier': 'ktlo'}),
                                         'pypy3.12': (None, {'tier': 'supported'})})
        self.assertIn(['PyPI distribution for Python pypy3.11', 'PyPI distribution for Python pypy3.11 (KTLO)'],
                      plan['renamed'])
        self.assertEqual(len(notes(plan, 'held')), 1)

    def test_pypy_releases_are_ordered_as_numbers(self) -> None:
        """PyPy 8.10.0 follows 8.9.0, as the newest stable release and as the newest build of its line."""
        sources = as_of_the_file(snapshot())
        linux = [{'filename': 'pypy.tar.bz2', 'arch': 'x64', 'platform': 'linux'}]
        sources['pypy'] += [{'pypy_version': pypy, 'python_version': python, 'stable': True, 'files': linux}
                            for pypy, python in (('8.9.0', '3.13.1'), ('8.10.0', '3.13.2'))]
        result = updater().compute_pypy(frozen()['versions']['pypy'], context(sources))
        self.assertEqual(result.entries, {'pypy3.10': {'tier': 'ktlo'}, 'pypy3.11': {'tier': 'ktlo'},
                                          'pypy3.13': {'tier': 'supported'}})
        self.assertEqual((result.reasons['pypy3.11'], result.reasons['pypy3.13']),
                         ('not in PyPy 8.10.0; its newest stable build is PyPy 8.0.0',
                          'in PyPy 8.10.0, the newest stable release'))

    def test_an_end_of_life_version_the_file_does_not_list_is_not_added(self) -> None:
        """3.6 and older are end-of-life; 3.6's builds are for retired images, 3.5's too."""
        sources = add_build(as_of_the_file(snapshot()), '3.6.15', True, (('linux', '24.04', 'x64'),))
        result = updater().compute_cpython(frozen()['versions']['cpython'], context(sources))
        self.assertNotIn('3.6', result.entries)
        self.assertNotIn('3.5', result.entries)

    def test_a_dropped_version_with_builds_left_is_not_re_added(self) -> None:
        """3.7 is below ``requires-python`` (#2051) and off the file by hand, while setup-python still builds it."""
        sources = add_build(as_of_the_file(snapshot()), '3.7.17', True, (('linux', '24.04', 'x64'),))
        current = {version: entry for version, entry in frozen()['versions']['cpython'].items()
                   if version != '3.7'}
        result = updater().compute_cpython(current, context(sources))
        self.assertNotIn('3.7', result.entries)
        self.assertIn('3.8', result.entries)

    def test_what_the_rules_cannot_read_is_refused_by_name(self) -> None:
        module, current = updater(), frozen()['versions']
        cases = {
            'an unknown status': (lambda sources: set_status(sources, '3.16', 'retired'), module.compute_cpython,
                                  'cpython', "CPython 3.16: unknown status 'retired'"),
            'a listed version python.org does not know': (lambda sources: sources['release-cycle'].pop('3.11'),
                                                          module.compute_cpython, 'cpython',
                                                          "CPython 3.11 is not in python.org's release cycle"),
            'no stable PyPy': (lambda sources: sources.update(pypy=[]), module.compute_pypy, 'pypy',
                               'PyPy lists no stable Linux x64 release'),
        }
        for label, (change, compute, implementation, reason) in cases.items():
            with self.subTest(case=label):
                sources = as_of_the_file(snapshot())
                change(sources)
                rules = context(sources)
                with self.assertRaisesRegex(ValueError, f'^{re.escape(reason)}$'):
                    compute(current[implementation], rules)

    def test_a_stable_pypy_for_macos_alone_is_no_release_to_follow(self) -> None:
        """Beside a Linux pre-release, too: neither is a stable Linux x64 build to follow."""
        sources = as_of_the_file(snapshot())
        sources['pypy'] = [{'pypy_version': '8.1.1', 'python_version': '3.12.12', 'stable': True,
                            'files': [{'platform': 'darwin', 'arch': 'arm64'}]},
                           {'pypy_version': '8.2.0rc1', 'python_version': '3.13.0', 'stable': False,
                            'files': [{'platform': 'linux', 'arch': 'x64'}]}]
        rules = context(sources)
        with self.assertRaisesRegex(ValueError, '^PyPy lists no stable Linux x64 release$'):
            updater().compute_pypy(frozen()['versions']['pypy'], rules)

    def test_a_runner_the_labels_cannot_be_read_from_is_refused_by_name(self) -> None:
        """Each ``runs-on`` no label is read from, and a tree with no job installing the tiers.

        A job whose ``os`` axis lists an input runs where its dispatcher chooses and
        is skipped (#2125), so alone it leaves no job installing the tiers, as jobs
        installing pins alone do.

        """
        setup = [{'uses': 'actions/setup-python@x', 'with': {'python-version': '${{ matrix.python-version }}'}}]
        none = 'found no job installing the tiers, or none installing latest'
        cases = {
            'an expression': ({'runs-on': '${{ inputs.runner }}', 'steps': setup},
                              "w.yml j runs on '${{ inputs.runner }}', which this cannot read"),
            'an os axis from an input': ({'runs-on': '${{ matrix.os }}', 'steps': setup,
                                          'strategy': {'matrix': {'os': '${{ fromJSON(inputs.os) }}'}}},
                                         'w.yml j runs on matrix.os, which is not a literal list'),
            'an os axis listing an input': ({'runs-on': '${{ matrix.os }}', 'steps': setup, 'strategy': {
                'matrix': {'os': ['ubuntu-latest', '${{ inputs.os }}']}}}, none),
            'no job installs from the file': ({'runs-on': 'ubuntu-latest', 'steps': [
                {'uses': 'actions/setup-python@x', 'with': {'python-version': '3.13'}}]}, none),
        }
        for label, (job, reason) in cases.items():
            with self.subTest(case=label), self.assertRaisesRegex(ValueError, f'^{re.escape(reason)}$'):
                updater().workflow_labels({'w.yml': {'jobs': {'j': job}}})

    def test_a_runs_on_expression_is_refused_beside_a_job_it_can_read(self) -> None:
        """Left out, its runner's builds would go unchecked."""
        setup = [{'uses': 'actions/setup-python@x', 'with': {'python-version': '${{ matrix.python-version }}'}}]
        jobs = {'tests': {'runs-on': 'ubuntu-latest', 'steps': setup},
                'other': {'runs-on': '${{ inputs.runner }}', 'steps': setup}}
        with self.assertRaisesRegex(ValueError, '^' + re.escape("w.yml other runs on '${{ inputs.runner }}', "
                                                                'which this cannot read') + '$'):
            updater().workflow_labels({'w.yml': {'jobs': jobs}})

    def test_a_reference_ending_at_no_output_of_the_script_reads_nothing(self) -> None:
        """A job output read through ``fromJSON`` or written as no expression, or a step running another command,
        holds no output of the script: a job installing ``latest`` from it installs nothing from the file, and
        legs named from it are refused by name (#4307)."""
        module = updater()
        name, job_id = module.REQUIRED_JOB
        setup = {'uses': 'actions/setup-python@x', 'with': {'python-version': '${{ matrix.python-version }}'}}

        def workflows(form: 'str', run: 'str') -> 'dict[str, Any]':
            # ``python-versions`` runs ``run`` as step ``read`` and hands on each output ``form`` reads.
            hands_on = {'runs-on': 'ubuntu-latest', 'steps': [{'id': 'read', 'run': run}],
                        'outputs': {output: form % output for output in ('latest', 'compatibility')}}
            latest = {'runs-on': 'ubuntu-latest', 'steps': [{'uses': 'actions/setup-python@x', 'with': {
                'python-version': '${{ needs.python-versions.outputs.latest }}'}}]}
            legs = {'name': 'Compat Python ${{ matrix.python-version }}', 'runs-on': 'ubuntu-22.04', 'steps': [setup],
                    'strategy': {'matrix': '${{ fromJSON(needs.python-versions.outputs.compatibility) }}'}}
            return {name: {'jobs': {'python-versions': hands_on, 'latest': latest, job_id: legs}}}

        values = {'latest': '3.12', 'compatibility': '{"python-version": ["3.11", "3.12"]}'}
        read = '${{ steps.read.outputs.%s }}'
        self.assertEqual(module.workflow_labels(workflows(read, module.SCRIPT_STEP)),
                         {'default': ['ubuntu-22.04'], 'supported': ['ubuntu-22.04'], 'latest': ['ubuntu-latest']})
        self.assertEqual(module.required_contexts(workflows(read, module.SCRIPT_STEP), values),
                         ['Required checks passed', 'Compat Python 3.11', 'Compat Python 3.12'])
        cases = {
            'a job output read through fromJSON': ('${{ fromJSON(steps.read.outputs.%s) }}', module.SCRIPT_STEP),
            'a job output that is no expression': ('steps.read.outputs.%s', module.SCRIPT_STEP),
            'a step running another command': (read, 'python3 util/python_versions.py'),
        }
        for label, (form, run) in cases.items():
            with self.subTest(case=label):
                with self.assertRaisesRegex(ValueError, '^found no job installing the tiers, or none installing '
                                                        'latest$'):
                    module.workflow_labels(workflows(form, run))
                with self.assertRaisesRegex(ValueError, f'^{re.escape(f"{name} {job_id}")} names its legs from no '
                                                        'matrix the tier file writes$'):
                    module.required_contexts(workflows(form, run), values)

    def test_each_implementation_is_one_entry(self) -> None:
        """Another implementation is one more source and entry here, and its spelling in python_versions.py.

        Bar GraalPy, which is experimental only (#1660): no source here rates it.

        """
        module = updater()
        self.assertEqual(set(module.IMPLEMENTATIONS), set(module.pv.SPELLING) - {'graalpy'})
        self.assertTrue(module.pv.experimental_only('graalpy', 'graalpy-25.4'))
        for name, implementation in module.IMPLEMENTATIONS.items():
            with self.subTest(implementation=name):
                self.assertLessEqual(set(implementation.sources), set(module.SOURCES))
        self.assertEqual({name: source.filename for name, source in module.SOURCES.items()},
                         {name: source.filename for name, source in module.SOURCES.items()
                          if (FIXTURES / source.filename).is_file()})
        self.assertEqual({source.url for source in module.SOURCES.values()}, {
            'https://peps.python.org/api/release-cycle.json',
            'https://downloads.python.org/pypy/versions.json',
            'https://raw.githubusercontent.com/actions/python-versions/main/versions-manifest.json',
            'https://raw.githubusercontent.com/actions/runner-images/main/README.md',
        })


###############################################################################
# The matrix expansion
###############################################################################


class TestTheMatrixExpansion(test_python_versions_1660.TestTheMatrixExpansion):
    """The updater's ``expand()`` runs the cases :func:`~tests.project.test_python_versions_1660.legs` does,
    and its ``axes()`` keys a leg by the base axes alone."""

    def expand(self, spec: 'dict[str, Any]') -> 'list[dict[str, Any]]':
        return updater().expand(spec)

    def test_neither_include_nor_exclude_is_an_axis(self) -> None:
        """GitHub's exclude example, given an ``include`` too, has its three axes; an include-only matrix has none."""
        self.assertEqual(updater().axes({'os': ['macos-latest', 'windows-latest'], 'version': [12, 14, 16],
                                         'environment': ['staging', 'production'],
                                         'include': [{'os': 'ubuntu-latest'}],
                                         'exclude': [{'os': 'windows-latest', 'version': 16}]}),
                         ('os', 'version', 'environment'))
        self.assertEqual(updater().axes({'include': [{'site': 'production'}, {'datacenter': 'site-b'}]}), ())

    def test_a_leg_is_keyed_and_named_by_its_base_axes(self) -> None:
        """``leg_names()`` keys each leg of a matrix reading the script by its axes and ``part``, never ``exclude``,
        and a name's ``matrix.K || 'A'`` falls back to ``A`` where the leg has no ``K``."""
        module = updater()
        workflows = {'w.yml': {'jobs': {
            'versions': {'outputs': {'supported': '${{ steps.tiers.outputs.supported }}'},
                         'steps': [{'id': 'tiers', 'run': module.SCRIPT_STEP}]},
            'test': {'name': "py ${{ matrix.python-version }} part ${{ matrix.part || 'whole' }}", 'needs': ['versions'],
                     'strategy': {'matrix': {'python-version': '${{ fromJSON(needs.versions.outputs.supported) }}',
                                             'exclude': [{'python-version': '3.12'}],
                                             'include': [{'python-version': '3.13', 'part': 2}]}}},
        }}}
        self.assertEqual(module.leg_names(workflows, {'supported': '["3.11", "3.12", "3.13"]'}), {('w.yml', 'test'): {
            (('python-version', '3.11'), ('part', None)): 'py 3.11 part whole',
            (('python-version', '3.13'), ('part', 2)): 'py 3.13 part 2',
        }})
        with self.assertRaisesRegex(ValueError, 'cannot evaluate'):
            module.render_name('${{ matrix.part == 2 }}', {'part': 2})


###############################################################################
# The rewrite
###############################################################################


class TestTheRewrite(unittest.TestCase):
    """The tier file keeps its comments and layout; the prose follows it; nothing else moves."""

    def test_a_command_is_required(self) -> None:
        """#4360: a command line naming no command exits 2, before the tree is read."""
        root = scratch(self, regenerate=False)
        before = {path: path.read_bytes() for path in sorted(root.rglob('*')) if path.is_file()}
        with self.assertRaises(SystemExit) as caught, contextlib.redirect_stderr(io.StringIO()):
            run_main(root, [])
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual({path: path.read_bytes() for path in sorted(root.rglob('*')) if path.is_file()}, before)

    def test_an_unchanged_tier_file_renders_byte_for_byte(self) -> None:
        """The checkout's tier file, and :data:`FROZEN`."""
        module = updater()
        for path in (ROOT / module.TIER_FILE, FROZEN):
            text = path.read_bytes().decode('utf-8')
            data = module.validate(text)
            with self.subTest(path=path.name):
                self.assertEqual(module.render_tier_file(text, data['latest'], data['versions']), text)

    def test_a_tier_file_ending_in_an_entry_renders_byte_for_byte(self) -> None:
        """A scratch tier file ending in an entry line, in LF and in CRLF, with a final line ending or
        without one, which the checkout's tier file, ending in ``[[exemptions]]``, never shows (#4223)."""
        module, data = updater(), frozen()
        text = FROZEN.read_text(encoding='utf-8')
        lf = text[:text.index('\n\n', text.index('[versions.pypy]')) + 1]
        crlf = lf.replace('\n', '\r\n')
        texts = {'LF': lf, 'CRLF': crlf, 'LF, no final newline': lf[:-1], 'CRLF, no final newline': crlf[:-2]}
        for label, body in texts.items():
            with self.subTest(file=label):
                self.assertEqual(module.render_tier_file(body, data['latest'], data['versions']).encode('utf-8'),
                                 body.encode('utf-8'))

    def test_a_version_written_after_a_last_line_without_an_ending_gives_it_its_blocks(self) -> None:
        """The last line takes its block's line ending, LF or CRLF, as the new version's line does (#4223)."""
        module, data = updater(), frozen()
        text = FROZEN.read_text(encoding='utf-8')
        lf = text[:text.index('\n\n', text.index('[versions.pypy]')) + 1]
        versions = copy.deepcopy(data['versions'])
        versions['pypy']['pypy3.13'] = {'tier': 'supported'}
        for ending in ('\n', '\r\n'):
            body = lf.replace('\n', ending)
            with self.subTest(ending=ending):
                self.assertEqual(module.render_tier_file(body[:-len(ending)], data['latest'], versions),
                                 f'{body}"pypy3.13" = {{ tier = "supported" }}{ending}')

    def test_a_no_change_run_writes_nothing(self) -> None:
        """The whole command, ``--write`` and ``--out`` included, over a scratch tree."""
        root = scratch(self)
        before = {path: (root / path).read_bytes() for path in updater().TARGETS}
        sources = save_sources(self, as_of_the_file(snapshot()))
        out, output = root / 'proposal', root / 'github-output'
        status, printed = run_main(root, ['update', '--sources', str(sources), '--write', '--out', str(out),
                                          '--github-output'], output)
        self.assertEqual(status, 0, printed)
        self.assertEqual({path: (root / path).read_bytes() for path in updater().TARGETS}, before)
        self.assertEqual(json.loads((out / 'plan.json').read_text(encoding='utf-8'))['changed_files'], [])
        self.assertFalse((out / 'files').exists())
        self.assertIn('changed=false\npublish=false\n', output.read_text(encoding='utf-8'))

    def test_the_log_names_each_ruleset_to_edit(self) -> None:
        """``update`` prints each required context to change, with both rulesets that require it (#3093)."""
        sources = save_sources(self, set_status(as_of_the_file(snapshot()), '3.11', 'end-of-life'))
        status, printed = run_main(scratch(self), ['update', '--sources', str(sources)])
        self.assertEqual(status, 0, printed)
        self.assertIn('\nrulesets 23497679 and 28079111: remove Compat Python 3.11\n', printed)

    def test_legs_read_through_no_output_of_the_script_are_one_error(self) -> None:
        """Each way the compatibility legs' matrix ends at no output of the script stops ``update`` by name (#4307)."""
        root = scratch(self)
        path = root / updater().WORKFLOW_DIR / updater().REQUIRED_JOB[0]
        text = path.read_text(encoding='utf-8')
        sources = save_sources(self, as_of_the_file(snapshot()))
        read = 'compatibility: ${{ steps.read.outputs.compatibility }}'
        cases = {
            'a job output read through fromJSON': (read,
                                                   'compatibility: ${{ fromJSON(steps.read.outputs.compatibility) }}'),
            'a job output that is no expression': (read, 'compatibility: steps.read.outputs.compatibility'),
            'a step running another command': (f'run: {updater().SCRIPT_STEP}', 'run: python3 util/python_versions.py'),
        }
        for label, (old, new) in cases.items():
            with self.subTest(case=label):
                self.assertEqual(text.count(old), 1)
                path.write_text(text.replace(old, new), encoding='utf-8')
                self.assertEqual(run_main(root, ['update', '--sources', str(sources)]),
                                 (1, '::error title=Cannot update the Python version tiers::ValueError: '
                                     f'{" ".join(updater().REQUIRED_JOB)} names its legs from no matrix the tier '
                                     'file writes\n'))

    def test_a_second_run_after_a_change_writes_nothing(self) -> None:
        sources = three_eleven_ends_and_three_sixteen_ships(snapshot())
        root, plan, _ = plan_for(self, sources, write=True)
        self.assertTrue(plan['changed_files'])
        again, texts = updater().compute_plan(root, sources)
        self.assertEqual((again['changes'], texts), ([], {}))

    def test_comments_exemptions_and_layout_survive_a_change(self) -> None:
        _, _, texts = plan_for(self, three_eleven_ends_and_three_sixteen_ships(snapshot()))
        old = FROZEN.read_text(encoding='utf-8').splitlines()
        new = texts['.github/python-versions.toml'].splitlines()
        entry = updater().ENTRY
        self.assertEqual([line for line in new if not entry.match(line) and not line.startswith('latest = ')],
                         [line for line in old if not entry.match(line) and not line.startswith('latest = ')])
        self.assertEqual([line for line in new if entry.match(line)], [
            '"3.7" = { tier = "ktlo", runner = "ubuntu-22.04" }',
            '"3.8" = { tier = "ktlo", runner = "ubuntu-24.04" }',
            '"3.9" = { tier = "ktlo", runner = "ubuntu-24.04" }',
            '"3.10" = { tier = "ktlo" }',
            '"3.11" = { tier = "ktlo" }',
            '"3.12" = { tier = "supported" }',
            '"3.13" = { tier = "supported" }',
            '"3.14" = { tier = "supported" }',
            '"3.15" = { tier = "supported" }',
            '"3.16" = { tier = "supported" }',
            '"pypy3.10" = { tier = "ktlo" }',
            '"pypy3.11" = { tier = "supported" }',
            '"pypy3.12" = { tier = "supported" }',
        ])
        self.assertEqual(updater().validate(texts['.github/python-versions.toml'])['exemptions'],
                         frozen()['exemptions'])

    def test_an_inline_comment_on_a_changed_entry_is_kept(self) -> None:
        module = updater()
        text = FROZEN.read_text(encoding='utf-8').replace(
            '"3.11" = { tier = "supported" }', '"3.11" = { tier = "supported" }  # until 2027-10')
        data = frozen()
        versions = copy.deepcopy(data['versions'])
        versions['cpython']['3.11'] = {'tier': 'ktlo'}
        self.assertIn('"3.11" = { tier = "ktlo" }  # until 2027-10\n',
                      module.render_tier_file(text, data['latest'], versions))

    def test_a_kept_stray_entry_and_a_missing_table_are_refused_by_name(self) -> None:
        """An entry below a comment in its table is outside the block rewritten.

        One the rewrite keeps is written twice, which :mod:`tomllib` refuses: that is
        refused as the entry outside its block, naming the file, with the
        :exc:`tomllib.TOMLDecodeError` as its cause. One it drops reaches the
        line-block check, as the next test shows.

        """
        module, data = updater(), frozen()
        text = FROZEN.read_text(encoding='utf-8')
        self.assertEqual(text.count('[versions.pypy]\n'), 1)
        stray = text.replace('[versions.pypy]\n', '[versions.pypy]\n# a comment in the block\n')
        outside = f'{module.TIER_FILE}: a version entry sits outside the line block below its table'
        tables = f"{module.TIER_FILE} has tables for ['cpython', 'pypy'], not ['cpython', 'graalpy', 'pypy']"
        cases = {
            'a kept stray entry': (stray, data['versions'], outside, tomllib.TOMLDecodeError),
            'a missing table': (text, dict(data['versions'], graalpy={}), tables, type(None)),
        }
        for label, (body, versions, reason, cause) in cases.items():
            with self.subTest(case=label):
                with self.assertRaisesRegex(ValueError, f'^{re.escape(reason)}$') as caught:
                    module.render_tier_file(body, data['latest'], versions)
                self.assertIsInstance(caught.exception.__cause__, cause)

    def test_an_entry_left_outside_its_block_is_refused_by_name(self) -> None:
        """pypy3.13 replaces the PyPy entries, whose lines below a comment are outside the
        block rewritten: the file written would list them beside it."""
        module, data = updater(), frozen()
        stray = FROZEN.read_text(encoding='utf-8').replace('[versions.pypy]\n',
                                                           '[versions.pypy]\n# a comment in the block\n')
        versions = dict(data['versions'], pypy={'pypy3.13': {'tier': 'supported'}})
        with self.assertRaisesRegex(ValueError, f'^{re.escape(module.TIER_FILE)}: a version entry sits outside the '
                                                'line block below its table$'):
            module.render_tier_file(stray, data['latest'], versions)

    def test_a_latest_line_it_cannot_rewrite_is_refused_by_name_where_latest_moves(self) -> None:
        """Single quotes, or no spaces round ``=``, are TOML but no line it rewrites: kept while latest stays, and
        refused, naming the line it looks for, once latest moves (#4223)."""
        module, data = updater(), frozen()
        text = FROZEN.read_text(encoding='utf-8')
        line = f'latest = "{data["latest"]}"'
        self.assertEqual(text.count(line), 1)
        refusal = f'{module.TIER_FILE} has no line spelt latest = "<version>" to write 3.14 on'
        for spelling in (f"latest = '{data['latest']}'", f'latest="{data["latest"]}"'):
            body = text.replace(line, spelling)
            with self.subTest(spelling=spelling):
                self.assertEqual(module.render_tier_file(body, data['latest'], data['versions']), body)
                with self.assertRaisesRegex(ValueError, f'^{re.escape(refusal)}$'):
                    module.render_tier_file(body, '3.14', data['versions'])

    def test_a_moved_latest_keeps_what_follows_it_on_its_line(self) -> None:
        """What follows the version on the ``latest`` line, a comment here, stays when the version is rewritten
        (#4224)."""
        module, data = updater(), frozen()
        text = FROZEN.read_text(encoding='utf-8')
        line = f'latest = "{data["latest"]}"'
        self.assertEqual(text.count(line), 1)
        self.assertNotEqual(data['latest'], '3.14')
        body = text.replace(line, f'{line}  # the newest bugfix branch')
        self.assertEqual(module.render_tier_file(body, '3.14', data['versions']),
                         body.replace(f'{line}  #', 'latest = "3.14"  #'))

    def test_the_regenerated_tree_passes_the_audit(self) -> None:
        """The prose the audit pins, against the scratch tree, before and after the prose is rewritten.

        With only the tier file moved, the audit fails, so it reads the scratch
        tree; with everything the script writes, it passes.
        """
        sources = three_eleven_ends_and_three_sixteen_ships(snapshot())
        root, plan, texts = plan_for(self, sources)
        tier_file = root / '.github' / 'python-versions.toml'
        tier_file.write_text(texts['.github/python-versions.toml'], encoding='utf-8')
        stale = run_prose_audit(root)
        self.assertFalse(stale.wasSuccessful(), 'the audit does not read the scratch tree')
        for path, text in texts.items():
            (root / path).write_text(text, encoding='utf-8')
        result = run_prose_audit(root)
        self.assertEqual(result.testsRun, stale.testsRun)
        self.assertTrue(result.wasSuccessful(),
                        '\n'.join(text for _, text in result.failures + result.errors))
        # #1747: and `pypcap-parity`, which 3.11 leaving empties, for the owner to retire.
        self.assertEqual([note for note in notes(plan, 'manual')
                          if 'ktlo_311' not in note and note not in plan['retire']], [])

    def test_every_claim_and_rewriter_matches_once_on_main(self) -> None:
        """So a reworded sentence fails here, not as a silent skip in a weekly run."""
        module = updater()
        workflows = module.load_workflows(ROOT)
        data = module.pv.load()
        values = module.pv.outputs(data)
        facts = module.make_facts(data, values, workflows)
        for path in module.TARGETS:
            if path == module.TIER_FILE:
                continue
            text = (ROOT / path).read_text(encoding='utf-8')
            with self.subTest(path=path):
                rewritten, problems = module.apply_claims(text, module.CLAIMS.get(path, ()), facts)
                for rewrite in module.REWRITERS.get(path, ()):
                    rewritten, more = rewrite(rewritten, facts)
                    problems += more
                self.assertEqual(problems, [])
                self.assertEqual(rewritten, text)

    def test_the_security_policy_names_each_blocking_pypy_version(self) -> None:
        """PyPy's supported legs block too (#3048), so SECURITY.md names each, as PyPy's tier moves."""
        module = updater()
        root, _, texts = plan_for(self, three_eleven_ends_and_three_sixteen_ships(snapshot()))
        before = module.prose_view((root / 'SECURITY.md').read_text(encoding='utf-8'))[0]
        self.assertIn('blocking tier: CPython 3.11 through 3.15, and PyPy 3.11.', before)
        after = module.prose_view(texts['SECURITY.md'])[0]
        self.assertIn('blocking tier: CPython 3.12 through 3.16, and PyPy 3.11 and 3.12.', after)
        self.assertEqual(module.listed(['pypy3.11', 'pypy3.12', 'pypy3.13']), ('3.11, 3.12 and 3.13',))

    def test_a_claim_rewrites_each_group_and_never_spans_a_break(self) -> None:
        """A claim states versions: never a count or its spelt-out word (#1811), nor a line number (#2165)."""
        module = updater()
        claim = module.Claim(r'(3\.\d+) to (3\.\d+)', lambda facts: ('3.12', '3.16'))
        self.assertEqual(module.apply_claims('Tests 3.11 to 3.15.', [claim], {}), ('Tests 3.12 to 3.16.', []))
        self.assertEqual(module.apply_claims('# tests 3.11 to\n# 3.15', [claim], {}), ('# tests 3.12 to\n# 3.16', []))
        broken = module.Claim(r'(to 3\.\d+)', lambda facts: ('x',))
        self.assertEqual(module.apply_claims('to\n3.15', [broken], {})[1], [
            '`(to 3\\.\\d+)` group 1 spans a line break'])
        self.assertEqual(module.apply_claims('none', [claim], {})[1], ['`(3\\.\\d+) to (3\\.\\d+)` matches 0 times'])
        self.assertFalse(hasattr(module, 'Word'), 'a count claim is back; #1103 rules counts out of the prose')

    def test_a_claim_it_cannot_rewrite_is_a_problem_and_the_text_is_kept(self) -> None:
        """A sentence twice, or a tier no sentence can state, is said by its exact text: never a silent skip."""
        module = updater()
        ranged = module.Claim(r'(3\.\d+) to (3\.\d+)', lambda facts: module.span(facts['supported']))
        named = module.Claim(r'PyPy (3\.\d+)\.', lambda facts: module.listed(facts['pypy-supported']))
        facts = {'supported': ['3.11', '3.12'], 'pypy-supported': ['pypy3.11']}
        self.assertEqual(module.apply_claims('3.10 to 3.11; PyPy 3.10.', [ranged, named], facts),
                         ('3.11 to 3.12; PyPy 3.11.', []))
        unstated = 'cannot state a tier that is empty or has a gap'
        cases = {
            'a sentence twice': ('3.11 to 3.15, 3.11 to 3.15', ranged, facts,
                                 '`(3\\.\\d+) to (3\\.\\d+)` matches 2 times'),
            'a tier with a gap': ('3.11 to 3.15', ranged, dict(facts, supported=['3.11', '3.13']),
                                  f'`(3\\.\\d+) to (3\\.\\d+)` {unstated}'),
            'an empty tier': ('PyPy 3.11.', named, dict(facts, **{'pypy-supported': []}),
                              f'`PyPy (3\\.\\d+)\\.` {unstated}'),
        }
        for label, (text, claim, given, problem) in cases.items():
            with self.subTest(case=label):
                self.assertEqual(module.apply_claims(text, [claim], given), (text, [problem]))

    def test_a_list_it_cannot_rewrite_is_a_problem_and_the_text_is_kept(self) -> None:
        """The classifiers, the required-contexts rows and the bug report's line, each said by its exact text."""
        module = updater()
        facts = {'latest': '3.12', 'supported': ['3.11', '3.12']}
        classifiers = ''.join(f'    "Programming Language :: Python :: {version}",\n' for version in facts['supported'])
        rows = ''.join(f'   * - ``Compat Python {version}``\n'
                       f'     - job ``compatibility``, matrix leg ``{version}``\n'
                       f'     - ``python-compatibility.yml``, key ``"{version}"`` of ``.github/python-versions.toml``\n'
                       for version in facts['supported'])
        # latest, the middle supported version and the oldest, each once.
        bug_line = 'Python Version: [e.g. 3.12, 3.11]\n'
        for rewrite, text in ((module.rewrite_classifiers, classifiers), (module.rewrite_compat_rows, rows),
                              (module.rewrite_bug_template, bug_line)):
            with self.subTest(rewrite=rewrite.__name__, text='as written'):
                self.assertEqual(rewrite(text, facts), (text, []))
        split = classifiers.replace(',\n', ',\n    "Typing :: Typed",\n', 1)
        split_rows = rows.replace('   * - ``Compat Python 3.12', '   * - ``Unit Tests``\n   * - ``Compat Python 3.12')
        unrun = 'the version classifiers are not one run of lines'
        no_rows = 'the required-contexts table has no run of `Compat Python` rows'
        matches = 'the Python Version line matches'
        for rewrite, text, problem in ((module.rewrite_classifiers, 'x\n', unrun),
                                       (module.rewrite_classifiers, split, unrun),
                                       (module.rewrite_compat_rows, 'x\n', no_rows),
                                       (module.rewrite_compat_rows, split_rows, no_rows),
                                       (module.rewrite_bug_template, 'x\n', f'{matches} 0 times'),
                                       (module.rewrite_bug_template, bug_line * 2, f'{matches} 2 times')):
            with self.subTest(rewrite=rewrite.__name__, text=text):
                self.assertEqual(rewrite(text, facts), (text, [problem]))

    def test_no_file_under_workflows_is_written_or_restates_a_tier(self) -> None:
        """An App token needs ``workflows: write`` to push a workflow change, and ``pr``'s has none.

        So the script writes no workflow, :func:`publish` refuses one, and the
        workflow comments name the tiers rather than restate them; a
        restatement would go stale on the first tier move.
        """
        module = updater()
        self.assertFalse([path for path in module.TARGETS if path.startswith('.github/workflows/')])
        with self.assertRaisesRegex(ValueError, 'not a file this script writes'):
            module.check_targets(['.github/workflows/unit-tests.yml'])
        with self.assertRaisesRegex(ValueError, 'not a file this script writes'):
            module.check_targets(['setup.py'])
        restated = re.compile('|'.join((
            r'sweep\s+3\.\d+-3\.\d+', r'KTLO legs 3\.\d+-3\.\d+', r"`test` job's Python 3\.\d+ leg",
            r'\(unit tier, Python 3\.\d+,', r'keeps only on the 3\.\d+ leg', r'against the \d+ expected',
            r'\d+-leg ``conda`` matrix', r'only \d+ of \d+ legs', r'\w+ for `Compat Python 3\.\d+`-`3\.\d+`',
            r'requires (?:one|two|three|four|five|six|seven|eight|nine|ten) contexts',
        )))
        for path in sorted((ROOT / '.github' / 'workflows').glob('*.yml')):
            view, _ = module.prose_view(path.read_text(encoding='utf-8'))
            with self.subTest(workflow=path.name):
                self.assertEqual([match.group(0) for match in restated.finditer(view)], [])


#: :data:`FROZEN` with one experimental build of each kind (#1660), the CPython one
#: carrying an inline comment, so "as written" is checked byte for byte.
FREE_THREADED = '"3.14t" = { tier = "experimental" }  # free-threaded, hand-kept\n'
GRAALPY = '\n# GraalPy, hand-kept.\n[versions.graalpy]\n"graalpy-25.4" = { tier = "experimental" }\n'


def with_experimental(text: 'str') -> 'str':
    """A tier file's text with :data:`FREE_THREADED` after CPython's last line and :data:`GRAALPY` after PyPy's."""
    for anchor, added in (('"3.15" = { tier = "supported" }\n', FREE_THREADED),
                          ('"pypy3.11" = { tier = "supported" }\n', GRAALPY)):
        if text.count(anchor) != 1:
            raise AssertionError(f'{anchor!r} is not one line of the tier file')
        text = text.replace(anchor, anchor + added)
    return text


class TestTheExperimentalEntriesAreHandKept(unittest.TestCase):
    """#1660: no source rates free-threaded CPython or GraalPy, so every recompute keeps them as written."""

    def scratch(self) -> 'pathlib.Path':
        """:func:`scratch` with :func:`with_experimental` applied to :data:`FROZEN`, the prose regenerated."""
        root = scratch(self, regenerate=False)
        tier_file = root / updater().TIER_FILE
        tier_file.write_text(with_experimental(FROZEN.read_text(encoding='utf-8')), encoding='utf-8')
        plan, texts = updater().compute_plan(root, as_of_the_file(snapshot()))
        self.assertEqual(plan['changes'], [])
        self.assertNotIn(updater().TIER_FILE, texts)
        for path, text in texts.items():
            (root / path).write_bytes(text.encode('utf-8'))
        return root

    def test_a_run_that_changes_nothing_writes_nothing(self) -> None:
        root = self.scratch()
        plan, texts = updater().compute_plan(root, as_of_the_file(snapshot()))
        self.assertEqual((plan['changes'], texts, plan['notes']), ([], {}, []))
        # No leg count is read back (#1811); the fact that matters is that the hand-kept
        # entries are experimental.yml's legs and no Unit Tests job's.
        module = updater()
        values = module.pv.outputs(module.validate((root / module.TIER_FILE).read_text(encoding='utf-8')))
        found = {job: {leg.get('python-version') for leg in legs}
                 for job, legs in module.matrix_legs(module.load_workflows(root), values).items()}
        hand_kept = {'3.14t', 'graalpy-25.4'}
        self.assertEqual(found[('experimental.yml', 'experimental')], hand_kept)
        self.assertEqual({job: versions & hand_kept for job, versions in found.items()
                          if job[0] == 'unit-tests.yml' and versions & hand_kept}, {})

    def test_a_tier_move_keeps_them_byte_for_byte_after_the_computed_versions(self) -> None:
        root = self.scratch()
        before = (root / updater().TIER_FILE).read_text(encoding='utf-8')
        plan, texts = updater().compute_plan(root, three_eleven_ends_and_three_sixteen_ships(snapshot()))
        self.assertEqual(changes(plan), {'3.11': ({'tier': 'supported'}, {'tier': 'ktlo'}),
                                         '3.16': (None, {'tier': 'supported'}),
                                         'pypy3.12': (None, {'tier': 'supported'})})
        after = texts[updater().TIER_FILE]
        self.assertIn('"3.16" = { tier = "supported" }\n' + FREE_THREADED, after)
        self.assertIn('"pypy3.12" = { tier = "supported" }\n' + GRAALPY, after)
        self.assertEqual(after.replace('"3.16" = { tier = "supported" }\n', '').replace(
            '"pypy3.12" = { tier = "supported" }\n', '').replace(
            '"3.11" = { tier = "ktlo" }', '"3.11" = { tier = "supported" }').replace(
            'latest = "3.16"', 'latest = "3.15"'), before)
        self.assertEqual(updater().validate(after)['versions']['graalpy'], {'graalpy-25.4': {'tier': 'experimental'}})
        self.assertFalse([name for name in plan['added'] + plan['removed'] + sum(plan['renamed'], [])
                          if 'experimental' in name], plan)

    def test_a_hand_edit_to_one_is_not_a_new_proposal(self) -> None:
        """The fingerprint is the computed tiers', so an open proposal stays recognised across one."""
        module = updater()
        data = frozen()
        edited = module.validate(with_experimental(FROZEN.read_text(encoding='utf-8')))
        self.assertNotEqual(edited['versions'], data['versions'])
        self.assertEqual(module.fingerprint(edited['latest'], edited['versions']),
                         module.fingerprint(data['latest'], data['versions']))
        moved = copy.deepcopy(edited['versions'])
        moved['cpython']['3.11'] = {'tier': 'ktlo'}
        self.assertNotEqual(module.fingerprint(edited['latest'], moved),
                            module.fingerprint(edited['latest'], edited['versions']))
        _, plain, _ = plan_for(self, snapshot())
        plan, _ = module.compute_plan(self.scratch(), snapshot())
        self.assertEqual(plan['fingerprint'], plain['fingerprint'])

    def test_no_experimental_leg_is_proposed_as_a_required_context(self) -> None:
        """Were one ever given a ``Compat`` leg, the ruleset edit the body lists would still leave it out."""
        module = updater()
        workflows = module.load_workflows(ROOT)
        values = module.pv.outputs(frozen())
        compatibility = json.loads(values['compatibility'])
        compatibility['include'].append({'python-version': '3.14t', 'experimental': True})
        widened = dict(values, compatibility=json.dumps(compatibility))
        self.assertIn('3.14t', [leg['python-version'] for leg in
                                module.matrix_legs(workflows, widened)[module.REQUIRED_JOB]])
        self.assertEqual(module.required_contexts(workflows, widened), module.required_contexts(workflows, values))


def run_prose_audit(root: 'pathlib.Path') -> 'unittest.TestResult':
    """The audit's prose class, reading ``root`` instead of the checkout.

    The prose the script rewrites is what :class:`TestTheProseFollowsTheFile` reads;
    none of it states a leg count (#1811).

    """
    script = test_python_versions_1660.script()
    original = script.load
    tier_file = root / '.github' / 'python-versions.toml'
    suite = unittest.TestSuite()
    suite.addTests(unittest.TestLoader().loadTestsFromTestCase(test_python_versions_1660.TestTheProseFollowsTheFile))
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(test_python_versions_1660, 'ROOT', root))
        stack.enter_context(mock.patch.object(test_python_versions_1660, 'WORKFLOWS', root / '.github' / 'workflows'))
        stack.enter_context(mock.patch.object(test_python_versions_1660, 'TIER_FILE', tier_file))
        stack.enter_context(mock.patch.object(script, 'load', lambda path=tier_file: original(path)))
        return unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)


###############################################################################
# The pull request body
###############################################################################


#: ``python -m unittest -v`` output naming a failed and an errored test.
AUDIT_LOG = '''\
test_x (tests.project.test_python_matrix_tiers_1633.TestPython37IsKTLO.test_x) ... FAIL
======================================================================
FAIL: test_x (tests.project.test_python_matrix_tiers_1633.TestPython37IsKTLO.test_x) (case=1)
----------------------------------------------------------------------
FAIL: test_x (tests.project.test_python_matrix_tiers_1633.TestPython37IsKTLO.test_x) (case=2)
----------------------------------------------------------------------
ERROR: test_y (tests.project.test_ktlo_legs_stay_green_1672.TestAKTLOFailureIsAWarning.test_y)
'''


class TestThePullRequestBody(unittest.TestCase):
    """The repository's template, ``ci`` ticked, the moves, the ruleset edits, the renames, the audit."""

    def test_the_body_lists_what_the_owner_does_by_hand(self) -> None:
        module = updater()
        _, plan, _ = plan_for(self, set_status(as_of_the_file(snapshot()), '3.11', 'end-of-life'))
        failures = module.audit_failures(AUDIT_LOG)
        self.assertEqual(failures, ['tests.project.test_python_matrix_tiers_1633.TestPython37IsKTLO.test_x',
                                    'tests.project.test_ktlo_legs_stay_green_1672.TestAKTLOFailureIsAWarning.test_y'])
        description = module.describe_plan(plan, ('failure', failures), 'https://example.invalid/run')
        body = module.fill_template((ROOT / module.TEMPLATE).read_text(encoding='utf-8'), description, 'failure')
        self.assertIn('- [x] `ci` — changes CI or workflow configuration', body)
        self.assertEqual(body.count('- [x]'), 1)
        self.assertIn('- [ ] Described the user-visible change below and left its [changelog entry]', body)
        self.assertIn('keeping `docs/source/changelog/` and `CHANGELOG.md` out of the diff, '
                      'if the change is user-visible — N/A — centralised in #657', body)
        # #4360: the description takes the placeholder's line, under its heading.
        self.assertIn(f'### Description of Your *Pull Request* and Other Information\n\n{description}', body)
        self.assertNotIn('&emsp; Explanation of your', body)
        self.assertIn(f'| `3.11` | supported | KTLO | {plan["changes"][0]["reason"]} |', body)
        self.assertIn('**Before merging, edit rulesets 23497679 (`main`) and 28079111 (`develop`)**', body)
        self.assertIn('- remove `Compat Python 3.11`', body)
        self.assertIn('`Compat Python 3.11` -> `Compat Python 3.11 (KTLO)`', body)
        self.assertIn('`ktlo_311`', body)
        self.assertIn('**failure**', body)
        # A test failing in two subtests is one failure.
        self.assertEqual(body.count(f'- `{failures[0]}`'), 1)
        self.assertIn('#1660', body)
        self.assertLess(len(description.splitlines()), 40)

    def test_an_unchanged_ruleset_says_so(self) -> None:
        module = updater()
        _, plan, _ = plan_for(self, snapshot())
        description = module.describe_plan(plan, ('success', []), 'https://example.invalid/run')
        self.assertIn('Rulesets 23497679 (`main`) and 28079111 (`develop`) need no edit', description)
        self.assertIn('passed on this tree', description)
        self.assertIn('| `pypy3.12` | -- | supported |', description)

    def test_the_commit_names_its_proposal(self) -> None:
        module = updater()
        _, plan, _ = plan_for(self, snapshot())
        message = module.commit_message(plan)
        self.assertTrue(message.startswith('ci(python): pypy3.12 joins the supported tier (#1660)\n\n'))
        self.assertEqual(module.proposal_of(message), plan['fingerprint'])
        self.assertTrue(message.rstrip('\n').endswith(f'{module.TRAILER}: {plan["fingerprint"]}'))


class TestTheDescription(unittest.TestCase):
    """The pull request body and the commit message say each part of a plan, and only the parts it holds."""

    URL = 'https://example.invalid/run'
    INTRO = ("The weekly [Python Versions run](https://example.invalid/run) recomputed `.github/python-versions.toml` "
             "from python.org's release cycle, PyPy's releases, setup-python's builds and the hosted runner images "
             '(#1660), and regenerated the prose that restates it.')
    LEAVES = {'version': '3.11', 'before': {'tier': 'supported'}, 'after': None,
              'reason': 'python.org status `end-of-life`'}
    JOINS = {'version': '3.16', 'before': None, 'after': {'tier': 'supported'}, 'reason': 'python.org status `bugfix`'}
    MOVES = {'version': '3.10', 'before': {'tier': 'ktlo'}, 'after': {'tier': 'ktlo', 'runner': 'ubuntu-22.04'},
             'reason': 'end-of-life'}

    @staticmethod
    def plan(changes: 'list[dict[str, Any]]', latest: 'list[str]', **parts: 'Any') -> 'dict[str, Any]':
        return dict({'title': 'a title', 'changes': changes, 'latest': latest, 'required': {'remove': [], 'add': []},
                     'retire': [], 'renamed': [], 'added': [], 'removed': [], 'notes': [],
                     'changed_files': ['README.md'], 'fingerprint': 'abc'}, **parts)

    def audit(self) -> 'str':
        return 'Audit (' + ', '.join(f'`{name.rsplit(".", 1)[-1]}`' for name in updater().AUDIT) + ')'

    def test_each_part_of_a_plan_is_said(self) -> None:
        module = updater()
        plan = self.plan([self.LEAVES, self.JOINS, self.MOVES], ['3.15', '3.16'],
                         changed_files=['README.md', 'SECURITY.md'], retire=['retire `ktlo_311`'],
                         required={'remove': ['Compat Python 3.11'], 'add': ['Compat Python 3.16']},
                         renamed=[('a', 'b')], added=['c'], removed=['d'],
                         notes=[{'kind': 'warning', 'text': 'retire `ktlo_311`'},
                                {'kind': 'held', 'text': '3.17 waits for a stable build'}])
        self.assertEqual(module.describe_plan(plan, ('success', []), self.URL), '\n'.join([
            self.INTRO, '', '| Version | Before | After | Why |', '|---|---|---|---|',
            '| `3.11` | supported | -- | python.org status `end-of-life` |',
            '| `3.16` | -- | supported | python.org status `bugfix` |',
            '| `3.10` | KTLO | KTLO on `ubuntu-22.04` | end-of-life |',
            '| `latest` | 3.15 | 3.16 | the newest bugfix branch |', '',
            '**Before merging, retire or remove these jobs by hand** -- the workflow retires nothing and never edits '
            'a workflow file, and these tiers leave their matrices empty (#1747):', '- retire `ktlo_311`', '',
            '**Before merging, edit rulesets 23497679 (`main`) and 28079111 (`develop`)** -- the workflow never edits '
            'them:', '- remove `Compat Python 3.11`', '- add `Compat Python 3.16`', '',
            'Renamed check runs: `a` -> `b`.', 'New check runs: `c`.', 'Removed check runs: `d`.', '',
            'Not done here:', '- 3.17 waits for a stable build', '', f'{self.audit()}: passed on this tree.', '',
            'Regenerated: `README.md`, `SECURITY.md`.']))
        self.assertEqual(module.commit_message(plan), '\n'.join([
            'a title', '', '- 3.11 leaves CI (python.org status `end-of-life`)',
            '- 3.16 joins the supported tier (python.org status `bugfix`)',
            '- 3.10 runs on ubuntu-22.04 (end-of-life)', '- latest: 3.15 -> 3.16', '',
            'Recomputed by .github/workflows/cron-python-versions.yml.', '', f'{module.TRAILER}: abc', '']))

    def test_only_what_moved_is_said_and_the_audit_names_15_failures(self) -> None:
        module = updater()
        for changes, latest, row in (
                ([], ['3.15', '3.16'], '| `latest` | 3.15 | 3.16 | the newest bugfix branch |'),
                ([self.JOINS], ['3.15', '3.15'], '| `3.16` | -- | supported | python.org status `bugfix` |')):
            with self.subTest(row=row):
                body = module.describe_plan(self.plan(changes, latest), ('success', []), self.URL)
                self.assertIn(f'\n\n| Version | Before | After | Why |\n|---|---|---|---|\n{row}\n\nRulesets ', body)
        self.assertNotIn('latest', module.commit_message(self.plan([self.JOINS], ['3.15', '3.15'])))
        removed = self.plan([], ['3.15', '3.15'], required={'remove': ['Compat Python 3.11'], 'add': []})
        self.assertIn('the workflow never edits them:\n- remove `Compat Python 3.11`\n\nAudit ',
                      module.describe_plan(removed, ('success', []), self.URL))
        noted = self.plan([], ['3.15', '3.15'], notes=[{'kind': 'held', 'text': '3.17 waits'}])
        self.assertIn('are unchanged.\n\nNot done here:\n- 3.17 waits\n\nAudit ',
                      module.describe_plan(noted, ('success', []), self.URL))
        failures = [f'tests.t{number}' for number in range(16)]
        for count, rest in ((15, []), (16, ["- and 1 more; see the run's log"])):
            with self.subTest(count=count):
                body = module.describe_plan(self.plan([], ['3.15', '3.15']), ('failure', failures[:count]), self.URL)
                self.assertEqual(body, '\n'.join([
                    self.INTRO, '', 'Rulesets 23497679 (`main`) and 28079111 (`develop`) need no edit: their required '
                    'contexts are unchanged.', '', f'{self.audit()}: **failure** on this tree; finish the hand edits on '
                    'this branch -- the next run keeps commits that are not its own.',
                    *(f'- `tests.t{number}`' for number in range(15)), *rest, '', 'Regenerated: `README.md`.']))

    def test_with_no_run_url_the_run_is_named_without_a_link(self) -> None:
        body = updater().describe_plan(self.plan([], ['3.15', '3.15']), ('success', []), '')
        intro = self.INTRO.replace(f'[Python Versions run]({self.URL})', 'Python Versions run')
        self.assertTrue(body.startswith(intro + '\n'), body[:200])

    def test_a_title_of_up_to_100_characters_is_kept(self) -> None:
        for size, fits in ((100, True), (101, False)):
            latest = 'x' * (size - len('ci(python): latest moves to  (#1660)'))
            with self.subTest(size=size):
                self.assertEqual(updater().title_of([], ('3.15', latest)),
                                 f'ci(python): latest moves to {latest} (#1660)' if fits else
                                 'ci(python): update the Python version tiers (#1660)')

    def test_a_template_without_the_placeholder_ends_with_the_description(self) -> None:
        self.assertEqual(updater().fill_template('- [ ] `ci`\n\n\n', 'A description.', 'success'),
                         '- [x] `ci`\n\nA description.\n')


###############################################################################
# Publishing
###############################################################################


#: ``gh``, stubbed: each call's arguments appended to ``$GH_STUB_LOG`` as JSON.
#: ``$GH_STUB_OPEN`` holds the branch's open pull request, if any, which ``pr create`` opens as #99.
#: The command ``$GH_STUB_REFUSE`` names, as ``pr create``, exits 1. User ``$APP_BOT_ID`` is
#: ``$APP_SLUG``'s bot, as GitHub answers ``app_committer()``'s lookup (#4417).
GH_STUB = '''\
import json, os, pathlib, sys
with open(os.environ['GH_STUB_LOG'], 'a', encoding='utf-8') as log:
    log.write(json.dumps(sys.argv[1:]) + '\\n')
state = pathlib.Path(os.environ['GH_STUB_OPEN'])
if ' '.join(sys.argv[1:3]) == os.environ.get('GH_STUB_REFUSE'):
    sys.exit('stand-in gh refuses ' + ' '.join(sys.argv[1:3]))
elif sys.argv[1:] == ['api', 'user/' + os.environ.get('APP_BOT_ID', ''), '--jq', '.login']:
    print(os.environ.get('APP_SLUG', '') + '[bot]')
elif sys.argv[1:3] == ['pr', 'list']:
    print(state.read_text(encoding='utf-8') if state.exists() else '')
elif sys.argv[1:3] == ['pr', 'create']:
    state.write_text('99\\n', encoding='utf-8')
    print('https://github.com/JarryShaw/PyPCAPKit/pull/99')
elif sys.argv[1:3] != ['pr', 'edit']:
    sys.exit(3)
'''
#: An ``origin`` hook closing the pull request whose head branch is deleted, as GitHub does.
CLOSE_ON_DELETE = '''\
#!/bin/sh
while read old new ref; do
  if [ "$ref" = refs/heads/bot/python-versions ] && [ "$new" = 0000000000000000000000000000000000000000 ]; then
    : > "$GH_STUB_OPEN"
  fi
done
'''
#: An ``origin`` hook refusing what GitHub refuses an App token without ``workflows``.
REFUSE_WORKFLOWS = '''\
#!/bin/sh
while read old new ref; do
  if [ "$ref" = refs/heads/bot/python-versions ] && [ "$old" != 0000000000000000000000000000000000000000 ] \\
      && [ "$new" != 0000000000000000000000000000000000000000 ] \\
      && ! git diff --quiet "$old" "$new" -- .github/workflows; then
    printf '%s %s\\n' 'refusing to allow a GitHub App to create or update workflow' \\
      '`.github/workflows/ci.yml` without `workflows` permission' >&2
    exit 1
  fi
done
'''


#: GitHub's committer on what its web UI writes and on its "Update branch" merge.
GITHUB_COMMITTER = ('-c', 'user.name=GitHub', '-c', 'user.email=noreply@github.com')


class ScratchOrigin(unittest.TestCase):
    """A scratch ``origin`` whose ``main`` holds :meth:`seed_files`, ``gh`` stubbed, git isolated."""

    def seed_files(self) -> 'dict[str, bytes]':
        raise NotImplementedError

    def setUp(self) -> None:
        if shutil.which('git') is None:  # pragma: no cover
            self.skipTest('git is needed')
        self.module = updater()
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-1660b-git-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        config = self.tmp / 'gitconfig'
        # #1644: git 2.55's auto-repack races the temporary directory's cleanup.
        # This global file covers the repositories the code under test builds, as ahead()'s.
        config.write_text('[user]\n\tname = Test\n\temail = test@example.invalid\n[init]\n\tdefaultBranch = main\n'
                          '[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n\tautoDetach = false\n'
                          '[commit]\n\tgpgsign = false\n', encoding='utf-8')
        bin_dir = self.tmp / 'bin'
        bin_dir.mkdir()
        gh = bin_dir / 'gh'
        gh.write_text(f'#!{sys.executable}\n' + GH_STUB, encoding='utf-8')
        gh.chmod(0o755)
        self.log = self.tmp / 'gh.log'
        self.env = {'GIT_CONFIG_GLOBAL': str(config), 'GIT_CONFIG_NOSYSTEM': '1', 'HOME': str(self.tmp),
                    'PATH': f'{bin_dir}{os.pathsep}{os.environ["PATH"]}', 'GH_STUB_LOG': str(self.log),
                    'GH_STUB_OPEN': str(self.tmp / 'gh-open'), 'GITHUB_REPOSITORY': 'JarryShaw/PyPCAPKit',
                    'APP_SLUG': 'pypcapkit-release', 'APP_BOT_ID': '123456'}
        patcher = mock.patch.dict(os.environ, self.env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.origin = self.tmp / 'origin.git'
        self.git(self.tmp, 'init', '--quiet', '--bare', str(self.origin))
        disable_git_maintenance(self.origin)
        # GitHub serves a commits-only fetch, as ahead() asks.
        self.git(self.origin, 'config', 'uploadpack.allowFilter', 'true')
        hook = self.origin / 'hooks' / 'post-receive'
        hook.write_text(CLOSE_ON_DELETE, encoding='utf-8')
        hook.chmod(0o755)
        self.seed = self.tmp / 'seed'
        self.git(self.tmp, 'clone', '--quiet', str(self.origin), str(self.seed))
        disable_git_maintenance(self.seed)
        for path, data in self.seed_files().items():
            (self.seed / path).parent.mkdir(parents=True, exist_ok=True)
            (self.seed / path).write_bytes(data)
        self.git(self.seed, 'add', '-A')
        self.git(self.seed, 'commit', '--quiet', '-m', 'seed')
        self.git(self.seed, 'push', '--quiet', 'origin', 'HEAD:refs/heads/main')

    def git(self, cwd: 'pathlib.Path', *argv: 'str') -> 'str':
        result = subprocess.run(['git', *argv], cwd=cwd, capture_output=True, text=True, check=False,
                                timeout=scale_timeout(60))
        self.assertEqual(result.returncode, 0, f'git {argv}: {result.stderr}')
        return result.stdout.strip()

    def refs(self) -> 'dict[str, str]':
        listed = self.git(self.origin, 'for-each-ref', '--format=%(refname) %(objectname)')
        return dict(line.split(' ', 1) for line in listed.splitlines())

    def calls(self) -> 'list[list[str]]':
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding='utf-8').splitlines()]

    def checkout(self, shallow: 'bool' = False) -> 'pathlib.Path':
        """A fresh clone of ``main``: full, as the ``pr`` job checks it out, or ``detect``'s depth 1."""
        work = self.tmp / f'work-{len(list(self.tmp.glob("work-*")))}'
        if shallow:
            self.git(self.tmp, 'clone', '--quiet', '--depth', '1', self.origin.as_uri(), str(work))
        else:
            self.git(self.tmp, 'clone', '--quiet', str(self.origin), str(work))
        disable_git_maintenance(work)
        return work

    def hand_edit(self, path: 'str' = 'README.md') -> 'str':
        """The owner's commit on top of ``bot/python-versions``, pushed; its sha."""
        hand = self.checkout()
        self.git(hand, 'checkout', '--quiet', self.module.BRANCH)
        (hand / path).write_text('fixed by hand\n', encoding='utf-8')
        self.git(hand, 'commit', '--quiet', '-am', 'fix the prose by hand')
        self.git(hand, 'push', '--quiet', 'origin', f'HEAD:refs/heads/{self.module.BRANCH}')
        return self.git(hand, 'rev-parse', 'HEAD')

    def move_main(self) -> 'str':
        """An unrelated commit on ``main``, as a week brings; its sha."""
        self.git(self.seed, 'pull', '--quiet', '--ff-only', 'origin', 'main')
        (self.seed / 'NEWS').write_text(self.git(self.seed, 'rev-list', '--count', 'HEAD') + '\n', encoding='utf-8')
        self.git(self.seed, 'add', 'NEWS')
        self.git(self.seed, 'commit', '--quiet', '-m', 'meanwhile on main')
        self.git(self.seed, 'push', '--quiet', 'origin', 'HEAD:refs/heads/main')
        return self.git(self.seed, 'rev-parse', 'HEAD')

    def amend(self, *identity: 'str') -> 'str':
        """A fix amended into the tip of ``bot/python-versions``, its message and author kept, committed under
        ``identity``, as ``-c user.*`` settings, and force-pushed; its sha."""
        hand = self.checkout()
        self.git(hand, 'checkout', '--quiet', self.module.BRANCH)
        (hand / 'README.md').write_text('fixed by hand\n', encoding='utf-8')
        self.git(hand, *identity, 'commit', '--quiet', '-a', '--amend', '--no-edit')
        self.git(hand, 'push', '--quiet', '--force', 'origin', f'HEAD:refs/heads/{self.module.BRANCH}')
        return self.git(hand, 'rev-parse', 'HEAD')

    def rebase_on_main(self, *identity: 'str') -> 'str':
        """``bot/python-versions`` rebased onto ``main``, as GitHub's "Update with rebase" does, committed under
        ``identity``, force-pushed; its sha."""
        hand = self.checkout()
        self.git(hand, 'checkout', '--quiet', self.module.BRANCH)
        self.git(hand, *identity, 'rebase', '--quiet', 'origin/main')
        self.git(hand, 'push', '--quiet', '--force', 'origin', f'HEAD:refs/heads/{self.module.BRANCH}')
        return self.git(hand, 'rev-parse', 'HEAD')

    def merge_main(self, *identity: 'str') -> 'str':
        """``main`` merged into ``bot/python-versions``, as GitHub's "Update branch" does, committed under
        ``identity``, pushed; its sha."""
        hand = self.checkout()
        self.git(hand, 'checkout', '--quiet', self.module.BRANCH)
        self.git(hand, *identity, 'merge', '--quiet', '--no-ff', '-m',
                 f"Merge branch 'main' into {self.module.BRANCH}", 'origin/main')
        self.git(hand, 'push', '--quiet', 'origin', f'HEAD:refs/heads/{self.module.BRANCH}')
        return self.git(hand, 'rev-parse', 'HEAD')

    def squash_merge(self) -> 'str':
        """``bot/python-versions`` squash-merged into ``main``, its pull request closed, the branch kept; ``main``."""
        self.git(self.seed, 'pull', '--quiet', '--ff-only', 'origin', 'main')
        self.git(self.seed, 'fetch', '--quiet', 'origin', self.module.BRANCH)
        self.git(self.seed, 'merge', '--quiet', '--squash', 'FETCH_HEAD')
        self.git(self.seed, 'commit', '--quiet', '-m', 'the proposal, squash-merged')
        self.git(self.seed, 'push', '--quiet', 'origin', 'HEAD:refs/heads/main')
        self.pull_request('')
        return self.git(self.seed, 'rev-parse', 'HEAD')

    def pull_request(self, number: 'str') -> 'None':
        """The branch's open pull request is ``number``; ``''``: none, merged or closed."""
        pathlib.Path(self.env['GH_STUB_OPEN']).write_text(number + '\n', encoding='utf-8')

    def contains(self, tip: 'str', commit: 'str') -> 'bool':
        return commit in self.git(self.origin, 'rev-list', tip).split()

    def proposal(self, tier: 'str', changed: 'Optional[list[str]]' = None) -> 'pathlib.Path':
        """A ``detect`` artifact proposing ``latest = tier``."""
        out = self.tmp / f'proposal-{len(list(self.tmp.glob("proposal-*")))}'
        files = {self.module.TIER_FILE: f'latest = "{tier}"\n'}
        plan = {'title': f'ci(python): latest moves to {tier} (#1660)', 'fingerprint': f'f{tier.replace(".", "")}',
                'changed_files': changed if changed is not None else list(files), 'changes': [],
                'latest': ['3.15', tier]}
        for path, text in files.items():
            (out / 'files' / path).parent.mkdir(parents=True, exist_ok=True)
            (out / 'files' / path).write_text(text, encoding='utf-8')
        (out / 'plan.json').write_text(json.dumps(plan), encoding='utf-8')
        (out / 'commit-message.txt').write_text(self.module.commit_message(plan), encoding='utf-8')
        (out / 'pr-body.md').write_text('body\n', encoding='utf-8')
        return out

    def publish(self, work: 'pathlib.Path', out: 'pathlib.Path') -> 'tuple[int, str]':
        """``publish`` as the ``pr`` job runs it, in the checkout ``work``."""
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            status = self.module.main(['publish', str(out)], root=work)
        return status, stdout.getvalue()


class TestPublishing(ScratchOrigin):
    """``publish`` against a scratch ``origin``: only ``bot/python-versions`` moves."""

    def seed_files(self) -> 'dict[str, bytes]':
        return {self.module.TIER_FILE: b'latest = "3.15"\n', 'README.md': b'readme\n',
                '.github/workflows/ci.yml': b'name: CI\n'}

    def test_it_opens_a_pull_request_from_its_branch_and_updates_it_after(self) -> None:
        main = self.refs()['refs/heads/main']
        proposal = self.proposal('3.16')
        status, printed = self.publish(self.checkout(), proposal)
        self.assertEqual(status, 0, printed)
        refs = self.refs()
        self.assertEqual(set(refs), {'refs/heads/main', 'refs/heads/bot/python-versions'})
        self.assertEqual(refs['refs/heads/main'], main)
        tip = refs['refs/heads/bot/python-versions']
        self.assertEqual(self.git(self.origin, 'rev-parse', f'{tip}^'), main)
        self.assertEqual(self.git(self.origin, 'log', '-1', '--format=%an <%ae>', tip),
                         'pypcapkit-release[bot] <123456+pypcapkit-release[bot]@users.noreply.github.com>')
        self.assertEqual(self.git(self.origin, 'show', f'{tip}:.github/python-versions.toml'), 'latest = "3.16"')
        self.assertEqual(self.module.proposal_of(self.git(self.origin, 'log', '-1', '--format=%B', tip)), 'f316')
        # #4223: the whole command line, and the notice naming what it opened.
        self.assertEqual(self.calls()[-1], ['pr', 'create', '--repo', 'JarryShaw/PyPCAPKit', '--base', 'main',
                                            '--head', 'bot/python-versions', '--title',
                                            'ci(python): latest moves to 3.16 (#1660)', '--body-file',
                                            str(proposal / 'pr-body.md')])
        self.assertIn('::notice title=Opened the proposal::https://github.com/JarryShaw/PyPCAPKit/pull/99\n', printed)

        self.pull_request('7')
        proposal = self.proposal('3.17')
        status, printed = self.publish(self.checkout(), proposal)
        self.assertEqual(status, 0, printed)
        refs = self.refs()
        self.assertEqual(refs['refs/heads/main'], main)
        self.assertEqual(self.git(self.origin, 'rev-parse', 'refs/heads/bot/python-versions^'), main)
        self.assertEqual(self.calls()[-1], ['pr', 'edit', '7', '--repo', 'JarryShaw/PyPCAPKit', '--title',
                                            'ci(python): latest moves to 3.17 (#1660)', '--body-file',
                                            str(proposal / 'pr-body.md')])
        self.assertIn('::notice title=Updated the proposal::pull request #7\n', printed)
        self.assertEqual(self.module.proposed(self.checkout(shallow=True), self.module.BRANCH), ['f317'])

    def test_an_app_slug_unset_or_not_a_slug_is_refused_by_name(self) -> None:
        """Before anything is committed, pushed or asked of ``gh`` (#4223)."""
        before = self.refs()
        for slug, reason in (('not a slug', "APP_SLUG 'not a slug' is not an App slug"),
                             (None, "APP_SLUG '' is not an App slug")):
            with self.subTest(slug=slug), mock.patch.dict(os.environ):
                if slug is None:
                    del os.environ['APP_SLUG']
                else:
                    os.environ['APP_SLUG'] = slug
                status, printed = self.publish(self.checkout(), self.proposal('3.16'))
                self.assertEqual(status, 1, printed)
                self.assertIn(reason, printed)
        self.assertEqual((self.refs(), self.calls()), (before, []))

    def test_the_open_pull_requests_are_this_repositorys_into_main(self) -> None:
        """A fork's branch of that name, or another branch into ``main``, is not the bot's to edit."""
        self.pull_request('5')
        self.assertEqual(self.module.open_pull_requests(self.module.BRANCH), ['5'])
        self.assertEqual(self.calls(), [
            ['pr', 'list', '--repo', 'JarryShaw/PyPCAPKit', '--head', 'bot/python-versions', '--base', 'main',
             '--state', 'open', '--json', 'number,isCrossRepository',
             '--jq', '.[] | select(.isCrossRepository | not) | .number']])

    def test_it_keeps_commits_it_did_not_make(self) -> None:
        """While the pull request it opened is open."""
        self.assertEqual(self.publish(self.checkout(), self.proposal('3.16'))[0], 0)
        self.hand_edit()
        before, calls = self.refs(), len(self.calls())
        status, printed = self.publish(self.checkout(), self.proposal('3.17'))
        self.assertEqual(status, 1)
        self.assertIn('::error title=Not overwriting bot/python-versions::', printed)
        self.assertEqual(self.refs(), before)
        # It read whether #99 is open, and touched no pull request.
        self.assertEqual([call[:2] for call in self.calls()[calls:]], [['pr', 'list']])

    def test_a_branch_with_no_open_pull_request_is_recreated_from_main(self) -> None:
        """Merged or closed, the branch stays (``delete_branch_on_merge`` is off); the next proposal replaces it."""
        self.assertEqual(self.publish(self.checkout(), self.proposal('3.16'))[0], 0)
        hand = self.hand_edit()
        self.pull_request('')
        main = self.move_main()
        status, printed = self.publish(self.checkout(), self.proposal('3.17'))
        self.assertEqual(status, 0, printed)
        self.assertIn('::notice title=Recreating bot/python-versions::it has no open pull request', printed)
        self.assertNotIn('::error', printed)
        tip = self.refs()['refs/heads/bot/python-versions']
        self.assertEqual(self.git(self.origin, 'rev-parse', f'{tip}^'), main)
        self.assertEqual(self.module.proposals(self.origin, f'{main}..{tip}'), ['f317'])
        self.assertFalse(self.contains(tip, hand))
        self.assertEqual(self.calls()[-1][:2], ['pr', 'create'])

    def test_a_branch_behind_mains_workflows_is_recreated(self) -> None:
        """Moving it would change a workflow file, which the token cannot; a new branch does not."""
        hook = self.origin / 'hooks' / 'pre-receive'
        hook.write_text(REFUSE_WORKFLOWS, encoding='utf-8')
        hook.chmod(0o755)
        self.assertEqual(self.publish(self.checkout(), self.proposal('3.16'))[0], 0)
        (self.seed / '.github' / 'workflows' / 'ci.yml').write_text('name: CI 2\n', encoding='utf-8')
        self.git(self.seed, 'commit', '--quiet', '-am', 'a workflow change on main')
        self.git(self.seed, 'push', '--quiet', 'origin', 'HEAD:refs/heads/main')
        main = self.refs()['refs/heads/main']
        status, printed = self.publish(self.checkout(), self.proposal('3.17'))
        self.assertEqual(status, 0, printed)
        self.assertIn('::warning title=Recreating bot/python-versions::', printed)
        self.assertEqual(self.refs()['refs/heads/main'], main)
        self.assertEqual(self.git(self.origin, 'rev-parse', 'refs/heads/bot/python-versions^'), main)
        # Deleting the branch closed #99, so a new pull request opens.
        self.assertEqual(self.calls()[-1][:2], ['pr', 'create'])

    def test_any_other_refused_push_fails_the_run(self) -> None:
        """A push refused for anything but the workflows permission fails the run, and no pull request is
        edited or opened."""
        self.assertEqual(self.publish(self.checkout(), self.proposal('3.16'))[0], 0)
        hook = self.origin / 'hooks' / 'pre-receive'
        hook.write_text("#!/bin/sh\necho 'rejected: stale info' >&2\nexit 1\n", encoding='utf-8')
        hook.chmod(0o755)
        before, calls = self.refs(), len(self.calls())
        status, printed = self.publish(self.checkout(), self.proposal('3.17'))
        self.assertEqual(status, 1, printed)
        self.assertIn('RuntimeError: git push exited 1', printed)
        self.assertNotIn('Recreating', printed)
        self.assertEqual(self.refs(), before)
        # It read whether #99 is open before the push, and nothing after.
        self.assertEqual([call[:2] for call in self.calls()[calls:]], [['pr', 'list']])

    def test_a_failed_pr_create_or_edit_fails_the_run(self) -> None:
        """Rather than reading as a pull request opened at an empty URL, or one updated."""
        for command, number, tier, notice in (('pr create', '', '3.16', 'Opened the proposal'),
                                              ('pr edit', '7', '3.17', 'Updated the proposal')):
            with self.subTest(command=command), mock.patch.dict(os.environ, {'GH_STUB_REFUSE': command}):
                self.pull_request(number)
                status, printed = self.publish(self.checkout(), self.proposal(tier))
                self.assertEqual(status, 1, printed)
                self.assertIn('::error title=Cannot publish the Python version tiers::RuntimeError: '
                              f'gh {command} exited 1: stand-in gh refuses {command}\n', printed)
                self.assertNotIn(notice, printed)
                self.assertEqual(self.calls()[-1][:2], command.split())

    def test_it_refuses_a_file_it_does_not_write(self) -> None:
        before = self.refs()
        status, printed = self.publish(self.checkout(), self.proposal('3.16', changed=['.github/workflows/ci.yml']))
        self.assertEqual(status, 1)
        self.assertIn('::error title=Cannot publish the Python version tiers::ValueError', printed)
        self.assertEqual((self.refs(), self.calls()), (before, []))

    def test_detect_reads_the_branchs_proposal_without_credentials(self) -> None:
        work = self.checkout(shallow=True)
        self.assertIsNone(self.module.proposed(work, self.module.BRANCH))
        self.assertEqual(self.publish(self.checkout(), self.proposal('3.16'))[0], 0)
        self.assertEqual(self.module.proposed(work, self.module.BRANCH), ['f316'])

    def test_detect_reads_every_commit_ahead_of_main_and_none_of_main(self) -> None:
        """A hand edit on top does not hide the proposal under it, nor do ``main``'s commits since count."""
        self.assertEqual(self.publish(self.checkout(), self.proposal('3.16'))[0], 0)
        self.hand_edit()
        self.move_main()
        for shallow in (True, False):
            with self.subTest(shallow=shallow):
                self.assertEqual(self.module.proposed(self.checkout(shallow), self.module.BRANCH), [None, 'f316'])

    def test_a_merge_of_main_hides_neither_the_proposal_nor_a_hand_edit(self) -> None:
        """GitHub's "Update branch": the merge is left out, and nothing under it is lost."""
        self.assertEqual(self.publish(self.checkout(), self.proposal('3.16'))[0], 0)
        self.move_main()
        self.merge_main()
        for shallow in (True, False):
            with self.subTest(shallow=shallow):
                self.assertEqual(self.module.proposed(self.checkout(shallow), self.module.BRANCH), ['f316'])
        self.hand_edit()
        self.move_main()
        self.merge_main()
        for shallow in (True, False):
            with self.subTest(shallow=shallow, hand_edit=True):
                self.assertEqual(self.module.proposed(self.checkout(shallow), self.module.BRANCH), [None, 'f316'])

    def test_a_merge_of_another_branch_is_a_hand_edit(self) -> None:
        """Only a merge bringing in ``main``'s commits is left out."""
        self.assertEqual(self.publish(self.checkout(), self.proposal('3.16'))[0], 0)
        hand = self.checkout()
        self.git(hand, 'checkout', '--quiet', '-b', 'topic', 'origin/main')
        (hand / 'TOPIC').write_text('topic\n', encoding='utf-8')
        self.git(hand, 'add', 'TOPIC')
        self.git(hand, 'commit', '--quiet', '-m', 'a topic of its own')
        self.git(hand, 'checkout', '--quiet', self.module.BRANCH)
        self.git(hand, 'merge', '--quiet', '--no-ff', '-m', 'Merge branch topic', 'topic')
        self.git(hand, 'push', '--quiet', 'origin', f'HEAD:refs/heads/{self.module.BRANCH}')
        # The merge and the topic's commit, in an order their equal dates leave open.
        self.assertEqual(sorted(self.module.proposed(self.checkout(shallow=True), self.module.BRANCH), key=str),
                         [None, None, 'f316'])

    def test_a_branch_main_already_holds_proposes_nothing(self) -> None:
        """Merged with a merge commit and not deleted."""
        self.assertEqual(self.publish(self.checkout(), self.proposal('3.16'))[0], 0)
        self.git(self.seed, 'fetch', '--quiet', 'origin', self.module.BRANCH)
        self.git(self.seed, 'push', '--quiet', 'origin', f'FETCH_HEAD:refs/heads/{self.module.BASE}')
        self.assertEqual(self.module.proposed(self.checkout(shallow=True), self.module.BRANCH), [])


class TestTheProposalIsNotRepeated(unittest.TestCase):
    """``publish`` is false while the branch's open pull request proposes these tiers, so ``pr`` is not started."""

    def test_publish_follows_the_branchs_fingerprint(self) -> None:
        """Any commit ahead of ``main`` carrying it counts; a branch publish would refuse fails here instead.

        With no open pull request the branch was merged or closed, so whatever it
        holds is proposed afresh, and ``publish`` recreates it.

        """
        root = scratch(self)
        sources = save_sources(self, snapshot())
        fingerprint = updater().compute_plan(root, snapshot())[0]['fingerprint']
        other = '0123456789abcdef'
        for held, opened, status, publish in (
                ([fingerprint], ['7'], 0, 'false'), ([None, fingerprint], ['7'], 0, 'false'),
                ([other], ['7'], 0, 'true'), ([], ['7'], 0, 'true'), (None, [], 0, 'true'),
                ([None, other], ['7'], 1, 'false'), ([None], ['7'], 1, 'false'),
                ([fingerprint], [], 0, 'true'), ([None, other], [], 0, 'true'), ([None], [], 0, 'true')):
            output = root / f'output-{len(list(root.glob("output-*")))}'
            with self.subTest(held=held, opened=opened), \
                    mock.patch.object(updater(), 'proposed', return_value=held), \
                    mock.patch.object(updater(), 'open_pull_requests', return_value=opened) as lookup:
                found, printed = run_main(root, ['update', '--sources', str(sources), '--proposal-branch',
                                                 'bot/python-versions', '--github-output'], output)
                self.assertEqual(found, status, printed)
                self.assertEqual(output.read_text(encoding='utf-8'),
                                 f'changed=true\npublish={publish}\nfingerprint={fingerprint}\n')
                self.assertEqual('::error title=Not overwriting bot/python-versions::' in printed, bool(status))
                self.assertEqual('::notice title=Proposing afresh::' in printed, held is not None and not opened)
                # No branch, no pull request to look up.
                self.assertEqual(lookup.call_args_list, [] if held is None else [mock.call('bot/python-versions')])

    def test_a_hand_edit_fails_detect_only_where_the_rewrite_changes_something(self) -> None:
        """With nothing to rewrite, the branch is not read, so commits this job did not make fail nothing."""
        root = scratch(self)
        sources, output = save_sources(self, as_of_the_file(snapshot())), root / 'github-output'
        with mock.patch.object(updater(), 'proposed', return_value=[None]) as read, \
                mock.patch.object(updater(), 'open_pull_requests', return_value=['7']):
            status, printed = run_main(root, ['update', '--sources', str(sources), '--proposal-branch',
                                              'bot/python-versions', '--github-output'], output)
        self.assertEqual(status, 0, printed)
        self.assertNotIn('::error', printed)
        self.assertTrue(output.read_text(encoding='utf-8').startswith('changed=false\npublish=false\n'))
        self.assertEqual(read.call_args_list, [])


class TestDetectAgainstAHandEditedBranch(ScratchOrigin):
    """A hand-edited branch, end to end: ``update``, ``body`` and ``publish`` against a scratch ``origin``.

    The pull request body tells the owner to finish a failed audit by hand on the
    branch. A ``detect`` reading only the tip would take his commit for no
    proposal, start ``pr`` every week, and ``publish`` would refuse it.

    """

    def seed_files(self) -> 'dict[str, bytes]':
        tree = scratch(self)
        return {path.relative_to(tree).as_posix(): path.read_bytes() for path in sorted(tree.rglob('*'))
                if path.is_file()}

    def detect(self, sources: 'dict[str, Any]') -> 'tuple[int, str, dict[str, str], pathlib.Path]':
        """``detect``'s ``update`` step, in a depth-1 checkout: its status, log, outputs and proposal."""
        work = self.checkout(shallow=True)
        out, output = work.with_name(work.name + '-proposal'), work.with_name(work.name + '-output')
        status, printed = run_main(work, ['update', '--sources', str(save_sources(self, sources)), '--write',
                                          '--out', str(out), '--proposal-branch', self.module.BRANCH,
                                          '--github-output'], output)
        written = dict(line.split('=', 1) for line in output.read_text(encoding='utf-8').splitlines())
        self.assertEqual(run_main(work, ['body', str(out), '--audit-outcome', 'success'])[0], 0)
        return status, printed, written, out

    def test_a_hand_edit_on_the_proposal_is_not_proposed_again(self) -> None:
        status, printed, written, out = self.detect(snapshot())
        self.assertEqual((status, written['publish']), (0, 'true'), printed)
        self.assertEqual(self.publish(self.checkout(), out)[0], 0)
        self.hand_edit()
        self.move_main()
        before = self.refs()
        status, printed, written, _ = self.detect(snapshot())
        self.assertEqual((status, written['changed'], written['publish']), (0, 'true', 'false'), printed)
        self.assertIn('::notice title=Already proposed::bot/python-versions already proposes these tiers', printed)
        self.assertEqual(self.refs(), before)

    def test_tiers_moving_again_under_a_hand_edit_fail_detect_not_publish(self) -> None:
        status, printed, _, out = self.detect(snapshot())
        self.assertEqual(self.publish(self.checkout(), out)[0], 0)
        self.hand_edit()
        status, printed, written, out = self.detect(three_eleven_ends_and_three_sixteen_ships(snapshot()))
        self.assertEqual((status, written['publish']), (1, 'false'), printed)
        self.assertIn('::error title=Not overwriting bot/python-versions::it holds commits this workflow did not '
                      'make', printed)
        # What publish says of the same branch, had `pr` been started.
        status, printed = self.publish(self.checkout(), out)
        self.assertEqual(status, 1)
        self.assertIn('::error title=Not overwriting bot/python-versions::', printed)

    def test_tiers_moving_again_under_its_own_commit_are_proposed(self) -> None:
        status, printed, _, out = self.detect(snapshot())
        self.assertEqual(self.publish(self.checkout(), out)[0], 0)
        self.move_main()
        status, printed, written, out = self.detect(three_eleven_ends_and_three_sixteen_ships(snapshot()))
        self.assertEqual((status, written['publish']), (0, 'true'), printed)
        self.pull_request('7')
        self.assertEqual(self.publish(self.checkout(), out)[0], 0)
        tip = self.refs()['refs/heads/bot/python-versions']
        self.assertEqual(self.module.proposals(self.origin, f'{self.refs()["refs/heads/main"]}..{tip}'),
                         [json.loads((out / 'plan.json').read_text(encoding='utf-8'))['fingerprint']])

    def test_a_merge_of_main_is_neither_a_proposal_nor_a_hand_edit(self) -> None:
        """GitHub's "Update branch" on the open proposal: a depth-1 ``detect`` still finds it under the merge."""
        status, printed, _, out = self.detect(snapshot())
        self.assertEqual(self.publish(self.checkout(), out)[0], 0)
        self.move_main()
        self.merge_main()
        before = self.refs()
        status, printed, written, _ = self.detect(snapshot())
        self.assertEqual((status, written['changed'], written['publish']), (0, 'true', 'false'), printed)
        self.assertIn('::notice title=Already proposed::bot/python-versions already proposes these tiers', printed)
        self.assertEqual(self.refs(), before)

        status, printed, written, out = self.detect(three_eleven_ends_and_three_sixteen_ships(snapshot()))
        self.assertEqual((status, written['publish']), (0, 'true'), printed)
        self.assertNotIn('::error', printed)
        status, printed = self.publish(self.checkout(), out)
        self.assertEqual(status, 0, printed)
        main, tip = self.refs()['refs/heads/main'], self.refs()['refs/heads/bot/python-versions']
        self.assertEqual(self.git(self.origin, 'rev-parse', f'{tip}^'), main)
        self.assertEqual(self.module.proposals(self.origin, f'{main}..{tip}'),
                         [json.loads((out / 'plan.json').read_text(encoding='utf-8'))['fingerprint']])
        self.assertEqual(self.calls()[-1][:3], ['pr', 'edit', '99'])

    def amended_fix_holds_the_branch(self, *identity: 'str') -> 'None':
        """A fix amended into the proposal's commit under ``identity`` keeps its trailer, but not the App's
        committer: once the tiers move, ``detect`` fails, ``publish`` refuses too, and the fix stays (#4417)."""
        status, printed, _, out = self.detect(snapshot())
        self.assertEqual(self.publish(self.checkout(), out)[0], 0)
        amended = self.amend(*identity)
        fingerprint = json.loads((out / 'plan.json').read_text(encoding='utf-8'))['fingerprint']
        self.assertEqual(self.module.proposal_of(self.git(self.origin, 'log', '-1', '--format=%B', amended)),
                         fingerprint)
        status, printed, written, out = self.detect(three_eleven_ends_and_three_sixteen_ships(snapshot()))
        self.assertEqual((status, written['publish']), (1, 'false'), printed)
        self.assertIn('::error title=Not overwriting bot/python-versions::it holds commits this workflow did not '
                      f'make and proposes {fingerprint}, not these tiers', printed)
        status, printed = self.publish(self.checkout(), out)
        self.assertEqual(status, 1, printed)
        self.assertIn('::error title=Not overwriting bot/python-versions::', printed)
        self.assertEqual(self.refs()['refs/heads/bot/python-versions'], amended)

    def test_a_fix_amended_into_its_commit_holds_the_branch(self) -> None:
        self.amended_fix_holds_the_branch('-c', 'user.email=maintainer@example.invalid')

    def test_a_web_ui_amend_holds_the_branch(self) -> None:
        """GitHub commits what its web UI writes as ``GitHub <noreply@github.com>``, which is not the App."""
        self.amended_fix_holds_the_branch(*GITHUB_COMMITTER)

    def already_proposed_under(self, rewrite: 'Callable[[], str]') -> 'None':
        """The proposal's commit re-committed by ``rewrite`` under another committer, its trailer kept: with the
        tiers unchanged, ``detect`` gives the notice, not a failure, and nothing is pushed (#4417)."""
        status, printed, _, out = self.detect(snapshot())
        self.assertEqual(self.publish(self.checkout(), out)[0], 0)
        tip = rewrite()
        fingerprint = json.loads((out / 'plan.json').read_text(encoding='utf-8'))['fingerprint']
        self.assertEqual(self.module.proposal_of(self.git(self.origin, 'log', '-1', '--format=%B', tip)), fingerprint)
        before = self.refs()
        status, printed, written, _ = self.detect(snapshot())
        self.assertEqual((status, written['changed'], written['publish']), (0, 'true', 'false'), printed)
        self.assertIn('::notice title=Already proposed::bot/python-versions already proposes these tiers', printed)
        self.assertNotIn('::error', printed)
        self.assertEqual(self.refs(), before)
        self.assertEqual(before['refs/heads/bot/python-versions'], tip)

    def test_an_amended_fix_under_unchanged_tiers_is_already_proposed(self) -> None:
        self.already_proposed_under(lambda: self.amend('-c', 'user.email=maintainer@example.invalid'))

    def test_an_update_with_rebase_under_unchanged_tiers_is_already_proposed(self) -> None:
        """An "Update with rebase" re-commits the proposal onto ``main``, here as ``noreply@github.com``."""
        def rebase() -> 'str':
            self.move_main()
            tip = self.rebase_on_main(*GITHUB_COMMITTER)
            self.assertEqual(self.git(self.origin, 'log', '-1', '--format=%ce', tip), 'noreply@github.com')
            return tip
        self.already_proposed_under(rebase)

    def test_githubs_update_branch_merge_is_still_left_out(self) -> None:
        """Committed by ``noreply@github.com``, not the App, but a merge of ``main`` is neither a proposal nor a
        hand edit, by its parents (#4417)."""
        status, printed, _, out = self.detect(snapshot())
        self.assertEqual(self.publish(self.checkout(), out)[0], 0)
        self.move_main()
        self.merge_main(*GITHUB_COMMITTER)
        status, printed, written, _ = self.detect(snapshot())
        self.assertEqual((status, written['changed'], written['publish']), (0, 'true', 'false'), printed)
        self.assertIn('::notice title=Already proposed::bot/python-versions already proposes these tiers', printed)
        status, printed, written, out = self.detect(three_eleven_ends_and_three_sixteen_ships(snapshot()))
        self.assertEqual((status, written['publish']), (0, 'true'), printed)
        self.assertNotIn('::error', printed)
        self.assertEqual(self.publish(self.checkout(), out)[0], 0)

    def test_its_own_commit_is_recognised_by_its_trailer_and_the_apps_committer(self) -> None:
        """``detect`` has no App token, so it reads the App's committer from the bot's user id (#4417)."""
        status, printed, _, out = self.detect(snapshot())
        self.assertEqual(self.publish(self.checkout(), out)[0], 0)
        tip = self.refs()['refs/heads/bot/python-versions']
        self.assertEqual(self.git(self.origin, 'log', '-1', '--format=%cn <%ce>', tip),
                         'pypcapkit-release[bot] <123456+pypcapkit-release[bot]@users.noreply.github.com>')
        status, printed, written, _ = self.detect(three_eleven_ends_and_three_sixteen_ships(snapshot()))
        self.assertEqual((status, written['changed'], written['publish']), (0, 'true', 'true'), printed)
        self.assertNotIn('::error', printed)
        self.assertIn(['api', 'user/123456', '--jq', '.login'], self.calls())

    def test_a_failed_bot_lookup_fails_detect_only_where_a_commit_needs_it(self) -> None:
        """No branch, or one that proposes these tiers, needs no committer, so ``gh api`` failing fails nothing
        there; under its one commit proposing other tiers it fails the run by name (#4417)."""
        with mock.patch.dict(os.environ, {'GH_STUB_REFUSE': 'api user/123456'}):
            status, printed, written, out = self.detect(snapshot())
            self.assertEqual((status, written['publish']), (0, 'true'), printed)
            self.assertNotIn('::error', printed)
            self.assertEqual(self.publish(self.checkout(), out)[0], 0)
            status, printed, written, _ = self.detect(snapshot())
            self.assertEqual((status, written['publish']), (0, 'false'), printed)
            self.assertIn('::notice title=Already proposed::', printed)
            self.assertNotIn(['api', 'user/123456', '--jq', '.login'], self.calls())
            work = self.checkout(shallow=True)
            sources = save_sources(self, three_eleven_ends_and_three_sixteen_ships(snapshot()))
            status, printed = run_main(work, ['update', '--sources', str(sources), '--proposal-branch',
                                              self.module.BRANCH])
            self.assertEqual(status, 1, printed)
            self.assertIn('::error title=Cannot update the Python version tiers::RuntimeError: gh api user/123456 '
                          'exited 1: stand-in gh refuses api user/123456', printed)

    def test_a_squash_merged_proposal_leaves_a_branch_the_next_change_recreates(self) -> None:
        """``delete_branch_on_merge`` is off, so the merged branch stays, hand edit and all."""
        status, printed, _, out = self.detect(snapshot())
        self.assertEqual(self.publish(self.checkout(), out)[0], 0)
        hand = self.hand_edit()
        self.squash_merge()
        status, printed, written, _ = self.detect(snapshot())
        self.assertEqual((status, written['changed'], written['publish']), (0, 'false', 'false'), printed)

        status, printed, written, out = self.detect(three_eleven_ends_and_three_sixteen_ships(snapshot()))
        self.assertEqual((status, written['publish']), (0, 'true'), printed)
        self.assertIn('::notice title=Proposing afresh::bot/python-versions has no open pull request', printed)
        self.assertNotIn('::error', printed)
        status, printed = self.publish(self.checkout(), out)
        self.assertEqual(status, 0, printed)
        self.assertIn('::notice title=Recreating bot/python-versions::', printed)
        main, tip = self.refs()['refs/heads/main'], self.refs()['refs/heads/bot/python-versions']
        self.assertEqual(self.git(self.origin, 'rev-parse', f'{tip}^'), main)
        self.assertFalse(self.contains(tip, hand))
        self.assertEqual(self.calls()[-1][:2], ['pr', 'create'])


#: The stand-in ``git``: the command ``$GIT_STUB_FAIL`` names, as ``<command>:<status>``, exits with that
#: status, and any other succeeds, printing nothing.
GIT_STUB = '''\
import os, sys
command, status = os.environ['GIT_STUB_FAIL'].split(':')
if sys.argv[1:2] == [command]:
    sys.stderr.write('stand-in git refuses %s\\n' % command)
    sys.exit(int(status))
'''


class TestTheGitAndGhChecks(unittest.TestCase):
    """git and ``gh`` exiting non-zero, and a ``$GITHUB_REPOSITORY`` naming no repository, are each refused by
    name, with git and ``gh`` stubbed on ``PATH``. Unchecked, a failed git command would pass for done, and a
    failed ``gh pr create`` for a pull request opened at an empty URL."""

    def setUp(self) -> None:
        self.module = updater()
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-1660b-stub-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        bin_dir = self.tmp / 'bin'
        bin_dir.mkdir()
        gh = "import sys\nsys.exit('stand-in gh refuses ' + ' '.join(sys.argv[1:3]))\n"
        for name, text in (('git', GIT_STUB), ('gh', gh)):
            (bin_dir / name).write_text(f'#!{sys.executable}\n' + text, encoding='utf-8')
            (bin_dir / name).chmod(0o755)
        self.env = {key: value for key, value in os.environ.items() if not key.startswith(('GITHUB_', 'GH_', 'GIT_'))}
        self.env['PATH'] = f'{bin_dir}{os.pathsep}{self.env.get("PATH", "")}'

    def environ(self, **env: 'str') -> 'Any':
        return mock.patch.dict(os.environ, dict(self.env, **env), clear=True)

    def test_a_failed_git_command_is_refused_by_name(self) -> None:
        """Where it is checked, as by default; unchecked, its exit status is the caller's to read."""
        with self.environ(GIT_STUB_FAIL='rev-parse:3'):
            with self.assertRaisesRegex(RuntimeError, '^git rev-parse HEAD exited 3: stand-in git refuses rev-parse$'):
                self.module.git(self.tmp, 'rev-parse', 'HEAD')
            self.assertEqual(self.module.git(self.tmp, 'rev-parse', 'HEAD', check=False).returncode, 3)

    def test_a_failed_ls_remote_is_refused_by_name(self) -> None:
        """Exit status 2 is no such branch; any other, as 128 where ``origin`` cannot be read, fails the run."""
        with self.environ(GIT_STUB_FAIL='ls-remote:128'):
            with self.assertRaisesRegex(RuntimeError, '^git ls-remote exited 128: stand-in git refuses ls-remote$'):
                self.module.ahead(self.tmp, self.module.BRANCH)
        with self.environ(GIT_STUB_FAIL='ls-remote:2'):
            self.assertIsNone(self.module.ahead(self.tmp, self.module.BRANCH))

    def test_a_failed_gh_command_is_refused_by_name(self) -> None:
        with self.environ(), self.assertRaisesRegex(RuntimeError, '^gh pr create exited 1: stand-in gh refuses pr '
                                                                  'create$'):
            self.module.gh('pr', 'create', '--repo', 'o/r')

    def test_a_repository_that_names_none_is_refused_by_name(self) -> None:
        for env in ({}, {'GITHUB_REPOSITORY': 'x'}, {'GITHUB_REPOSITORY': 'a/b/c'}):
            repo = env.get('GITHUB_REPOSITORY', '')
            with self.subTest(repo=repo), self.environ(**env), self.assertRaisesRegex(
                    RuntimeError, '^' + re.escape(f'$GITHUB_REPOSITORY {repo!r} names no repository') + '$'):
                self.module.repository()
        with self.environ(GITHUB_REPOSITORY='JarryShaw/PyPCAPKit'):
            self.assertEqual(self.module.repository(), 'JarryShaw/PyPCAPKit')


class TestTheAppCommitter(unittest.TestCase):
    """#4417: the email the release App commits under, which ``publish`` builds from its slug and bot id and
    ``update``, with no App token, from the bot id alone, by ``gh``'s lookup of the bot's login."""

    def test_the_bot_id_names_the_noreply_email_and_its_absence_falls_back(self) -> None:
        """As :file:`util/benchmark_tables.py`'s ``publish`` builds it."""
        module = updater()
        self.assertEqual(module.app_email('pypcapkit-release', '42'),
                         '42+pypcapkit-release[bot]@users.noreply.github.com')
        for bot_id in ('', 'x42'):
            with self.subTest(bot_id=bot_id):
                self.assertEqual(module.app_email('pypcapkit-release', bot_id),
                                 'pypcapkit-release[bot]@users.noreply.github.com')

    def test_update_reads_the_bots_login_by_its_id(self) -> None:
        module = updater()
        with mock.patch.dict(os.environ, {'APP_BOT_ID': '42'}), \
                mock.patch.object(module, 'gh', return_value='pypcapkit-release[bot]\n') as gh:
            self.assertEqual(module.app_committer(), '42+pypcapkit-release[bot]@users.noreply.github.com')
        self.assertEqual(gh.call_args_list, [mock.call('api', 'user/42', '--jq', '.login')])

    def test_with_no_bot_id_only_the_trailer_counts(self) -> None:
        """``vars.RELEASE_APP_BOT_ID`` unset reads as empty; nothing is looked up."""
        module = updater()
        for bot_id in (None, '', 'abc'):
            with self.subTest(bot_id=bot_id), mock.patch.dict(os.environ), \
                    mock.patch.object(module, 'gh') as gh:
                os.environ.pop('APP_BOT_ID', None)
                if bot_id is not None:
                    os.environ['APP_BOT_ID'] = bot_id
                self.assertIsNone(module.app_committer())
                self.assertEqual(gh.call_args_list, [])

    def test_a_login_that_is_no_app_bot_is_refused_by_name(self) -> None:
        module = updater()
        for login in ('octocat', '[bot]', 'a b[bot]', ''):
            with self.subTest(login=login), mock.patch.dict(os.environ, {'APP_BOT_ID': '42'}), \
                    mock.patch.object(module, 'gh', return_value=login + '\n'), \
                    self.assertRaisesRegex(ValueError, '^' + re.escape(f'user 42 is {login!r}, not an App bot') + '$'):
                module.app_committer()


###############################################################################
# The workflow commands
###############################################################################


#: A branch name each escape changes: ``%`` in a message, ``:`` and ``,`` too in a title.
ODD_BRANCH = 'bot/a%b:c,d'
#: :data:`ODD_BRANCH` in a message, and in a title.
ODD_DATA, ODD_TITLE = 'bot/a%25b:c,d', 'bot/a%25b%3Ac%2Cd'
#: The fingerprint of :meth:`TestTheWorkflowCommands.plan`.
FINGERPRINT = '0123456789abcdef'


class TestTheWorkflowCommands(unittest.TestCase):
    """#2047: every annotation, step output and summary line the script writes, byte for byte.

    The other tests read the commands with ``assertIn``; these pin each whole
    line, in order, with text each escape changes, so any change to what is
    written fails here. The plan, ``git``, ``gh`` and the branch lookups are
    stubbed: only the writing is under test.

    """

    def setUp(self) -> None:
        self.module = updater()
        tmp = tempfile.TemporaryDirectory(prefix='pcapkit-2047-')  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)

    @staticmethod
    def plan(**extra: 'Any') -> 'dict[str, Any]':
        """A plan that moves nothing and changes the tier file, with ``extra``."""
        plan = {'changes': [], 'latest': ['3.14', '3.14'], 'renamed': [], 'required': {'add': [], 'remove': []},
                'notes': [], 'changed_files': ['.github/python-versions.toml'], 'fingerprint': FINGERPRINT}
        plan.update(extra)
        return plan

    def main(self, argv: 'list[str]', environ: 'dict[str, str]', *patches: 'Any') -> 'tuple[int, str]':
        """``main(argv)`` with ``environ`` for the ``GITHUB_`` and ``APP_`` variables, under ``patches``."""
        base = {key: value for key, value in os.environ.items() if not key.startswith(('GITHUB_', 'APP_'))}
        stdout = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, dict(base, **environ), clear=True))
            for patch in patches:
                stack.enter_context(patch)
            stack.enter_context(contextlib.redirect_stdout(stdout))
            status = self.module.main(argv, root=self.tmp)
        return status, stdout.getvalue()

    def update(self, plan: 'dict[str, Any]', argv: 'list[str]', environ: 'dict[str, str]',
               *patches: 'Any') -> 'tuple[int, str]':
        """``update`` computing ``plan``, the sources neither fetched nor parsed."""
        return self.main(['update', *argv], environ, mock.patch.object(self.module, 'read_sources', return_value={}),
                         mock.patch.object(self.module, 'parse_sources', return_value={}),
                         mock.patch.object(self.module, 'compute_plan', return_value=(plan, {})), *patches)

    def test_the_notes(self) -> None:
        """Each note at its kind's level, under one title; a kind with no level fails the command."""
        given = [{'kind': 'held', 'text': '3.16 is a pre-release: 50% built,\nso held'},
                 {'kind': 'warning', 'text': 'a\r\nb'}, {'kind': 'manual', 'text': 'retire: x, y'}]
        status, printed = self.update(self.plan(notes=given, changed_files=[]), [], {})
        self.assertEqual(status, 0)
        self.assertEqual(printed, '::notice title=Python version tiers::3.16 is a pre-release: 50%25 built,%0Aso held\n'
                                  '::warning title=Python version tiers::a%0D%0Ab\n'
                                  '::warning title=Python version tiers::retire: x, y\n'
                                  '0 file(s) to change: none\n')
        status, printed = self.update(self.plan(notes=[given[2], {'kind': 'other', 'text': 't'}]), [], {})
        self.assertEqual(status, 1)
        self.assertEqual(printed, '::warning title=Python version tiers::retire: x, y\n'
                                  "::error title=Cannot update the Python version tiers::KeyError: 'other'\n")

    def test_the_proposal_branch_and_the_outputs(self) -> None:
        """What ``--proposal-branch`` finds, as its annotation, and ``--github-output``'s outputs."""
        afresh = (f'::notice title=Proposing afresh::{ODD_DATA} has no open pull request, so what it holds was '
                  'merged or closed; publish recreates it from main.\n')
        already = (f'::notice title=Already proposed::{ODD_DATA} already proposes these tiers ({FINGERPRINT}); '
                   'close its pull request to have them proposed again.\n')

        def refused(older: 'str') -> 'str':
            return (f'::error title=Not overwriting {ODD_TITLE}::it holds commits this workflow did not make and '
                    f'proposes {older}, not these tiers ({FINGERPRINT}); merge or close its pull request, or delete '
                    'the branch, to have them proposed.\n')

        changed = '1 file(s) to change: .github/python-versions.toml\n'
        for held, opened, status, annotation, publish in (
                (['fedcba9876543210'], [], 0, afresh, 'true'), ([None, FINGERPRINT], ['7'], 0, already, 'false'),
                ([None, 'fedcba9876543210', '0000000000000000', 'fedcba9876543210'], ['7'], 1,
                 refused('0000000000000000, fedcba9876543210'), 'false'),
                ([None], ['7'], 1, refused('none'), 'false'), (['fedcba9876543210'], ['7'], 0, '', 'true')):
            with self.subTest(held=held, opened=opened):
                output = self.tmp / 'output'
                output.write_text('before\n', encoding='utf-8')
                found, printed = self.update(
                    self.plan(), ['--proposal-branch', ODD_BRANCH, '--github-output'], {'GITHUB_OUTPUT': str(output)},
                    mock.patch.object(self.module, 'proposed', return_value=held),
                    mock.patch.object(self.module, 'open_pull_requests', return_value=opened))
                self.assertEqual((found, printed), (status, annotation + changed))
                self.assertEqual(output.read_bytes(),
                                 f'before\nchanged=true\npublish={publish}\nfingerprint={FINGERPRINT}\n'.encode())

    def test_the_branch_is_read_by_trailer_then_by_the_apps_committer(self) -> None:
        """#4417: :func:`app_committer` is looked up, and the branch read again by it, only where the open pull
        request's branch holds one commit, whose trailer proposes other tiers; the error names what it proposes."""
        bare, committed = mock.call(self.tmp, ODD_BRANCH), mock.call(self.tmp, ODD_BRANCH, committer='a@b.invalid')
        other = 'fedcba9876543210'
        for committer, reads, opened, status, publish, calls in (
                ('a@b.invalid', [None], [], 0, 'true', [bare]),
                ('a@b.invalid', [[other]], [], 0, 'true', [bare]),
                ('a@b.invalid', [[FINGERPRINT]], ['7'], 0, 'false', [bare]),
                ('a@b.invalid', [[None, other]], ['7'], 1, 'false', [bare]),
                ('a@b.invalid', [[other], [None]], ['7'], 1, 'false', [bare, committed]),
                ('a@b.invalid', [[other], [other]], ['7'], 0, 'true', [bare, committed]),
                (None, [[other]], ['7'], 0, 'true', [bare])):
            with self.subTest(committer=committer, reads=reads, opened=opened):
                output = self.tmp / 'output'
                output.write_text('', encoding='utf-8')
                read = mock.Mock(side_effect=reads)
                lookup = mock.Mock(return_value=committer)
                found, printed = self.update(
                    self.plan(), ['--proposal-branch', ODD_BRANCH, '--github-output'], {'GITHUB_OUTPUT': str(output)},
                    mock.patch.object(self.module, 'app_committer', lookup),
                    mock.patch.object(self.module, 'proposed', read),
                    mock.patch.object(self.module, 'open_pull_requests', return_value=opened))
                self.assertEqual(found, status, printed)
                self.assertIn(f'publish={publish}\n', output.read_text(encoding='utf-8'))
                self.assertEqual(read.call_args_list, calls)
                self.assertEqual(lookup.call_count, int(reads[0] == [other] and bool(opened)))
                if status:
                    self.assertIn(f'and proposes {other}, not these tiers', printed)

    def test_no_output_file(self) -> None:
        """``--github-output`` with ``$GITHUB_OUTPUT`` unset or empty fails, naming it, after the summary line."""
        for environ in ({}, {'GITHUB_OUTPUT': ''}):
            with self.subTest(environ=environ):
                self.assertEqual(self.update(self.plan(), ['--github-output'], environ),
                                 (1, '1 file(s) to change: .github/python-versions.toml\n'
                                     '::error title=Cannot update the Python version tiers::RuntimeError: '
                                     '--github-output needs $GITHUB_OUTPUT\n'))
        output = self.tmp / 'output'
        self.assertEqual(self.update(self.plan(changed_files=[]), ['--github-output'], {'GITHUB_OUTPUT': str(output)}),
                         (0, '0 file(s) to change: none\n'))
        self.assertEqual(output.read_bytes(), f'changed=false\npublish=false\nfingerprint={FINGERPRINT}\n'.encode())

    def test_a_failure_is_one_escaped_error(self) -> None:
        for command, argv in (('update', ['update']), ('body', ['body', str(self.tmp), '--audit-outcome', 'success']),
                              ('publish', ['publish', str(self.tmp)])):
            with self.subTest(command=command):
                error = RuntimeError('50%\nof: a, b')
                self.assertEqual(self.main(argv, {}, mock.patch.object(self.module, 'read_sources', side_effect=error),
                                           mock.patch.object(pathlib.Path, 'read_text', side_effect=error)),
                                 (1, f'::error title=Cannot {command} the Python version tiers::RuntimeError: '
                                     '50%25%0Aof: a, b\n'))

    def test_the_step_summary(self) -> None:
        """``body`` appends its title and description to ``$GITHUB_STEP_SUMMARY``, and writes nothing without it."""
        out = self.tmp / 'proposal'
        out.mkdir()
        (out / 'plan.json').write_text(json.dumps({'title': 'ci(python): 3.16, 50% (#1660)'}), encoding='utf-8')
        (self.tmp / '.github').mkdir()
        (self.tmp / self.module.TEMPLATE).write_text('template\n', encoding='utf-8')
        summary = self.tmp / 'summary'
        patches = (mock.patch.object(self.module, 'describe_plan', return_value='| a |\n\nlast:, 50%'),
                   mock.patch.object(self.module, 'fill_template', return_value='body\n'))
        for environ, written in (({'GITHUB_STEP_SUMMARY': str(summary)},
                                  'before\n## ci(python): 3.16, 50% (#1660)\n\n| a |\n\nlast:, 50%\n'),
                                 ({}, None), ({'GITHUB_STEP_SUMMARY': ''}, None)):
            with self.subTest(environ=environ):
                if written:
                    summary.write_text('before\n', encoding='utf-8')
                elif summary.exists():
                    summary.unlink()
                self.assertEqual(self.main(['body', str(out), '--audit-outcome', 'success'], environ, *patches), (0, ''))
                self.assertEqual(summary.read_bytes() if summary.exists() else None,
                                 None if written is None else written.encode())
                self.assertEqual(sorted(path.name for path in self.tmp.iterdir()),
                                 ['.github', 'proposal'] + (['summary'] if written else []))
                self.assertEqual((out / 'pr-body.md').read_bytes(), b'body\n')

    def test_body_needs_the_audit_outcome(self) -> None:
        """Without one, a body would say an audit passed that never ran."""
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as raised:
            self.main(['body', str(self.tmp), '--run-url', 'https://example.invalid/run'], {})
        self.assertEqual(raised.exception.code, 2)
        self.assertIn('the following arguments are required: --audit-outcome', stderr.getvalue())

    def test_an_audit_log_not_in_utf_8_is_still_read(self) -> None:
        out = self.tmp / 'proposal'
        out.mkdir()
        (out / 'plan.json').write_text(json.dumps({'title': 't'}), encoding='utf-8')
        log = self.tmp / 'audit.log'
        log.write_bytes(b'FAIL: test_x (tests.project.test_python_versions_1660.TestY.test_x) caf\xe9\n')
        with mock.patch.object(self.module, 'describe_plan', return_value='d') as describe, \
                mock.patch.object(self.module, 'fill_template', return_value='body\n'):
            (self.tmp / '.github').mkdir()
            (self.tmp / self.module.TEMPLATE).write_text('template\n', encoding='utf-8')
            self.assertEqual(self.main(['body', str(out), '--audit-outcome', 'failure', '--audit-log', str(log)], {}),
                             (0, ''))
        self.assertEqual(describe.call_args.args[1:], (
            ('failure', ['tests.project.test_python_versions_1660.TestY.test_x']), ''))

    def publish(self, staged: 'bool', found: 'Any', opened: 'list[list[str]]', pushed: 'list[tuple[int, str]]',
                url: 'str' = '') -> 'tuple[int, str]':
        """``publish`` of an empty proposal to :data:`ODD_BRANCH`, ``git`` and ``gh`` stubbed.

        ``staged`` is whether the commit changes anything, ``found`` what
        :func:`ahead` reads, ``opened`` each :func:`open_pull_requests` in turn,
        ``pushed`` each :func:`push`'s status and standard error, ``url`` what
        ``gh pr create`` prints.

        """
        out = self.tmp / 'proposal'
        out.mkdir(exist_ok=True)
        (out / 'plan.json').write_text(json.dumps({'title': 't', 'changed_files': []}), encoding='utf-8')

        def git(_: 'pathlib.Path', *argv: 'str', check: 'bool' = True) -> 'subprocess.CompletedProcess[str]':
            del check
            return subprocess.CompletedProcess(['git', *argv], int(staged and argv[:1] == ('diff',)), '', '')

        return self.main(['publish', str(out)], {'APP_SLUG': 'pypcapkit-release', 'GITHUB_REPOSITORY': 'o/r'},
                         mock.patch.object(self.module, 'BRANCH', ODD_BRANCH),
                         mock.patch.object(self.module, 'git', side_effect=git),
                         mock.patch.object(self.module, 'ahead', return_value=found),
                         mock.patch.object(self.module, 'open_pull_requests', side_effect=opened),
                         mock.patch.object(self.module, 'push', side_effect=[
                             subprocess.CompletedProcess(['git'], code, '', stderr) for code, stderr in pushed]),
                         mock.patch.object(self.module, 'gh', return_value=url))

    def test_publishing(self) -> None:
        recreating = (f'::notice title=Recreating {ODD_TITLE}::it has no open pull request, so what it holds was '
                      'merged or closed; it restarts from main.\n')
        behind = (f'::warning title=Recreating {ODD_TITLE}::moving it would change workflow files main changed '
                  'since, which needs the workflows permission; its pull request closes and a new one opens.\n')
        refusal = f'remote: refusing {self.module.WORKFLOWS_REFUSAL}'
        for name, staged, found, opened, pushed, url, expected in (
                ('nothing to propose', False, None, [], [], '',
                 (0, '::notice title=Nothing to propose::this commit already holds the proposal\n')),
                ('recreated', True, ('abc', ['f1']), [[], []], [(0, '')], 'https://x.invalid/pull/9?q=50%\n',
                 (0, recreating + '::notice title=Opened the proposal::https://x.invalid/pull/9?q=50%25\n')),
                ('foreign', True, ('abc', [None]), [['7']], [], '',
                 (1, f'::error title=Not overwriting {ODD_TITLE}::it holds commits this workflow did not make; '
                     'merge or close its pull request, or delete the branch, and re-run.\n')),
                ('behind', True, ('abc', ['f1']), [['7'], ['7']], [(1, refusal), (0, '')], '',
                 (0, behind + '::notice title=Updated the proposal::pull request #7\n')),
                ('refused', True, None, [], [(1, 'denied\nreally\n')], '',
                 (1, '::error title=Cannot publish the Python version tiers::RuntimeError: git push exited 1: '
                     'denied%0Areally\n'))):
            with self.subTest(name):
                self.assertEqual(self.publish(staged, found, opened, pushed, url), expected)


###############################################################################
# The workflow
###############################################################################


class TestTheWorkflow(unittest.TestCase):
    """``detect`` holds no secret; ``pr`` runs in ``release-app`` and pushes with the App's token."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.spec = workflow()
        cls.jobs = cls.spec['jobs']

    def step(self, job: 'str', label: 'str') -> 'dict[str, Any]':
        return next(step for step in self.jobs[job]['steps'] if step.get('name') == label)

    def test_it_runs_weekly_and_on_dispatch_only(self) -> None:
        """No ``push``: the branch it pushes starts the pull request's checks, never this."""
        self.assertEqual(self.spec['name'], 'Python Versions')
        triggers = self.spec.get('on', self.spec.get(True))
        self.assertEqual(set(triggers), {'schedule', 'workflow_dispatch'})
        self.assertEqual(len(triggers['schedule']), 1)
        for path in sorted(WORKFLOW.parent.glob('*.yml')):
            spec = _workflows.load(path)
            on = spec.get('on', spec.get(True)) or {}
            with self.subTest(workflow=path.name):
                listed = (on.get('workflow_run') or {}).get('workflows', []) if isinstance(on, dict) else []
                self.assertNotIn('Python Versions', listed)
                if path != WORKFLOW:
                    self.assertNotIn('bot/python-versions', path.read_text(encoding='utf-8'))

    def test_version_check_treats_its_merge_like_any_other(self) -> None:
        """Create Release starts on a ``v*`` tag or Vendor Update, and its gate names no branch of this job's."""
        spec = _workflows.load(WORKFLOW.parent / 'create-release.yml')
        on = spec.get('on', spec.get(True))
        self.assertEqual(set(on), {'push', 'workflow_run'})
        self.assertEqual(on['push'], {'tags': ['v*']})
        self.assertEqual(on['workflow_run']['workflows'], ['Vendor Update'])
        # The triggering Vendor Update's own reading (#1748) names no branch either.
        self.assertEqual(' '.join(spec['jobs']['version_check']['if'].split()),
                         "${{ !cancelled() && (github.event_name != 'workflow_run' || "
                         "(github.event.workflow_run.conclusion == 'success' && "
                         "github.event.workflow_run.event != 'workflow_dispatch')) && !(github.event_name == 'push' "
                         "&& github.actor_id == vars.RELEASE_APP_BOT_ID) && "
                         "needs.vendor_update.outputs.updated != 'false' }}")

    def test_permissions_are_nothing_by_default_and_little_per_job(self) -> None:
        self.assertEqual(self.spec['permissions'], {})
        # detect reads the branch's pull request; pr's token is the App's.
        self.assertEqual(self.jobs['detect']['permissions'], {'contents': 'read', 'pull-requests': 'read'})
        self.assertEqual(self.jobs['pr']['permissions'], {'actions': 'read'})
        # #2030: `discussion` posts detect's report; test_cron_reports_2030.py pins it.
        self.assertEqual(set(self.jobs), {'detect', 'pr', 'discussion'})

    def test_detect_reads_no_secret_and_names_no_environment(self) -> None:
        """Nor a secret in the workflow's keys, by name, by index or whole: the run's token alone."""
        self.assertEqual(_workflows.job_reads(self.spec, 'detect'), {'github.token'})
        self.assertNotIn('environment', self.jobs['detect'])
        checkout = self.jobs['detect']['steps'][0]
        self.assertTrue(checkout['uses'].startswith('actions/checkout@'))
        self.assertIs(checkout['with']['persist-credentials'], False)

    def test_a_read_outside_a_step_or_not_by_name_is_caught(self) -> None:
        """Each of :data:`tests._workflows.FORMS` in ``detect``, beside a token spent as text, and what it is named."""
        for where, value, name in _workflows.FORMS:
            with self.subTest(where=where, value=value):
                spec = workflow()
                job = spec['jobs']['detect']
                run = next(step for step in job['steps'] if step.get('name') == 'Recompute the tiers')
                run['env']['GH_TOKEN'] = 'token'
                target = {'workflow': spec, 'job': job, 'step': run}[where]
                target.setdefault('env', {})['LEAKED'] = value
                self.assertEqual(_workflows.job_reads(spec, 'detect'), {name})

    def test_detect_recomputes_audits_and_hands_over(self) -> None:
        module = updater()
        update = self.step('detect', 'Recompute the tiers')
        self.assertEqual(update['run'].split(), ['python', 'util/update_python_versions.py', 'update', '--write',
                                                 '--out', '"$RUNNER_TEMP/proposal"', '--proposal-branch',
                                                 module.BRANCH, '--github-output'])
        # For gh, to read whether the branch's pull request is open, and the bot's login
        # by the id `pr` reads too, as the App's committer (#4417).
        self.assertEqual(update['env'], {'GH_TOKEN': '${{ github.token }}',
                                         'APP_BOT_ID': '${{ vars.RELEASE_APP_BOT_ID }}'})
        self.assertEqual(update['env']['APP_BOT_ID'],
                         self.step('pr', 'Push the proposal and open or update its pull request')['env']['APP_BOT_ID'])
        audit = self.step('detect', 'Run the audit tests')
        self.assertIs(audit['continue-on-error'], True)
        self.assertEqual(audit['shell'], 'bash')
        command = audit['run'].split('2>&1')[0].split()
        self.assertEqual(command[:4], ['python', '-m', 'unittest', '-v'])
        self.assertEqual(tuple(command[4:]), module.AUDIT)
        outputs = self.jobs['detect']['outputs']
        # tests.project.test_report_attempt evaluates `report-attempt` (#3985).
        self.assertEqual(set(outputs), {'changed', 'publish', 'status', 'report-attempt'})
        self.assertEqual({key: value for key, value in outputs.items() if key != 'report-attempt'},
                         {'changed': '${{ steps.update.outputs.changed }}',
                          'publish': '${{ steps.update.outputs.publish }}',
                          'status': '${{ steps.run-report.outputs.status }}'})
        upload = self.step('detect', 'Upload the proposal')
        self.assertEqual(upload['if'], "${{ steps.update.outputs.publish == 'true' }}")
        self.assertEqual(self.step('detect', 'Write the pull request body')['if'],
                         "${{ steps.update.outputs.changed == 'true' }}")
        self.assertEqual(self.step('detect', 'Fail on a failing audit of an unchanged tree')['if'],
                         "${{ steps.update.outputs.changed != 'true' && steps.audit.outcome == 'failure' }}")
        # The proposal's files/.github/python-versions.toml is a hidden path.
        self.assertIs(upload['with']['include-hidden-files'], True)
        download = self.step('pr', 'Download the proposal')
        # #3970: named by attempt, and read by pattern; test_artifact_attempts.py runs the pick.
        name, attempt = upload['with']['name'].rsplit('-', 1)
        self.assertEqual(attempt, '${{ github.run_attempt }}')
        self.assertIn(f"--pattern '{name}-*'", ' '.join(download['run'].split()))
        self.assertEqual(download['env'], {'GH_TOKEN': '${{ github.token }}'})

    def test_pr_runs_only_with_something_to_propose_the_app_and_main(self) -> None:
        condition = self.jobs['pr']['if']
        for publish, client, ref, expected in (('true', 'Iv23example', 'refs/heads/main', True),
                                               ('true', '', 'refs/heads/main', False),
                                               ('false', 'Iv23example', 'refs/heads/main', False),
                                               ('true', 'Iv23example', 'refs/heads/feature', False)):
            with self.subTest(publish=publish, client=client, ref=ref):
                state = {'needs': {'detect': {'outputs': {'publish': publish}}},
                         'vars': {'RELEASE_APP_CLIENT_ID': client}, 'github': {'ref': ref}}
                self.assertIs(evaluate_condition(condition, state), expected)

    def test_pr_pushes_through_publish_only(self) -> None:
        """No ``git push`` of its own; :class:`TestPublishing` shows ``publish`` moves only its branch.

        test_release_app_environment_2648.py pins the key check and the mint step, the steps reading a secret.
        """
        job = self.jobs['pr']
        self.assertEqual(job['environment'], 'release-app')
        self.assertEqual(job['needs'], 'detect')
        checkout = next(step for step in job['steps'] if str(step.get('uses', '')).startswith('actions/checkout@'))
        self.assertEqual(checkout['with'], {'ref': '${{ github.sha }}', 'fetch-depth': 0,
                                            'token': '${{ steps.app.outputs.token }}', 'persist-credentials': False})
        self.assertNotIn('git push', WORKFLOW.read_text(encoding='utf-8'))
        publish = self.step('pr', 'Push the proposal and open or update its pull request')
        # #3861: the checkout keeps no token, so gh hands git the App's.
        self.assertEqual(publish['run'].splitlines(), ['gh auth setup-git',
                                                       'python3 util/update_python_versions.py publish '
                                                       '"$RUNNER_TEMP/proposal"'])
        self.assertEqual(publish['env']['GH_TOKEN'], '${{ steps.app.outputs.token }}')
        self.assertEqual(updater().BRANCH, 'bot/python-versions')
        self.assertEqual(updater().BASE, 'main')

    def test_its_actions_are_pinned_as_the_other_workflows_pin_them(self) -> None:
        others = set()
        for path in sorted(WORKFLOW.parent.glob('*.yml')):
            if path != WORKFLOW:
                others.update(re.findall(r'(?m)^\s*(?:- )?uses: ([^\s#]+)', path.read_text(encoding='utf-8')))
        uses = re.findall(r'(?m)^\s*(?:- )?uses: ([^\s#]+)', WORKFLOW.read_text(encoding='utf-8'))
        self.assertTrue(uses)
        self.assertLessEqual(set(uses), others)


if __name__ == '__main__':
    unittest.main()
