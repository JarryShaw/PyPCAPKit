# -*- coding: utf-8 -*-
"""#3863: the tests that build git repositories turn off git's automatic maintenance.

A commit, merge, rebase or fetch, and receive-pack after a push, starts ``git
maintenance run --auto``, detached by default, and a detached repack can still be
writing into a repository when its test removes the temporary directory, which
fails the cleanup (#1644, #1906). So each repository a fixture of :data:`MODULES`
builds goes through :func:`tests._support.disable_git_maintenance`, which writes
:data:`SETTINGS` into its own config, and :data:`BARE_SETTINGS` too where it is
bare and takes the pushes.

Each test class there is set up as unittest sets it up, and :data:`LATER` then
builds what its tests add, with every temporary directory under one of this test's
and every git process traced (``GIT_TRACE2_EVENT``). Pinned here:

* every repository under that directory holds those settings;
* no git process starts ``maintenance`` or ``gc``, nor one in the repository
  ``ahead()`` in :file:`util/update_python_versions.py` builds for itself, which
  only the global config its tests export reaches;
* :data:`OWN_TREE` adds a worktree of this checkout, whose config no test writes,
  so each git command it runs passes :data:`SETTINGS` with ``-c``, and the helper
  refuses this checkout;
* every test module whose git commands make a repository or a worktree is one of
  those, so a new one is checked too.

"""

from __future__ import annotations

import ast
import contextlib
import json
import os
import pathlib
import re
import shutil
import subprocess  # nosec: B404
import tempfile
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests import _sources, _support, _tiers
from tests._support import scale_timeout
from tests.project import (test_benchmark_tables_4412_unit, test_compat_util_floor_2206, test_compile_modules_4501,
                           test_conda_publish_dispatch_2060, test_conda_publish_from_tag_2841,
                           test_discussion_report_2030, test_generators_import_their_own_tree,
                           test_pages_versions_3077, test_python_versions_update_1660, test_release_gates,
                           test_release_reset_build_1967, test_release_tags_the_run_sha_1634, test_sync_develop_2942,
                           test_unit_tests_queue, test_vendor_comment_only_no_bump_1674,
                           test_vendor_commits_new_modules_1685, test_vendor_test_gate_1853,
                           test_workflow_hardening_1968, test_workflow_run_verdict, test_workflow_scripts_1967)

if TYPE_CHECKING:
    from types import ModuleType
    from typing import Any, Callable, Iterator, Union

#: Test tier (#1958): what it pins is git's behaviour in the fixtures' repositories,
#: which no interpreter changes.
__tier__ = 'LATEST'

#: The test modules whose fixtures build git repositories, their own or through
#: another's harness.
MODULES = (test_benchmark_tables_4412_unit, test_compat_util_floor_2206, test_compile_modules_4501,
           test_conda_publish_dispatch_2060, test_conda_publish_from_tag_2841, test_discussion_report_2030,
           test_pages_versions_3077, test_python_versions_update_1660, test_release_gates,
           test_release_reset_build_1967, test_release_tags_the_run_sha_1634, test_sync_develop_2942,
           test_unit_tests_queue, test_vendor_comment_only_no_bump_1674, test_vendor_commits_new_modules_1685,
           test_vendor_test_gate_1853, test_workflow_hardening_1968, test_workflow_run_verdict,
           test_workflow_scripts_1967)
#: The test module that adds a worktree of this checkout.
OWN_TREE = test_generators_import_their_own_tree

#: What every repository sets: this module's own copy, so a setting dropped from
#: the helper fails here. ``maintenance.auto`` is what a commit, merge, rebase or
#: fetch reads before starting maintenance, ``gc.auto`` what its ``gc`` task
#: reads, and each ``autoDetach`` keeps whatever still runs in the foreground.
SETTINGS = {
    'maintenance.auto': False,
    'maintenance.autoDetach': False,
    'gc.auto': 0,
    'gc.autoDetach': False,
}  # type: dict[str, Union[bool, int]]
#: What a bare repository sets on top: receive-pack's own switch, for the pushes it takes.
BARE_SETTINGS = {'receive.autogc': False}  # type: dict[str, Union[bool, int]]


def _checkouts(case: 'Any') -> None:
    """``main`` cloned whole and at depth 1, as the ``pr`` and ``detect`` jobs check it out."""
    case.checkout()
    case.checkout(shallow=True)


def _released(case: 'Any') -> None:
    """A commit pushed, then checked out, as each tag job's test does."""
    sha = case.commit(case.VERSION, '1')
    case.push(sha, 'refs/heads/traced')
    case.checkout(sha)


#: What a test builds beyond its class's ``setUp``, by the class whose builder it
#: calls: each runs after ``setUp``, traced alike.
LATER = (
    (test_benchmark_tables_4412_unit.TestTheBranch, lambda case: case.run_pr_job('7')),
    (test_compile_modules_4501.TestTheScript, lambda case: case.repository()),
    (test_python_versions_update_1660.ScratchOrigin, _checkouts),
    (test_release_gates.CondaStepHarness, lambda case: case._clone('clone')),  # pylint: disable=protected-access
    (test_release_reset_build_1967.TestTheStepMatchesTheReferenceShell,
     lambda case: case.scratch(test_release_reset_build_1967.stale)),
    (test_release_tags_the_run_sha_1634.ScratchRepository, _released),
    (test_workflow_run_verdict.TestTheRuleOnRealRunShapes,
     lambda case: case._clone(2)),  # pylint: disable=protected-access
)  # type: tuple[tuple[type, Callable[[Any], object]], ...]

#: A word of a git command that makes a repository: a test module's text holds one
#: before :func:`builds_repositories` parses it.
MAKER_WORDS = re.compile(r'\b(?:init|clone|worktree)\b')
#: A function name with a ``git`` part, as ``git``, ``_git`` and ``run_git`` are.
GIT_NAME = re.compile(r'(?:^|_)git(?:_|$)', re.IGNORECASE)
#: A git command line that makes a repository, as a shell is handed one.
GIT_LINE = re.compile(r'\bgit\b[^\n;&|]*?\s(?:init|clone|worktree\s+add)\b')


def fixtures(module: 'ModuleType') -> 'list[type[unittest.TestCase]]':
    """The test classes ``module`` defines that hold tests, by name."""
    loader = unittest.TestLoader()
    return [value for _, value in sorted(vars(module).items())
            if isinstance(value, type) and issubclass(value, unittest.TestCase)
            and value.__module__ == module.__name__ and loader.getTestCaseNames(value)]


def git_dirs(root: 'pathlib.Path') -> 'list[pathlib.Path]':
    """Every git directory under ``root``: a bare repository, or a working tree's :file:`.git`."""
    found = []
    for path, dirs, files in os.walk(root):
        if 'HEAD' in files and {'objects', 'refs'} <= set(dirs):
            found.append(pathlib.Path(path))
            dirs.clear()
    return sorted(found)


def setting(git_dir: 'pathlib.Path', key: 'str', value: 'Union[bool, int]') -> 'str':
    """``key`` in ``git_dir``'s own config, read as the type of ``value``: git's error where it cannot be."""
    kind = 'bool' if isinstance(value, bool) else 'int'
    result = subprocess.run(['git', 'config', '--file', str(git_dir / 'config'), f'--type={kind}',  # nosec: B603 B607
                             '--get', key], capture_output=True, text=True, check=False, timeout=scale_timeout(30))
    return result.stdout.strip() or result.stderr.strip()


@contextlib.contextmanager
def traced(scratch: 'pathlib.Path', trace: 'pathlib.Path') -> 'Iterator[None]':
    """Every temporary directory made under ``scratch``, and every process
    :func:`subprocess.run` starts traced into ``trace``, whatever ``env`` it is handed."""
    run = subprocess.run

    def tracing(*args: 'Any', **kwargs: 'Any') -> 'subprocess.CompletedProcess[Any]':
        env = kwargs.get('env')
        kwargs['env'] = dict(os.environ if env is None else env, GIT_TRACE2_EVENT=str(trace))
        return run(*args, **kwargs)

    with mock.patch.object(tempfile, 'tempdir', str(scratch)), mock.patch.object(subprocess, 'run', tracing):
        yield


def events(trace: 'pathlib.Path') -> 'list[dict[str, Any]]':
    """The trace2 events in ``trace``, in order."""
    lines = trace.read_text(encoding='utf-8').splitlines() if trace.exists() else []
    return [json.loads(line) for line in lines]


def maintenance(found: 'list[dict[str, Any]]') -> 'list[list[str]]':
    """The ``argv`` of each ``maintenance`` or ``gc`` a traced git process started."""
    return [event['argv'] for event in found if event.get('event') == 'child_start'
            and {'maintenance', 'gc'} & set(event.get('argv', ()))]


def _spread(nodes: 'list[ast.expr]') -> 'list[ast.expr]':
    """``nodes``, each starred list or tuple literal spread in its place."""
    spread = []  # type: list[ast.expr]
    for node in nodes:
        if isinstance(node, ast.Starred) and isinstance(node.value, (ast.List, ast.Tuple)):
            spread.extend(_spread(node.value.elts))
        else:
            spread.append(node)
    return spread


def _words(nodes: 'list[ast.expr]') -> 'list[str]':
    return [node.value for node in _spread(nodes) if isinstance(node, ast.Constant) and isinstance(node.value, str)]


def _makes_a_repository(words: 'list[str]') -> 'bool':
    return 'init' in words or 'clone' in words or ('worktree' in words and 'add' in words)


def _text(node: 'ast.AST') -> 'str':
    """The text of a string literal, an f-string's fields as ``{}``; ``''`` for any other node."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else ''
    if isinstance(node, ast.JoinedStr):
        return ''.join(_text(value) if isinstance(value, ast.Constant) else '{}' for value in node.values)
    return ''


def builds_repositories(tree: 'ast.Module', source: 'str') -> 'bool':  # pylint: disable=unused-argument
    """Whether ``tree`` runs a git command that makes a repository or a worktree, for :func:`tests._sources.parsed`.

    A call of a function with a ``git`` part to its name, or an argument list led
    by ``'git'`` or ``GIT``, whose words, starred literals spread, hold ``init``,
    ``clone``, or ``worktree`` and ``add``; or such a command line in a string
    other than a docstring. It does not see words held in a name or built at run
    time, nor a helper whose name has no ``git`` part.

    """
    docstrings = {id(node.value) for node in ast.walk(tree) if isinstance(node, ast.Expr)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, 'id', '')
            if GIT_NAME.search(name) and _makes_a_repository(_words(node.args)):
                return True
        elif isinstance(node, (ast.List, ast.Tuple)):
            elts = _spread(node.elts)
            if elts and ((isinstance(elts[0], ast.Constant) and elts[0].value == 'git')
                         or (isinstance(elts[0], ast.Name) and elts[0].id == 'GIT')) \
                    and _makes_a_repository(_words(elts[1:])):
                return True
        elif id(node) not in docstrings and GIT_LINE.search(_text(node)):
            return True
    return False


class TestTheFixtures(unittest.TestCase):
    """Each module's fixtures, by what they build."""

    def setUp(self) -> None:
        if shutil.which('git') is None:
            self.skipTest('git is not on PATH')

    def build(self, fixture: 'type[unittest.TestCase]', stack: 'contextlib.ExitStack',
              *steps: 'Callable[[Any], object]') -> 'tuple[pathlib.Path, list[dict[str, Any]]]':
        """Set ``fixture`` up and run :data:`LATER`'s builders, then ``steps``, cleaned up by
        ``stack``: the directory its temporary directories are under, and the trace's events."""
        if getattr(fixture, '__unittest_skip__', False):
            raise unittest.SkipTest(getattr(fixture, '__unittest_skip_why__', ''))
        tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix='pcapkit-3863-'))
        scratch, trace = pathlib.Path(tmp, 'tmp'), pathlib.Path(tmp, 'trace2.json')
        scratch.mkdir()
        with traced(scratch, trace):
            stack.callback(fixture.doClassCleanups)
            fixture.setUpClass()
            stack.callback(fixture.tearDownClass)
            case = fixture(unittest.TestLoader().getTestCaseNames(fixture)[0])
            stack.callback(case.doCleanups)
            case.setUp()
            stack.callback(case.tearDown)
            for base, later in LATER:
                if issubclass(fixture, base):
                    with self.subTest(fixture=fixture.__name__, step='LATER'):
                        later(case)
            for step in steps:
                step(case)
        return scratch, events(trace)

    def check(self, module: 'ModuleType') -> 'tuple[dict[str, bool], bool]':
        """Check what ``module``'s fixtures build: whether each repository, by its path under the
        fixture's temporary directory, is bare, and whether the trace reached receive-pack."""
        built = {}  # type: dict[str, bool]
        pushed = False
        skipped = []  # type: list[str]
        for fixture in fixtures(module):
            with contextlib.ExitStack() as stack:
                try:
                    scratch, found = self.build(fixture, stack)
                except unittest.SkipTest as error:
                    skipped.append(f'{fixture.__name__}: {error}')
                    continue
                repositories = git_dirs(scratch)
                for git_dir in repositories:
                    # Past the fixture's own temporary directory, whose name is random.
                    path = '/'.join(git_dir.relative_to(scratch).parts[1:])
                    bare = built[path] = setting(git_dir, 'core.bare', True) == 'true'
                    for key, value in dict(SETTINGS, **(BARE_SETTINGS if bare else {})).items():
                        with self.subTest(repository=f'{fixture.__name__}: {path}', key=key):
                            self.assertEqual(setting(git_dir, key, value), str(value).lower())
                if not repositories:
                    continue
                started = [event['argv'] for event in found if event.get('event') == 'start']
                pushed = pushed or any('receive-pack' in ' '.join(argv) for argv in started)
                with self.subTest(fixture=fixture.__name__):
                    self.assertTrue(started, 'the trace saw no git process start')
                    self.assertEqual(maintenance(found), [], 'git started automatic maintenance')
        if not built:
            if skipped:
                self.skipTest('; '.join(skipped))
            self.fail(f'no fixture in {module.__name__} builds a git repository, so this pins nothing')
        return built, pushed

    def test_the_benchmark_tables_4412_fixtures(self) -> None:
        """The seed, and the ``pr`` job's checkout, whose run fetches ``ahead()``'s repository too."""
        self.assertEqual(self.check(test_benchmark_tables_4412_unit),
                         ({'origin.git': True, 'work-0/.git': False, 'work-1/.git': False}, True))

    def test_the_compat_util_floor_2206_fixtures(self) -> None:
        self.assertEqual(self.check(test_compat_util_floor_2206), ({'tree/.git': False}, False))

    def test_the_compile_modules_4501_fixtures(self) -> None:
        """The step's repository, and the script's own, which its ``--git`` test builds."""
        self.assertEqual(self.check(test_compile_modules_4501), ({'.git': False, 'tree/.git': False}, False))

    def test_the_conda_publish_dispatch_2060_fixtures(self) -> None:
        self.assertEqual(self.check(test_conda_publish_dispatch_2060),
                         ({'origin.git': True, 'seed/.git': False, 'clone/.git': False}, True))

    def test_the_conda_publish_from_tag_2841_fixtures(self) -> None:
        self.assertEqual(self.check(test_conda_publish_from_tag_2841),
                         ({'origin.git': True, 'seed/.git': False, 'clone/.git': False, 'work/.git': False,
                           'runner/.git': False}, True))

    def test_the_discussion_report_2030_fixtures(self) -> None:
        self.assertEqual(self.check(test_discussion_report_2030), ({'repo/.git': False}, False))

    def test_the_pages_versions_3077_fixtures(self) -> None:
        self.assertEqual(self.check(test_pages_versions_3077), ({'repo/.git': False}, False))

    def test_the_python_versions_update_1660_fixtures(self) -> None:
        self.assertEqual(self.check(test_python_versions_update_1660),
                         ({'origin.git': True, 'seed/.git': False, 'work-0/.git': False, 'work-1/.git': False},
                          True))

    def test_the_repository_ahead_builds(self) -> None:
        """``ahead()`` in :file:`util/update_python_versions.py` fetches into a repository of its own,
        whose ``git log`` then fetches lazily what the filter left out: only the global config
        ``ScratchOrigin`` exports reaches that fetch."""
        proposed = []  # type: list[object]

        def detect(case: 'Any') -> None:
            # The branch at main's tip: ahead() fetches it, and it proposes nothing.
            case.git(case.seed, 'push', '--quiet', 'origin', f'HEAD:refs/heads/{case.module.BRANCH}')
            proposed.append(case.module.proposed(case.checkout(shallow=True), case.module.BRANCH))

        with contextlib.ExitStack() as stack:
            _, found = self.build(test_python_versions_update_1660.TestPublishing, stack, detect)
        self.assertEqual(proposed, [[]])
        started = [event['argv'] for event in found if event.get('event') == 'start']
        self.assertTrue(any('--filter=tree:0' in argv for argv in started), 'the trace saw no filtered fetch')
        self.assertEqual(maintenance(found), [], 'git started automatic maintenance')

    def test_the_release_gates_fixtures(self) -> None:
        self.assertEqual(self.check(test_release_gates),
                         ({'origin.git': True, 'seed/.git': False, 'clone/.git': False}, True))

    def test_the_release_reset_build_1967_fixtures(self) -> None:
        self.assertEqual(self.check(test_release_reset_build_1967),
                         ({'repo/origin.git': True, 'repo/seed/.git': False, 'repo/work/.git': False}, True))

    def test_the_release_tags_the_run_sha_1634_fixtures(self) -> None:
        self.assertEqual(self.check(test_release_tags_the_run_sha_1634),
                         ({'origin.git': True, 'seed/.git': False, 'work/.git': False}, True))

    def test_the_sync_develop_2942_fixtures(self) -> None:
        self.assertEqual(self.check(test_sync_develop_2942),
                         ({'origin.git': True, 'seed/.git': False, 'develop/.git': False}, True))

    def test_the_unit_tests_queue_fixtures(self) -> None:
        self.assertEqual(self.check(test_unit_tests_queue), ({'repo/.git': False}, False))

    def test_the_vendor_comment_only_no_bump_1674_fixtures(self) -> None:
        self.assertEqual(self.check(test_vendor_comment_only_no_bump_1674), ({'repo/.git': False}, False))

    def test_the_vendor_commits_new_modules_1685_fixtures(self) -> None:
        self.assertEqual(self.check(test_vendor_commits_new_modules_1685), ({'repo/.git': False}, False))

    def test_the_vendor_test_gate_1853_fixtures(self) -> None:
        self.assertEqual(self.check(test_vendor_test_gate_1853), ({'repo/.git': False}, False))

    def test_the_workflow_hardening_1968_fixtures(self) -> None:
        self.assertEqual(self.check(test_workflow_hardening_1968), ({'repo/.git': False}, False))

    def test_the_workflow_run_verdict_fixtures(self) -> None:
        self.assertEqual(self.check(test_workflow_run_verdict),
                         ({'repo/.git': False, 'clone/.git': False}, False))

    def test_the_workflow_scripts_1967_fixtures(self) -> None:
        self.assertEqual(self.check(test_workflow_scripts_1967), ({'repo/.git': False}, False))

    def test_the_own_tree_fixture(self) -> None:
        """Its worktree is this checkout's: each git command passes :data:`SETTINGS` with ``-c``."""
        fixture = OWN_TREE.OwnTreeImportTests
        with tempfile.TemporaryDirectory(prefix='pcapkit-3863-') as tmp:
            scratch, trace = pathlib.Path(tmp, 'tmp'), pathlib.Path(tmp, 'trace2.json')
            scratch.mkdir()
            with traced(scratch, trace):
                fixture.setUpClass()
                fixture.tearDownClass()
            found = events(trace)
        sids = {event['sid'] for event in found if event.get('event') == 'start'}
        # A child's sid is its parent's, a slash, and its own.
        commands = [event['argv'] for event in found if event.get('event') == 'start'
                    and event['sid'].rpartition('/')[0] not in sids]
        self.assertTrue(any('worktree' in argv for argv in commands), 'the trace saw no worktree added')
        for argv in commands:
            options = [value for flag, value in zip(argv, argv[1:]) if flag == '-c']
            for key, value in SETTINGS.items():
                with self.subTest(command=' '.join(argv[1:]), key=key):
                    self.assertIn(f'{key}={str(value).lower()}', options)
        self.assertEqual(maintenance(found), [], 'git started automatic maintenance')


class TestTheHelperWritesOnlyATestRepository(unittest.TestCase):
    """:func:`tests._support.disable_git_maintenance` refuses this checkout, and a linked worktree."""

    def test_neither_is_written(self) -> None:
        with tempfile.TemporaryDirectory(prefix='pcapkit-3863-') as tmp:
            checkout, linked = pathlib.Path(tmp, 'checkout'), pathlib.Path(tmp, 'linked')
            (checkout / '.git').mkdir(parents=True)
            (checkout / '.git' / 'config').write_text('', encoding='utf-8')
            linked.mkdir()
            (linked / '.git').write_text(f'gitdir: {checkout / ".git"}\n', encoding='utf-8')
            # Mocked, so nothing is written should the refusal fail.
            with mock.patch.object(_support, 'ROOT', checkout), mock.patch.object(subprocess, 'run') as run:
                for repository in (checkout, linked):
                    with self.subTest(repository=repository.name), self.assertRaises(ValueError):
                        _support.disable_git_maintenance(repository)
            run.assert_not_called()


class TestEveryBuilderIsChecked(unittest.TestCase):
    """A test module whose git commands make a repository or a worktree is one of :data:`MODULES`
    or :data:`OWN_TREE`, so its fixtures are checked above."""

    def test_every_module_that_builds_one_is_listed(self) -> None:
        listed = {pathlib.Path(module.__file__).resolve() for module in (*MODULES, OWN_TREE)}
        # Past this module, whose probes below hold each form as text.
        here = pathlib.Path(__file__).resolve().relative_to(_tiers.ROOT).as_posix()
        found = [path for path in _tiers.suite_modules() if path != here
                 and MAKER_WORDS.search(_sources.text(path)) and _sources.parsed(path, builds_repositories)]
        # Not vacuous: both forms are seen, a repository made and a worktree added.
        for module in (test_workflow_run_verdict, OWN_TREE):
            self.assertIn(pathlib.Path(module.__file__).resolve().relative_to(_tiers.ROOT).as_posix(), found)
        for path in found:
            with self.subTest(module=path):
                self.assertIn((_tiers.ROOT / path).resolve(), listed)

    def test_the_check_sees_each_form(self) -> None:
        """Each form a git command making a repository takes, and nothing else."""
        for source, builds in (("git('init', str(path))", True),
                               ("run_git('init', '-q', str(path))", True),
                               ("subprocess.run(['git', *['init', '-q'], str(path)])", True),
                               ("subprocess.run([GIT, 'worktree', 'add', str(path)])", True),
                               ("subprocess.run('git init x', shell=True)", True),
                               ("subprocess.run(f'git -C {root} clone {url}', shell=True)", True),
                               ('"""Runs ``git init x``."""', False),
                               ("digit('init')", False),
                               ("subprocess.run('git log --grep=init', shell=True)", False)):
            with self.subTest(source=source):
                self.assertIs(bool(MAKER_WORDS.search(source)) and builds_repositories(ast.parse(source), source),
                              builds)


if __name__ == '__main__':
    unittest.main()
