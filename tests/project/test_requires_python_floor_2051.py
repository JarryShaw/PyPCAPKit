# -*- coding: utf-8 -*-
"""#2051, #3699: the Python floor, and nothing converts the sources.

The owner ruled on #2040 for none of the ``bpc-*`` backport tools, which are no
longer maintained, and on #3699 for a ``requires-python`` of ``>=3.11``, the floor
of DictDumper 1.0. Pinned here:

* ``requires-python`` is floored at 3.11, and at nothing else;
* no requirement in :file:`pyproject.toml` names a ``bpc-`` distribution;
* no requirement carries a ``python_version`` marker that reads the same on every
  version from the floor up, such as ``>= '3.7'`` on ``scapy``;
* :file:`vermin.ini` targets the floor;
* the README and the docs index each name it, as JarryShaw/DictDumper@4f1b560 pins.

#4280 gives :file:`util/` two floors, by the interpreter each script runs on:

* :data:`UTIL_FLOOR_SCRIPTS`, the scripts a matrix leg's interpreter, a runner
  image's ``python3`` or conda's base ``python`` runs, as :func:`floor_set`
  derives them from the workflows (#4295), and the scripts they import, parse at
  :data:`UTIL_FLOOR`, and import only each other, the standard library and what
  :data:`FLOOR_THIRD_PARTY` allows them;
* every other :file:`util/` script may use :data:`UTIL_LATEST`'s standard library
  and typing, or the older ones :data:`UTIL_OWN_FLOORS` names, but parses at
  :data:`UTIL_FLOOR` too (#4306).

"""

from __future__ import annotations

import ast
import itertools
import pathlib
import re
import sys
import tomllib
import unittest
from typing import TYPE_CHECKING

from tests import _workflows
from tests.project.test_python_matrix_tiers_1633 import legs
from tests.project.test_python_versions_1660 import legs as expand
from tests.project.test_python_versions_1660 import live_outputs, resolve
from tests.project.test_release_gates import NULL, STATUS, UnsupportedExpression, evaluate_condition, parse_condition

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): reads pyproject.toml, vermin.ini and util/, the same on every leg.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The floor #3699 set.
FLOOR = (3, 11)

#: The floor of the :file:`util/` scripts that a leg's own interpreter, a runner
#: image's own ``python3`` or conda's base ``python`` runs (#4280), and the grammar of
#: every other (#4306): the oldest interpreter a matrix holds,
#: :file:`.github/python-versions.toml`'s 3.8, whose legs run them whatever
#: ``requires-python`` says (#3699). An image's ``python3`` differs
#: by label, and a ``-latest`` label can name the older image while it migrates.
UTIL_FLOOR = (3, 8)
#: The version whose standard library and typing the scripts that run only on
#: setup-python's ``latest``, on Read the Docs, or by hand may use (#4280): the one
#: :file:`.readthedocs.yaml` pins, which it follows.
UTIL_LATEST = (3, 14)
#: The :file:`util/` scripts held to :data:`UTIL_FLOOR`, each with the reason (#4280),
#: which :func:`floor_set` must derive (#4295). ``release_tiers.py`` runs after
#: ``version_check``'s setup-python of ``latest``, and runs a released
#: ``python_versions.py`` by path on that same interpreter, so it is not here. Nor is
#: ``wontfix_ledger.py``, which the docs' ``conf.py`` runs on Read the Docs and only
#: ``LATEST``-tier tests import (#3984).
UTIL_FLOOR_SCRIPTS = {
    'util/_actions.py': 'imported by the scripts here that annotate or log (#2047)',
    'util/apt_packages.py': "the image's /usr/bin/python3, in the engine and pypcap jobs and benchmark",
    'util/benchmark_tables.py': "ubuntu-latest's image python3, in benchmark.yml's pr",
    'util/cap_file_size.py': "the leg's interpreter, under each test command of unit-tests.yml",
    'util/check_suite_report.py': "ubuntu-latest's image python3, in the discussion jobs",
    'util/classify_changes.py': "ubuntu-latest's image python3, in each changes job",
    'util/codeql_report.py': "ubuntu-latest's image python3, in codeql-analysis.yml's discussion",
    'util/compile_modules.py': "every compat leg's interpreter, in Verify package and the compile after it (#4501)",
    'util/discussion_report.py': "ubuntu-latest's image python3, in every discussion job",
    'util/index_listed.py': "the pypi leg's python3 after its setup-python, in create-release.yml (#3893)",
    'util/issue_pr_kinds.py': "ubuntu-latest's image python3, in cron-issue-pr-kinds.yml",
    'util/leg_summary.py': "the image's /usr/bin/python3 on each leg, and conda-test's python3",
    'util/milestone.py': "ubuntu-latest's image python3, in milestone.yml",
    'util/pip_install.py': "the leg's interpreter, which it installs into",
    'util/project_status.py': "ubuntu-latest's image python3, in project-status.yml",
    'util/pytest_shards.py': "PyPy's legs' interpreter (#2005)",
    'util/python_floor.py': "every leg's interpreter, before the install (#3699)",
    'util/regenerate_samples.py': "the leg's interpreter, as the generator it runs imports pcapkit",
    'util/release_conda.py': "conda's base python, for `build` in each conda-build job",
    'util/release_published.py': 'imported by release_conda.py',
    'util/release_reset_build.py': "ubuntu-latest's image python3, in create-release.yml's tag",
    'util/release_status.py': "ubuntu-latest's image python3, in create-release.yml's release_status",
    'util/release_tags.py': "the image's python3 before any setup-python, in create-release.yml's github, pypi, "
                            'conda-build and conda',
    'util/release_upload.py': "the pypi leg's python3 after its setup-python, in create-release.yml (#1640)",
    'util/stable_branch.py': "ubuntu-latest's image python3, in stable-branch.yml",
    'util/sync_develop.py': "ubuntu-latest's image python3, in sync-develop.yml, and imported by stable_branch.py",
    'util/update_python_versions.py': "ubuntu-latest's image python3, for `publish` in cron-python-versions.yml's pr",
    'util/verdict_covers_checkout.py': "ubuntu-latest's image python3, in cron-head.yml's verdict",
    'util/wheel_rename.py': "the pypi leg's python, in create-release.yml's Build Package",
}
#: The non-standard-library modules a floor script may import, each with the reason.
FLOOR_THIRD_PARTY = {
    'util/python_floor.py': {
        'packaging': 'where the leg has it before the install',
        'pip': "pip's vendored packaging and tomli otherwise",
    },
    'util/update_python_versions.py': dict.fromkeys(
        ('requests', 'markdown_it', 'yaml'), "imported lazily by `update`, which detect runs on setup-python's latest"),
}
#: The scripts off :data:`UTIL_FLOOR_SCRIPTS` held to an older standard library than
#: :data:`UTIL_LATEST`'s: ``python_versions.py`` reads the tiers with
#: :mod:`tomllib` on an image's own ``python3``, so
#: :mod:`tests.project.test_python_versions_1660` holds it to ``TOMLLIB_FLOOR``, 3.11.
UTIL_OWN_FLOORS = {
    'util/python_versions.py': (3, 11),
}
UTIL = ROOT / 'util'


def util_floor(name: 'str') -> 'tuple[int, int]':
    """The floor the :file:`util/` script ``name``, e.g. ``util/_actions.py``, parses at (#4280): :data:`UTIL_FLOOR`
    for each, whatever standard library it may use (#4306)."""
    return UTIL_FLOOR


#: Each sentence stating the ``requires-python`` floor, by file, the version it names as its group.
FLOOR_SENTENCES = {
    'README.md': re.compile(r'Requires\s+\*\*Python\s+(\d+(?:\.\d+)*)\*\*\s+or\s+later'),
    'docs/source/index.rst': re.compile(r'requires\s+\*\*Python\s+(\d+(?:\.\d+)*)\*\*\s+or\s+later'),
}

#: A ``python_version`` comparison in a requirement's marker.
MARKER = re.compile(r'''python_version\s*(<=|>=|==|!=|<|>)\s*['"](\d+)\.(\d+)['"]''')


def constant_from_floor(operator: 'str', version: 'tuple[int, int]') -> 'bool':
    """Whether ``python_version <operator> version`` reads the same on every version from :data:`FLOOR`."""
    if operator in ('<', '>='):
        return version <= FLOOR
    return version < FLOOR


class RequiresPythonFloorTests(unittest.TestCase):
    """``requires-python``, the requirements, vermin and the prose stating the floor agree on 3.11."""

    def setUp(self) -> None:
        self.pyproject = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))

    def requirements(self) -> 'list[tuple[str, str]]':
        """Every requirement string, with where it is declared."""
        project = self.pyproject['project']
        found = [('build-system.requires', text) for text in self.pyproject['build-system']['requires']]
        found += [('project.dependencies', text) for text in project['dependencies']]
        for extra, texts in project['optional-dependencies'].items():
            found += [(f'project.optional-dependencies.{extra}', text) for text in texts]
        return found

    def test_requires_python_is_floored_at_3_11(self) -> None:
        clauses = [clause.strip() for clause in self.pyproject['project']['requires-python'].split(',')]
        floors = [clause for clause in clauses if clause.startswith('>')]
        self.assertEqual(floors, ['>=3.11'])

    def test_no_bpc_requirement_remains(self) -> None:
        stale = [f'{where}: {text}' for where, text in self.requirements()
                 if re.match(r'\s*bpc-', text, re.IGNORECASE)]
        self.assertEqual(stale, [])

    def test_no_marker_is_constant_from_the_floor(self) -> None:
        constant = [f'{where}: {text}' for where, text in self.requirements()
                    for operator, major, minor in MARKER.findall(text)
                    if constant_from_floor(operator, (int(major), int(minor)))]
        self.assertEqual(constant, [])

    def test_a_marker_constant_from_the_floor_is_caught(self) -> None:
        """The fault case: a ``python_version`` marker below the floor, or ``<`` or ``>=`` the floor itself, reads
        the same on every version from it; one at the floor otherwise, or above it, does not."""
        below, floor, above = (f'{major}.{minor}' for major, minor in ((FLOOR[0], FLOOR[1] - 1), FLOOR,
                                                                       (FLOOR[0], FLOOR[1] + 1)))
        cases = (
            (f"tomli; python_version < '{floor}'", True), (f"tomli; python_version >= '{floor}'", True),
            (f"tomli; python_version <= '{below}'", True), (f"tomli; python_version > '{below}'", True),
            (f"tomli; python_version == '{below}'", True), (f"tomli; python_version != '{below}'", True),
            (f"tomli; python_version < '{above}'", False), (f"tomli; python_version>='{above}'", False),
            (f"tomli; python_version <= '{floor}'", False), (f'tomli; python_version > "{floor}"', False),
            (f"tomli; python_version == '{floor}'", False), (f"tomli; python_version != '{floor}'", False),
        )
        for text, constant in cases:
            with self.subTest(text=text):
                found = [constant_from_floor(op, (int(major), int(minor))) for op, major, minor in MARKER.findall(text)]
                self.assertEqual(found, [constant])

    def test_vermin_targets_the_floor(self) -> None:
        text = (ROOT / 'vermin.ini').read_text(encoding='utf-8')
        self.assertEqual(re.findall(r'(?m)^targets = (.+)$', text), ['3.11'])

    def check_floor_sentence(self, path: 'str') -> None:
        """``path`` names the ``requires-python`` floor once; :file:`util/update_python_versions.py` rewrites
        no such sentence."""
        floors = [clause.strip()[2:].strip() for clause in self.pyproject['project']['requires-python'].split(',')
                  if clause.strip().startswith('>=')]
        self.assertEqual(len(floors), 1, floors)
        found = FLOOR_SENTENCES[path].findall((ROOT / path).read_text(encoding='utf-8'))
        self.assertEqual(found, floors, f"{path} states a floor other than requires-python's")

    def test_the_readme_names_the_floor(self) -> None:
        self.check_floor_sentence('README.md')

    def test_the_docs_index_names_the_floor(self) -> None:
        if not (ROOT / 'docs' / 'source' / 'index.rst').is_file():
            self.skipTest('docs/source/index.rst is not shipped in the source distribution')
        self.check_floor_sentence('docs/source/index.rst')


def util_imports(tree: 'ast.Module') -> 'set[str]':
    """Each absolute import of ``tree``, as its top-level module, or as ``util/<name>.py`` for a script.

    A script imports another as ``_actions`` or as ``util._actions``, the latter
    also spelt ``from util import _actions``.

    """
    found = set()  # type: set[str]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names = [f'{node.module}.{alias.name}' for alias in node.names] if node.module == 'util' else [node.module]
        else:
            continue
        for name in names:
            parts = name.split('.')
            script = parts[1] if parts[0] == 'util' and len(parts) > 1 else parts[0]
            found.add(f'util/{script}.py' if (UTIL / f'{script}.py').is_file() else parts[0])
    return found


#: The Pythons :func:`script_runs` names that hold a script to :data:`UTIL_FLOOR` (#4295):
#: a setup-python's older than ``latest``, a runner image's own, or conda's base.
FLOOR_PYTHONS = frozenset({'leg', 'image', 'conda'})
#: A setup-python ``python-version`` naming the leg's version, or a ``latest`` output.
LEG_VERSION = re.compile(r'\$\{\{\s*matrix\.python-version\s*\}\}')
LATEST_VERSION = re.compile(r'\$\{\{\s*(?:needs|steps)\.[\w-]+\.outputs\.(?:latest|PYTHON_LATEST)\s*\}\}')
#: A setup-python's ``python-path`` output, as a step's ``env`` passes it on.
PYTHON_PATH = re.compile(r'\$\{\{\s*steps\.(?P<id>[\w-]+)\.outputs\.python-path\s*\}\}')
#: A :file:`util/` script a ``run:`` runs: an interpreter, its options, then the script
#: by any path ending in its name, or as ``-m util.<name>``. The interpreter is ``python``
#: or ``python3``, bare or as the image's ``/usr/bin/python3``, setup-python's
#: ``${pythonLocation}/bin/python``, the first of ``python`` and ``python3`` there is, or
#: a variable; anything else naming a Python or a variable is ``other``, which is
#: reported unplaced. A compile, as ``python -m compileall``, runs none.
#: Not seen, so a script reached only so is a known gap: ``pypy3``/``pypy util/x.py``, ``uv run``,
#: ``coverage run``, ``./util/x.py``, ``sh util/x.py``, a backslash-newline before the path, a
#: ``for … "$f"`` loop. A listed script moved to one still fails, as "runs on no floor Python".
RUN = re.compile(
    r'''(?<![\w./${}-])(?:(?P<image>/usr/bin/)?(?P<bare>python3?)|(?P<located>"\$\{pythonLocation\}/bin/python3?")'''
    r'''|(?P<either>"\$\(command -v python \|\| command -v python3\)")|"\$\{?(?P<var>\w+)\}?"'''
    r'''|(?P<other>"\$\([^"]*\)"|"\$[^"\s]*"|\$\{?\w+\}?|[^\s"'=()]*python[\w.]*(?<!\.py)))'''
    r'''\s+(?:-[WX]\s+\S+\s+|-(?!m\s)\S+\s+)*'''
    r'''(?:-m\s+util\.(?P<module>\w+)\b|["']?[^\s"']*?(?<![\w.-])(?P<name>\w[\w-]*)\.py\b)''')
#: The setup actions that change the Python a step runs on.
SETUPS = ('actions/setup-python@', 'conda-incubator/setup-miniconda@')
#: A login shell, which activates conda's base environment after setup-miniconda.
LOGIN_SHELL = re.compile(r'^bash\s+-\w*l')


def run_matches(run: 'Any') -> 'list[re.Match[str]]':
    """Each :data:`RUN` match in a ``run:``, past its comment lines, which run nothing."""
    code = '\n'.join(line for line in str(run or '').splitlines() if not line.lstrip().startswith('#'))
    return list(RUN.finditer(code))


def executes(run: 'Any', script: 'str') -> 'bool':
    """Whether a ``run:`` executes ``script``, a :file:`util/` path, as :func:`run_matches` reads it.

    A script that is only an argument, as to ``python -m compileall``, is not executed (#4309).

    """
    return any(f"util/{match['module'] or match['name']}.py" == script for match in run_matches(run))


def outcomes(condition: 'Any', leg: 'dict[str, Any]') -> 'set[bool]':
    """What an ``if:`` can read on ``leg``, whatever the contexts other than ``matrix`` hold.

    Each other path takes each string the condition or the leg holds, ``''``, ``null``
    and one more, and each status function both answers; a condition outside
    :func:`~tests.project.test_release_gates.parse_condition`'s subset raises.

    """
    if condition is None or isinstance(condition, bool):
        return {condition is not False}
    # Beside the strings it names, a path can be empty, unset or any other value, and each reads differently.
    paths, values, todo = set(), {NULL, '', 'other'}, [parse_condition(str(condition))]
    values.update(value for value in leg.values() if isinstance(value, str))
    while todo:
        node = todo.pop()
        if node[0] == 'path' and not node[1].startswith('matrix.'):
            paths.add(node[1])
        elif node[0] == 'lit' and isinstance(node[1], str):
            values.add(node[1])
        todo.extend(child for part in node[1:] for child in (part if isinstance(part, list) else [part])
                    if isinstance(child, tuple))
    found = set()  # type: set[bool]
    for assignment in itertools.product(sorted(values, key=repr), repeat=len(paths)):
        for status in itertools.product((False, True), repeat=3):
            context = {'matrix': leg, STATUS: dict(zip(('cancelled', 'success', 'failure'), status))}  # type: Any
            for path, value in zip(sorted(paths), assignment):
                *parents, last = path.split('.')
                node = context
                for part in parents:
                    node = node.setdefault(part, {})
                if value is not NULL:
                    node[last] = value
            try:
                found.add(evaluate_condition(str(condition), context))
            except ValueError:  # fromJSON of a value no run writes
                found.update((True, False))
            if found == {True, False}:
                return found
    return found


def job_legs(name: 'str', job_id: 'str', job: 'dict[str, Any]') -> 'list[dict[str, Any]]':
    """The legs ``job`` expands to: one with no matrix, a literal matrix as it stands, otherwise as
    :func:`~tests.project.test_python_matrix_tiers_1633.legs` reads the workflow's."""
    spec = (job.get('strategy') or {}).get('matrix')
    if spec is None:
        return [{}]
    return legs(name, job_id) if '${{' in str(spec) else expand(spec)


def setup_python(name: 'str', job_id: 'str', step: 'dict[str, Any]', leg: 'dict[str, Any]',
                 latest: 'str') -> 'Optional[str]':
    """The Python a setup-python step puts first: ``latest``, ``leg`` for an older one, or ``setup-python <version>``
    for a version neither the leg nor an output names; :data:`None` where the output names none."""
    text = str((step.get('with') or {}).get('python-version'))
    if LATEST_VERSION.fullmatch(text):
        return 'latest'
    try:
        version = leg.get('python-version') if LEG_VERSION.fullmatch(text) else resolve(name, job_id, text)
    except (AssertionError, KeyError, OSError, StopIteration):
        version = None
    if version is None:
        return f'setup-python {text}'
    versions = str(version).split()
    return None if not versions else 'latest' if set(versions) == {latest} else 'leg'


def script_runs(documents: 'dict[str, Any]', latest: 'str') -> 'Iterator[tuple[str, str, frozenset[str]]]':
    """Each :file:`util/` script a step of ``documents``, parsed workflows by file name, runs: where, the script,
    and each Python it may run on, over the legs of its job (#4295).

    A job starts on the runner image's Python, ``image``. A setup-python moves it to its
    own, as :func:`setup_python` names it, one with ``update-environment: false`` only
    to its ``python-path``, and one that may not run leaves the Python before it possible;
    one whose version reads empty moves nothing. A variable holding a setup-python's
    ``python-path`` reads its Python, any other variable an unplaced one. After
    setup-miniconda, a login shell's ``python`` is conda's base, ``conda``. A step
    whose ``if:`` cannot hold on a leg, and a comment line, run nothing there.

    """
    for name, document in sorted(documents.items()):
        shell = ((document.get('defaults') or {}).get('run') or {}).get('shell')
        for job_id, job in (document.get('jobs') or {}).items():
            job_shell = ((job.get('defaults') or {}).get('run') or {}).get('shell', shell)
            found = {}  # type: dict[tuple[str, str], set[str]]
            for leg in job_legs(name, job_id, job):
                pythons = frozenset({'container' if 'container' in job else 'image'})
                located, paths, conda = frozenset({'unset pythonLocation'}), {}, frozenset()  # type: Any
                for step in job.get('steps') or []:
                    uses = str(step.get('uses', ''))
                    matches = [match for match in run_matches(step.get('run'))
                               if (ROOT / f"util/{match['module'] or match['name']}.py").is_file()]
                    if not (matches or uses.startswith(SETUPS)):
                        continue
                    ran = outcomes(step.get('if'), leg)
                    if True not in ran:
                        continue
                    if uses.startswith('actions/setup-python@'):
                        python = setup_python(name, job_id, step, leg, latest)
                        if python is None:
                            continue
                        paths[step.get('id')] = python
                        if str((step.get('with') or {}).get('update-environment', True)).lower() != 'false':
                            pythons = pythons | {python} if False in ran else frozenset({python})
                            located = located | {python} if False in ran else frozenset({python})
                    elif uses.startswith('conda-incubator/setup-miniconda@'):
                        conda = conda | {'conda'} | (pythons if False in ran else frozenset())
                    bare = conda if conda and LOGIN_SHELL.match(str(step.get('shell', job_shell) or '')) else pythons
                    env = dict(document.get('env') or {}, **(job.get('env') or {}), **(step.get('env') or {}))
                    for match in matches:
                        script = f"util/{match['module'] or match['name']}.py"
                        if match['image']:
                            on = {'image'}
                        elif match['bare'] or match['either']:
                            on = set(bare)
                        elif match['located']:
                            on = set(located)
                        else:
                            source = PYTHON_PATH.fullmatch(str(env.get(match['var']))) if match['var'] else None
                            on = ({paths[source['id']]} if source and source['id'] in paths else
                                  {f'unplaced {match["other"] or match["var"]}'})
                        where = f"{name} {job_id}: {step.get('name') or uses or 'a step'}"
                        found.setdefault((where, script), set()).update(on)
            for (where, script), on in sorted(found.items()):
                yield where, script, frozenset(on)


def floor_set(documents: 'dict[str, Any]', latest: 'str') -> 'set[str]':
    """The scripts :func:`script_runs` finds on a :data:`FLOOR_PYTHONS` Python, less :data:`UTIL_OWN_FLOORS`, and
    each script they import."""
    found = {script for _, script, pythons in script_runs(documents, latest)
             if pythons & FLOOR_PYTHONS and script not in UTIL_OWN_FLOORS}
    todo = sorted(found)
    while todo:
        path = ROOT / todo.pop()
        for name in util_imports(ast.parse(path.read_text(encoding='utf-8'), filename=str(path))):
            if name.startswith('util/') and name not in found:
                found.add(name)
                todo.append(name)
    return found


def workflows() -> 'dict[str, Any]':
    """Every workflow under :data:`tests._workflows.WORKFLOWS`, parsed, by file name."""
    return {path.name: _workflows.load(path.name) for path in sorted(_workflows.WORKFLOWS.glob('*.yml'))}


class UtilFloorTests(unittest.TestCase):
    """#4280, #4306: every :file:`util/` script parses at :data:`UTIL_FLOOR`, and a floor script imports only
    the standard library, other floor scripts and what :data:`FLOOR_THIRD_PARTY` allows it.

    ``feature_version`` is best-effort on a newer interpreter (#2206): it rejects ``match`` but reads PEP 614's
    decorators and PEP 701's f-strings. So ``Compile the modules outside pcapkit`` on every compat leg, 3.8's included,
    is the authoritative check of every script (#4309), as :file:`tests/project/test_compat_util_floor_2206.py`
    pins.

    """

    def test_util_latest_is_the_version_read_the_docs_pins(self) -> None:
        text = (ROOT / '.readthedocs.yaml').read_text(encoding='utf-8')
        pins = re.findall(r'(?m)^    python: "(\d+)\.(\d+)"$', text)
        self.assertEqual([(int(major), int(minor)) for major, minor in pins], [UTIL_LATEST])

    def test_the_floor_scripts_parse_at_the_util_floor(self) -> None:
        for name in sorted(UTIL_FLOOR_SCRIPTS):
            with self.subTest(script=name):
                path = ROOT / name
                ast.parse(path.read_text(encoding='utf-8'), filename=str(path), feature_version=UTIL_FLOOR)

    def test_every_other_script_parses_at_the_util_floor(self) -> None:
        """Grammar only: a newer standard library or typing name parses (#4306)."""
        others = sorted({f'util/{path.name}' for path in UTIL.glob('*.py')} - set(UTIL_FLOOR_SCRIPTS))
        self.assertTrue(others)
        self.assertLess(UTIL_FLOOR, UTIL_LATEST)
        self.assertLessEqual(set(UTIL_OWN_FLOORS), set(others))
        for floor in UTIL_OWN_FLOORS.values():
            self.assertLess(UTIL_FLOOR, floor)
            self.assertLess(floor, UTIL_LATEST)
        for name in others:
            with self.subTest(script=name):
                path = ROOT / name
                ast.parse(path.read_text(encoding='utf-8'), filename=str(path), feature_version=UTIL_FLOOR)

    def test_only_absolute_imports_are_read(self) -> 'None':
        tree = ast.parse('from .json import loads\nfrom util import _actions\n')
        self.assertEqual(util_imports(tree), {'util/_actions.py'})

    def test_the_floor_scripts_import_only_floor_scripts_and_the_standard_library(self) -> None:
        for name in sorted(UTIL_FLOOR_SCRIPTS):
            with self.subTest(script=name):
                path = ROOT / name
                self.assertTrue(path.is_file(), f'{name} is no util/ script')
                imported = util_imports(ast.parse(path.read_text(encoding='utf-8'), filename=str(path)))
                allowed = set(UTIL_FLOOR_SCRIPTS) | set(sys.stdlib_module_names) | set(FLOOR_THIRD_PARTY.get(name, ()))
                self.assertEqual(sorted(imported - allowed), [])


class UtilFloorSetTests(unittest.TestCase):
    """#4295: :data:`UTIL_FLOOR_SCRIPTS` is what the workflows run on a leg's, an image's or conda's Python,
    as JarryShaw/DictDumper@91fff5a derives it."""

    def setUp(self) -> None:
        self.latest = live_outputs()['latest']
        self.documents = workflows()
        self.runs = list(script_runs(self.documents, self.latest))

    def test_the_floor_set_is_what_the_workflows_run_on_such_a_python(self) -> None:
        where = {}  # type: dict[str, list[str]]
        for place, script, pythons in self.runs:
            where.setdefault(script, []).append(f'{place} on {"/".join(sorted(pythons))}')
        found = floor_set(self.documents, self.latest)
        extra = {script: where.get(script, ['imported']) for script in sorted(found - set(UTIL_FLOOR_SCRIPTS))}
        self.assertEqual(extra, {}, 'runs on a floor Python, so it is held to the floor')
        self.assertEqual(sorted(set(UTIL_FLOOR_SCRIPTS) - found), [], 'runs on no floor Python, so it leaves the list')
        on_floor = {script for _, script, pythons in self.runs if pythons & FLOOR_PYTHONS}
        self.assertLessEqual(set(UTIL_OWN_FLOORS), on_floor, 'its own floor is for a floor Python it runs on')

    def test_every_python_a_script_runs_on_is_known(self) -> None:
        unknown = [f'{place}: {script} on {python}' for place, script, pythons in self.runs
                   for python in sorted(pythons - FLOOR_PYTHONS - {'latest'})]
        self.assertEqual(unknown, [])

    def test_each_latest_is_the_version_files(self) -> None:
        """Each setup-python :data:`LATEST_VERSION` reads as ``latest`` resolves to the script's ``latest``."""
        resolved = [(name, job_id, resolve(name, job_id, version))
                    for name, document in self.documents.items() for job_id, job in document['jobs'].items()
                    for step in job.get('steps') or []
                    for version in [str((step.get('with') or {}).get('python-version'))]
                    if str(step.get('uses', '')).startswith('actions/setup-python@')
                    and LATEST_VERSION.fullmatch(version)]
        self.assertTrue(resolved)
        for name, job_id, version in resolved:
            with self.subTest(workflow=name, job=job_id):
                self.assertEqual(version, self.latest)

    def test_every_other_script_runs_on_latest_alone_or_by_hand(self) -> None:
        others = {f'util/{path.name}' for path in UTIL.glob('*.py')} - set(UTIL_FLOOR_SCRIPTS) - set(UTIL_OWN_FLOORS)
        elsewhere = [f'{place}: {script} on {"/".join(sorted(pythons))}' for place, script, pythons in self.runs
                     if script in others and pythons != {'latest'}]
        self.assertEqual(elsewhere, [])

    def test_the_derivation_sees_each_python(self) -> None:
        """The fault cases: a step on each Python, or reaching a script each way, is read as it runs."""
        latest = {'uses': 'actions/setup-python@x', 'with': {'python-version': '${{ steps.v.outputs.latest }}'}}
        leg = {'uses': 'actions/setup-python@x', 'with': {'python-version': '${{ matrix.python-version }}'}}
        conda = {'uses': 'conda-incubator/setup-miniconda@x'}
        run = {'run': 'python util/bump_version.py'}
        legs_of = {'strategy': {'matrix': {'python-version': ['3.8', '3.15']}}}
        covered = {'strategy': {'matrix': {'python-version': ['3.8', '3.15'],
                                           'include': [{'python-version': '3.15', 'coverage': True}]}}}
        aside = dict(latest, **{'with': dict(latest['with'], **{'update-environment': False})})
        watcher = dict(aside, id='w')
        by_path = {'run': '"$W" util/bump_version.py', 'env': {'W': '${{ steps.w.outputs.python-path }}'}}
        for steps, job, expected in (
                ([{'run': 'python3 util/bump_version.py'}], {}, {'image'}),
                ([latest, {'run': 'python util/bump_version.py --print-version'}], {}, {'latest'}),
                ([leg, {'run': 'version="$(python util/bump_version.py)"'}], {},
                 {'setup-python ${{ matrix.python-version }}'}),
                ([leg, run], legs_of, {'leg', 'latest'}),
                ([leg, dict(run, **{'if': "${{ matrix.python-version == '3.15' }}"})], legs_of, {'latest'}),
                ([leg, dict(run, **{'if': '${{ !cancelled() && matrix.coverage }}'})], covered, {'latest'}),
                ([latest, {'run': '/usr/bin/python3 util/bump_version.py'}], {}, {'image'}),
                ([latest, conda, dict(run, shell='bash -el {0}')], {}, {'conda'}),
                ([latest, dict(conda, **{'if': "${{ steps.p.outcome == 'success' }}"}),
                  dict(run, shell='bash -el {0}')], {}, {'conda', 'latest'}),
                ([latest, conda, run], {}, {'latest'}),
                ([latest, conda, run], {'defaults': {'run': {'shell': 'bash -l {0}'}}}, {'conda'}),
                ([latest, conda, {'run': '"${pythonLocation}/bin/python" util/bump_version.py',
                                  'shell': 'bash -el {0}'}], {}, {'latest'}),
                ([{'run': '"${pythonLocation}/bin/python" util/bump_version.py'}], {}, {'unset pythonLocation'}),
                ([dict(latest, **{'if': "${{ steps.c.outcome == 'success' }}"}),
                  {'run': '"${pythonLocation}/bin/python" util/bump_version.py'}], {},
                 {'latest', 'unset pythonLocation'}),
                ([{'run': '"$(command -v python || command -v python3)" util/bump_version.py ktlo'}], {}, {'image'}),
                ([watcher, by_path], {}, {'latest'}),
                ([dict(leg, id='w', **{'with': dict(leg['with'], **{'update-environment': False})}), by_path],
                 legs_of, {'leg', 'latest'}),
                ([latest, dict(by_path, env={'W': '${{ steps.x.outputs.python-path }}'})], {}, {'unplaced W'}),
                ([leg, run], {'strategy': {'matrix': {'python-version': ['']}}}, {'image'}),
                ([aside, {'run': 'python3 util/bump_version.py'}], {}, {'image'}),
                ([{'run': '"$W" util/bump_version.py'}], {}, {'unplaced W'}),
                ([latest, {'run': '"$(command -v python3)" util/bump_version.py'}], {},
                 {'unplaced "$(command -v python3)"'}),
                ([{'run': 'python3 "${RUNNER_TEMP}/bump_version.py" --item 1'}], {}, {'image'}),
                ([{'run': 'python -I -X dev -m util.bump_version'}], {}, {'image'}),
                ([latest, {'run': 'python util/cap_file_size.py python util/bump_version.py'}], {}, {'latest'}),
                ([dict(latest, **{'if': 'false'}), run], {}, {'image'}),
                ([dict(latest, **{'if': "${{ steps.c.outcome == 'success' }}"}), run], {}, {'image', 'latest'}),
                ([{'uses': 'actions/setup-python@x', 'with': {'python-version': '3.13'}}, run], {},
                 {'setup-python 3.13'}),
                ([run], {'container': 'python:3.11'}, {'container'}),
                ([{'run': '# python3 util/bump_version.py\npython3 -m compileall -q util/bump_version.py'}], {}, {}),
                ([{'run': 'python3 util/missing.py; cat util/bump_version.py'}], {}, {})):
            with self.subTest(steps=steps, job=job):
                documents = {'probe.yml': {'jobs': {'probe': dict(job, steps=steps)}}}
                found = {script: set(pythons) for _, script, pythons in script_runs(documents, '3.15')
                         if script == 'util/bump_version.py'}
                self.assertEqual(found, {'util/bump_version.py': expected} if expected else {})
        documents = {'probe.yml': {'defaults': {'run': {'shell': 'bash -el {0}'}}, 'jobs': {'probe': {'steps': [
            latest, conda, run]}}}}
        self.assertEqual([pythons for _, _, pythons in script_runs(documents, '3.15')], [frozenset({'conda'})])
        documents = {'probe.yml': {'jobs': {'probe': {'steps': [{'run': 'python util/conda-build.py'}]}}}}
        self.assertEqual([script for _, script, _ in script_runs(documents, '3.15')], ['util/conda-build.py'])
        documents = {'probe.yml': {'jobs': {'probe': {'steps': [
            {'run': 'python3 util/stable_branch.py'}, {'run': 'python3 util/python_versions.py'}]}}}}
        self.assertEqual(floor_set(documents, '3.15'),
                         {'util/stable_branch.py', 'util/sync_develop.py', 'util/_actions.py'})


class ConditionTests(unittest.TestCase):
    """#4300: :func:`outcomes` reads each ``if:`` form as it can hold on a leg, and raises on one outside
    :func:`~tests.project.test_release_gates.parse_condition`'s subset, as JarryShaw/DictDumper@89c9729 pins."""

    def test_each_form_reads_as_it_can_hold(self) -> None:
        leg = {'python-version': '3.8', 'os': 'ubuntu-latest'}
        for condition, expected in ((None, {True}), (True, {True}), (False, {False}), ('false', {False}),
                                    ("${{ matrix.python-version == '3.8' }}", {True}),
                                    ("matrix.python-version != '3.8'", {False}),
                                    ('${{ steps.v.outputs.version == matrix.python-version }}', {True, False}),
                                    ('${{ always() }}', {True}), ('${{ !cancelled() }}', {True, False}),
                                    ("${{ failure() && steps.r.outcome == 'failure' }}", {True, False}),
                                    ('${{ fromJSON(steps.v.outputs.ok) }}', {True, False}),
                                    ("${{ startsWith(github.ref, 'refs/tags/') }}", {True, False}),
                                    ("${{ contains(matrix.os, 'UBUNTU') }}", {True}),
                                    ("${{ contains(fromJSON('[1, 2]'), 3) || !(matrix.os) }}", {False}),
                                    ("${{ case(matrix.coverage, 'yes', '') == '' && 0 == '' }}", {True})):
            with self.subTest(condition=condition):
                self.assertEqual(outcomes(condition, leg), expected)

    def test_a_path_reads_a_value_the_condition_does_not_name(self) -> 'None':
        self.assertEqual(outcomes("${{ steps.a.outputs.v == '' || steps.a.outputs.v == 'x' }}", {}), {True, False})

    def test_a_form_outside_the_subset_raises(self) -> None:
        for condition in ('${{ toJSON(github) }}', '${{ case(true, 1) }}', '${{ always(1) }}',
                          '${{ github.ref == }}', '${{ (github.ref }}', "${{ github.ref 'x' }}", '${{ a ~ b }}',
                          '${{ && }}', "${{ github.ref }} == ${{ 'x' }}"):
            with self.subTest(condition=condition), self.assertRaises(UnsupportedExpression):
                outcomes(condition, {})


if __name__ == '__main__':
    unittest.main()
