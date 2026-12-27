# -*- coding: utf-8 -*-
"""#2051: 1.5.0 requires Python 3.8, and nothing converts the sources.

The owner ruled on #2040 for a ``requires-python`` of ``>=3.8`` and none of the
``bpc-*`` backport tools, which are no longer maintained. Pinned here:

* ``requires-python`` is floored at 3.8, and at nothing else;
* no requirement in :file:`pyproject.toml` names a ``bpc-`` distribution;
* no requirement carries a ``python_version`` marker that reads the same on every
  version from the floor up, such as ``>= '3.7'`` on ``scapy``;
* :file:`vermin.ini` targets the floor.

#4280 gives :file:`util/` two floors, by the interpreter each script runs on:

* :data:`UTIL_FLOOR_SCRIPTS`, the scripts a matrix leg's interpreter, the
  ubuntu-24.04 image's ``python3`` or conda's base ``python`` runs, parse at
  :data:`UTIL_FLOOR`, and import only each other and the standard library;
* every other :file:`util/` script parses at :data:`UTIL_LATEST`, or at the
  stricter floor :data:`UTIL_OWN_FLOORS` names.

"""

from __future__ import annotations

import ast
import pathlib
import re
import sys
import unittest

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

#: Test tier (#1958): reads pyproject.toml, vermin.ini and util/, the same on every leg.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The floor #2051 set.
FLOOR = (3, 8)

#: The floor of the :file:`util/` scripts that a leg's own interpreter, a runner
#: image's own ``python3`` or conda's base ``python`` runs (#4280): the oldest
#: interpreter a matrix holds, :file:`.github/python-versions.toml`'s 3.8, whose legs
#: run them whatever ``requires-python`` says (#3699). An image's ``python3`` differs
#: by label, and a ``-latest`` label can name the older image while it migrates.
UTIL_FLOOR = (3, 8)
#: The floor of the scripts that run only on setup-python's ``latest``, on Read the
#: Docs, or by hand (#4280): the version :file:`.readthedocs.yaml` pins, which it follows.
UTIL_LATEST = (3, 14)
#: The :file:`util/` scripts held to :data:`UTIL_FLOOR`, each with the reason (#4280).
#: ``release_tiers.py`` runs after ``version_check``'s setup-python of ``latest``, and
#: runs a released ``python_versions.py`` by path on that same interpreter, so it is
#: not here.
UTIL_FLOOR_SCRIPTS = {
    'util/_actions.py': 'imported by the scripts here that annotate or log (#2047)',
    'util/apt_packages.py': "the image's /usr/bin/python3, in the engine and pypcap jobs and benchmark",
    'util/cap_file_size.py': "the leg's interpreter, under each test command of unit-tests.yml",
    'util/check_suite_report.py': "ubuntu-latest's image python3, in the discussion jobs",
    'util/classify_changes.py': "ubuntu-latest's image python3, in each changes job",
    'util/codeql_report.py': "ubuntu-latest's image python3, in codeql-analysis.yml's discussion",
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
#: The scripts off :data:`UTIL_FLOOR_SCRIPTS` held to a floor below :data:`UTIL_LATEST`,
#: which wins as the stricter: ``python_versions.py`` reads the tiers with
#: :mod:`tomllib` on an image's own ``python3``, so
#: :mod:`tests.project.test_python_versions_1660` holds it to ``TOMLLIB_FLOOR``, 3.11.
UTIL_OWN_FLOORS = {
    'util/python_versions.py': (3, 11),
}
UTIL = ROOT / 'util'


def util_floor(name: 'str') -> 'tuple[int, int]':
    """The floor the :file:`util/` script ``name``, e.g. ``util/_actions.py``, parses at (#4280)."""
    return UTIL_FLOOR if name in UTIL_FLOOR_SCRIPTS else UTIL_OWN_FLOORS.get(name, UTIL_LATEST)


#: A ``python_version`` comparison in a requirement's marker.
MARKER = re.compile(r'''python_version\s*(<=|>=|==|!=|<|>)\s*['"](\d+)\.(\d+)['"]''')


def constant_from_floor(operator: 'str', version: 'tuple[int, int]') -> 'bool':
    """Whether ``python_version <operator> version`` reads the same on every version from :data:`FLOOR`."""
    if operator in ('<', '>='):
        return version <= FLOOR
    return version < FLOOR


class RequiresPythonFloorTests(unittest.TestCase):
    """``requires-python``, the requirements and vermin agree on 3.8."""

    def setUp(self) -> None:
        if tomllib is None:  # pragma: no cover
            self.skipTest('tomllib needs Python 3.11')
        self.pyproject = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))

    def requirements(self) -> 'list[tuple[str, str]]':
        """Every requirement string, with where it is declared."""
        project = self.pyproject['project']
        found = [('build-system.requires', text) for text in self.pyproject['build-system']['requires']]
        found += [('project.dependencies', text) for text in project['dependencies']]
        for extra, texts in project['optional-dependencies'].items():
            found += [(f'project.optional-dependencies.{extra}', text) for text in texts]
        return found

    def test_requires_python_is_floored_at_3_8(self) -> None:
        clauses = [clause.strip() for clause in self.pyproject['project']['requires-python'].split(',')]
        floors = [clause for clause in clauses if clause.startswith('>')]
        self.assertEqual(floors, ['>=3.8'])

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
        self.assertEqual(re.findall(r'(?m)^targets = (.+)$', text), ['3.8'])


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


class UtilFloorTests(unittest.TestCase):
    """#4280: each :file:`util/` script parses at the floor of the interpreter it runs on.

    ``feature_version`` is best-effort on a newer interpreter (#2206), so
    ``Compile the 3.8-floor util scripts`` on the 3.8 leg is the authoritative check
    of :data:`UTIL_FLOOR_SCRIPTS`, as :file:`tests/project/test_compat_util_floor_2206.py` pins.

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

    def test_every_other_script_parses_at_util_latest(self) -> None:
        """Or at its own floor, where :data:`UTIL_OWN_FLOORS` names a stricter one."""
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
                ast.parse(path.read_text(encoding='utf-8'), filename=str(path), feature_version=util_floor(name))

    def test_the_floor_scripts_import_only_floor_scripts_and_the_standard_library(self) -> None:
        for name in sorted(UTIL_FLOOR_SCRIPTS):
            with self.subTest(script=name):
                path = ROOT / name
                self.assertTrue(path.is_file(), f'{name} is no util/ script')
                imported = util_imports(ast.parse(path.read_text(encoding='utf-8'), filename=str(path)))
                allowed = set(UTIL_FLOOR_SCRIPTS) | set(sys.stdlib_module_names) | set(FLOOR_THIRD_PARTY.get(name, ()))
                self.assertEqual(sorted(imported - allowed), [])


if __name__ == '__main__':
    unittest.main()
