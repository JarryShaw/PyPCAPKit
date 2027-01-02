# -*- coding: utf-8 -*-
"""Import ``pcapkit`` as each interpreter named on the command line installed it (#3921).

Unit Tests' ``installed-package`` job builds the sdist and a wheel from it, as
Create Release's ``pypi`` job does, installs each into a venv of its own, and runs::

    python util/installed_package.py "$RUNNER_TEMP/wheel/bin/python" "$RUNNER_TEMP/sdist/bin/python"

Create Release's ``pypi`` runs it on the wheel alone, its step "Smoke-test the
wheel", before publishing it (#4517).

Unit Tests' other jobs import the checkout, so none sees what the wheel, the
sdist, or pip's install from either leaves out. Each interpreter here runs
:data:`PROBE` under ``-I``, from a fresh temporary directory, so neither the
checkout nor the working directory is on its :data:`sys.path`, and the script
fails unless, in each of them:

* ``pcapkit`` imports, and not from the source tree;
* every module under the source tree's :file:`pcapkit/` imports, from the same
  path under the installed package, so a module no ``__init__`` imports is
  checked too. ``pcapkit._extern``, which only the conda recipe's build creates,
  is left out;
* :func:`importlib.resources.files` finds ``py.typed``, the PEP 561 marker, in
  the installed package.

A module that imports an extra the venv lacks fails there as it fails anywhere.
So where a module fails, the same interpreter runs :data:`PROBE` again with the
source tree's parent first on its path, and a module that fails there with the
same error, and whose file the install holds, is reported rather than failed.

``--source`` names the source tree's :file:`pcapkit/`, this repository's by
default.

"""

from __future__ import annotations

import argparse
import json
import pathlib
# Each interpreter named, with a fixed argument list and no shell.
import subprocess  # nosec: B404
import sys
import tempfile
from typing import TYPE_CHECKING

try:  # #2047: run as `python util/<script>.py`, with util/ first on sys.path
    import _actions
except ImportError:  # imported as util.<script>, or loaded by path, from the repository root
    from util import _actions

if TYPE_CHECKING:
    from typing import Any, Sequence

__all__ = ['PACKAGE', 'SOURCE', 'SKIPPED', 'MARKER', 'TIMEOUT', 'PROBE', 'ProbeError', 'modules', 'probe',
           'problems', 'check', 'main']

#: The import package the distributions install.
PACKAGE = 'pcapkit'
#: This repository's source tree of it.
SOURCE = pathlib.Path(__file__).resolve().parents[1] / PACKAGE
#: The subpackages of the source tree no distribution holds: the conda recipe
#: alone creates ``_extern``, in the tree it builds from.
SKIPPED = frozenset({'_extern'})
#: The PEP 561 marker the installed package holds.
MARKER = 'py.typed'
#: Seconds each probe may take.
TIMEOUT = 120
#: Run as ``python -I -c PROBE <marker> <path> <package> <module>...``: puts
#: ``path``, where it is not empty, first on :data:`sys.path`, imports each module,
#: then prints, as JSON on its last line, each one's ``__file__`` or the error its
#: import raised, and whether the package holds the marker. It spells the error
#: itself: 3.15's :mod:`traceback` imports the failed package again.
PROBE = '''\
import importlib, importlib.resources, json, sys

marker, path, package, *names = sys.argv[1:]
if path:
    sys.path.insert(0, path)
found, typed = {}, None
for name in (package, *names):
    try:
        found[name] = {'file': getattr(importlib.import_module(name), '__file__', None)}
    except Exception as error:
        found[name] = {'error': f'{type(error).__name__}: {error}'}
if 'file' in found[package]:
    typed = importlib.resources.files(package).joinpath(marker).is_file()
print(json.dumps({'modules': found, 'typed': typed}))
'''


class ProbeError(Exception):
    """An interpreter that did not run :data:`PROBE` to its report."""


def modules(source: 'pathlib.Path') -> 'dict[str, pathlib.Path]':
    """Each module of the source tree ``source`` outside :data:`SKIPPED`, by dotted name, and its path
    relative to ``source``."""
    found = {}
    for path in source.rglob('*.py'):
        relative = path.relative_to(source)
        parts = relative.with_suffix('').parts
        if parts[0] in SKIPPED:
            continue
        if parts[-1] == '__init__':
            parts = parts[:-1]
        found['.'.join((PACKAGE, *parts))] = relative
    return dict(sorted(found.items()))


def probe(python: 'str', names: 'Sequence[str]', *, path: 'pathlib.Path | None' = None,
          timeout: 'float' = TIMEOUT) -> 'dict[str, Any]':
    """What :data:`PROBE` reports for ``names`` in ``python``, run under ``-I`` from a fresh temporary directory,
    with ``path`` first on its :data:`sys.path` where given."""
    with tempfile.TemporaryDirectory(prefix='pcapkit-3921-') as cwd:
        try:
            done = subprocess.run([python, '-I', '-c', PROBE, MARKER, '' if path is None else str(path),  # nosec: B603
                                   PACKAGE, *(name for name in names if name != PACKAGE)],
                                  cwd=cwd, capture_output=True, text=True, check=False, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise ProbeError(f'the probe did not run: {error}') from error
    lines = done.stdout.splitlines()
    try:
        report = json.loads(lines[-1]) if not done.returncode and lines else None
    except ValueError:
        report = None
    if not isinstance(report, dict):
        output = (done.stderr + done.stdout).strip() or 'no output'
        raise ProbeError(f'the probe exited {done.returncode} with no report: {output}')
    return report


def _within(path: 'pathlib.Path', root: 'pathlib.Path') -> 'bool':
    return path == root or root in path.parents


def _checkout_errors(source: 'pathlib.Path', checkout: 'dict[str, Any] | None') -> 'dict[str, str]':
    """The error of each module that failed in ``checkout``, :func:`probe`'s report on the source tree ``source``,
    or none where its package did not import from there."""
    found = (checkout or {}).get('modules', {})
    package = found.get(PACKAGE, {}).get('file')
    if package is None or not _within(pathlib.Path(package).resolve(), source.resolve()):
        return {}
    return {name: entry['error'] for name, entry in found.items() if 'error' in entry}


def problems(source: 'pathlib.Path', report: 'dict[str, Any]', checkout: 'dict[str, Any] | None' = None
             ) -> 'tuple[pathlib.Path | None, list[tuple[str, str]], list[tuple[str, str]]]':
    """The installed package's directory in ``report``, from :func:`probe`, the ``(title, message)`` of each way it
    falls short of the source tree ``source``, and the ``(module, error)`` of each module that failed as it did in
    ``checkout``, :func:`probe`'s report on ``source``, with its file in the install."""
    found = report.get('modules', {})
    package = found.get(PACKAGE, {})
    if package.get('file') is None:
        error = package.get('error', 'it imported as a namespace package, with no __init__.py')
        return None, [(f'{PACKAGE} did not import', error)], []
    root = pathlib.Path(package['file']).resolve().parent
    if _within(root, source.resolve()):
        return root, [(f'{PACKAGE} imported from the source tree', f'{root} is the source tree, not an install')], []

    expected = _checkout_errors(source, checkout)
    failed, excused = [], []
    for name, relative in modules(source).items():
        entry = found.get(name, {'error': 'the probe did not import it'})
        if 'error' in entry:
            if expected.get(name) == entry['error'] and (root / relative).is_file():
                excused.append((name, entry['error']))
            else:
                failed.append(('An installed module did not import', f'{name}: {entry["error"]}'))
        elif entry['file'] is None or pathlib.Path(entry['file']).resolve() != (root / relative).resolve():
            failed.append(('An installed module imported from elsewhere',
                           f'{name} imported from {entry["file"]}, not {root / relative}'))
    if report.get('typed') is not True:
        failed.append((f'The installed package has no {MARKER}',
                       f'importlib.resources.files({PACKAGE!r}) finds no {MARKER} in {root}'))
    return root, failed, excused


def check(python: 'str', source: 'pathlib.Path', names: 'Sequence[str]'
          ) -> 'tuple[pathlib.Path | None, list[tuple[str, str]], list[tuple[str, str]]]':
    """:func:`problems` of the install ``python`` holds, probing the source tree ``source`` with it too where a
    module of ``names`` failed."""
    try:
        report = probe(python, names)
    except ProbeError as error:
        return None, [('The probe did not run', str(error))], []
    entries = report.get('modules', {})
    checkout = None
    if 'file' in entries.get(PACKAGE, {}) and any('error' in entry for entry in entries.values()):
        try:
            checkout = probe(python, names, path=source.parent)
        except ProbeError as error:
            _actions.annotate('warning', f'{python}: {error}', title='The probe of the source tree did not run')
    return problems(source, report, checkout)


def main(argv: 'Sequence[str] | None' = None) -> 'int':
    """Probe each interpreter ``argv`` names; the exit status, 1 where any install falls short."""
    parser = argparse.ArgumentParser(description='Import pcapkit as each interpreter installed it.')
    parser.add_argument('--source', type=pathlib.Path, default=SOURCE,
                        help="the source tree's pcapkit/ (default: this repository's)")
    parser.add_argument('python', nargs='+', help='the interpreter of an install')
    args = parser.parse_args(argv)

    names = modules(args.source)
    if PACKAGE not in names:
        _actions.annotate('error', f'{args.source} holds no __init__.py', title=f'No {PACKAGE} source tree')
        return 1
    failed = 0
    for python in args.python:
        root, found, excused = check(python, args.source, list(names))
        for title, message in found:
            _actions.annotate('error', f'{python}: {message}', title=title)
        if found:
            failed = 1
            continue
        print(f'{python}: {PACKAGE} from {root}, its {len(names)} modules and {MARKER}'
              + (f'; {len(excused)} of the modules fail to import as in the source tree' if excused else ''))
        if excused:
            with _actions.group(f'{python}: the modules that fail as in the source tree'):
                for name, error in excused:
                    print(f'{name}: {error}')
    return failed


if __name__ == '__main__':
    sys.exit(main())
