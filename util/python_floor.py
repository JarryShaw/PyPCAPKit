# -*- coding: utf-8 -*-
"""Skip a leg below the checked-out tree's ``requires-python`` by name (#3699).

The workflows live on ``main`` and sync into ``develop``, but the two branches'
floors need not agree, so a matrix leg may be below the floor of the tree it
checked out. Rather than leave pip to refuse that install, each job that installs
the package on a matrix Python, as the KTLO tier on the contributing workflows
page lists them, runs, from the checkout's root and on the leg's own
interpreter, in its step ``Check the tree's Python floor`` ahead of its install::

    python util/python_floor.py

with ``LEG``, the leg's name, and ``JOB_SUMMARY_COPY``, the job's copy of its
summary, in the environment. It reads ``requires-python``
from :file:`pyproject.toml` and asks whether the running interpreter's
``major.minor.micro`` satisfies it, as pip's ``check_requires_python`` does, with
the same specifier logic. Below it, it writes one ``::notice`` annotation naming
the leg's version and the floor, one line of the job summary, and the step output
``below=true``; otherwise ``below=false``. It exits 0 either way. The install step
runs only where ``below`` is not ``true``, and every later step waits on the
install's ``outcome``, so the rest of the leg is skipped and the job succeeds, as a
KTLO leg whose install fails does (#1672). A genuine install failure is still
:file:`util/pip_install.py`'s to report. A tree with no ``requires-python`` has no
floor. ``engine-tests`` runs it in each cell too, ahead of the cell's own install,
with an output file of the cell's own; the ``conda-test`` jobs, whose install
creates the leg's interpreter, run it on the base environment's with
``--python-version`` naming the leg's. :file:`examples/benchmark/native.sh` runs it
on each version's own interpreter, and :file:`examples/benchmark/run.sh`, whose
images' interpreters are not on the host, on the host's ``python3`` with
``--python-version`` naming each version's; each drops a version below the floor.

It fails open: where the floor cannot be read -- no TOML reader or no ``packaging``
imports, :file:`pyproject.toml` is missing, unreadable or not TOML, its
``requires-python`` is no specifier, or ``--python-version`` is no version -- it
writes one ``::warning`` naming what could not be read, sets ``below=false`` and
exits 0, so the install runs as if the tree had no floor, and a blocking leg is
never failed by the helper itself.

It runs before anything is installed, on every interpreter the matrices hold, so
it keeps to 3.8's syntax and takes :mod:`tomllib` and ``packaging`` where the
interpreter has them, and otherwise the copies pip vendors, which the pip
setup-python leaves on every leg carries.

"""

from __future__ import annotations

import argparse
import os
import pathlib
import sys
from typing import TYPE_CHECKING

try:  # #2047: run as `python util/<script>.py`, with util/ first on sys.path
    import _actions
except ImportError:  # imported as util.<script>, or loaded by path, from the repository root
    from util import _actions

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['PYPROJECT', 'TITLE', 'UNREAD_TITLE', 'Unreadable', 'requires_python', 'running_version',
           'below_floor', 'main']

#: The file the floor is read from, under the checkout's root.
PYPROJECT = 'pyproject.toml'
#: The annotation's title, after the leg's name.
TITLE = ' is below the tree\'s Python floor'
#: The warning's title where the floor cannot be read, after the leg's name.
UNREAD_TITLE = ': the tree\'s Python floor could not be read'


class Unreadable(Exception):
    """The floor could not be read; the message says what."""


def requires_python(text: 'str', path: 'str' = PYPROJECT) -> 'Optional[str]':
    """``[project] requires-python`` of ``text``, read from ``path``, or :data:`None` where it has none."""
    # pylint: disable=import-outside-toplevel
    try:
        import tomllib
    except ImportError:  # 3.8-3.10: the tomli pip vendors
        try:
            from pip._vendor import tomli as tomllib  # type: ignore[no-redef]
        except ImportError as error:
            raise Unreadable('neither tomllib nor the tomli pip vendors imports') from error
    try:
        project = tomllib.loads(text).get('project', {})
    except ValueError as error:  # tomllib.TOMLDecodeError
        raise Unreadable(f'{path} is not TOML: {error}') from error
    spec = project.get('requires-python') if isinstance(project, dict) else None
    return (spec.strip() or None) if isinstance(spec, str) else None


def running_version() -> 'str':
    """The running interpreter's ``major.minor.micro``, as pip compares it against ``requires-python``."""
    return '.'.join(map(str, sys.version_info[:3]))


def below_floor(spec: 'Optional[str]', version: 'str') -> 'bool':
    """Whether ``version`` fails ``spec``, a ``requires-python`` specifier; never where ``spec`` is :data:`None`."""
    if spec is None:
        return False
    # pylint: disable=import-outside-toplevel
    try:
        from packaging import specifiers
        from packaging import version as versions
    except ImportError:  # nothing installed yet: the packaging pip vendors
        try:
            from pip._vendor.packaging import specifiers  # type: ignore[no-redef]
            from pip._vendor.packaging import version as versions  # type: ignore[no-redef]
        except ImportError as error:
            raise Unreadable('neither packaging nor the packaging pip vendors imports') from error
    try:
        specifier = specifiers.SpecifierSet(spec)
    except ValueError as error:  # specifiers.InvalidSpecifier
        raise Unreadable(f'requires-python {spec!r} is not a version specifier: {error}') from error
    # Parsed first, as ``contains()`` answers False for a string it cannot parse,
    # which would skip the leg rather than fail open.
    try:
        parsed = versions.Version(version)
    except ValueError as error:  # versions.InvalidVersion
        raise Unreadable(f'Python {version!r} is not a version: {error}') from error
    # Its release, as pip reads ``sys.version_info[:3]``: a ``3.10-dev``,
    # ``3.10.0rc1`` or ``3.15.0b2`` leg is its minor's, not below ``>=3.10``.
    release = versions.Version('.'.join(map(str, parsed.release[:3])))
    return not specifier.contains(release, prereleases=True)


def main(argv: 'Optional[list[str]]' = None) -> 'int':
    """Set ``below`` for this leg, and say so where it is below the floor; the exit status."""
    parser = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    parser.add_argument('--pyproject', default=PYPROJECT, metavar='PATH',
                        help=f'the file requires-python is read from (default: {PYPROJECT})')
    parser.add_argument('--python-version', metavar='VERSION',
                        help="the leg's Python, where the install creates its interpreter (default: this one's)")
    args = parser.parse_args(argv)

    leg = os.environ['LEG']
    version = args.python_version or running_version()
    try:
        try:
            text = pathlib.Path(args.pyproject).read_text(encoding='utf-8')
        except (OSError, UnicodeError) as error:
            raise Unreadable(f'{args.pyproject} could not be read: {error}') from error
        spec = requires_python(text, args.pyproject)
        below = below_floor(spec, version)
    except Unreadable as error:
        # Fail open: the install runs as if the tree had no floor (#3699).
        _actions.set_output('below', 'false')
        _actions.annotate('warning', f'{error}; the install runs as if the tree had no floor (#3699).',
                          title=leg + UNREAD_TITLE)
        return 0
    _actions.set_output('below', 'true' if below else 'false')
    if not below:
        print(f'{leg}: Python {version} meets requires-python {spec!r}.' if spec else
              f'{leg}: the tree declares no requires-python.')
        return 0
    _actions.annotate('notice', f'Python {version} is below requires-python "{spec}" in the checked-out '
                                f'{PYPROJECT}, so the rest of this leg is skipped (#3699).', title=leg + TITLE)
    _actions.summary(f'- {leg}: skipped, as Python {version} is below requires-python `{spec}` (#3699).',
                     required=False)
    return 0


if __name__ == '__main__':
    sys.exit(main())
