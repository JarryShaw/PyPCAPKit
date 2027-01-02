# -*- coding: utf-8 -*-
"""Compile modules as each ``Compat`` leg's parser reads them, and say why when they fail (#4501).

:file:`.github/workflows/python-compatibility.yml`'s ``compatibility`` job runs it,
from the checkout's root and on the leg's own interpreter, at three sites:
``Verify package``, for :mod:`pcapkit`, and ``Compile the modules outside pcapkit``,
for :file:`util/` and then for every other module git tracks outside the two::

    python util/compile_modules.py --title 'pcapkit does not compile' pcapkit
    python util/compile_modules.py --title 'util/ does not compile' --noun scripts --git 'util/*.py'
    python util/compile_modules.py --title 'modules outside pcapkit/ and util/ do not compile' \\
        --git '*.py' ':!pcapkit/' ':!util/'

with ``ANNOTATION_LEVEL``, ``error`` or ``warning``, and ``LEG``, the leg's name, in
the environment. Each ``PATH`` is a file or a directory, which ``compileall``
recurses into; with ``--git`` each is a pathspec instead, and the files are those
``git ls-files -z`` lists for them, NUL-separated so that no path comes back quoted.
A failed ``git`` ends the script with its status and no annotation, as ``set -e``
would end a shell step, and an empty list fails with one annotation, since
``compileall`` given no file compiles :data:`sys.path`. It then runs, on the same
interpreter::

    python -m compileall -q -f -i -

with the files on its standard input and ``PYTHONWARNINGS=error::SyntaxWarning`` in
its environment alone (#4293), so a ``SyntaxWarning`` fails the compile and nothing
else: an invalid escape from CPython 3.12, a ``return`` in ``finally`` from 3.14.
``-f`` compiles a module whose :file:`.pyc` is fresh, which would otherwise warn of
nothing. Its output, standard error merged in, is held back and written out only on
a failure, followed by one ``ANNOTATION_LEVEL`` annotation titled ``TITLE on LEG``
that counts the ``*** Error compiling`` lines as ``NOUN`` and names the first
``File "..."`` line, or an unreported place, and the script exits 1. The title
escapes ``,`` as ``%2C``, since the runner splits an annotation's properties on
``,`` (#1633), and the rest as :file:`util/_actions.py` escapes a command. An
``ANNOTATION_LEVEL`` other than ``error`` or ``warning`` exits 2 before anything runs.

Every leg runs it, the KTLO ones included, so it keeps to 3.8's syntax and imports
the standard library alone: nothing of :file:`util/`, not :file:`util/_actions.py`
either, whose escaping, :func:`say` and :func:`exit_status` it repeats, as it has to
report a :file:`util/` script that does not compile, that helper included (#4501). An
error in this script itself gets Python's traceback alone, no annotation, and fails
each step that runs it, ``Verify package`` too.

"""

from __future__ import annotations

import argparse
import os
import subprocess  # nosec: B404
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Optional, Sequence, Tuple

__all__ = ['LEVELS', 'COMPILE', 'WARNINGS', 'ERROR', 'LOCATION', 'NOWHERE', 'escape_data', 'escape_property',
           'emit', 'say', 'annotate', 'exit_status', 'listed', 'failures', 'main']

#: The annotation levels ``ANNOTATION_LEVEL`` may hold.
LEVELS = ('error', 'warning')
#: The compile, after the interpreter, reading its files from standard input.
COMPILE = ('-m', 'compileall', '-q', '-f', '-i', '-')
#: ``PYTHONWARNINGS`` for the compile alone (#4293).
WARNINGS = 'error::SyntaxWarning'
#: How ``compileall`` starts the line of each file it fails to compile.
ERROR = b'*** Error compiling '
#: How a traceback starts the line naming where a compile failed, indent included.
LOCATION = b'  File "'
#: The annotation's place where the output names none.
NOWHERE = 'an unreported place'


def escape_data(text: 'str') -> 'str':
    """``text`` as a workflow command's message must hold it, as :file:`util/_actions.py` escapes it."""
    return text.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')


def escape_property(text: 'str') -> 'str':
    """``text`` as the value of a workflow command's property must hold it, as :file:`util/_actions.py` escapes it."""
    return escape_data(text).replace(':', '%3A').replace(',', '%2C')


def emit(data: 'bytes') -> 'None':
    """Write ``data`` to standard output as it is, at once."""
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def say(text: 'str') -> 'None':
    """Write ``text`` and a newline to standard output at once, a lone surrogate as the byte it stands for."""
    emit(text.encode('utf-8', 'surrogateescape') + b'\n')


def annotate(level: 'str', title: 'str', message: 'str') -> 'None':
    """Write the ``::level`` annotation of ``message`` titled ``title``."""
    say(f'::{level} title={escape_property(title)}::{escape_data(message)}')


def exit_status(code: 'int') -> 'int':
    """``code`` as the shell reports it: a signal ``N`` as ``128 + N``."""
    return code if code >= 0 else 128 - code


def listed(pathspecs: 'Sequence[str]') -> 'Tuple[int, list[str]]':
    """``git ls-files``' status for ``pathspecs``, and each file it lists, in its order."""
    result = subprocess.run(['git', 'ls-files', '-z', '--', *pathspecs],  # nosec: B603, B607
                            stdout=subprocess.PIPE, check=False)
    if result.returncode != 0:
        return result.returncode, []
    return 0, [os.fsdecode(name) for name in result.stdout.split(b'\0') if name]


def failures(output: 'bytes') -> 'Tuple[int, Optional[str]]':
    """How many files ``compileall``'s ``output`` fails to compile, and its first ``File "..."`` line, unindented."""
    lines = output.split(b'\n')
    count = sum(1 for line in lines if line.startswith(ERROR))
    first = next((line[2:] for line in lines if line.startswith(LOCATION)), None)
    return count, None if first is None else first.decode('utf-8', 'surrogateescape')


def main(argv: 'Optional[list[str]]' = None) -> 'int':
    """Compile each ``PATH``, or what git lists for it, and annotate a failed compile; the exit status."""
    parser = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    parser.add_argument('--title', required=True, help="the annotation's title, before ' on LEG'")
    parser.add_argument('--noun', default='modules', help='what the annotation counts, plural (default: modules)')
    parser.add_argument('--git', action='store_true', help='read each PATH as a pathspec of the files git tracks')
    parser.add_argument('paths', nargs='+', metavar='PATH', help='a file or a directory to compile, or a pathspec')
    args = parser.parse_args(argv)

    level = os.environ['ANNOTATION_LEVEL']
    if level not in LEVELS:
        print(f'ANNOTATION_LEVEL is {level!r}, not one of {", ".join(LEVELS)}.', file=sys.stderr)
        return 2
    title = args.title + ' on ' + os.environ['LEG']

    paths = args.paths
    if args.git:
        status, paths = listed(args.paths)
        if status != 0:
            return exit_status(status)
        if not paths:
            annotate(level, title, f'git lists no {args.noun} matching {" ".join(args.paths)} to compile.')
            return 1

    sys.stdout.flush()
    result = subprocess.run([sys.executable, *COMPILE], input=b''.join(os.fsencode(path) + b'\n' for path in paths),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            env=dict(os.environ, PYTHONWARNINGS=WARNINGS), check=False)  # nosec: B603
    if result.returncode == 0:
        return 0

    emit(result.stdout)
    count, first = failures(result.stdout)
    annotate(level, title, f'{count} {args.noun} fail to compile, the first at {first or NOWHERE}; '
             "see this step's log.")
    return 1


if __name__ == '__main__':
    sys.exit(main())
