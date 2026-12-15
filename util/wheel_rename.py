# -*- coding: utf-8 -*-
"""Retag each ``pypcapkit`` wheel named on the command line for the running interpreter (#3720).

Create Release's "Build Package" step runs it on each ``pypi`` and ``pypi-ktlo``
leg, after ``python -m build``; the job's "Install and Setup" step installs ``wheel``::

    python util/wheel_rename.py dist/*.whl

``wheel tags`` renames ``pypcapkit-<version>-py3-none-any.whl`` to
``pypcapkit-<version>-<tag>-none-any.whl``, the tag ``cp`` or ``pp`` and the
interpreter's major and minor version, and rewrites ``.dist-info/WHEEL``'s ``Tag``
and ``RECORD`` to match, as the wheel specification's "File contents" and "The
.dist-info directory" have them. A rename alone leaves the legs built in one
second with identical bytes, and PyPI refuses all but the first.

"""

import os
import subprocess  # nosec: B404
import sys
import warnings

# python implementation
MAP_IMPL = {
    'cpython': 'cp',
    'pypy': 'pp',
}
implementation = MAP_IMPL.get(sys.implementation.name)
if implementation is None:
    raise ValueError(f'Unknown Python implementation: {sys.implementation.name}')
python = f'{implementation}%s%s' % sys.version_info[:2]

for file in sys.argv[1:]:
    name = os.path.basename(file)
    if not name.endswith('.whl'):
        continue

    # wheel name format
    # {distribution}-{version}(-{build tag})?-{python tag}-{abi tag}-{platform tag}.whl
    try:
        distribution, _, _, _, _ = os.path.splitext(name)[0].split('-')
    except ValueError:
        warnings.warn(f'Unknown filename: {name}')
        continue

    if distribution != 'pypcapkit':
        warnings.warn(f'Unknown distribution: {distribution}')
        continue

    # Prints the new name; ``--remove`` deletes the original.
    subprocess.run([sys.executable, '-m', 'wheel', 'tags', '--python-tag', python,  # nosec: B603
                    '--remove', file], check=True)
