# -*- coding: utf-8 -*-
"""#3720: :file:`util/wheel_rename.py` retags a wheel's ``WHEEL`` and ``RECORD`` with its name.

Each case builds a stub ``pypcapkit`` wheel through setuptools' PEP 517 hook, as
``python -m build`` in Create Release's "Build Package" step does, and runs the
script on it as that step does, under a stand-in ``sys.implementation.name`` and
``sys.version_info``, so one interpreter gives both tag kinds. A fixed
``SOURCE_DATE_EPOCH`` leaves the tag the only thing two runs may differ by.

"""

from __future__ import annotations

import base64
import csv
import email.parser
import hashlib
import io
import os
import pathlib
import shutil
import subprocess  # nosec: B404
import sys
import tempfile
import unittest
import zipfile
from typing import TYPE_CHECKING

from tests._support import scale_timeout

if TYPE_CHECKING:
    from typing import ClassVar

#: Test tier (#1958): drives util/wheel_rename.py, which runs on one interpreter.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'util' / 'wheel_rename.py'

#: The stub's version, and its wheel's ``.dist-info/WHEEL`` and ``RECORD``.
VERSION = '1.0'
WHEEL = f'pypcapkit-{VERSION}.dist-info/WHEEL'
RECORD = f'pypcapkit-{VERSION}.dist-info/RECORD'

#: Builds a wheel through setuptools' PEP 517 hook, in the stub's directory, and
#: prints its name.
BUILD = 'import sys; from setuptools import build_meta; print(build_meta.build_wheel(sys.argv[1]))'

#: Runs the script ``argv[4]`` on the wheels after it, as ``argv[1]`` at ``argv[2]``.``argv[3]``.
#: What runpy and the script import is imported before the stand-ins replace the real values.
DRIVER = '''\
import os, pkgutil, runpy, subprocess, sys, types, warnings
name, major, minor, script, *wheels = sys.argv[1:]
sys.implementation = types.SimpleNamespace(**dict(vars(sys.implementation), name=name))
sys.version_info = (int(major), int(minor), 0, 'final', 0)
sys.argv = [script, *wheels]
runpy.run_path(script, run_name='__main__')
'''


def members(path: 'pathlib.Path') -> 'dict[str, bytes]':
    """Every file in the wheel at ``path``, by name."""
    with zipfile.ZipFile(path) as archive:
        return {info.filename: archive.read(info) for info in archive.infolist() if not info.is_dir()}


def record(files: 'dict[str, bytes]') -> 'dict[str, tuple[str, str]]':
    """The wheel's ``RECORD`` rows, as ``(hash, size)`` by name."""
    rows = csv.reader(io.StringIO(files[RECORD].decode('utf-8')))
    return {path: (digest, size) for path, digest, size in rows}


def hashed(data: 'bytes') -> 'tuple[str, str]':
    """``data``'s ``RECORD`` hash and size: urlsafe base64 sha256, unpadded."""
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode('ascii')
    return f'sha256={digest}', str(len(data))


def tags(files: 'dict[str, bytes]') -> 'list[str]':
    """The ``Tag`` lines of the wheel's ``WHEEL``."""
    return email.parser.BytesParser().parsebytes(files[WHEEL]).get_all('Tag', [])


class WheelRenameTests(unittest.TestCase):
    """The script's wheel carries its filename's tag inside, and verifies."""

    temp = None  # type: ClassVar[tempfile.TemporaryDirectory[str]]
    built = None  # type: ClassVar[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        stub = pathlib.Path(cls.temp.name) / 'stub'
        (stub / 'pcapkit').mkdir(parents=True)
        (stub / 'pcapkit' / '__init__.py').write_text('', encoding='utf-8')
        (stub / 'pyproject.toml').write_text(f'[project]\nname = "pypcapkit"\nversion = "{VERSION}"\n',
                                             encoding='utf-8')
        out = pathlib.Path(cls.temp.name) / 'built'
        out.mkdir()
        result = subprocess.run([sys.executable, '-c', BUILD, str(out)], cwd=stub,  # nosec
                                capture_output=True, text=True, check=False, timeout=scale_timeout(300))
        if result.returncode != 0:
            raise AssertionError(result.stdout + result.stderr)
        cls.built = out / result.stdout.strip().splitlines()[-1]

    def retag(self, name: 'str', major: 'int', minor: 'int', *skipped: 'str') -> 'pathlib.Path':
        """The built wheel's copy after the script runs as implementation ``name`` at ``major.minor``, given the
        ``skipped`` files first."""
        dist = pathlib.Path(tempfile.mkdtemp(dir=self.temp.name)) / 'dist'
        dist.mkdir()
        shutil.copy2(self.built, dist)
        for skip in skipped:
            (dist / skip).write_bytes(b'')
        argv = [sys.executable, '-B', '-c', DRIVER, name, str(major), str(minor), str(SCRIPT),
                *(str(dist / skip) for skip in skipped), str(dist / self.built.name)]
        result = subprocess.run(argv, capture_output=True, text=True, check=False,  # nosec
                                env=dict(os.environ, SOURCE_DATE_EPOCH='1700000000'), timeout=scale_timeout(120))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        wheels = sorted(path for path in dist.iterdir() if path.name not in skipped)
        self.assertEqual((len(wheels), sorted(path.name for path in dist.iterdir() if path not in wheels)),
                         (1, sorted(skipped)), wheels)
        return wheels[0]

    def test_a_file_it_skips_does_not_stop_the_wheels_after_it(self) -> None:
        for skip in ('pypcapkit.whl', f'other-{VERSION}-py3-none-any.whl', f'pypcapkit-{VERSION}.tar.gz'):
            with self.subTest(skip=skip):
                self.assertEqual(self.retag('cpython', 3, 14, skip).name, f'pypcapkit-{VERSION}-cp314-none-any.whl')

    def test_the_name_and_the_wheel_tag_agree(self) -> None:
        self.assertEqual(self.built.name, f'pypcapkit-{VERSION}-py3-none-any.whl')
        built = email.parser.BytesParser().parsebytes(members(self.built)[WHEEL])
        for name, major, minor, tag in (('cpython', 3, 14, 'cp314'), ('pypy', 3, 12, 'pp312')):
            with self.subTest(tag=tag):
                wheel = self.retag(name, major, minor)
                self.assertEqual(wheel.name, f'pypcapkit-{VERSION}-{tag}-none-any.whl')
                files = members(wheel)
                self.assertEqual(tags(files), [f'{tag}-none-any'])
                retagged = email.parser.BytesParser().parsebytes(files[WHEEL])
                self.assertEqual({key: value for key, value in retagged.items() if key != 'Tag'},
                                 {key: value for key, value in built.items() if key != 'Tag'})

    def test_record_hashes_the_rewritten_wheel_file(self) -> None:
        built = members(self.built)
        files = members(self.retag('cpython', 3, 14))
        rows = record(files)
        self.assertEqual(rows[WHEEL], hashed(files[WHEEL]))
        self.assertNotEqual(rows[WHEEL], record(built)[WHEEL])
        # Installers fail on any file not in RECORD or hashed wrong ("The .dist-info directory").
        self.assertEqual(rows.pop(RECORD), ('', ''))
        self.assertEqual(rows, {path: hashed(data) for path, data in files.items() if path != RECORD})

    def test_two_tags_give_different_bytes(self) -> None:
        first, second = self.retag('cpython', 3, 14), self.retag('cpython', 3, 15)
        # Digests rather than the archives, for a readable failure.
        self.assertNotEqual(hashlib.sha256(first.read_bytes()).hexdigest(),
                            hashlib.sha256(second.read_bytes()).hexdigest())
        one, other = members(first), members(second)
        self.assertEqual(sorted(one), sorted(other))
        self.assertEqual([path for path in one if one[path] != other[path]], [WHEEL, RECORD])


if __name__ == '__main__':
    unittest.main()
