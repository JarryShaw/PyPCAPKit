# -*- coding: utf-8 -*-
"""The writers :func:`~pcapkit.dumpkit.common.make_dumper` builds on DictDumper 1.0. C.f. #3699.

DictDumper 1.0 lays out a ``tree`` report differently from 0.8, encodes each
block in memory, and writes UTF-8 whatever the locale. These pin the 1.0 text
of a ``tree`` report, and that a file :meth:`open` keeps open behaves as the
per-call reopen does: a block whose write raises is cut back off it, and a
non-ASCII value is written as the same UTF-8 octets under a non-UTF-8 locale.
GraalPy keeps UTF-8 under that locale, so there the octets are compared without
checking that the locale took.

Classes are imported inside each test.

"""

import copy
import importlib.util
import os
import subprocess  # nosec: B404
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests._support import scale_timeout

if TYPE_CHECKING:
    from typing import TextIO

#: Test tier (#1958): file handles held open across calls, and the locale's
#: encoding a fresh interpreter picks, which differ by interpreter.
__tier__ = 'ALL'

HAS_RUNTIME = all(importlib.util.find_spec(name) is not None
                  for name in ('tbtrim', 'aenum', 'chardet', 'dictdumper'))

#: Repository root, the working directory of a fresh interpreter.
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

#: Dumps one non-ASCII block twice through each writer named in ``argv[2:]``, into
#: ``<argv[1]>/<writer>.held`` through a file :meth:`open` keeps open and into
#: ``<argv[1]>/<writer>.call`` through a reopen per call; prints the locale's
#: preferred encoding.
SCRIPT = r'''
import locale
import os
import sys

import dictdumper

from pcapkit.dumpkit.common import make_dumper

VALUE = {'k': 'caf\u00e9 \u4e2d'}
for writer in sys.argv[2:]:
    output = make_dumper(getattr(dictdumper, writer))
    held = output(os.path.join(sys.argv[1], writer + '.held'))
    held.open()
    held(VALUE, name='a')
    held(VALUE, name='b')
    held.close()
    call = output(os.path.join(sys.argv[1], writer + '.call'))
    call(VALUE, name='a')
    call(VALUE, name='b')
print(locale.getpreferredencoding(False))
'''

#: Writers whose output keeps a non-ASCII character as is.
UTF8_WRITERS = ('PLIST', 'Tree')

#: GraalPy 25.4's default encoding stays UTF-8 under LC_ALL=C PYTHONUTF8=0, so a
#: check that the locale moved it off UTF-8 cannot hold there.
LOCALE_MOVES_ENCODING = sys.implementation.name != 'graalpy'


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TreeLayoutTests(unittest.TestCase):
    """The 1.0 text of a ``tree`` report."""

    def test_nested_containers_none_and_a_line_separator(self) -> None:
        import dictdumper

        from pcapkit.dumpkit.common import make_dumper

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, 'out.txt')
        value = {'a': {'b': 1}, 'l': [{'x': 1}, {'y': 'z'}], 'none': None, 's': 'p\u2028q'}
        make_dumper(dictdumper.Tree)(path)(value, name='n')
        with open(path, encoding='utf-8', newline='') as file:
            self.assertEqual(file.read(),
                             'n\n'
                             '  |-- a\n'
                             '  |     |-- b -> 1\n'
                             '  |-- l\n'
                             '  |     |--> --\n'
                             '  |     |     |-- x -> 1\n'
                             '  |     |--> --\n'
                             '  |           |-- y -> z\n'
                             '  |-- none -> NIL\n'
                             '  |-- s -> p\\u2028q\n')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class KeptFileTests(unittest.TestCase):
    """A file :meth:`open` keeps open, against the per-call reopen."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(self.tmpdir.cleanup)

    def octets(self, name: 'str') -> 'bytes':
        """The octets of the file ``name`` in the scratch directory."""
        with open(os.path.join(self.tmpdir.name, name), 'rb') as file:
            return file.read()

    def test_a_write_that_raises_is_cut_back_off_a_kept_file(self) -> None:
        import dictdumper

        from pcapkit.dumpkit.common import make_dumper

        output = make_dumper(dictdumper.JSON)
        call = output(os.path.join(self.tmpdir.name, 'call'))
        call({'k': 1}, name='a')
        call({'k': 3}, name='c')

        held = output(os.path.join(self.tmpdir.name, 'held'))
        held.open()
        self.addCleanup(held.close)
        held({'k': 1}, name='a')
        # Copies, since encoding a block bumps JSON's value counters in place.
        before = self.octets('held')
        state = {key: copy.copy(val) if isinstance(val, (dict, list, set)) else val
                 for key, val in vars(held).items()}
        real = held._append  # pylint: disable=protected-access

        def append(text: 'str', file: 'TextIO') -> 'None':
            """Write half of a block to disk, then fail as a full disk would."""
            if not text:
                real(text, file)
                return
            file.seek(held._sptr)  # pylint: disable=protected-access
            file.write(text[:len(text) // 2])
            file.flush()
            raise OSError('No space left on device')

        held._append = append  # type: ignore[method-assign] # pylint: disable=protected-access
        with self.assertRaises(OSError):
            held({'k': 2}, name='b')
        del held._append  # pylint: disable=protected-access
        self.assertEqual(self.octets('held'), before)
        self.assertEqual(vars(held), state)

        held({'k': 3}, name='c')
        self.assertEqual(self.octets('held'), self.octets('call'))

    def test_a_kept_file_is_utf_8_under_a_non_utf_8_locale(self) -> None:
        env = dict(os.environ, LC_ALL='C', PYTHONUTF8='0')
        proc = subprocess.run([sys.executable, '-c', SCRIPT, self.tmpdir.name, *UTF8_WRITERS],  # nosec: B603
                              cwd=ROOT, env=env, capture_output=True, text=True, timeout=scale_timeout(120),
                              check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        encoding = proc.stdout.strip().lower().replace('-', '')
        self.assertNotEqual(encoding, '')
        if LOCALE_MOVES_ENCODING:
            # Not vacuous: the fresh interpreter's default encoding is not UTF-8.
            self.assertNotEqual(encoding, 'utf8')
        for writer in UTF8_WRITERS:
            with self.subTest(writer=writer):
                held = self.octets(writer + '.held')
                self.assertIn('caf\u00e9 \u4e2d'.encode('utf-8'), held)
                self.assertEqual(held, self.octets(writer + '.call'))


if __name__ == '__main__':
    unittest.main()
