# -*- coding: utf-8 -*-
"""Where threads inherit the context, each reads and writes a zero-pad ledger of its own (#4402).

Under ``-X thread_inherit_context=1``, the default on a free-threaded build from
Python 3.14, a thread starts in a copy of its starter's context, which holds the
starter's ledger. These cases start threads with the setting off and on, in a fresh
interpreter: a thread has a ledger of its own either way, a thread given a copy of
the context by hand shares its ledger only with the setting off, and an
:mod:`asyncio` task shares its thread's. They check the same in this interpreter, and
the :data:`~pcapkit.utilities.compat.THREAD_INHERIT_CONTEXT` gate on both sides.

Every case builds its own octets in memory and reads no capture.

"""

import asyncio
import contextvars
import json
import os
import pathlib
import subprocess  # nosec: B404
import sys
import threading
import unittest
from unittest import mock

from tests._support import load_module, scale_timeout

#: Test tier (#1958): starts threads, and reads a flag Python 3.14 added behind a
#: ``sys.version_info`` gate.
__tier__ = 'ALL'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Each probe touches the ledger first through one of its readers, in a new thread, a
#: new thread given a copy of the context, a task, or a ``_zero_pad_budget`` block.
#: Printed per probe: whether the ledger it ends on is the starter's, where the probe
#: installs one, or the block's ledger, and whether the starter's is as it was.
CHILD = r'''
import asyncio, contextvars, json, sys, threading
from pcapkit.corekit.fields import field
from pcapkit.corekit.fields.strings import BytesField

def unpack():
    BytesField(length=4).unpack(b'\x01\x02', {})
    return field._zero_pad_ledger.get() is parent

def fill():
    with field._zero_filled_items('items', 4, b'\x01\x02') as stream:
        stream.read()
    return field._zero_pad_ledger.get() is parent

def give_back():
    field._give_back_fill(3)

def budget():
    with field._zero_pad_budget() as ledger:
        BytesField(length=4).unpack(b'\x01\x02', {})
        return list(ledger)

def in_thread(probe, context=None):
    seen = []
    def target():
        seen.append(probe() if context is None else context.run(probe))
    thread = threading.Thread(target=target)
    thread.start()
    thread.join()
    return seen[0]

def in_task(probe):
    async def run():
        return probe()
    return asyncio.run(run())

BytesField(length=4).unpack(b'\x01\x02\x03\x04', {})
parent = field._zero_pad_ledger.get()
report = {'flag': sys.flags.thread_inherit_context}
for name, run in (('unpack', lambda: in_thread(unpack)), ('fill', lambda: in_thread(fill)),
                  ('give_back', lambda: in_thread(give_back)),
                  ('copied', lambda: in_thread(unpack, contextvars.copy_context())),
                  ('task', lambda: in_task(unpack)), ('budget', budget)):
    before = list(parent)
    report[name] = [run(), parent == before]
print(json.dumps(report))
'''

#: Up to 20 tries, until the third thread gets the first's ident: printed, whether it
#: did, and whether the third ended on the first's ledger.
RECYCLED = r'''
import json, threading
from pcapkit.corekit.fields import field
from pcapkit.corekit.fields.strings import BytesField

def attempt():
    seen = {}
    def third():
        BytesField(length=4).unpack(b'\x01\x02', {})
        seen['third'] = threading.get_ident(), field._zero_pad_ledger.get()
    def second():
        first.join()
        thread = threading.Thread(target=third)
        thread.start()
        thread.join()
    def read_and_start():
        BytesField(length=4).unpack(b'\x01\x02\x03\x04', {})
        seen['first'] = threading.get_ident(), field._zero_pad_ledger.get()
        seen['second'] = threading.Thread(target=second)
        seen['second'].start()
    first = threading.Thread(target=read_and_start)
    first.start()
    first.join()
    seen['second'].join()
    return seen['third'][0] == seen['first'][0], seen['third'][1] is seen['first'][1]

for _ in range(20):
    recycled, adopted = attempt()
    if recycled:
        break
print(json.dumps([recycled, adopted]))
'''


def _read(length: 'int', data: 'bytes') -> 'None':
    from pcapkit.corekit.fields.strings import BytesField

    BytesField(length=length).unpack(data, {})


class ZeroPadLedgerThreadTests(unittest.TestCase):
    """A thread's ledger is its own unless it was handed a copy of a context where threads do not inherit."""

    @unittest.skipIf(sys.version_info < (3, 14), '-X thread_inherit_context is new in Python 3.14')
    def test_each_probe_with_inherit_context_off_and_on(self) -> 'None':
        env = dict(os.environ)
        env['PYTHONPATH'] = os.pathsep.join(filter(None, (str(ROOT), env.get('PYTHONPATH'))))
        for flag in (0, 1):
            with self.subTest(thread_inherit_context=flag):
                argv = [sys.executable, '-X', f'thread_inherit_context={flag}', '-c', CHILD]
                proc = subprocess.run(argv, capture_output=True, text=True, env=env,  # nosec B603
                                      timeout=scale_timeout(60), check=False)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout), {
                    'flag': flag, 'unpack': [False, True], 'fill': [False, True], 'give_back': [None, True],
                    'copied': [False, True] if flag else [True, False], 'task': [True, False],
                    'budget': [[2, 0], True],
                })

    @unittest.skipIf(sys.version_info < (3, 14), '-X thread_inherit_context is new in Python 3.14')
    def test_a_thread_given_a_recycled_ident_does_not_adopt_a_ledger(self) -> 'None':
        """A thread reads and starts one that, once it has exited, starts a third without reading.

        The third often gets the first's ident, and must still install a ledger of its own.
        """
        env = dict(os.environ)
        env['PYTHONPATH'] = os.pathsep.join(filter(None, (str(ROOT), env.get('PYTHONPATH'))))
        argv = [sys.executable, '-X', 'thread_inherit_context=1', '-c', RECYCLED]
        proc = subprocess.run(argv, capture_output=True, text=True, env=env,  # nosec B603
                              timeout=scale_timeout(60), check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        recycled, adopted = json.loads(proc.stdout)
        if not recycled:
            self.skipTest('no thread ident was reused in 20 tries')
        self.assertFalse(adopted)

    def test_a_context_copied_by_hand_shares_its_ledger_only_where_threads_do_not_inherit(self) -> 'None':
        from pcapkit.corekit.fields import field
        from pcapkit.utilities.compat import THREAD_INHERIT_CONTEXT

        seen = []  # type: list[object]

        def probe() -> 'None':
            _read(4, b'\x01\x02')
            seen.append(field._zero_pad_ledger.get())  # pylint: disable=protected-access

        with field._zero_pad_budget() as ledger:  # pylint: disable=protected-access
            _read(4, b'\x01\x02\x03\x04')
            thread = threading.Thread(target=contextvars.copy_context().run, args=(probe,))
            thread.start()
            thread.join()
            if THREAD_INHERIT_CONTEXT:
                self.assertEqual((ledger, seen[0]), ([4, 0], [2, 0]))
                self.assertIsNot(seen[0], ledger)
            else:
                self.assertEqual(ledger, [6, 0])
                self.assertIs(seen[0], ledger)

    def test_an_asyncio_task_shares_its_thread_s_ledger(self) -> 'None':
        from pcapkit.corekit.fields import field

        async def probe() -> 'object':
            _read(4, b'\x01\x02')
            return field._zero_pad_ledger.get()  # pylint: disable=protected-access

        with field._zero_pad_budget() as ledger:  # pylint: disable=protected-access
            _read(4, b'\x01\x02\x03\x04')
            self.assertIs(asyncio.run(probe()), ledger)
            self.assertEqual(ledger, [6, 0])


class _Flags:
    """:data:`sys.flags` with ``thread_inherit_context`` set, which the import machinery still reads through."""

    def __init__(self, flags: 'object', flag: 'int') -> 'None':
        self._flags = flags
        self.thread_inherit_context = flag

    def __getattr__(self, name: 'str') -> 'object':
        return getattr(self._flags, name)


class ThreadInheritContextGateTests(unittest.TestCase):
    """:data:`~pcapkit.utilities.compat.THREAD_INHERIT_CONTEXT` reads the flag from 3.14 and is false below it."""

    def load(self, version: 'tuple[int, int, int, str, int]', flag: 'int') -> 'object':
        flags = _Flags(sys.flags, flag)
        with mock.patch.object(sys, 'version_info', version), mock.patch.object(sys, 'flags', flags):
            return load_module('pcapkit.utilities.compat', 'pcapkit/utilities/compat.py').THREAD_INHERIT_CONTEXT

    def test_from_3_14_it_is_the_flag(self) -> 'None':
        for flag in (0, 1):
            with self.subTest(flag=flag):
                self.assertIs(self.load((3, 14, 0, 'final', 0), flag), bool(flag))

    def test_below_3_14_it_is_false(self) -> 'None':
        self.assertIs(self.load((3, 13, 0, 'final', 0), 1), False)


if __name__ == '__main__':
    unittest.main()
