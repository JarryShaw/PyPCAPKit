# -*- coding: utf-8 -*-
"""A zero-pad ledger holds no module's globals, so a reimport leaves none behind (#4477).

Where threads inherit the context, the default on a free-threaded build, each ledger
is a :class:`~pcapkit.corekit.fields.field._Ledger`, and a ledger stays in its context
once the read that installed it is done. A function of that class held the module's
globals, and with them the whole import of :mod:`pcapkit`: every purge-then-import
in a test process left a generation the context kept alive, and the 3.14t leg ran out
of memory. These cases install a ledger through each of its readers, with the setting
patched on so that every CPython version runs them, and walk what it refers to. They
run on CPython alone: PyPy's :func:`gc.get_referents` walks further than CPython's and
reaches the globals anyway, and neither PyPy nor GraalPy has the setting.

Every case builds its own octets in memory and reads no capture.

"""

import contextvars
import gc
import sys
import unittest
from unittest import mock

#: Test tier (#1958): what the garbage collector can reach, which differs by build.
__tier__ = 'ALL'


def _reaches(start: 'object', target: 'object') -> 'bool':
    """Whether ``target`` is among the objects :func:`gc.get_referents` reaches from ``start``."""
    seen = {id(start)}
    queue = [start]
    while queue:
        for referent in gc.get_referents(queue.pop()):
            if referent is target:
                return True
            if id(referent) not in seen:
                seen.add(id(referent))
                queue.append(referent)
    return False


@unittest.skipUnless(sys.implementation.name == 'cpython', 'gc.get_referents is only this exact on CPython')
class ZeroPadLedgerHoldsNoModuleTests(unittest.TestCase):
    """Each reader's ledger, made where threads inherit the context, reaches no module globals."""

    def _ledger(self, read: 'str') -> 'list[int]':
        from pcapkit.corekit.fields import field
        from pcapkit.corekit.fields.strings import BytesField

        def install() -> 'list[int]':
            if read == 'unpack':
                BytesField(length=4).unpack(b'\x01\x02', {})
            elif read == 'fill':
                with field._zero_filled_items('items', 4, b'\x01\x02') as stream:  # pylint: disable=protected-access
                    stream.read()
            else:
                with field._zero_pad_budget() as ledger:  # pylint: disable=protected-access
                    return ledger
            return field._zero_pad_ledger.get()  # type: ignore[return-value] # pylint: disable=protected-access

        # an empty context, not a copy: an earlier test's plain-list ledger, made with the flag
        # off, would meet the patched flag, which no interpreter changes at run time; and the
        # test's own context is left without a ledger
        with mock.patch.object(field, 'THREAD_INHERIT_CONTEXT', True):
            return contextvars.Context().run(install)

    def test_each_reader_s_ledger(self) -> 'None':
        from pcapkit.corekit.fields import field

        for read in ('unpack', 'fill', 'budget'):
            with self.subTest(read=read):
                ledger = self._ledger(read)
                self.assertIs(type(ledger), field._Ledger)  # pylint: disable=protected-access
                self.assertIs(ledger.owner, field._thread_state.__dict__)  # type: ignore[attr-defined] # pylint: disable=protected-access
                self.assertFalse(_reaches(ledger, vars(field)))

    def test_the_walk_finds_a_module_s_globals(self) -> 'None':
        """The walk reaches a module's globals through a function, so a pass above is no blind spot."""
        from pcapkit.corekit.fields import field

        class Holder(list):  # type: ignore[type-arg]
            def method(self) -> 'None':
                """Holds this module's globals."""

        self.assertTrue(_reaches(Holder(), globals()))
        self.assertTrue(_reaches(field.FieldBase.unpack, vars(field)))


if __name__ == '__main__':
    unittest.main()
