# -*- coding: utf-8 -*-
"""GitHub issue #3945: the padding options a protocol aligns with, and padding that is not zeros.

:func:`pcapkit.corekit.schema.padding.make_pad_options` pads one octet with a ``Pad1``
and more with one ``PadN`` (RFC 8200, Section 4.2), and
:func:`~pcapkit.corekit.schema.padding.check_padding` reports padding that is not
zeros as the owner ruled on #3945: a parse and a rebuild warn and keep it, and a fresh
construction is refused it, worded as the protocol words it. The tests set
:data:`pcapkit.utilities.contextvars.constructing` for each way a layer is built.

"""

import unittest

from tests._support import collect_protocol_warnings
from tests.utilities.test_conformance_verdict_3945_unit import built

#: Test tier (#1958): pure-Python arithmetic, a context variable and the warning hooks.
__tier__ = 'ALL'

#: The ``Pad1`` option the tests make.
PAD1 = ('Pad1',)
#: What padding of ``b'\x00\x01'`` reports.
MESSAGE = "Proto: invalid padding: b'\\x00\\x01', not zeros"


def make(offset, align):  # type: ignore[no-untyped-def]
    """``make_pad_options`` at ``offset``, a ``PadN`` made as ``('PadN', octets)``."""
    from pcapkit.corekit.schema.padding import make_pad_options

    return make_pad_options(offset, align, lambda: PAD1, lambda octets: ('PadN', octets))


def outcomes(padding, verdict=None, **kwargs):  # type: ignore[no-untyped-def]
    """What ``check_padding`` does on a parse, a rebuild and a construction."""
    from pcapkit.corekit.schema.padding import check_padding
    from pcapkit.utilities.exceptions import ProtocolError

    kwargs.setdefault('name', 'Proto')
    result = []
    for how in (None, 'data', 'fields'):
        try:
            with built(how), collect_protocol_warnings() as messages:
                check_padding(padding, verdict=verdict, **kwargs)
        except ProtocolError as error:
            result.append(('raised', str(error)))
            continue
        assert len(messages) <= 1, messages
        result.append(('warned', messages[0]) if messages else ('silent', None))
    return tuple(result)


class MakePadOptionsTests(unittest.TestCase):
    """One octet is a ``Pad1``, more one ``PadN``, and an aligned offset none."""

    def test_each_offset(self) -> None:
        cases = {
            (0, 8): ([], 0),
            (1, 8): ([('PadN', 7)], 7),
            (6, 8): ([('PadN', 2)], 2),
            (7, 8): ([PAD1], 1),
            (8, 8): ([], 0),
            (15, 8): ([PAD1], 1),
            (2, 4): ([('PadN', 2)], 2),
            (3, 4): ([PAD1], 1),
            (5, 4): ([('PadN', 3)], 3),
        }
        for (offset, align), expected in cases.items():
            with self.subTest(offset=offset, align=align):
                self.assertEqual(make(offset, align), expected)

    def test_a_bad_boundary_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import FieldValueError, IntError

        with self.assertRaises(FieldValueError):
            make(3, 0)
        with self.assertRaises(IntError):
            make(3, True)


class CheckPaddingTests(unittest.TestCase):
    """Zeros are silent, and other octets follow the owner's ruling on #3945."""

    SILENT = (('silent', None),) * 3

    def test_zeros_are_silent(self) -> None:
        for padding in (b'', b'\x00', b'\x00' * 7):
            with self.subTest(padding=padding):
                self.assertEqual(outcomes(padding), self.SILENT)

    def test_other_octets_warn_and_are_refused_on_a_construction(self) -> None:
        self.assertEqual(outcomes(b'\x00\x01'), (('warned', MESSAGE),) * 2 + (('raised', MESSAGE),))

    def test_an_engine_verdict(self) -> None:
        cases = {
            'accept': self.SILENT,
            'flag': (('warned', MESSAGE),) * 2 + (('raised', MESSAGE),),
            'refuse': (('raised', MESSAGE), ('warned', MESSAGE), ('raised', MESSAGE)),
        }
        for verdict, expected in cases.items():
            with self.subTest(verdict=verdict):
                self.assertEqual(outcomes(b'\x00\x01', verdict), expected)

    def test_a_protocol_keeps_its_wording(self) -> None:
        def asap(*, name: str, padding: bytes) -> str:
            return f'{name}: invalid padding: {padding!r} padding the parameter is not zeros'

        for kwargs, message in (
                ({'name': 'ForCES', 'message': '{name}: invalid padding: {padding!r} is not zeros'},
                 "ForCES: invalid padding: b'\\x00\\x01' is not zeros"),
                ({'name': 'ASAP', 'message': asap},
                 "ASAP: invalid padding: b'\\x00\\x01' padding the parameter is not zeros"),
        ):
            with self.subTest(name=kwargs['name']):
                self.assertEqual(outcomes(b'\x00\x01', **kwargs), (('warned', message),) * 2 + (('raised', message),))


if __name__ == '__main__':
    unittest.main()
