# -*- coding: utf-8 -*-
"""``whole_entries`` refuses a list length that leaves part of a fixed-width entry.

GitHub issue #3238 gathered the check SCTP's parameter, cause and chunk lists (#3225), HIP's
parameter lists and IPv6-Route's Source Route each ran into
:mod:`pcapkit.corekit.schema.entries`. Its refusal is a ``ProtocolError``, which a next-layer
fallback keeps quiet (#2588); each protocol's own tests pin its message and that quiet.

:mod:`pcapkit` is imported inside each test, after
:func:`~tests._support.reimport_once_per_class`, not at module load.

"""

import unittest

from tests._support import reimport_once_per_class

#: Test tier (#1958): pure-Python arithmetic on field values, which does not differ by
#: interpreter.
__tier__ = 'LATEST'


class WholeEntriesTests(unittest.TestCase):
    """Pin the shared remainder check and its message."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_whole_number_of_entries_passes(self) -> None:
        from pcapkit.corekit.schema.entries import whole_entries

        for width in (1, 2, 4, 16):
            for count in (0, 1, 3):
                with self.subTest(width=width, count=count):
                    callback = whole_entries(lambda pkt: pkt['len'], width, 'X: {len}')
                    self.assertEqual(callback({'len': width * count}), width * count)

    def test_a_length_of_zero_or_below_passes(self) -> None:
        # a pack resolves the field before it has a length
        from pcapkit.corekit.schema.entries import whole_entries

        for value in (-1, -3, 0):
            with self.subTest(value=value):
                self.assertEqual(whole_entries(lambda _, value=value: value, 4, 'X')({}), value)

    def test_part_of_an_entry_is_refused(self) -> None:
        from pcapkit.corekit.schema.entries import whole_entries
        from pcapkit.utilities.exceptions import FieldValueError, ProtocolError

        for width, value in ((2, 3), (4, 6), (16, 8), (16, 17)):
            packet = {'type': 9, 'len': value, '__length__': value}
            with self.subTest(width=width, value=value):
                callback = whole_entries(lambda pkt: pkt['__length__'], width,
                                         'P: [Type {type}] invalid length: {len}')
                with self.assertRaises(ProtocolError) as context:
                    callback(packet)
                self.assertNotIsInstance(context.exception, FieldValueError)
                self.assertEqual(str(context.exception), f'P: [Type 9] invalid length: {value}, '
                                                         f'not a whole number of {width}-octet entries')

    def test_the_message_reads_the_packet(self) -> None:
        # an enumeration member formats as the code it carries, as in each protocol's own messages
        from pcapkit.const.sctp.cause_code import CauseCode
        from pcapkit.corekit.schema.entries import whole_entries
        from pcapkit.utilities.exceptions import ProtocolError

        callback = whole_entries(lambda pkt: pkt['length'] - 8, 2, 'SCTP: [Cause {code}] invalid length: {length}')
        with self.assertRaisesRegex(ProtocolError, r'^SCTP: \[Cause 2\] invalid length: 11, '):
            callback({'code': CauseCode.Missing_Mandatory_Parameter, 'length': 11})


if __name__ == '__main__':
    unittest.main()
