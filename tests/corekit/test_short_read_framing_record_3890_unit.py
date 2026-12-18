# -*- coding: utf-8 -*-
"""GitHub issue #3890: an IP layer hands the layers it carries its octets on the wire as a cut record.

:func:`~pcapkit.corekit.schema.short_read.carry_framing` makes a
:class:`~pcapkit.corekit.schema.short_read.Cut` of the IP layer's payload, counting the octets on the wire
past its data, of cause ``'framing'`` where the layer declares its payload's length and ``'capture'``
where it declares none; :func:`~pcapkit.corekit.schema.short_read.framing_length` bounds an IP layer
inside by the first and counts all of the second. Every octet string is built here.

"""

import unittest

#: An IPv4 packet of Total Length 40 over a 20-octet header and an 8-octet UDP datagram.
PACKET = bytes.fromhex('450000280000000040116ab201020304050607080001000200080000')


class FramingRecordTests(unittest.TestCase):
    """The record an IP layer hands on, and the count read from it."""

    def test_the_record_takes_the_framing_cause(self) -> None:
        from pcapkit.corekit.schema.short_read import Cut

        record = Cut('payload', 4, 'framing')
        self.assertEqual((record, record.cause), (('payload', 4), 'framing'))

    def test_an_ip_layer_hands_its_octets_past_the_wire_on_as_a_record(self) -> None:
        from pcapkit.corekit.schema import short_read
        from pcapkit.corekit.schema.short_read import Cut, carry_framing

        _framing_cut = short_read._framing_cut  # pylint: disable=protected-access
        for declared, cause in ((True, 'framing'), (False, 'capture')):
            with self.subTest(declared=declared), carry_framing(40, 36, declared):
                record = _framing_cut.get()
                self.assertIsInstance(record, Cut)
                self.assertEqual((record, getattr(record, 'cause', None)), (('payload', 4), cause))
        self.assertIsNone(_framing_cut.get())

    def test_the_count_bounds_or_adds_by_the_cause(self) -> None:
        from pcapkit.corekit.schema import short_read
        from pcapkit.corekit.schema.short_read import Cut, framing_length
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.contextvars import frame_depth

        _framing_cut = short_read._framing_cut  # pylint: disable=protected-access
        read = IPv4(PACKET)
        depth = frame_depth.set(1)
        try:
            # 12 octets declared past the data: bounded by the 4 carried, or at least them
            for record, framing in ((Cut('payload', 4, 'framing'), 32), (Cut('payload', 4, 'capture'), 40)):
                token = _framing_cut.set(record)
                try:
                    with self.subTest(cause=record.cause):
                        self.assertEqual(framing_length(read, len(read), len(read) + 12), framing)
                finally:
                    _framing_cut.reset(token)
        finally:
            frame_depth.reset(depth)


if __name__ == '__main__':
    unittest.main()
