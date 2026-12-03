# -*- coding: utf-8 -*-
"""An RPL header the capture cut before CmprI, CmprE or Pad is not checked for a whole count (GitHub issue #3363).

RFC 6554 section 4.2 counts n from Hdr Ext Len, Pad, CmprI and CmprE, the last three
in the first two octets of the data. The count rule (#3270) computed n from the zeros
a cut left there, so a header whose n is whole warned, and under ``wireshark`` was
refused, where the capture held too little to tell. Like the Segments Left rule
(#3352), it is not checked on such a cut under any ``PCAPKIT_MIMIC`` value: the header
reads as cut, keeps its short-read record and rebuilds byte-exactly. A cut holding
Pad is still checked. Scapy's refusal of an odd Hdr Ext Len (#3355) reads only the
octets before the data, so it still refuses such a cut. Every case builds its own
octets, so this is the unit tier.

"""
from __future__ import annotations

import contextlib
import re
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one rule of one protocol, case by case.
__tier__ = 'LATEST'

#: Every ``PCAPKIT_MIMIC`` value, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')


def rpl(hdr_ext_len: int, cmpr_i: int, cmpr_e: int, pad: int = 0) -> bytes:
    """An RPL Source Route header naming no next header, Segments Left 0, its addresses counting up."""
    return (bytes([59, hdr_ext_len, 3, 0, (cmpr_i << 4) | cmpr_e, pad << 4, 0, 0])
            + bytes(range(1, 8 * hdr_ext_len + 1)))


#: Headers whose n is whole but not from the zeros a cut leaves, by case: the header and the
#: cuts, as octets kept, that leave CmprI and CmprE, or Pad alone, as zeros.
WHOLE = {
    # n is 1, and from zeros (8 - 16) / 16 + 1
    'Hdr Ext Len 1, CmprI 8, CmprE 8': (rpl(1, 8, 8), (3, 4)),
    # n is 8, and from a zero Pad (16 - 1) / 2 + 1
    'Hdr Ext Len 2, CmprI 14, CmprE 15, Pad 1': (rpl(2, 14, 15, 1), (3, 4, 5)),
}  # type: dict[str, tuple[bytes, tuple[int, ...]]]

#: A header whose n is not whole, (8 - 16) / 16 + 1.
BROKEN = rpl(1, 0, 0)


def count_warning(hdr_ext_len: int) -> str:
    """What an RPL Hdr Ext Len giving no whole count is warned of (#3270)."""
    return f'IPv6-Route: [TypeNo 3] invalid format: Hdr Ext Len {hdr_ext_len} gives no whole number of addresses'


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def read(data: bytes) -> 'tuple[Any, list[str], bytes, list[str]]':
    """Parse ``data`` as IPv6-Route on its own and rebuild it, each with what it warned of."""
    from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

    with warnings.catch_warnings(record=True) as parsed:
        warnings.simplefilter('always')
        proto = IPv6_Route(data)
    with warnings.catch_warnings(record=True) as rebuilt:
        warnings.simplefilter('always')
        octets = IPv6_Route.from_data(proto.info).data
    return proto, [str(item.message) for item in parsed], octets, [str(item.message) for item in rebuilt]


def record(cut: int) -> 'tuple[str, int]':
    """The short read a cut of ``cut`` octets records."""
    return ('seg_left', 0) if cut < 4 else ('data', cut - 4)


class CutCountTests(unittest.TestCase):
    """A count whose CmprI, CmprE or Pad the capture cut is not checked."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_cut_before_pad_reads_as_cut(self) -> None:
        for label, (route, cuts) in WHOLE.items():
            for value in VALUES:
                if value == 'scapy' and route[1] % 2:
                    continue
                for cut in cuts:
                    data = route[:cut]
                    with self.subTest(case=label, mimic=value, cut=cut), mimic(value):
                        proto, parsed, octets, rebuilt = read(data)
                        self.assertEqual((parsed, rebuilt), ([], []))
                        self.assertEqual(proto.info.get('__short_read__'), record(cut))  # type: ignore[attr-defined]
                        self.assertEqual((proto.info.length, octets.hex()), (len(route), data.hex()))

    def test_the_uncut_header_is_the_control(self) -> None:
        for label, (route, _) in WHOLE.items():
            for value in VALUES:
                if value == 'scapy' and route[1] % 2:
                    continue
                with self.subTest(case=label, mimic=value), mimic(value):
                    proto, parsed, octets, rebuilt = read(route)
                    self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], route.hex()))
                    self.assertIsNone(proto.info.get('__short_read__'))  # type: ignore[attr-defined]

    def test_a_cut_holding_pad_is_still_counted(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        # Wireshark reads Addresses[1] past the header, so it refuses (#3270)
        for cut in (6, 8, len(BROKEN)):
            data = BROKEN[:cut]
            with self.subTest(cut=cut):
                _, parsed, octets, rebuilt = read(data)
                self.assertEqual((parsed, rebuilt, octets.hex()), ([count_warning(1)], [count_warning(1)], data.hex()))
                with mimic('wireshark'), self.assertRaisesRegex(ProtocolError, f'^{re.escape(count_warning(1))}$'):
                    read(data)

    def test_scapy_refuses_an_odd_hdr_ext_len_cut_before_pad(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        # Hdr Ext Len and Routing Type precede the cut, so the refusal of #3355 still reads them
        route, cuts = WHOLE['Hdr Ext Len 1, CmprI 8, CmprE 8']
        expected = 'IPv6-Route: [TypeNo 3] invalid format: Hdr Ext Len 1 is odd'
        for cut in cuts:
            with self.subTest(cut=cut), mimic('scapy'):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(expected)}$'):
                    IPv6_Route(route[:cut])


if __name__ == '__main__':
    unittest.main()
