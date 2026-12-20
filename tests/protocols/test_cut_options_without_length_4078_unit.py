# -*- coding: utf-8 -*-
"""A cut capture's HIP, TCP and DCCP options rebuild without their length (GitHub issue #4078).

Parsed on its own, a header the capture cuts inside its options rebuilds by filling them out
to its header length, which counted each option as its ``length`` and raised
:exc:`AttributeError` on one given without it. Such an option counts as the octets its maker
writes, so the rebuild gives the cut capture's octets back; with its ``length``, the rebuild
is unchanged, under each ``PCAPKIT_MIMIC`` engine. Every case builds its own octets, so this is
the unit tier.

"""
from __future__ import annotations

import ipaddress
import struct
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import VALUES

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): one rule of the option areas, case by case.
__tier__ = 'LATEST'

#: The Responder's and the Initiator's HITs.
HIT_R = ipaddress.IPv6Address('2001:21::2')
HIT_I = ipaddress.IPv6Address('2001:21::1')


def param(code: int, contents: bytes) -> bytes:
    """A HIP parameter of ``code``, padded to eight octets (RFC 7401, section 5.2.1)."""
    octets = struct.pack('!HH', code, len(contents)) + contents
    return octets + bytes(-len(octets) % 8)


#: A HIPv2 R1 (RFC 7401) holding R1_COUNTER, PUZZLE and HIP_CIPHER, its Checksum zero.
HIP_R1 = (bytes([59, 9, 2, 0x21]) + bytes(4) + HIT_R.packed + HIT_I.packed
          + param(129, bytes(4) + bytes(range(1, 9))) + param(257, bytes([10, 37]) + b'\xab\xcd' + bytes(range(8)))
          + param(579, struct.pack('!H', 1)))
#: A TCP SYN (RFC 9293) holding MSS, NOP, Window Scale, SACK-Permitted and Timestamps.
TCP_SYN = (struct.pack('!HHIIBBHHH', 40000, 80, 1, 0, 10 << 4, 0x02, 1024, 0, 0)
           + bytes([2, 4, 5, 0xB4, 1, 3, 3, 7, 4, 2, 8, 10]) + struct.pack('!II', 1, 2))
#: A DCCP-DataAck (RFC 4340) of long sequence numbers holding Mandatory, Change L, an Ack Vector
#: and seven Paddings, a run past a word, so a miscount moves its Data Offset.
DCCP_DATAACK = (struct.pack('!HHBB', 40000, 5001, 10, 0) + bytes([0, 0, 4 << 1 | 1, 0]) + (1).to_bytes(6, 'big')
                + bytes(2) + (1).to_bytes(6, 'big') + bytes([1, 32, 4, 1, 2, 38, 4, 0, 5]) + bytes(7))
#: Octets of each capture, each cut inside its options or parameters: inside the first, at the
#: end of one, and inside a later one, HIP's one octet short of its end.
CUTS = {
    'HIP': (HIP_R1, 'parameters', (44, 56, 60, 70, 76, 79)),
    'TCP': (TCP_SYN, 'options', (22, 24, 26, 30, 36)),
    'DCCP': (DCCP_DATAACK, 'options', (26, 29, 31, 35, 38)),
}


def strip(info: 'dict[str, Any]', field: str, codes: 'Optional[set[Any]]') -> 'dict[str, Any]':
    """``info``, the ``length`` of each item of its ``field`` of ``codes`` dropped, or of every item."""
    items = info[field]

    def drop(item: 'Any') -> 'Any':
        return type(item).from_dict({key: value for key, value in item.items() if key != 'length'})

    return {**info, field: type(items)([(code, drop(item) if codes is None or code in codes else item)
                                        for code, item in items.items(multi=True)])}


class CutOptionsWithoutLengthTests(unittest.TestCase):
    """A cut capture rebuilds as captured, its options given with their ``length`` or without."""

    def setUp(self) -> None:
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.protocols.transport.dccp.protocol import DCCP
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities import config

        self.classes = {'HIP': HIP, 'TCP': TCP, 'DCCP': DCCP}
        self.config = config

    def assertRebuildsAsCut(self, name: str) -> None:
        """Every cut of ``name`` rebuilds as cut, with each option's ``length``, without any one, and without all."""
        cls = self.classes[name]
        octets, field, cuts = CUTS[name]
        for mimic in VALUES:
            for cut in cuts:
                with mock.patch.object(self.config, 'MIMIC', mimic):
                    info = cls(octets[:cut], cut).info
                    self.assertIsNotNone(info.get('__short_read__'), (mimic, cut))
                    data = info.to_dict()
                    for codes in (set(), *({code} for code in dict.fromkeys(data[field])), None):
                        with self.subTest(mimic=mimic, cut=cut, stripped='all' if codes is None else codes):
                            self.assertEqual(cls.from_data(strip(data, field, codes)).data, octets[:cut])

    def test_a_cut_hip_header_rebuilds_its_parameters_without_length(self) -> None:
        self.assertRebuildsAsCut('HIP')

    def test_a_cut_tcp_header_rebuilds_its_options_without_length(self) -> None:
        self.assertRebuildsAsCut('TCP')

    def test_a_cut_dccp_header_rebuilds_its_options_without_length(self) -> None:
        self.assertRebuildsAsCut('DCCP')


if __name__ == '__main__':
    unittest.main()
