# -*- coding: utf-8 -*-
"""ICMPv6 reads and makes type 159. C.f. #3752.

RFC 7731 sections 6.2 and 6.3 lay out the MPL Control Message and its MPL Seed
Info entries. A Code other than 0 is read silently, as section 6.2 gives Code 0
but no rule for a receiver; under ``PCAPKIT_MIMIC`` ``'wireshark'`` it warns and
no entry is decoded, as the Mimic Mode table of the ICMPv6 page has it.

"""
from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import HAS_DPKT, HAS_SCAPY, collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')


def seed(min_seqno: int, kind: int, seed_id: bytes = b'', buffered: bytes = b'') -> bytes:
    """An MPL Seed Info: min-seqno, bm-len and S, seed-id, buffered-mpl-messages (RFC 7731 section 6.3)."""
    return bytes([min_seqno, len(buffered) << 2 | kind]) + seed_id + buffered


def control(*seeds: bytes, code: int = 0) -> bytes:
    """An MPL Control Message of ``seeds`` (RFC 7731 section 6.2)."""
    return bytes([159, code, 0, 0]) + b''.join(seeds)


def ipv6(payload: bytes, length: int) -> bytes:
    """An IPv6 header carrying ICMPv6 and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('60000000') + length.to_bytes(2, 'big') + bytes([58, 255])
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6.from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                              body=layer.info)


#: Seeds of each S: the IPv6 Source Address, and 16-, 64- and 128-bit seed-ids.
SEEDS = (seed(1, 0, buffered=b'\x80'), seed(2, 1, bytes.fromhex('1234')),
         seed(3, 2, bytes(range(8)), b'\x01\x02'), seed(4, 3, bytes(range(16))))
MPL = 'ICMPv6: [TypeNo 159]'


class CodeTests(unittest.TestCase):
    """The Code under each value of ``PCAPKIT_MIMIC``."""

    def test_a_code_other_than_0_is_flagged_only_under_wireshark(self) -> None:
        # dissect_mpl_control flags any Code but 0 and reads no entry (epan/dissectors/packet-icmpv6.c).
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packet = control(*SEEDS, code=1)
        message = f'{MPL} invalid code: 1, not 0, which Wireshark flags'
        for value in VALUES:
            expected = [message] if value == 'wireshark' else []
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    rebuilt = ICMPv6.from_data(layer.info)
                    made = construct(layer)
                info = layer.info
                self.assertEqual((len(info.seeds), info.data, messages),
                                 (0, packet[4:], expected * 3) if expected else (4, b'', []))
                self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(), packet.hex()))


class ControlMessageTests(unittest.TestCase):
    """The MPL Control Message."""

    def test_each_seed_id_length_reads_and_is_made(self) -> None:
        from pcapkit.const.ipv6.seed_id import SeedID
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packet = control(*SEEDS)
        with collect_protocol_warnings() as messages:
            layer = parse(packet)
        info = layer.info
        self.assertEqual([(entry.min_seqno, entry.seed_type, entry.seed_id, entry.buffered) for entry in info.seeds],
                         [(1, SeedID.IPV6_SOURCE_ADDRESS, None, b'\x80'),
                          (2, SeedID.SEEDID_16_BIT_UNSIGNED_INTEGER, 0x1234, b''),
                          (3, SeedID.SEEDID_64_BIT_UNSIGNED_INTEGER, 0x0001020304050607, b'\x01\x02'),
                          (4, SeedID.SEEDID_128_BIT_UNSIGNED_INTEGER, int.from_bytes(bytes(range(16)), 'big'), b'')])
        self.assertEqual((info.data, messages), (b'', []))
        self.assertEqual((ICMPv6.from_data(info).data.hex(), construct(layer).data.hex()), (packet.hex(), packet.hex()))
        made = ICMPv6.from_fields(type=159, code=0, body={'seeds': [
            {'min_seqno': 1, 'buffered': b'\x80'},
            {'min_seqno': 2, 'seed_id': 0x1234},
            {'min_seqno': 3, 'seed_id': 0x0001020304050607, 'buffered': b'\x01\x02'},
            {'min_seqno': 4, 'seed_id': int.from_bytes(bytes(range(16)), 'big')},
        ]})
        self.assertEqual(made.data.hex(), packet.hex())
        self.assertEqual(ICMPv6.from_fields(type=159, code=0, body={}).data.hex(), '9f000000')

    def test_an_entry_past_the_message_is_refused(self) -> None:
        # Wireshark flags each of these (epan/dissectors/packet-icmpv6.c), so its mimic refuses them too.
        from pcapkit.utilities.exceptions import ProtocolError

        for case, entries, offset in (('seed-id', seed(1, 3, bytes(8)), 0),
                                      ('buffered', seed(1, 1, b'\x00\x01', b'\xff')[:-1], 0),
                                      ('one octet', SEEDS[1] + b'\x05', len(SEEDS[1]))):
            packet = control(entries)
            message = (f'{MPL} invalid MPL Seed Info: the one at octet {offset} runs past the {len(entries)} '
                       'octet(s) after the header')
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value), self.assertRaisesRegex(
                        ProtocolError, f'^{re.escape(message)}$'):
                    parse(packet)

    def test_a_maker_refuses_what_no_parse_reads_back(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        for body, message in (
                ({'seeds': [{'min_seqno': 1}], 'data': b'\x00\x00'},
                 f'{MPL} both MPL Seed Info entries and the octets in their place given'),
                ({'seeds': [{'seed_type': 2}]}, 'ICMPv6: missing MPL seed-id for seed-id type 2'),
                ({'seeds': [{'seed_type': 1, 'seed_id': 1 << 16}]}, f'ICMPv6: invalid seed-id: {1 << 16!r}'),
                ({'seeds': [{'buffered': bytes(64)}]},
                 'ICMPv6: invalid buffered-mpl-messages: 64 octets, past the 63 bm-len holds'),
                ({'seeds': [{'min_seqno': 256}]}, 'ICMPv6: invalid min-seqno: 256'),
                ({'seeds': [{'seed_type': 'IPV6_SOURCE_ADDRESS'}]}, 'ICMPv6: invalid seed-id type'),
        ):
            with self.subTest(body=body), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}'):
                ICMPv6.from_fields(type=159, code=0, body=body)
        with self.assertRaisesRegex(UnexpectedKeyword, re.escape("[Seed 0] unexpected keyword(s): 'seqno'")):
            ICMPv6.from_fields(type=159, code=0, body={'seeds': [{'seqno': 1}]})
        # The seed-id of a seed of the IPv6 Source Address is not on the wire (RFC 7731 section 6.3).
        made = ICMPv6.from_fields(type=159, code=0, body={'seeds': [{'seed_type': 0, 'seed_id': 7}]})
        self.assertEqual(made.data.hex(), control(seed(0, 0)).hex())


class CutTests(unittest.TestCase):
    """A message decodes its entries whole; cut short, it decodes none and rebuilds as captured."""

    def test_a_message_cut_behind_ipv6_rebuilds_as_captured(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        packet = control(*SEEDS[:2])
        whole = ipv6(packet, len(packet))
        self.assertTrue(IPv6(io.BytesIO(whole), len(whole)).payload.info.get('seeds'))
        for cut in sorted({*range(4, 9), len(packet) - 1} - {len(packet)}):
            part = packet[:cut]
            frame = ipv6(part, len(packet))
            with self.subTest(cut=cut):
                with collect_protocol_warnings() as messages:
                    layer = IPv6(io.BytesIO(frame), len(frame)).payload
                    rebuilt = ICMPv6.from_data(layer.info)
                self.assertIsInstance(layer, ICMPv6)
                self.assertEqual((rebuilt.data.hex(), messages), (part.hex(), []))
                self.assertFalse(layer.info.get('seeds'))


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class ScapyTests(unittest.TestCase):
    """The ``scapy`` row of the ICMPv6 page: Scapy reads no MPL Control Message."""

    def test_the_installed_scapy_reads_no_control_message(self) -> None:
        from scapy.layers.inet6 import IPv6
        from scapy.packet import Raw

        packet = control(*SEEDS)
        self.assertIsInstance(IPv6(ipv6(packet, len(packet))).payload, Raw)


@unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
class DPKTTests(unittest.TestCase):
    """The ``dpkt`` row of the ICMPv6 page: ``ICMP6`` reads no MPL Control Message."""

    def test_the_installed_dpkt_reads_no_control_message(self) -> None:
        from dpkt.icmp6 import ICMP6

        packet = control(*SEEDS)
        self.assertEqual(ICMP6(packet).data, packet[4:])


if __name__ == '__main__':
    unittest.main()
