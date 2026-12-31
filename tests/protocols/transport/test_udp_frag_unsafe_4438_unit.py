# -*- coding: utf-8 -*-
"""RFC 9868's FRAG option and its UNSAFE options, read and built (#4438).

FRAG ends the options area at its Frag. Start and holds the fragment data from
there on (section 11.4). UCMP, UENC and UEXP read at their layouts (section 12),
each only beside a FRAG, which needs the user data empty; a datagram breaking
either rule warns, and its surplus area is kept whole, as #4332 keeps one a
receiver ignores. Every case builds its own octets in memory and reads no
capture.

"""
from __future__ import annotations

import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked datagrams, one per FRAG and UNSAFE rule of
#: RFC 9868, each parsed and rebuilt.
__tier__ = 'ALL'


def ocs(body: bytes, size: int) -> bytes:
    """The Option Checksum of ``body``, the area after it, in an area of ``size`` octets (RFC 9868 section 9)."""
    from pcapkit.corekit.checksum.internet import compute_checksum
    return compute_checksum(bytes(2) + body, prefix=size.to_bytes(2, 'big'), nonzero=True)


def datagram(body: bytes, payload: bytes = b'') -> bytes:
    """A UDP datagram from port 1000 to 2000 whose surplus area holds ``body`` behind its OCS."""
    length = 8 + len(payload)
    pad = bytes(length % 2)
    return (b'\x03\xe8\x07\xd0' + length.to_bytes(2, 'big') + b'\x00\x00' + payload + pad
            + ocs(body, len(pad) + 2 + len(body)) + body)


def frag(start: int, ident: int = 7, offset: int = 0, rdos: int | None = None) -> bytes:
    """A FRAG option, of Length 12 with ``rdos`` and 10 otherwise (RFC 9868 section 11.4)."""
    tail = b'' if rdos is None else rdos.to_bytes(2, 'big')
    return (bytes([3, 10 + len(tail)]) + start.to_bytes(2, 'big') + ident.to_bytes(4, 'big')
            + offset.to_bytes(2, 'big') + tail)


#: Areas whose FRAG has a receiver discard every option, so they are kept
#: whole, silently (RFC 9868 sections 10 and 11.4).
DISCARDED = {
    'FRAG of Length 11': datagram(b'\x03\x0b\x00\x15' + bytes(7)),
    'FRAG of Length 9': datagram(b'\x03\x09\x00\x13' + bytes(5)),
    'FRAG in the extended format': datagram(b'\x03\xff\x00\x0c\x00\x16' + bytes(6)),
    'FRAG twice': datagram(frag(30) + frag(30)),
    'Frag. Start inside the FRAG': datagram(frag(19)),
    'Frag. Start past the area': datagram(frag(21)),
    'option overrunning the Frag. Start': datagram(frag(22) + b'\x04\x04\x05\x78'),
}


class TestUDPFragUnsafe(unittest.TestCase):
    """FRAG and the UNSAFE options, parsed, rebuilt and constructed."""

    @staticmethod
    def parse(octets: bytes) -> 'Any':
        """``octets`` parsed as UDP on its own, warnings collected as text."""
        from pcapkit.protocols.transport.udp.protocol import UDP
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            packet = UDP(octets, len(octets))
        packet.caught = [str(entry.message) for entry in caught]
        return packet

    @staticmethod
    def rebuild(packet: 'Any') -> bytes:
        """The octets ``packet``'s info rebuilds."""
        from pcapkit.protocols.transport.udp.protocol import UDP
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            return UDP.from_data(packet.info).data

    def test_frag_reads_at_its_fields_and_holds_its_data(self) -> None:
        """A FRAG reads at its fields, the RDOS at Length 12, and holds the data from its Frag. Start on."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.data import Fragmentation
        cases = {
            'non-terminal': (datagram(frag(20, 0x11223344, 1200) + b'data'), None),
            'terminal': (datagram(frag(22, 0x11223344, 1200, rdos=1300) + b'data'), 1300),
        }
        for name, (octets, rdos) in cases.items():
            with self.subTest(name):
                packet = self.parse(octets)
                option = packet.info.options[K.Fragmentation]
                self.assertIsInstance(option, Fragmentation)
                self.assertEqual((option.start, option.id, option.offset, option.data, option.get('rdos')),
                                 (20 if rdos is None else 22, 0x11223344, 1200, b'data', rdos))
                self.assertEqual(packet.caught, [])
                self.assertEqual(self.rebuild(packet), octets)

    def test_the_options_area_ends_at_the_frag_start(self) -> None:
        """Options either side of the FRAG read up to its Frag. Start, the zeros after EOL as the trailer."""
        from pcapkit.const.udp.option import Option as K
        octets = datagram(b'\x04\x04\x05\x78' + frag(31) + b'\x05\x05\x0b\xb8\x02\x00\x00' + b'\x00\x01\x04\x00')
        packet = self.parse(octets)
        info = packet.info
        self.assertEqual(list(info.options.keys()), [K.Maximum_Datagram_Size, K.Fragmentation,
                                                     K.Maximum_Reassembled_Datagram_Size, K.End_of_Options_List])
        self.assertEqual(info.trailer, b'\x00')
        self.assertEqual(info.options[K.Fragmentation].data, b'\x00\x01\x04\x00')
        self.assertEqual(packet.caught, [])
        self.assertEqual(self.rebuild(packet), octets)

    def test_a_malformed_frag_discards_the_options(self) -> None:
        """A FRAG a receiver takes as malformed has the area kept whole, silently (sections 10 and 11.4)."""
        for name, octets in DISCARDED.items():
            with self.subTest(name):
                packet = self.parse(octets)
                self.assertNotIn('options', packet.info)
                self.assertEqual(packet.info.trailer, octets[8:])
                self.assertEqual(packet.caught, [])
                self.assertEqual(self.rebuild(packet), octets)

    def test_unsafe_options_read_at_their_layouts_beside_a_frag(self) -> None:
        """UCMP and UENC keep their contents, UEXP its ExID, in either format (section 12)."""
        from pcapkit.const.udp.exid import ExID
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.data import Compression, Encryption, Experimental
        cases = {
            'UCMP': (b'\xc0\x04ab', K.Reserved_for_UNSAFE_Compression, Compression, b'ab'),
            'UENC': (b'\xc1\x03k', K.Reserved_for_UNSAFE_Encryption, Encryption, b'k'),
            'UENC, extended': (b'\xc1\xff\x01\x04' + bytes(256), K.Reserved_for_UNSAFE_Encryption, Encryption,
                               bytes(256)),
            'UEXP': (b'\xfe\x06\x00\xd2xy', K.RFC_3692_style_UNSAFE_experiments, Experimental, b'xy'),
        }
        for name, (option, kind, model, data) in cases.items():
            with self.subTest(name):
                octets = datagram(frag(20 + len(option)) + option + b'fragment')
                packet = self.parse(octets)
                read = packet.info.options[kind]
                self.assertIsInstance(read, model)
                self.assertEqual(read.data, data)
                self.assertEqual(read.get('ext_length'), 260 if 'extended' in name else None)
                if kind == K.RFC_3692_style_UNSAFE_experiments:
                    self.assertIs(read.exid, ExID(0xd2))
                self.assertEqual(packet.info.options[K.Fragmentation].data, b'fragment')
                self.assertEqual(packet.caught, [])
                self.assertEqual(self.rebuild(packet), octets)

    def test_sender_breaches_warn_keep_the_area_and_are_refused(self) -> None:
        """A FRAG beside user data, or an UNSAFE option with no FRAG, warns and keeps the area (sections 11.4, 12)."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError
        cases = {
            'FRAG beside user data': (
                datagram(frag(22) + b'data', b'ab'), {'payload': b'ab', 'options': [(K.Fragmentation, {})]},
                'UDP: [Opt 3] FRAG beside 2 octets of user data, which must be empty, so a receiver ignores '
                'the options'),
            'FRAG beside 1 octet of user data': (
                datagram(frag(22) + b'data', b'a'), {'payload': b'a', 'options': [(K.Fragmentation, {})]},
                'UDP: [Opt 3] FRAG beside 1 octet of user data, which must be empty, so a receiver ignores '
                'the options'),
            'UCMP with no FRAG': (
                datagram(b'\xc0\x02'), {'options': [(K.Reserved_for_UNSAFE_Compression, {})]},
                'UDP: [Opt 192] UNSAFE option outside a FRAG, so a receiver drops the options'),
            'UEXP with no FRAG, beside user data': (
                datagram(b'\xfe\x04\x12\x34', b'ab'),
                {'payload': b'ab', 'options': [(K.RFC_3692_style_UNSAFE_experiments, {'exid': 0x1234})]},
                'UDP: [Opt 254] UNSAFE option outside a FRAG, so a receiver drops the options'),
        }
        for name, (octets, fields, message) in cases.items():
            with self.subTest(name):
                packet = self.parse(octets)
                self.assertNotIn('options', packet.info)
                self.assertEqual(packet.info.trailer, octets[packet.info.len:])
                self.assertEqual(packet.caught, [message])
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    self.assertEqual(UDP.from_data(packet.info).data, octets)
                self.assertEqual([str(entry.message) for entry in caught], [message])
                with self.assertRaisesRegex(ProtocolError, 'outside a FRAG|octets? of user data'):
                    UDP.from_fields(**fields)

    def test_uenc_beside_auth_warns_and_reads_on(self) -> None:
        """UENC serves AUTH's purposes, so the two are never used together (section 10)."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError
        octets = datagram(frag(24) + b'\x09\x02\xc1\x02')
        packet = self.parse(octets)
        self.assertEqual(list(packet.info.options.keys()), [K.Fragmentation, K.RESERVED_for_Authentication,
                                                            K.Reserved_for_UNSAFE_Encryption])
        self.assertEqual(packet.caught, ['UDP: [Opt 193] UENC beside an AUTH, which it must not be used with'])
        self.assertEqual(self.rebuild(packet), octets)
        with self.assertRaisesRegex(ProtocolError, 'UENC beside an AUTH'):
            UDP.from_fields(options=[(K.Fragmentation, {}), (K.RESERVED_for_Authentication, {}),
                                     (K.Reserved_for_UNSAFE_Encryption, {})])

    def test_make_places_the_fragment_data_at_its_frag_start(self) -> None:
        """``make`` writes a FRAG's data last, at a Frag. Start it computes where not given (section 11.4)."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.protocol import UDP
        options = [(K.Fragmentation, {'id': 0x11223344, 'offset': 8, 'rdos': 40, 'data': b'payload'}),
                   (K.RFC_3692_style_UNSAFE_experiments, {'exid': 0x1234}), (K.End_of_Options_List, {})]
        packet = UDP.from_fields(srcport=1000, dstport=2000, options=options, trailer=b'\x00\x00')
        body = frag(29, 0x11223344, 8, rdos=40) + b'\xfe\x04\x12\x34\x00\x00\x00' + b'payload'
        self.assertEqual(packet.data, datagram(body))
        self.assertEqual(self.parse(packet.data).caught, [])
        self.assertEqual(self.rebuild(packet), packet.data)
        given = UDP.from_fields(srcport=1000, dstport=2000, options=[(K.Fragmentation, {'start': 20})])
        self.assertEqual(given.data, datagram(frag(20, 0)))

    def test_make_refuses_a_frag_a_receiver_discards(self) -> None:
        """A FRAG the reader would discard, or whose Frag. Start is not where its data goes, is refused under every
        engine, as is a field past its width."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError
        cases = {
            'FRAG twice': ({'options': [(K.Fragmentation, {}), (K.Fragmentation, {})]}, 'FRAG repeats'),
            'FRAG malformed': ({'options': [b'\x03\x0b\x00\x15' + bytes(7)]}, 'FRAG of Length 11 is malformed'),
            'Frag. Start past the area': ({'options': [b'\x03\x0a\x00\x15' + bytes(6)]},
                                          "Frag. Start 21 is not between the FRAG's end and the area's"),
            'Frag. Start given past the area': ({'options': [(K.Fragmentation, {'start': 21})]},
                                                r'Frag\. Start 21 is not 20,'),
            'Frag. Start given before an option': (
                {'srcport': 1000, 'dstport': 2000,
                 'options': [(K.Fragmentation, {'start': 20, 'data': b'abc'}), (K.Maximum_Datagram_Size, {'size': 1})]},
                r'Frag\. Start 20 is not 24,'),
            'Frag. Start given inside its data': ({'options': [(K.Fragmentation, {'start': 22, 'data': b'abc'})]},
                                                  r'Frag\. Start 22 is not 20,'),
            'Identification past 32 bits': ({'options': [(K.Fragmentation, {'id': 1 << 32})]}, 'id'),
            'fragment data not octets': ({'options': [(K.Fragmentation, {'data': 'text'})]}, 'must be octets'),
        }
        for value in (None, 'wireshark'):
            for name, (fields, message) in cases.items():
                with self.subTest(name, mimic=value), mimic(value), self.assertRaisesRegex(ProtocolError, message):
                    UDP.from_fields(**fields)

    def test_engines_leave_a_fragment_unread(self) -> None:
        """No engine reads FRAG or an UNSAFE option, nor reassembles, so under each the area is the trailer."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.protocol import UDP
        octets = datagram(frag(22) + b'\xc1\x02data')
        for value in ('wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                packet = self.parse(octets)
                self.assertNotIn('options', packet.info)
                self.assertEqual(packet.info.trailer, octets[8:])
                self.assertEqual(packet.caught, [])
                self.assertEqual(self.rebuild(packet), octets)
                # NOTE: The reader reads nothing back, so a sender rule it reports is not refused.
                UDP.from_fields(payload=b'ab', options=[(K.Fragmentation, {})])


if __name__ == '__main__':
    unittest.main()
