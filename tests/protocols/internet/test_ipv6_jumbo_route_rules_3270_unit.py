# -*- coding: utf-8 -*-
"""IPv6 jumbogram errors and IPv6-Route Type 2 and RPL lengths read on and warn (GitHub issue #3270).

Each site breaks a format or value rule while its extent is known, so it is read on
through :mod:`pcapkit.utilities.conformance` (#3234): a parse warns once per error, a
rebuild gives the octets back and reports what its parse did, and a construction is
refused. Each raised ``ProtocolError``, so behind Ethernet the frame stopped there:

* the four errors RFC 2675 section 3 has a receiver detect in a jumbogram;
* a Type 2 Routing header whose Hdr Ext Len is not 2 (RFC 6275 section 6.4.1), read by
  its Hdr Ext Len: a home address it cuts is a short read, octets past one ``padding``;
* an RPL Source Route header whose Hdr Ext Len gives no whole number of addresses
  (RFC 6554 section 4.2), which the RFC does not refuse, so a construction only warns.

Under ``PCAPKIT_MIMIC`` each site follows the engine as the Mimic Mode table has it,
checked against ``dissectors/packet-ipv6.c``, ``dpkt/ip6.py`` and
``scapy/layers/inet6.py``. Every case builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import mimic
from tests.foundation import _roundtrip as wire
from tests.protocols.internet.test_icmpv6_nd_declared_short_3516_unit import trailer

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a per-protocol table of one rule per case.
__tier__ = 'LATEST'

#: A TCP segment of 20 octets.
TCP = wire.tcp(b'', seq=1, ack=1)
#: A TCP segment too long for a Payload Length.
SEGMENT = wire.tcp(b'j' * 70000, seq=1, ack=1)
#: A home address.
HOME = bytes.fromhex('20010db8000000000000000000000009')


def ipv6(plen: int, nxt: int, body: bytes) -> bytes:
    """An IPv6 packet, its Payload Length as given."""
    return b'\x60\x00\x00\x00' + plen.to_bytes(2, 'big') + bytes([nxt, 64]) + wire.IPV6_A + wire.IPV6_B + body


def hbh(nxt: int, jumbo: int) -> bytes:
    """A Hop-by-Hop Options header carrying only a Jumbo Payload option."""
    return bytes([nxt, 0, 0xC2, 4]) + struct.pack('>I', jumbo)


def frag(nxt: int) -> bytes:
    """A Fragment header at offset 0, no more fragments."""
    return bytes([nxt, 0, 0, 0, 0, 0, 0, 1])


def type2(hdr_ext_len: int) -> bytes:
    """A Type 2 Routing header of ``hdr_ext_len``, next header TCP, cut or extended to it."""
    data = b'\x11\x22\x33\x44' + HOME + b'\xab' * 32
    return (bytes([6, hdr_ext_len, 2, 1]) + data)[:8 + 8 * hdr_ext_len]


def rpl(hdr_ext_len: int, cmpr_i: int, cmpr_e: int, pad: int) -> bytes:
    """An RPL Source Route header, next header TCP, its octets after the first word counting up."""
    # Segments Left 0 keeps a count below 1 clear of RFC 6554 section 4.2's Segments Left rule (#3352).
    return (bytes([6, hdr_ext_len, 3, 0, (cmpr_i << 4) | cmpr_e, pad << 4, 0, 0])
            + bytes(range(1, 8 * hdr_ext_len + 1)))


#: Each error :rfc:`2675#section-3` lists, by case: the packet, what each warning says.
JUMBOGRAMS = {
    'Payload Length 0, a Hop-by-Hop Options header, no Jumbo Payload option': (
        ipv6(0, 0, bytes([6, 0, 1, 4, 0, 0, 0, 0]) + TCP),
        ['Payload Length 0 and a Hop-by-Hop Options header with no Jumbo Payload option']),
    'Payload Length 28, Jumbo Payload Length 70000': (
        ipv6(8 + len(TCP), 0, hbh(6, 70000) + TCP), ['Jumbo Payload option with a non-zero Payload Length 28']),
    'Jumbo Payload Length 28': (
        ipv6(0, 0, hbh(6, 8 + len(TCP)) + TCP), ['Jumbo Payload Length 28, not greater than 65,535']),
    'Jumbo Payload Length 0': (ipv6(0, 0, hbh(59, 0)), ['Jumbo Payload Length 0, not greater than 65,535']),
    'Fragment header': (
        ipv6(0, 0, hbh(44, 16 + len(SEGMENT)) + frag(6) + SEGMENT),
        ['Jumbo Payload option with a Fragment header']),
    'Payload Length 36, Jumbo Payload Length 36, a Fragment header': (
        ipv6(16 + len(TCP), 0, hbh(44, 16 + len(TCP)) + frag(6) + TCP),
        ['Jumbo Payload option with a non-zero Payload Length 36', 'Jumbo Payload Length 36, not greater than 65,535',
         'Jumbo Payload option with a Fragment header']),
}
#: Hdr Ext Len values of a Type 2 Routing header other than 2, shorter and longer.
TYPE2 = (0, 1, 3, 4)
#: RPL headers RFC 6554 section 4.2's count does not divide, by case.
RPLS = {
    'Hdr Ext Len 5, CmprI 4, CmprE 4: 28 octets, not a whole 12': rpl(5, 4, 4, 0),
    'Hdr Ext Len 1, CmprI 0, CmprE 0: Addresses[n] cut': rpl(1, 0, 0, 0),
    'Hdr Ext Len 0': rpl(0, 0, 0, 0),
    'Hdr Ext Len 1, CmprI 15: a count below zero': rpl(1, 15, 0, 0),
    # CmprE 1 keeps Pad 4 clear of RFC 6554 section 3's Pad rule for CmprI = CmprE = 0 (#3316).
    'Hdr Ext Len 2, CmprE 1, Pad 4: Addresses[n] into the Pad': rpl(2, 0, 1, 4),
}


#: What IPv6 warns of the octets past the length sizing a case's payload, read on its own (#4323): all of
#: them, where a Payload Length of 0 has no Jumbo Payload option beside it or one of 0 sizes it.
KEPT = {
    'Payload Length 0, a Hop-by-Hop Options header, no Jumbo Payload option': [trailer(28)],
    'Jumbo Payload Length 0': [trailer(8, 'Jumbo Payload Length')],
}

#: What it warns of behind Ethernet, the frame's four octets past the packet among them.
FRAMED = {
    'Payload Length 0, a Hop-by-Hop Options header, no Jumbo Payload option': trailer(32),
    'Payload Length 28, Jumbo Payload Length 70000': trailer(4),
    'Jumbo Payload Length 28': trailer(4, 'Jumbo Payload Length'),
    'Jumbo Payload Length 0': trailer(12, 'Jumbo Payload Length'),
    'Fragment header': trailer(4, 'Jumbo Payload Length'),
    'Payload Length 36, Jumbo Payload Length 36, a Fragment header': trailer(4),
}


def read(cls: 'Any', data: bytes) -> 'tuple[Any, list[str], bytes, list[str]]':
    """Parse ``data`` as ``cls`` and rebuild it, each with what it warned of."""
    with warnings.catch_warnings(record=True) as parsed:
        warnings.simplefilter('always')
        proto = cls(data)
    with warnings.catch_warnings(record=True) as rebuilt:
        warnings.simplefilter('always')
        octets = cls.from_data(proto.info).data
    return proto, [str(item.message) for item in parsed], octets, [str(item.message) for item in rebuilt]


class JumbogramTests(unittest.TestCase):
    """Each error RFC 2675 section 3 lists is read on and warned of, and refused on a construction."""

    def test_each_error_warns_once_and_round_trips(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for label, (data, errors) in JUMBOGRAMS.items():
            with self.subTest(case=label):
                proto, parsed, octets, rebuilt = read(IPv6, data)
                self.assertEqual(parsed, KEPT.get(label, []) + [f'IPv6: {error}' for error in errors])
                self.assertEqual(octets.hex(), data.hex())
                self.assertEqual(rebuilt, parsed)
                self.assertEqual(IPv6.from_data(proto.info).info, proto.info)

    def test_the_payload_is_read_on(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for label, chain, raw_len in (
            ('Payload Length 0, a Hop-by-Hop Options header, no Jumbo Payload option', 'IPv6', 0),
            # a non-zero Payload Length sizes the payload, not the option beside it
            ('Payload Length 28, Jumbo Payload Length 70000', 'IPv6:HOPOPT:TCP', len(TCP)),
            ('Jumbo Payload Length 28', 'IPv6:HOPOPT:TCP', len(TCP)),
            # the split at the Fragment header, the octets past it
            ('Fragment header', 'IPv6:HOPOPT:IPv6-Frag:TCP:Raw', len(SEGMENT)),
        ):
            with self.subTest(case=label), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                proto = IPv6(JUMBOGRAMS[label][0])
                self.assertEqual(str(proto.protochain), chain)
                self.assertEqual(proto.info.raw_len, raw_len)

    def test_behind_ethernet_the_frame_reads_on(self) -> None:
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        for label, (data, errors) in JUMBOGRAMS.items():
            frame = wire.ethernet(data, 0x86DD) + b'\xee' * 4
            with self.subTest(case=label):
                proto, parsed, octets, _ = read(Ethernet, frame)
                self.assertIn('IPv6', proto)
                self.assertEqual(parsed[0], FRAMED[label])
                self.assertEqual(len(parsed), len(errors) + 1)
                self.assertEqual(octets.hex(), frame.hex())

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for label, (data, errors) in JUMBOGRAMS.items():
            plen = int.from_bytes(data[4:6], 'big')
            with self.subTest(case=label), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                with self.assertRaises(ProtocolError) as caught:
                    IPv6.from_fields(next=data[6], payload=data[40:], payload_length=plen)
                self.assertEqual(str(caught.exception), f'IPv6: {errors[0]}')

    def test_dpkt_and_scapy_read_and_build_silently(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for value in ('dpkt', 'scapy'):
            for label, (data, _) in JUMBOGRAMS.items():
                plen = int.from_bytes(data[4:6], 'big')
                with self.subTest(mimic=value, case=label), mimic(value):
                    _, parsed, octets, rebuilt = read(IPv6, data)
                    with warnings.catch_warnings(record=True) as built:
                        warnings.simplefilter('always')
                        made = IPv6.from_fields(next=data[6], payload=data[40:], payload_length=plen,
                                                src=data[8:24], dst=data[24:40]).data
                    # NOTE: Silent of the RFC 2675 errors, though not of the octets past the Payload Length (#4323).
                    self.assertEqual((parsed, rebuilt, [str(item.message) for item in built]),
                                     (KEPT.get(label, []), KEPT.get(label, []), []))
                    self.assertEqual((octets.hex(), made.hex()), (data.hex(), data.hex()))

    def test_wireshark_flags_a_fragment_header_beside_a_sized_jumbogram_alone(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for label, (data, errors) in JUMBOGRAMS.items():
            if label.startswith('Payload Length 36'):
                errors = errors[:-1]
            with self.subTest(case=label), mimic('wireshark'):
                _, parsed, octets, _ = read(IPv6, data)
                self.assertEqual(parsed, KEPT.get(label, []) + [f'IPv6: {error}' for error in errors])
                self.assertEqual(octets.hex(), data.hex())
                with self.assertRaises(ProtocolError), warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    IPv6.from_fields(next=data[6], payload=data[40:], payload_length=int.from_bytes(data[4:6], 'big'))

    def test_the_helpers_name_each_error_and_the_first(self) -> None:
        from pcapkit.protocols.internet.ipv6.schema import jumbogram_error, jumbogram_errors

        data, errors = JUMBOGRAMS['Payload Length 36, Jumbo Payload Length 36, a Fragment header']
        self.assertEqual(jumbogram_errors(36, 0, data[40:], lambda: True), tuple(errors))
        self.assertEqual(jumbogram_errors(36, 0, data[40:]), tuple(errors[:-1]))
        self.assertEqual(jumbogram_error(36, 0, data[40:], lambda: True), errors[0])
        self.assertEqual(jumbogram_errors(0, 0, hbh(6, 70000)), ())
        self.assertIsNone(jumbogram_error(0, 0, hbh(6, 70000), lambda: False))

    def test_a_next_header_the_cut_leaves_is_the_cuts(self) -> None:
        # parsed on its own, a header cut before its Next Header is the short read's (#2880)
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for size in (5, 6):
            data = ipv6(0, 0, b'')[:size]
            with self.subTest(size=size):
                _, parsed, octets, rebuilt = read(IPv6, data)
                self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], data.hex()))

    def test_a_jumbogram_rfc_2675_accepts_is_the_control(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        data = ipv6(0, 0, hbh(6, 8 + len(SEGMENT)) + SEGMENT)
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                proto, parsed, octets, rebuilt = read(IPv6, data)
                self.assertEqual((parsed, rebuilt), ([], []))
                self.assertEqual(str(proto.protochain), 'IPv6:HOPOPT:TCP:Raw')
                self.assertEqual(octets.hex(), data.hex())


class Type2HdrExtLenTests(unittest.TestCase):
    """A Type 2 Hdr Ext Len other than 2 is read by it and warned of, and refused on a construction."""

    def test_parse_reads_on_and_warns_once(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for hdr_ext_len, (home, padding) in {0: ('::', None), 1: ('2001:db8::', None),
                                             3: (str(HOME.hex()), b'\xab' * 8),
                                             4: (str(HOME.hex()), b'\xab' * 16)}.items():
            data = type2(hdr_ext_len) + TCP
            warning = f'IPv6-Route: [TypeNo 2] invalid format: Hdr Ext Len {hdr_ext_len}, not 2'
            with self.subTest(hdr_ext_len=hdr_ext_len):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt), ([warning], [warning]))
                info = proto.info
                self.assertEqual((info.length, info.reserved), (8 + 8 * hdr_ext_len, b'\x11\x22\x33\x44'))
                # a home address the Hdr Ext Len cuts reads as a short read, the rest zeros
                self.assertEqual(info.ip.packed.hex() if hdr_ext_len >= 2 else str(info.ip), home)
                self.assertEqual(info.get('padding'), padding)
                self.assertEqual(str(proto.protochain), 'IPv6-Route:TCP')
                self.assertEqual(octets.hex(), data.hex())
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    self.assertEqual(IPv6_Route.from_data(info).info, info)

    def test_under_ipv6_the_chain_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for hdr_ext_len in TYPE2:
            data = wire.ipv6(type2(hdr_ext_len) + TCP, nxt=43)
            with self.subTest(hdr_ext_len=hdr_ext_len):
                proto, parsed, octets, _ = read(IPv6, data)
                self.assertEqual(str(proto.protochain), 'IPv6:IPv6-Route:TCP')
                self.assertEqual(len(parsed), 1)
                self.assertEqual(octets.hex(), data.hex())

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        for label, kwargs in (
            ('padding', {'data': {'ip': '::1', 'padding': bytes(8)}}),
            ('parsed, Hdr Ext Len 1', {'data': type2(1)[4:]}),
            ('parsed, Hdr Ext Len 3', {'data': type2(3)[4:]}),
        ):
            with self.subTest(case=label), self.assertRaisesRegex(ProtocolError, 'not 2'):
                IPv6_Route.from_fields(next=6, type=2, payload=TCP, **kwargs)
        with self.assertRaisesRegex(ProtocolError, 'invalid padding'):
            IPv6_Route.from_fields(next=6, type=2, data={'ip': '::1', 'padding': 'ab'})

    def test_wireshark_refuses_a_shorter_header(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic('wireshark'):
            for hdr_ext_len in (0, 1):
                with self.subTest(hdr_ext_len=hdr_ext_len):
                    with self.assertRaisesRegex(ProtocolError, 'not 2'):
                        IPv6_Route(type2(hdr_ext_len) + TCP)
                    data = wire.ipv6(type2(hdr_ext_len) + TCP, nxt=43)
                    proto, parsed, octets, _ = read(IPv6, data)
                    self.assertEqual((str(proto.protochain), parsed), ('IPv6:IPv6_Route', []))
                    self.assertEqual(octets.hex(), data.hex())
            for hdr_ext_len in (3, 4):
                with self.subTest(hdr_ext_len=hdr_ext_len):
                    _, parsed, octets, _ = read(IPv6_Route, type2(hdr_ext_len) + TCP)
                    self.assertEqual(len(parsed), 1)
                    self.assertEqual(octets.hex(), (type2(hdr_ext_len) + TCP).hex())

    def test_dpkt_and_scapy_read_and_build_it(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # an odd one leaves its last eight octets to the next layer under Scapy (#3405)
        for value in ('dpkt', 'scapy'):
            for hdr_ext_len in TYPE2:
                data = type2(hdr_ext_len) + TCP
                with self.subTest(mimic=value, hdr_ext_len=hdr_ext_len), mimic(value):
                    _, parsed, octets, rebuilt = read(IPv6_Route, data)
                    self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], data.hex()))
                    made = IPv6_Route.from_fields(next=6, type=2, seg_left=1, data=data[4:8 + 8 * hdr_ext_len],
                                                  payload=TCP)
                    self.assertEqual(made.data.hex(), data.hex())

    def test_hdr_ext_len_2_is_the_control(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        data = type2(2) + TCP
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], data.hex()))
                self.assertNotIn('padding', proto.info)


class RPLAddressCountTests(unittest.TestCase):
    """An RPL count RFC 6554 section 4.2 does not divide is read on and warned of, a construction too."""

    def test_parse_reads_on_and_warns_once(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for label, route in RPLS.items():
            data = route + TCP
            warning = (f'IPv6-Route: [TypeNo 3] invalid format: Hdr Ext Len {route[1]} '
                       'gives no whole number of addresses')
            with self.subTest(case=label):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt), ([warning], [warning]))
                self.assertEqual(str(proto.protochain), 'IPv6-Route:TCP')
                self.assertEqual(octets.hex(), data.hex())
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    self.assertEqual(IPv6_Route.from_data(proto.info).info, proto.info)

    def test_the_octets_past_addresses_n_are_the_last_item(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            info = IPv6_Route(RPLS['Hdr Ext Len 5, CmprI 4, CmprE 4: 28 octets, not a whole 12'] + TCP).info
        octets = bytes(range(1, 41))
        # n is (40 - 0 - 12) // 12 + 1 = 3, as Wireshark truncates it, and four octets are left
        self.assertEqual(info.ip, (octets[:12], octets[12:24], octets[24:36], octets[36:]))

    def test_under_ipv6_the_chain_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for label, route in RPLS.items():
            data = wire.ipv6(route + TCP, nxt=43)
            with self.subTest(case=label):
                proto, parsed, octets, _ = read(IPv6, data)
                self.assertEqual(str(proto.protochain), 'IPv6:IPv6-Route:TCP')
                self.assertEqual(len(parsed), 1)
                self.assertEqual(octets.hex(), data.hex())

    def test_a_construction_warns_and_builds(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for label, route in RPLS.items():
            with self.subTest(case=label), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                made = IPv6_Route.from_fields(next=6, type=3, seg_left=0, data=route[4:], payload=TCP)
                self.assertEqual(made.data.hex(), (route + TCP).hex())
                self.assertEqual(len(caught), 1)

    def test_a_pad_past_the_header_stays_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        route = rpl(0, 0, 0, 15)
        with self.assertRaisesRegex(ProtocolError, 'Pad 15 runs past Hdr Ext Len 0'):
            IPv6_Route(route + TCP)
        data = wire.ipv6(route + TCP, nxt=43)
        proto, parsed, octets, _ = read(IPv6, data)
        self.assertEqual((str(proto.protochain), parsed), ('IPv6:IPv6_Route', []))
        self.assertEqual(octets.hex(), data.hex())

    def test_each_engine(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        # what each engine does by case: silent, a warning, or a refusal
        expected = {
            'wireshark': ('silent', 'refused', 'silent', 'warns', 'silent'),
            'dpkt': ('silent',) * 5,
            'scapy': ('silent',) * 5,
        }
        for value, outcomes in expected.items():
            for (label, route), outcome in zip(RPLS.items(), outcomes):
                data = route + TCP
                with self.subTest(mimic=value, case=label), mimic(value):
                    if outcome == 'refused':
                        with self.assertRaisesRegex(ProtocolError, 'no whole number of addresses'):
                            IPv6_Route(data)
                        continue
                    _, parsed, octets, _ = read(IPv6_Route, data)
                    self.assertEqual(len(parsed), int(outcome == 'warns'))
                    self.assertEqual(octets.hex(), data.hex())

    def test_a_whole_count_is_the_control(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        data = bytes([6, 4, 3, 1]) + bytes(4) + HOME + HOME + TCP
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                _, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], data.hex()))


if __name__ == '__main__':
    unittest.main()
