# -*- coding: utf-8 -*-
"""CDP under PPP protocol 0x0207 (#3546).

A CDP packet is its version, time-to-live and checksum, then a run of
type/length/value fields (Cisco, *LAN Products Frame Formats*, CDP Packet Format):
the Address count and the Capabilities take four octets each, as Scapy reads them.
The checksum is the Internet checksum (RFC 1071); under ``wireshark``, an odd count
of octets is padded as Cisco does, as tshark verifies it. A version other than 1
warns on a parse and is refused on a construction, and tshark accepts it, as DPKT
and Scapy do but on PPP. Each packet rebuilds byte for byte.

"""

from __future__ import annotations

import ipaddress
import itertools
import unittest
from unittest import mock

from tests._support import collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'


def checksum(octets: 'bytes') -> 'bytes':
    """RFC 1071 over ``octets``, with the checksum field zeroed, an odd count padded with a zero."""
    data = octets[:2] + b'\x00\x00' + octets[4:]
    if len(data) % 2:
        data += b'\x00'
    total = sum(int.from_bytes(data[index:index + 2], 'big') for index in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total & 0xFFFF).to_bytes(2, 'big')


def cisco(octets: 'bytes') -> 'bytes':
    """The checksum Cisco writes, an odd count of octets padded as tshark's ``packet-cdp.c`` pads it."""
    if len(octets) % 2:
        last = octets[-1]
        octets = octets[:-1] + (bytes((0xFF, last - 1)) if last & 0x80 else bytes((0x00, last)))
    return checksum(octets)


def frame(tlvs: 'bytes', version: 'int' = 1, sum_: 'object' = checksum) -> 'bytes':
    """A CDP packet holding ``tlvs``, its checksum as ``sum_`` computes it."""
    head = bytes((version, 180)) + b'\x00\x00' + tlvs
    return head[:2] + sum_(head) + head[4:]  # type: ignore[operator]


#: Device ID ``R1``, an Address of IPv4 10.0.0.1, Capabilities 0x29, IP Prefix
#: 10.0.0.0/8 and Port ID ``Eth0``, each as the frame format lays it out.
TLVS = (b'\x00\x01\x00\x06R1'
        + b'\x00\x02\x00\x11' + b'\x00\x00\x00\x01' + b'\x01\x01\xcc\x00\x04\x0a\x00\x00\x01'
        + b'\x00\x04\x00\x08\x00\x00\x00\x29'
        + b'\x00\x07\x00\x09\x0a\x00\x00\x00\x08'
        + b'\x00\x03\x00\x08Eth0')


def verifying() -> 'mock._patch':
    """Turn ``PCAPKIT_CHECKSUM_VERIFY`` on."""
    from pcapkit.utilities import config
    return mock.patch.object(config, 'CHECKSUM_VERIFY', True)


class TestCDP(unittest.TestCase):
    """CDP reads, verifies and builds its packet."""

    def test_reads_the_fields(self) -> 'None':
        """Each TLV reads to its value, the Address count and Capabilities four octets wide."""
        from pcapkit.const.cdp.tlv_type import TLVType
        from pcapkit.protocols.application.cdp import CDP

        info = CDP(frame(TLVS)).info
        self.assertEqual((info.version, info.ttl, info.trailer), (1, 180, b''))
        values = {tlv.type: tlv.value for tlv in info.tlvs}
        self.assertEqual(values[TLVType.Device_ID], b'R1')
        self.assertEqual(values[TLVType.Port_ID], b'Eth0')
        self.assertEqual(values[TLVType.Capabilities], 0x29)
        (address,) = values[TLVType.Address]
        self.assertEqual((address.protocol_type, address.protocol, address.address), (1, b'\xcc', b'\n\x00\x00\x01'))
        (prefix,) = values[TLVType.IP_Prefix]
        self.assertEqual((prefix.network, prefix.mask), (ipaddress.IPv4Address('10.0.0.0'), 8))

    def test_builds_and_rebuilds_byte_for_byte(self) -> 'None':
        """A packet built from its fields is the frame, and rebuilds from its data."""
        from pcapkit.protocols.application.cdp import CDP

        info = CDP(frame(TLVS)).info
        built = CDP.from_fields(ttl=180, tlvs=[(tlv.type, tlv.value) for tlv in info.tlvs])
        self.assertEqual(bytes(built), frame(TLVS))
        self.assertEqual(bytes(CDP.from_data(info)), frame(TLVS))

    def test_version_other_than_1(self) -> 'None':
        """Version 2 warns on a parse and is refused on a construction, unset; each engine takes it.

        tshark reads any version, and so do DPKT's ``CDP`` and Scapy's ``CDPv2_HDR``, which
        know no carrier and build any version: a packet read alone or built follows them.
        One PPP carries, where neither reads CDP, is read as unset (#4026), as
        ``test_snap_cdp_mimic_4026_unit`` pins.
        """
        from pcapkit.protocols.application.cdp import CDP
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic(None):
            with collect_protocol_warnings() as caught:
                CDP(frame(TLVS, version=2))
            self.assertEqual(caught, ['CDP: version 2 is not 1'])
            with self.assertRaisesRegex(ProtocolError, 'version 2 is not 1'):
                CDP.from_fields(version=2)
        for value in ('wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as caught:
                    CDP(frame(TLVS, version=2))
                self.assertEqual(caught, [])
                self.assertEqual(CDP.from_fields(version=2).info.version, 2)

    def test_checksum_is_rfc_1071(self) -> 'None':
        """The checksum built is RFC 1071's, which verifies, and a wrong one warns."""
        from pcapkit.corekit.checksum import ChecksumStatus
        from pcapkit.protocols.application.cdp import CDP

        odd = TLVS + b'\x00\x05\x00\x05\x81'
        for tlvs in (TLVS, odd):
            with self.subTest(octets=len(tlvs) + 4), verifying():
                built = CDP.from_fields(ttl=180, tlvs=[(tlv.type, tlv.value) for tlv in CDP(frame(tlvs)).info.tlvs])
                self.assertEqual(bytes(built)[2:4], checksum(frame(tlvs)))
                self.assertIs(CDP(bytes(built)).info.checksum_status, ChecksumStatus.VALID)
                with collect_protocol_warnings() as caught:
                    status = CDP(frame(tlvs, sum_=lambda head: b'\x12\x34')).info.checksum_status
                self.assertIs(status, ChecksumStatus.INVALID)
                self.assertEqual(len(caught), 1)

    def test_a_packet_the_capture_cut_reports_truncated(self) -> 'None':
        """A packet the capture cut reports its checksum truncated, not wrong, and warns of nothing."""
        from pcapkit.corekit.checksum import ChecksumStatus
        from pcapkit.protocols.application.cdp import CDP
        from pcapkit.utilities.contextvars import frame_length

        data = frame(TLVS)
        cut = data[:-8]  # the Port ID TLV, cut off whole
        token = frame_length.set((len(cut), len(data)))
        try:
            with verifying(), collect_protocol_warnings() as caught:
                status = CDP(cut).info.checksum_status
        finally:
            frame_length.reset(token)
        self.assertIs(status, ChecksumStatus.TRUNCATED)
        self.assertEqual(caught, [])

    def test_a_packet_the_capture_cut_rebuilds_as_cut(self) -> 'None':
        """A cut packet's rebuilds from its data model and its dict read truncated too, quietly (#4100).

        Whole packets are the controls: a right checksum reads valid and a wrong one
        invalid with a warning, rebuilt alike. With ``CHECKSUM_VERIFY`` off, none records
        a status or warns, and each rebuilds byte for byte.
        """
        from pcapkit.corekit.checksum import ChecksumStatus
        from pcapkit.protocols.application.cdp import CDP
        from pcapkit.utilities import config
        from pcapkit.utilities.contextvars import frame_length

        data = frame(TLVS)
        bad = frame(TLVS, sum_=lambda head: b'\x12\x34')
        # the header alone, inside the Device ID's Type and Length, inside the Address's
        # value, the Port ID TLV cut off whole, and inside its value
        cases = [(data[:keep], len(data), ChecksumStatus.TRUNCATED, 0)
                 for keep in (4, 6, 24, len(data) - 8, len(data) - 2)]
        cases += [(data, len(data), ChecksumStatus.VALID, 0), (bad, len(bad), ChecksumStatus.INVALID, 1)]
        for verify, (octets, wire, status, warned) in itertools.product((True, False), cases):
            with self.subTest(verify=verify, octets=len(octets), wire=wire), \
                    mock.patch.object(config, 'CHECKSUM_VERIFY', verify):
                token = frame_length.set((len(octets), wire))
                try:
                    with collect_protocol_warnings() as caught:
                        layer = CDP(octets)
                finally:
                    frame_length.reset(token)
                results = [(bytes(layer), layer.info.get('checksum_status'), len(caught))]
                for model in (layer.info, layer.info.to_dict()):
                    with collect_protocol_warnings() as caught:
                        rebuilt = CDP.from_data(model)
                    results.append((bytes(rebuilt), rebuilt.info.get('checksum_status'), len(caught)))
                expected = (octets, status, warned) if verify else (octets, None, 0)
                self.assertEqual(results, [expected] * 3)

    def test_a_tlv_the_capture_cut_reads_quietly(self) -> 'None':
        """A TLV the capture cut is a quiet short read; one overrunning a packet captured whole warns."""
        from pcapkit.protocols.application.cdp import CDP
        from pcapkit.utilities.contextvars import frame_length

        data = frame(TLVS)
        cases = ((data[:-2], 6, 'TLV length 8 runs outside the packet'),  # inside the Port ID value
                 (data[:-6], 2, '2 octets after the last TLV'))  # inside the Port ID's Type and Length
        for cut, kept, message in cases:
            for wire, warned in ((len(data), []), (len(cut), [f'CDP: {message}'])):
                with self.subTest(octets=len(cut), wire=wire):
                    token = frame_length.set((len(cut), wire))
                    try:
                        with collect_protocol_warnings() as caught:
                            info = CDP(cut).info
                    finally:
                        frame_length.reset(token)
                    self.assertEqual(caught, warned)
                    self.assertEqual(info.trailer, cut[-kept:])
                    with collect_protocol_warnings():
                        self.assertEqual(bytes(CDP.from_data(info)), cut)

    def test_make_checks_the_checksum_width(self) -> 'None':
        """A checksum given to ``make()`` is two octets."""
        from pcapkit.protocols.application.cdp import CDP
        from pcapkit.utilities.exceptions import ProtocolError

        for value in (b'\x00', b'\x00\x00\x00'):
            with self.subTest(checksum=value), self.assertRaisesRegex(ProtocolError, 'checksum'):
                CDP.from_fields(checksum=value)
        self.assertEqual(bytes(CDP.from_fields(checksum=b'\x12\x34'))[2:4], b'\x12\x34')

    def test_cisco_odd_length_checksum_under_wireshark(self) -> 'None':
        """Cisco's odd-length checksum verifies under ``wireshark`` alone, and is built there."""
        from pcapkit.corekit.checksum import ChecksumStatus
        from pcapkit.protocols.application.cdp import CDP

        for last in (0x05, 0x80, 0x81):
            tlvs = TLVS + b'\x00\x05\x00\x05' + bytes((last,))
            self.assertNotEqual(cisco(frame(tlvs)), checksum(frame(tlvs)))
            with self.subTest(last=last), verifying():
                with mimic(None), collect_protocol_warnings() as caught:
                    self.assertIs(CDP(frame(tlvs, sum_=cisco)).info.checksum_status, ChecksumStatus.INVALID)
                self.assertEqual(len(caught), 1)
                with mimic('wireshark'):
                    self.assertIs(CDP(frame(tlvs, sum_=cisco)).info.checksum_status, ChecksumStatus.VALID)
                    with collect_protocol_warnings() as caught:
                        CDP(frame(tlvs))
                    self.assertEqual(len(caught), 1)
                    self.assertEqual(bytes(CDP.from_fields(ttl=180, tlvs=[(5, bytes((last,)))]))[2:4],
                                     cisco(frame(b'\x00\x05\x00\x05' + bytes((last,)))))

    def test_malformed_fields_warn_and_rebuild(self) -> 'None':
        """A malformed TLV warns and keeps its octets, refused on a construction, and rebuilds."""
        from pcapkit.protocols.application.cdp import CDP
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            b'\x00\x01\x00\x02R1': 'TLV length 2 runs outside the packet',
            b'\x00\x01\x00\x09R1': 'TLV length 9 runs outside the packet',
            b'\x00\x01': '2 octets after the last TLV',
            b'\x00\x04\x00\x06\x00\x29': 'Capabilities of 2 octets, not 4',
            b'\x00\x02\x00\x09\x00\x01\x01\x01\xcc': 'Address entries do not fill the field',
            b'\x00\x07\x00\x09\x0a\x00\x00\x00\x21': 'IP Prefix is not a run of 4-octet networks and masks to 32',
        }
        for tlvs, message in cases.items():
            with self.subTest(tlvs=tlvs):
                with collect_protocol_warnings() as caught:
                    info = CDP(frame(tlvs)).info
                self.assertEqual(caught, [f'CDP: {message}'])
                with collect_protocol_warnings():
                    self.assertEqual(bytes(CDP.from_data(info)), frame(tlvs))
                with self.assertRaisesRegex(ProtocolError, message):
                    CDP.from_fields(trailer=tlvs)

    def test_a_cut_ppp_or_an_802_3_length_does_not_bound_reads_quietly(self) -> 'None':
        """A packet the capture cut under PPP or an 802.3 Length reads, and rebuilds, as cut (#4101, #4102).

        PPP bounds nothing, and the 802.3 Length covers the whole packet. At every cut past
        the header the packet reads truncated and quietly, and the frame and the packet
        rebuilt from the data model and its dict give the octets and the data model parsed,
        quietly too. A TLV Length wrong in a packet captured whole still warns.
        """
        from pcapkit.corekit.checksum import ChecksumStatus
        from pcapkit.protocols.application.cdp import CDP
        from pcapkit.protocols.link.ethernet import Ethernet
        from pcapkit.protocols.link.ppp import PPP
        from pcapkit.utilities.contextvars import frame_length

        def snap(packet: 'bytes') -> 'bytes':
            """``packet`` behind 802.3 and SNAP, the Length covering the whole of it."""
            llc = bytes.fromhex('aaaa0300000c2000')
            return bytes.fromhex('01000ccccccc001122334455') + (len(llc) + len(packet)).to_bytes(2, 'big') + llc

        whole = frame(TLVS)
        carriers = {'PPP': (PPP, b'\x02\x07'), '802.3': (Ethernet, snap(whole))}
        for (carrier, (link, head)), keep in itertools.product(carriers.items(), range(4, len(whole))):
            octets = head + whole[:keep]
            with self.subTest(carrier=carrier, keep=keep), verifying():
                token = frame_length.set((len(octets), len(octets) + len(whole) - keep))
                try:
                    with collect_protocol_warnings() as caught:
                        layer = link(octets)
                finally:
                    frame_length.reset(token)
                self.assertEqual((layer.data, layer['CDP'].info.checksum_status, caught),
                                 (octets, ChecksumStatus.TRUNCATED, []))
                for built in (layer, layer['CDP']):
                    for model in (built.info, built.info.to_dict()):
                        with collect_protocol_warnings() as caught:
                            rebuilt = type(built).from_data(model)
                        packet = rebuilt if isinstance(rebuilt, CDP) else rebuilt['CDP']
                        self.assertEqual((rebuilt.data, packet.info.checksum_status, caught),
                                         (built.data, ChecksumStatus.TRUNCATED, []))
                        self.assertEqual(rebuilt.info, built.info)

        for tlvs, message in ((b'\x00\x01\x00\x02' + TLVS[4:], 'TLV length 2 runs outside the packet'),
                              (TLVS[:-8] + b'\x00\x03\x00\x09Eth0', 'TLV length 9 runs outside the packet')):
            with self.subTest(control=message), verifying(), collect_protocol_warnings() as caught:
                layer = Ethernet(snap(frame(tlvs)) + frame(tlvs))
            self.assertEqual((layer['CDP'].info.checksum_status, caught), (ChecksumStatus.VALID, [f'CDP: {message}']))

    def test_ppp_0x0207_binds_cdp(self) -> 'None':
        """PPP protocol 0x0207 carries CDP."""
        from pcapkit.protocols.application.cdp import CDP
        from pcapkit.protocols.link.ppp import PPP

        packet = PPP(b'\x02\x07' + frame(TLVS))
        self.assertIsInstance(packet.payload, CDP)
        self.assertEqual(str(packet.protochain), 'PPP:CDP')
        self.assertEqual(int(CDP.index_member()), 0x0207)

    def test_name(self) -> 'None':
        """CDP is named the Cisco Discovery Protocol."""
        from pcapkit.protocols.application.cdp.protocol import CDP

        self.assertEqual(CDP.from_fields().name, 'Cisco Discovery Protocol')

    def test_addresses_short_of_their_count(self) -> 'None':
        """An Address field short of its count, its header or an entry reads to none."""
        from pcapkit.protocols.application.cdp.protocol import CDP

        one = (1).to_bytes(4, 'big')
        entry = b'\x01\x01\xcc\x00\x04' + bytes(4)
        for value in (b'\x00\x00\x01', one, one + b'\x01', one + b'\x01\x01\xcc\x00', one + entry[:-1]):
            with self.subTest(value=value.hex()):
                self.assertIsNone(CDP._read_addresses(value))  # pylint: disable=protected-access
        self.assertEqual(len(CDP._read_addresses(one + entry) or ()), 1)  # pylint: disable=protected-access

    def test_a_kind_taking_octets_refuses_a_value(self) -> 'None':
        """A TLV of a kind taking octets refuses a value of any other type on a construction."""
        from pcapkit.const.cdp.tlv_type import TLVType
        from pcapkit.protocols.application.cdp.protocol import CDP
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, 'takes the octets of its value'):
            CDP.from_fields(tlvs=[(TLVType.Device_ID, 42)])


if __name__ == '__main__':
    unittest.main()
