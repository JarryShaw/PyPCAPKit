# -*- coding: utf-8 -*-
"""GitHub issue #3361: an IPv4 Total Length of 0 or below the header length is reported.

RFC 791, section 3.1, counts the header and the data in the Total Length, and is
silent on one below the header length. :meth:`IPv4.read` reads on past it as #1547
has it -- one of 0 as TCP segmentation offload, the rest of the data its payload, and
another with the rest of the data its trailer -- and, as ruled on #3234 (*Anomalies
Outside the RFC*), reports it through :func:`pcapkit.utilities.conformance.anomalous`:

* a parse warns once and reads on as before, and a rebuild from the data model or its
  dict gives the octets back and reports what the parse did;
* a construction from fields builds it, and warns as the parse did;
* under ``PCAPKIT_MIMIC`` a Total Length of 0 is read silently, as Wireshark's
  ``dissect_ip_v4`` (its ``tso_support`` preference on, as by default), DPKT's
  ``IP.unpack`` and Scapy's ``IP.extract_padding`` read it; another is reported under
  ``wireshark``, which flags it ``ei_ip_bogus_ip_length``, and read silently under
  ``dpkt`` and ``scapy``;
* under ``scapy`` the rest of the data after another is the payload, as after 0, since
  ``IP.extract_padding`` keeps no padding where the Total Length is below the header
  length, and a cut of the frame is handed on to it, as behind a Total Length of 0
  (#2689);
* a Total Length of the header length or more is never reported, nor, parsed on its
  own, one the cut left as zero (#2880); one of the header length leaves the octets
  past it a trailer no specification places, which warns as ``TrailerWarning`` (#4323);
* an extraction that reassembles the frame reports it once, from the parse.

Each frame is extracted with :func:`pcapkit.extract` from a PCAP savefile built here.
The value is patched where the reader looks it up, as ``config.MIMIC``.

"""
from __future__ import annotations

import io
import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import (VALUES, close_extractor, collect_protocol_warnings, mimic,
                            reimport_once_per_class)
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): one protocol's Total Length under a process variable, pure Python.
__tier__ = 'LATEST'

#: A Router Alert option, which takes an IHL of 6.
OPTION = bytes([148, 4, 0, 0])

#: The UDP datagram after each header.
PAYLOAD = wire.udp(b'3361')

#: Each case, by label: its options, its Total Length, and the values it is reported under.
CASES = {
    'TSO, IHL 5': (b'', 0, (None,)),
    'TSO, IHL 6': (OPTION, 0, (None,)),
    '1, IHL 5': (b'', 1, (None, 'wireshark')),
    '10, IHL 5': (b'', 10, (None, 'wireshark')),
    '19, IHL 5': (b'', 19, (None, 'wireshark')),
    '20, IHL 6': (OPTION, 20, (None, 'wireshark')),
    '23, IHL 6': (OPTION, 23, (None, 'wireshark')),
    '20, IHL 5': (b'', 20, ()),
    '24, IHL 6': (OPTION, 24, ()),
    'whole, IHL 5': (b'', 20 + len(PAYLOAD), ()),
    'whole, IHL 6': (OPTION, 24 + len(PAYLOAD), ()),
}


def message(total: int, header: int) -> str:
    """What the parse of a header ``header`` octets long reports of Total Length ``total``."""
    if total:
        return f'IPv4: Total Length {total} is below its header length {header}, so the rest of the data is its trailer'
    return "IPv4: Total Length 0 is read as TCP segmentation offload's, so the rest of the data is its payload"


def reported(total: int, header: int, value: 'str | None', under: 'tuple[str | None, ...]') -> 'list[str]':
    """What a parse of a case reports under ``value``: its anomaly, or the trailer past a Total Length of the header's."""
    if total == header:
        return [f'IPv4: {len(PAYLOAD)} octets past the Total Length are kept as a trailer, '
                'though no specification places them there']
    return [message(total, header)] if value in under else []


#: Each upper layer Scapy decodes after a Total Length below the header length: its
#: protocol number and its octets.
UPPER = {'UDP': (17, PAYLOAD), 'TCP': (6, wire.tcp(b'3361', seq=1))}


def datagram(options: bytes, total: int, *, offset: int = 0, mf: bool = False, proto: int = 17,
             payload: bytes = PAYLOAD) -> bytes:
    """An IPv4 header carrying ``options``, its Total Length ``total``, then ``payload``."""
    ihl = 5 + len(options) // 4
    flags = (0x2000 if mf else 0) | (offset // 8)
    header = bytearray(bytes([0x40 | ihl, 0]) + total.to_bytes(2, 'big') + b'\x33\x61'
                       + flags.to_bytes(2, 'big') + bytes([64, proto]) + b'\x00\x00'
                       + bytes([192, 0, 2, 1, 192, 0, 2, 2]) + options)
    header[10:12] = wire.checksum(bytes(header)).to_bytes(2, 'big')
    return bytes(header) + payload


class TestIPv4TotalLengthAnomaly(unittest.TestCase):
    """Extraction, rebuild, construction and a cut, at each Total Length under each value."""

    def setUp(self) -> None:
        # Extracting swaps Extractor.__reassembly__'s descriptors for the classes, a
        # registry later classes read, so the class keeps an import of its own;
        # restore puts the region's import back once the class finishes.
        reimport_once_per_class(self, restore=True)

    def extract(self, frames: 'list[bytes]', **kwargs: 'Any') -> 'tuple[Any, list[str]]':
        """Each frame's IPv4 layer, extracted from Ethernet frames carrying ``frames``, and what it reported."""
        import pcapkit
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        savefile = wire.pcap([(0, num, wire.ethernet(octets, 0x0800)) for num, octets in enumerate(frames)])
        with collect_protocol_warnings() as messages:
            extraction = pcapkit.extract(fin=io.BytesIO(savefile), store=True, **kwargs)
        try:
            layers = [frame[IPv4] for frame in extraction.frame]
        finally:
            close_extractor(extraction)
        return layers, messages

    def test_an_extraction_reads_on(self) -> None:
        for label, (options, total, under) in CASES.items():
            header = 20 + len(options)
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    (ipv4,), messages = self.extract([datagram(options, total)])
                    self.assertEqual(messages, reported(total, header, value, under))
                    self.assertEqual(ipv4.info.len, total)
                    if total == 0 or total >= header + len(PAYLOAD) or (value == 'scapy' and total < header):
                        # NOTE: the rest is payload after TSO's 0, and after another below the header under Scapy.
                        self.assertEqual(type(ipv4.payload).__name__, 'UDP')
                        self.assertEqual(ipv4.payload.info.dstport, 9)
                        self.assertNotIn('trailer', ipv4.info)
                    else:
                        self.assertEqual(type(ipv4.payload).__name__, 'NoPayload')
                        self.assertEqual(ipv4.info.trailer, PAYLOAD)

    def test_a_rebuild_is_byte_exact(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for label, (options, total, under) in CASES.items():
            header = 20 + len(options)
            for value in VALUES:
                with mimic(value):
                    (ipv4,), _ = self.extract([datagram(options, total)])
                    for path, data in (('model', ipv4.info), ('dict', ipv4.info.to_dict())):
                        with self.subTest(case=label, mimic=value, path=path):
                            with collect_protocol_warnings() as messages:
                                rebuilt = IPv4.from_data(data)
                            self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages),
                                             (datagram(options, total).hex(), ipv4.info,
                                              reported(total, header, value, under)))

    def test_a_construction_builds_and_warns(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for label, (options, total, under) in CASES.items():
            header = 20 + len(options)
            with collect_protocol_warnings():
                (ipv4,), _ = self.extract([datagram(options, total)])
            # NOTE: the octets after a Total Length at or below the header's are a trailer, not a payload (#4138).
            below = 0 < total <= header
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        made = IPv4.from_fields(total_length=total, id=0x3361, ttl=64,
                                                protocol=TransType.UDP, src='192.0.2.1', dst='192.0.2.2',
                                                options=ipv4.info.get('options', []),
                                                payload=b'' if below else PAYLOAD,
                                                trailer=PAYLOAD if below else b'')
                    self.assertEqual(made.data, datagram(options, total))
                    self.assertEqual(messages, reported(total, header, value, under))

    def test_scapy_reads_the_rest_as_the_payload(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for options in (b'', OPTION):
            header = 20 + len(options)
            for total in (1, 10, header - 1):
                for name, (proto, payload) in UPPER.items():
                    octets = datagram(options, total, proto=proto, payload=payload)
                    with self.subTest(header=header, total=total, upper=name), mimic('scapy'):
                        (ipv4,), messages = self.extract([octets])
                        self.assertEqual(messages, [])
                        self.assertEqual(type(ipv4.payload).__name__, name)
                        self.assertEqual((ipv4.info.len, ipv4.payload.data), (total, payload))
                        self.assertNotIn('trailer', ipv4.info)
                        self.assertEqual(ipv4.payload.info.dstport, 9)

                        # parse -> rebuild, from the data model and from its dict
                        for data in (ipv4.info, ipv4.info.to_dict()):
                            with collect_protocol_warnings() as messages:
                                rebuilt = IPv4.from_data(data)
                            self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages),
                                             (octets.hex(), ipv4.info, []))

                        # make -> parse, the Total Length written back as given
                        with collect_protocol_warnings() as messages:
                            made = IPv4.from_fields(total_length=total, id=0x3361, ttl=64,
                                                    protocol=TransType(proto), src='192.0.2.1',
                                                    dst='192.0.2.2', options=ipv4.info.get('options', []),
                                                    payload=payload)
                            parsed = IPv4(made.data, len(made.data))
                        self.assertEqual((made.data.hex(), messages), (octets.hex(), []))
                        self.assertEqual(type(parsed.payload).__name__, name)
                        self.assertEqual(IPv4.from_data(parsed.info).data, octets)

    def test_scapy_hands_the_frames_cut_on(self) -> None:
        import pcapkit
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ChecksumWarning

        # An ICMP echo after a Total Length of 10, the frame cut by 4 octets of its original length.
        rest = b'\x00\x01\x00\x01' + b'echo-data-octets' * 2
        echo = b'\x08\x00' + wire.checksum(b'\x08\x00\x00\x00' + rest).to_bytes(2, 'big') + rest
        frame = wire.ethernet(datagram(b'', 10, proto=1, payload=echo), 0x0800)
        savefile = (struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1)
                    + struct.pack('<IIII', 1, 0, len(frame) - 4, len(frame)) + frame[:-4])
        with mimic('scapy'), mock.patch.object(config, 'CHECKSUM_VERIFY', True), \
                warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            extraction = pcapkit.extract(fin=io.BytesIO(savefile), store=True)
        try:
            first = extraction.frame[0]
        finally:
            close_extractor(extraction)
        # NOTE: the IPv4 layer declares no length, so the cut is the frame's, not a wrong checksum.
        self.assertIs(first['ICMP'].info.checksum_status, ChecksumStatus.TRUNCATED)
        self.assertEqual([str(item.message) for item in caught if issubclass(item.category, ChecksumWarning)], [])

    def test_a_cut_total_length_on_its_own(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        data = datagram(b'', 0)
        # The data ends before the Total Length, or inside it, which reads as the cut's zero, then after it.
        for cut, expected in ((2, []), (3, []), (4, [message(0, 20)]), (20, [message(0, 20)])):
            with self.subTest(cut=cut):
                with collect_protocol_warnings() as messages:
                    parsed = IPv4(data[:cut], cut)
                self.assertEqual((parsed.info.len, messages), (0, expected))

    def test_a_reassembled_frame_reports_it_once(self) -> None:
        # Two fragments of Total Length 0, then one of 10: how often each value reports each.
        frames = [datagram(b'', 0, mf=True), datagram(b'', 0, offset=8, mf=True), datagram(b'', 10, offset=16)]
        counts = {None: (2, 1), 'wireshark': (0, 1), 'dpkt': (0, 0), 'scapy': (0, 0)}
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                _, messages = self.extract(frames, reassembly=['ipv4'])
                self.assertEqual((messages.count(message(0, 20)), messages.count(message(10, 20))), counts[value])


if __name__ == '__main__':
    unittest.main()
