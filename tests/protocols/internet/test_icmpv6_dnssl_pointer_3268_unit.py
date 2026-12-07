# -*- coding: utf-8 -*-
"""An ICMPv6 DNSSL name holding a compression pointer warns on a parse and refuses a construction.

GitHub issue #3268, read through :func:`pcapkit.utilities.conformance.nonconforming`.
RFC 8106, section 5.2, encodes the DNS Search List's names as RFC 1035, section 3.1,
lays them out and forbids the compressed form of its section 4.1.4. As ruled on #3234:

* a parse warns once, ends the name list at the name holding the pointer, which is not
  followed, and keeps the field from that name's first octet as the padding, so the
  message decodes behind IPv6 too;
* a rebuild from the data model or its dict gives the octets back and reports what the
  parse did, for a capture cut after the pointer too;
* a construction from fields, or a call of the class with none, is refused;
* under ``PCAPKIT_MIMIC``, ``wireshark`` and ``scapy`` read such a name on silently,
  ``get_dns_name`` in Wireshark's ``epan/dissectors/packet-icmpv6.c`` following the
  pointer, as #3281 does, and ``DomainNameListField.m2i`` in ``scapy/layers/inet6.py``
  reading its octets by characters, as #3382 does; a construction builds it as padding
  under ``wireshark``, and ``dpkt`` reads no ND option, so it is as unset;
* a name past the pointer is padding, unread, while a structural failure before or at
  it still refuses, quietly behind IPv6 (#2588), but under ``scapy`` for a name's own
  labels, which ``m2i`` reads (#3331).

The value is patched where the reader looks it up, as ``config.MIMIC``. Every octet
string is built here, the capture :func:`pcapkit.extract` reads included.

"""
from __future__ import annotations

import contextlib
import io
import os
import re
import struct
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import close_extractor, reimport_once_per_class
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at one
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Every ``PCAPKIT_MIMIC`` value, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: The values whose engine reads such a name on silently.
SILENT = ('wireshark', 'scapy')

#: A Router Advertisement's fixed fields (RFC 4861 section 4.2): type, code, checksum,
#: Cur Hop Limit 64, M and O set, Router Lifetime 1800, Reachable Time and Retrans Timer.
RA = bytes.fromhex('8600' 'abcd' '40' 'c0' '0708' '00007530' '000003e8')

#: A name in full, ending at the root label (RFC 1035 section 3.1).
FULL = b'\x07example\x03com\x00'
#: A name ending at a compression pointer to offset 0 (RFC 1035 section 4.1.4).
COMPRESSED = b'\x03foo\xc0\x00'
#: What follows :data:`COMPRESSED`: a name in full, then eight octets of zero padding.
REST = b'\x03net\x00' + bytes(8)

#: The parse's message, as the logger and then :mod:`warnings` report it.
MESSAGE = 'ICMPv6: [OptNo 31] invalid DNSSL domain name: compression pointer'
WARNED = [f'logged: {MESSAGE}', f'warned: {MESSAGE}']


def dnssl(names: bytes) -> bytes:
    """A DNSSL option (RFC 8106 section 5.2): Lifetime 3600, ``names``, then zeros to a whole unit."""
    names += bytes(-(8 + len(names)) % 8)
    return bytes([31, (8 + len(names)) // 8]) + bytes(2) + (3600).to_bytes(4, 'big') + names


#: The RA :func:`pcapkit.extract` reads: one name, then one holding a pointer.
PACKET = RA + dnssl(FULL + COMPRESSED + REST)


def ipv6(payload: bytes, length: 'Optional[int]' = None) -> bytes:
    """An IPv6 header carrying ICMPv6 and declaring ``length`` payload octets, then ``payload``."""
    length = len(payload) if length is None else length
    return (bytes.fromhex('60000000') + length.to_bytes(2, 'big') + bytes([58, 255])
            + bytes.fromhex('fe80' + '0' * 26 + '01') + bytes.fromhex('ff02' + '0' * 26 + '01') + payload)


class TestDNSSLPointer(unittest.TestCase):
    """Parse, rebuild, construct, and each mimic value, at a DNSSL name's compression pointer."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @contextlib.contextmanager
    def mimic(self, value: 'Optional[str]') -> 'Iterator[None]':
        """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
        from pcapkit.utilities import config

        with mock.patch.object(config, 'MIMIC', value):
            yield

    def parse(self, packet: bytes) -> 'Any':
        """``packet`` parsed on its own."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        return ICMPv6(io.BytesIO(packet), len(packet))

    def build(self, padding: bytes) -> 'Any':
        """:data:`PACKET`'s RA, with :data:`FULL`'s name then ``padding``, built from fields."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        body = {'cur_hop_limit': 64, 'm_flag': True, 'o_flag': True, 'router_lifetime': 1800,
                'reachable_time': 30000, 'retrans_timer': 1000,
                'options': [(31, {'lifetime': 3600, 'domain_names': ['example.com'], 'padding': padding})]}
        return ICMPv6.from_fields(type=134, checksum=b'\xab\xcd', body=body)

    def assertRebuilds(self, layer: 'Any', expected: 'list[str]') -> None:  # pylint: disable=invalid-name
        """``layer`` rebuilt from its data model and its dict: its octets and info, reporting ``expected``."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path):
                with reported() as messages:
                    rebuilt = type(layer).from_data(data)
                self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages),
                                 (layer.data.hex(), layer.info, expected))

    def test_read_name_stops_at_a_pointer_it_does_not_follow(self) -> None:
        from pcapkit.corekit.schema.domain_name import read_name
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        # The pointer's target, past the octets, is never read.
        self.assertEqual(read_name(b'\x01a\xc0\x05', 0, follow=False), ((b'a',), 1, 5, 4))
        self.assertEqual(read_name(b'\xc0\x00', 0, follow=False), ((), 0, 0, 2))
        self.assertEqual(read_name(b'\x01a\x00', 0, follow=False), ((b'a',), 1, None, 3))
        # Followed by default, as DNS reads it.
        self.assertEqual(read_name(b'\x01b\x00\x01a\xc0\x00', 3), ((b'a', b'b'), 1, 0, 7))
        with CaughtByCaller(ProtocolError):
            for data, kwargs in ((b'\x01a\xc0\x05', {}), (b'\x01a\xc0', {'follow': False}),
                                 (b'\x41ab', {'follow': False}), (b'\x01a\xc0\x00', {'compression': False})):
                with self.subTest(data=data, kwargs=kwargs), self.assertRaises(ProtocolError):
                    read_name(data, 0, **kwargs)

    def test_a_parse_warns_and_ends_the_list(self) -> None:
        for label, names, rest, domain_names in (
                ('after a name', FULL, COMPRESSED + REST, ('example.com.',)),
                ('in the first name', b'', COMPRESSED, ()),
                ('opening the field', b'', b'\xc0\x0c', ()),
                # Warned of once, at the first.
                ('in two names', FULL, COMPRESSED * 2, ('example.com.',)),
        ):
            option = dnssl(names + rest)
            with self.subTest(pointer=label):
                with reported() as messages:
                    data = self.parse(RA + option).info.options[31]
                self.assertEqual(messages, WARNED)
                self.assertEqual((data.length, data.lifetime, data.domain_names, data.padding),
                                 (len(option), 3600, domain_names, option[8 + len(names):]))

    def test_a_parse_rebuilds_byte_exactly(self) -> None:
        with reported():
            icmpv6 = self.parse(PACKET)
        self.assertRebuilds(icmpv6, WARNED)

    def test_behind_ipv6(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        frame = ipv6(PACKET)
        with reported() as messages:
            packet = IPv6(io.BytesIO(frame), len(frame))
        self.assertEqual((type(packet.payload).__name__, messages), ('ICMPv6', WARNED))
        self.assertEqual(packet.payload.info.options[31].domain_names, ('example.com.',))
        self.assertRebuilds(packet, WARNED)

    def test_a_capture_cut_after_the_pointer(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        # Cut after the pointer, then after the name past it: the zeros lost read as padding.
        for cut in (len(PACKET) - len(REST), len(PACKET) - 8):
            frame = ipv6(PACKET[:cut], len(PACKET))
            with self.subTest(cut=cut):
                with reported() as messages:
                    icmpv6 = IPv6(io.BytesIO(frame), len(frame)).payload
                self.assertEqual((type(icmpv6).__name__, messages), ('ICMPv6', WARNED))
                self.assertEqual(icmpv6.info.options[31].padding,
                                 (COMPRESSED + REST)[:cut - len(PACKET)].ljust(len(COMPRESSED + REST), b'\x00'))
                self.assertRebuilds(icmpv6, WARNED)

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        with reported():
            parsed = self.parse(PACKET)
        for label, build in (
                ('from_fields', lambda: self.build(COMPRESSED + REST)),
                ('class', lambda: ICMPv6(type=134, body={'options': [(31, {'padding': dnssl(COMPRESSED)[8:]})]})),
                ('from_fields given parsed data', lambda: ICMPv6.from_fields(type=134, body=parsed.info)),
        ):
            with self.subTest(call=label), self.assertRaisesRegex(ProtocolError, f'^{re.escape(MESSAGE)}$'):
                build()

    def followed(self) -> 'tuple[Any, ...]':
        """:data:`PACKET`'s names under ``wireshark`` (#3281): :data:`COMPRESSED` points to itself, a loop."""
        from pcapkit.protocols.internet.icmpv6.data import CompressedName

        return ('example.com.', CompressedName(name=None, labels=(b'foo',), pointer=0), 'net.')

    def read_on(self) -> 'tuple[Any, ...]':
        """:data:`PACKET`'s names under ``scapy`` (#3382): the escape ``\\xc0`` opens a 92-character label, cut."""
        from pcapkit.protocols.internet.icmpv6.data import RawName

        return ('example.com.', RawName(name='foo.xc0\\000\\003net' + '\\000' * 9 + '.', data=COMPRESSED + REST))

    def test_each_mimic_value(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        with reported():
            parsed = self.parse(PACKET)
        for value in VALUES:
            expected = [] if value in SILENT else WARNED
            with self.subTest(mimic=value), self.mimic(value):
                with reported() as messages:
                    icmpv6 = self.parse(PACKET)
                option = icmpv6.info.options[31]
                if value == 'wireshark':
                    self.assertEqual((option.domain_names, option.padding, messages),
                                     (self.followed(), bytes(8), expected))
                elif value == 'scapy':
                    self.assertEqual((option.domain_names, option.padding, messages), (self.read_on(), b'', expected))
                else:
                    self.assertEqual((icmpv6.info, messages), (parsed.info, expected))
                self.assertRebuilds(icmpv6, expected)
                if value == 'scapy':
                    # m2i reads padding opening with the name on, so it would read back as a name.
                    with self.assertRaisesRegex(ProtocolError, 'invalid padding'):
                        self.build(COMPRESSED + REST)
                elif value in SILENT:
                    with reported() as messages:
                        made = self.build(COMPRESSED + REST)
                    self.assertEqual((made.data.hex(), made.info, messages), (PACKET.hex(), icmpv6.info, []))
                    self.assertRebuilds(made, [])
                else:
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(MESSAGE)}$'):
                        self.build(COMPRESSED + REST)
                # Padding that would read as a name, or refuse, is refused whatever the value.
                for padding, error in ((b'\x03net\x00' + bytes(6), 'invalid padding'),
                                       (b'\x05ab', 'domain name label runs past')):
                    with self.subTest(padding=padding), self.assertRaisesRegex(ProtocolError, error):
                        self.build(padding)

    def test_an_extraction_under_each_mimic_value(self) -> None:
        import pcapkit

        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-dnssl-pointer-')
        self.addCleanup(tmpdir.cleanup)
        path = os.path.join(tmpdir.name, 'ra.pcap')
        frame = bytes.fromhex('333300000001' '001122334455' '86dd') + ipv6(PACKET)
        with open(path, 'wb') as file:
            # little endian, v2.4, LINKTYPE_ETHERNET
            file.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
            file.write(struct.pack('<IIII', 0, 0, len(frame), len(frame)) + frame)

        for value in VALUES:
            with self.subTest(mimic=value), self.mimic(value):
                with reported() as messages:
                    extraction = pcapkit.extract(fin=path)
                try:
                    (record,) = extraction.frame
                    option = record.info.ethernet.ipv6.icmpv6.options[31]
                    self.assertEqual(str(record.protochain), 'Ethernet:IPv6:ICMPv6')
                    self.assertEqual((option.domain_names, option.padding),
                                     (self.followed(), bytes(8)) if value == 'wireshark' else
                                     (self.read_on(), b'') if value == 'scapy' else
                                     (('example.com.',), COMPRESSED + REST))
                    self.assertEqual([item for item in messages if 'ICMPv6' in item],
                                     [] if value in SILENT else WARNED)
                finally:
                    close_extractor(extraction)

    def test_a_name_past_the_pointer_is_unread(self) -> None:
        """Past the pointer, what would refuse is padding; before or at it, it still refuses."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        for label, names in (('extended label', b'\x41ab'), ('label past the field', b'\x09ab')):
            option = dnssl(COMPRESSED + names)
            with self.subTest(case=label, where='past the pointer'):
                with reported() as messages:
                    padding = self.parse(RA + option).info.options[31].padding
                self.assertEqual((padding, messages), (option[8:], WARNED))

        for label, option in (
                ('extended label', dnssl(b'\x41ab' + COMPRESSED)),
                ('label past the field', dnssl(b'\x09ab' + COMPRESSED[:5])),
                ('pointer cut by the field', dnssl(b'\x06abcdef\xc0')),
                ('Length 0', b'\x1f\x00' + bytes(6) + COMPRESSED + bytes(2)),
        ):
            packet = RA + option
            for value in VALUES:
                if value == 'scapy' and label != 'Length 0':
                    continue  # DomainNameListField.m2i reads such a name, as #3331's module tests
                with self.subTest(case=label, mimic=value), self.mimic(value):
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        with self.assertRaises(ProtocolError):
                            self.parse(packet)
                    frame = ipv6(packet)
                    with reported() as messages:
                        layer = IPv6(io.BytesIO(frame), len(frame)).payload
                    self.assertEqual((type(layer), messages), (Raw, []))


if __name__ == '__main__':
    unittest.main()
