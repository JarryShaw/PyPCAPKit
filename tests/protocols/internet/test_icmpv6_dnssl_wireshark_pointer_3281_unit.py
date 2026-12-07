# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=wireshark``, an ICMPv6 DNSSL compression pointer is followed as Wireshark follows it.

GitHub issue #3281, after #3268. Wireshark v4.6.10's ``epan/dissectors/packet-icmpv6.c``
reads each DNS Search List name with ``get_dns_name(..., opt_offset, 0, opt_offset, ...)``,
so ``expand_dns_name`` in ``epan/dissectors/packet-dns.c`` counts every pointer of the name
from the name's own first octet, an offset no RFC defines, and the next name is read after
the pointer. Under ``wireshark``:

* such a name is read silently as a ``CompressedName`` of the labels before the pointer and
  the pointer, named as followed, and the list goes on; where ``expand_dns_name`` takes its
  pointers as looping, at a target 4 octets past a pointer's first or at the 256th pointer,
  the name is None;
* a target past the ICMPv6 message is refused, as Wireshark throws it as malformed, quietly
  behind IPv6 (#2588); one in a later option is read, as Wireshark reads it (#3304);
* a rebuild from the data model or its dict is byte-exact, and a construction builds a
  ``CompressedName``, which unset and ``dpkt`` refuse, as #3268 has it.

:func:`wireshark_dnssl` ports that loop, ``get_dns_name`` and ``expand_dns_name`` over the
ICMPv6 message, as the oracle the reads are held to. Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import io
import os
import random
import re
import struct
import tempfile
import unittest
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

#: A Router Advertisement's fixed fields (RFC 4861 section 4.2): type, code, checksum,
#: Cur Hop Limit 64, M and O set, Router Lifetime 1800, Reachable Time and Retrans Timer.
RA = bytes.fromhex('8600' 'abcd' '40' 'c0' '0708' '00007530' '000003e8')

#: A name in full, ending at the root label (RFC 1035 section 3.1).
FULL = b'\x07example\x03com\x00'
#: ``foo``, then a pointer 6 octets past the name's first octet: to :data:`BAR` after it.
FOO = b'\x03foo\xc0\x06'
#: The name :data:`FOO` points to.
BAR = b'\x03bar\x00'

#: The parse's message under #3268, unset.
MESSAGE = 'ICMPv6: [OptNo 31] invalid DNSSL domain name: compression pointer'


class Malformed(Exception):
    """Wireshark's ``ReportedBoundsError``: a read past the ICMPv6 message, shown as malformed."""


def octet(tvb: bytes, offset: int) -> int:
    """``tvb_get_uint8``: the octet at ``offset`` of ``tvb``, or :class:`Malformed` past it."""
    if offset >= len(tvb):
        raise Malformed(offset)
    return tvb[offset]


def expand_dns_name(tvb: bytes, offset: int, dns_data_offset: int) -> 'tuple[Optional[list[bytes]], int, bool]':
    """``expand_dns_name`` with ``max_len`` 0, over every label type but the extended ones.

    Returns the labels read, or None where it names the name ``<Name contains a pointer
    that loops>``; the octets the name takes where it is; and whether a pointer ends it.

    """
    start, length, pointers, labels = offset, -1, 0, []  # type: int, int, int, list[bytes]
    while True:
        component = octet(tvb, offset)
        offset += 1
        if component == 0:
            break
        if component & 0xC0 == 0x00:
            labels.append(bytes(octet(tvb, offset + index) for index in range(component)))
            offset += component
        elif component & 0xC0 == 0x80:
            raise Malformed(offset)
        elif component & 0xC0 == 0xC0:
            indir = dns_data_offset + (((component & 0x3F) << 8) | octet(tvb, offset))
            offset += 1
            pointers += 1
            if length < 0:
                length = offset - start
            if indir == offset + 2 or pointers > 255:
                return None, length, True
            offset = indir
        else:
            raise AssertionError('an extended label is outside these cases')
    if length < 0:
        length = offset - start
    return labels, length, pointers > 0


def get_dns_name(tvb: bytes, offset: int, dns_data_offset: int) -> 'tuple[Optional[list[bytes]], int, bool]':
    """``get_dns_name``: :func:`expand_dns_name`, and its ``MIN_DNAME_LEN`` checks."""
    labels, length, pointer = expand_dns_name(tvb, offset, dns_data_offset)
    if labels is not None and (labels == [] or labels[0][:1] == b'\x00') and length <= 2:  # <Root>, #3304
        return [], length, pointer
    if length < 2 or (length > 2 and labels == []):
        raise Malformed(offset)
    return labels, length, pointer


def wireshark_dnssl(tvb: bytes, offset: int) -> 'list[tuple[Optional[list[bytes]], bool]]':
    """The names ``dissect_icmpv6_nd_opt`` reads from the DNSSL option at ``offset`` of ``tvb``."""
    opt_len = tvb[offset + 1] * 8
    opt_offset = offset + 8
    names = []
    while opt_offset < offset + opt_len:
        if octet(tvb, opt_offset) == 0:
            break
        labels, used, pointer = get_dns_name(tvb, opt_offset, opt_offset)
        names.append((labels, pointer))
        opt_offset += used
    return names


def dnssl(names: bytes) -> bytes:
    """A DNSSL option (RFC 8106 section 5.2): Lifetime 3600, ``names``, then zeros to a whole unit."""
    names += bytes(-(8 + len(names)) % 8)
    return bytes([31, (8 + len(names)) // 8]) + bytes(2) + (3600).to_bytes(4, 'big') + names


def ipv6(payload: bytes) -> bytes:
    """An IPv6 header carrying ICMPv6, then ``payload``."""
    return (bytes.fromhex('60000000') + len(payload).to_bytes(2, 'big') + bytes([58, 255])
            + bytes.fromhex('fe80' + '0' * 26 + '01') + bytes.fromhex('ff02' + '0' * 26 + '01') + payload)


#: The RA :func:`pcapkit.extract` reads: a name in full, :data:`FOO`, then :data:`BAR`.
PACKET = RA + dnssl(FULL + FOO + BAR)


class TestDNSSLWiresharkPointer(unittest.TestCase):
    """Each read, rebuild and construction of a DNSSL name's pointer under ``wireshark``."""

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

    def compressed(self, name: 'Optional[str]', labels: 'tuple[bytes, ...]', pointer: int) -> 'Any':
        """A :class:`~pcapkit.protocols.internet.icmpv6.data.CompressedName`."""
        from pcapkit.protocols.internet.icmpv6.data import CompressedName

        return CompressedName(name=name, labels=labels, pointer=pointer)

    def build(self, *names: 'Any') -> 'Any':
        """:data:`PACKET`'s RA, carrying ``names``, built from fields."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        body = {'cur_hop_limit': 64, 'm_flag': True, 'o_flag': True, 'router_lifetime': 1800,
                'reachable_time': 30000, 'retrans_timer': 1000,
                'options': [(31, {'lifetime': 3600, 'domain_names': list(names)})]}
        return ICMPv6.from_fields(type=134, checksum=b'\xab\xcd', body=body)

    def read(self, names: bytes) -> 'tuple[Any, Any]':
        """The RA carrying ``names`` under ``wireshark``: its layer and DNSSL option, reporting nothing."""
        with self.mimic('wireshark'):
            with reported() as messages:
                layer = self.parse(RA + dnssl(names))
        self.assertEqual(messages, [])
        return layer, layer.info.options[31]

    def assertRebuilds(self, layer: 'Any') -> None:  # pylint: disable=invalid-name
        """``layer`` rebuilt under ``wireshark`` from its data model and its dict, silently and byte-exactly."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path), self.mimic('wireshark'):
                with reported() as messages:
                    rebuilt = type(layer).from_data(data)
                self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages), (layer.data.hex(), layer.info, []))

    def assertRefused(self, packet: bytes) -> None:  # pylint: disable=invalid-name
        """``packet`` refused under ``wireshark``, on its own and, quietly, behind IPv6."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        with self.mimic('wireshark'):
            with reported(), self.assertRaisesRegex(ProtocolError, '^ICMPv6: invalid format: '):
                self.parse(packet)
            frame = ipv6(packet)
            with reported() as messages:
                layer = IPv6(io.BytesIO(frame), len(frame)).payload
            self.assertEqual((type(layer), messages), (Raw, []))

    def test_the_pointer_counts_from_the_name(self) -> None:
        # From the field or the message, offset 6 would land inside FULL or the RA.
        layer, option = self.read(FULL + FOO + BAR)
        self.assertEqual((option.domain_names, option.padding),
                         (('example.com.', self.compressed('foo.bar.', (b'foo',), 6), 'bar.'), b''))
        self.assertRebuilds(layer)

    def test_every_pointer_of_a_name_counts_from_it(self) -> None:
        for label, names, compressed, end in (
                # bar's pointer, 13, counts from foo's first octet, as foo's own 7 does.
                ('nested', b'\x03foo\xc0\x07' b'\x00' b'\x03bar\xc0\x0d' b'\x03baz\x00',
                 ('foo.bar.baz.', (b'foo',), 7), 6),
                # get_dns_name's <Root>.
                ('to the root', b'\xc0\x02' b'\x00', ('.', (), 2), 2),
                ('to a pointer', b'\xc0\x03' b'\x00' b'\xc0\x05' b'\x01a\x00', ('a.', (), 3), 2),
        ):
            with self.subTest(case=label):
                layer, option = self.read(names)
                self.assertEqual((option.domain_names, option.padding),
                                 ((self.compressed(*compressed),), dnssl(names)[8 + end:]))
                self.assertRebuilds(layer)

    def test_loops_as_expand_dns_name_counts_them(self) -> None:
        def chain(count: int) -> bytes:
            """A name of one pointer, behind the zero ending the list, to ``count - 1`` more, then to ``a``."""
            pointers = b''.join((0xC000 | 2 * index + 5).to_bytes(2, 'big') for index in range(count - 1))
            return b'\xc0\x03' b'\x00' + pointers + b'\x01a\x00'

        for label, names, compressed, after in (
                ('to its own first octet', b'\x03foo\xc0\x00' b'\x03net\x00', (None, (b'foo',), 0), ('net.',)),
                ('4 octets past it', b'\xc0\x04' b'\x00\x00' b'\x01a\x00', (None, (), 4), ()),
                ('3 octets past it', b'\xc0\x03' b'\x00' b'\x01a\x00', ('a.', (), 3), ()),
                ('5 octets past it', b'\xc0\x05' b'\x00\x00\x00' b'\x01a\x00', ('a.', (), 5), ()),
                ('255 pointers', chain(255), ('a.', (), 3), ()),
                ('256 pointers', chain(256), (None, (), 3), ()),
        ):
            with self.subTest(case=label):
                layer, option = self.read(names)
                self.assertEqual(option.domain_names, (self.compressed(*compressed), *after))
                name, labels, _ = compressed
                self.assertEqual(wireshark_dnssl(RA + dnssl(names), len(RA))[0],
                                 (None if name is None else [*labels, b'a'], True))
                self.assertRebuilds(layer)

    def test_the_oracle(self) -> None:
        """Random lists of plain labels, pointers and zeros read as :func:`wireshark_dnssl` reads them."""
        from pcapkit.corekit.schema.domain_name import text_to_labels
        from pcapkit.utilities.exceptions import ProtocolError

        rng = random.Random(3281)
        outcomes = set()
        for _ in range(400):
            tokens = []
            for _ in range(rng.randint(1, 8)):
                draw = rng.random()
                if draw < 0.45:
                    size = rng.randint(1, 4)
                    tokens.append(bytes([size]) + bytes(rng.choice(b'0123456789') for _ in range(size)))
                elif draw < 0.85:
                    tokens.append(bytes([0xC0, rng.randint(0, 40)]))
                else:
                    tokens.append(b'\x00')
            packet = RA + dnssl(b''.join(tokens))
            try:
                expected = wireshark_dnssl(packet, len(RA))  # type: Any
            except Malformed:
                expected = 'malformed'
            with self.subTest(packet=packet.hex()), self.mimic('wireshark'):
                try:
                    with reported() as messages:
                        layer = self.parse(packet)
                except ProtocolError:
                    actual = 'malformed'  # type: Any
                else:
                    self.assertEqual(messages, [])
                    actual = [(list(text_to_labels(name)), False) if isinstance(name, str) else
                              (None if name.name is None else list(text_to_labels(name.name)), True)
                              for name in layer.info.options[31].domain_names]
                    self.assertRebuilds(layer)
                self.assertEqual(actual, expected)
            outcomes.add('malformed' if expected == 'malformed' else
                         'loop' if any(labels is None for labels, _ in expected) else
                         'pointer' if any(pointer for _, pointer in expected) else 'plain')
        self.assertEqual(outcomes, {'malformed', 'loop', 'pointer', 'plain'})

    def test_a_target_past_the_option_is_refused(self) -> None:
        for label, names in (
                ('past the option', b'\x03foo\xc0\x3f'),
                ('a label running past it', b'\xc0\x02' b'\x09'),
                ('a pointer running past it', b'\xc0\x07' + bytes(5) + b'\xc0'),
                # 0x80 throws in Wireshark too; an extended label but 0x41 refuses (#3304).
                ('a reserved label type', b'\xc0\x02' b'\x80\x00'),
                ('an extended label', b'\xc0\x03' b'\x00' b'\x42\x00'),
        ):
            packet = RA + dnssl(names)
            with self.subTest(case=label):
                self.assertRefused(packet)
                if label != 'an extended label':
                    with self.assertRaises(Malformed):
                        wireshark_dnssl(packet, len(RA))
                with self.mimic(None), reported() as messages:
                    option = self.parse(packet).info.options[31]
                self.assertEqual((option.padding, messages),
                                 (dnssl(names)[8:], [f'logged: {MESSAGE}', f'warned: {MESSAGE}']))

    def test_a_target_in_a_later_option_is_read(self) -> None:
        # Wireshark reads the MTU option after the DNSSL one: its Length 1 as a label length (#3304).
        names = b'\x03foo\xc0\x09' + bytes(2)
        mtu = bytes.fromhex('0501' '0000' '000005dc')
        packet = RA + dnssl(names) + mtu
        self.assertEqual(wireshark_dnssl(packet, len(RA)), [([b'foo', b'\x00'], True)])
        with self.mimic('wireshark'), reported() as messages:
            layer = self.parse(packet)
        self.assertEqual((layer.info.options[31].domain_names, messages),
                         ((self.compressed('foo.\\000.', (b'foo',), 9),), []))
        self.assertRebuilds(layer)

    def test_a_construction(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        with self.mimic('wireshark'), reported():
            parsed = self.parse(PACKET)
        for given in (self.compressed('foo.bar.', (b'foo',), 6),
                      self.compressed(None, (b'foo',), 6),
                      {'labels': [b'foo'], 'pointer': 6}):
            for value in VALUES:
                with self.subTest(given=given, mimic=value), self.mimic(value):
                    if value in (None, 'dpkt'):
                        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(MESSAGE)}$'):
                            self.build('example.com', given, 'bar')
                        continue
                    with reported() as messages:
                        made = self.build('example.com', given, 'bar')
                    self.assertEqual((made.data.hex(), messages), (PACKET.hex(), []))
                    if value == 'wireshark':
                        self.assertEqual(made.info, parsed.info)
                        self.assertRebuilds(made)

        with self.mimic('wireshark'):
            for given, error in (
                    ({'labels': [b'foo'], 'pointer': 0x4000}, 'invalid compression pointer'),
                    ({'labels': [b'f' * 64], 'pointer': 6}, 'invalid domain name label'),
                    ({'labels': []}, 'the root reads as padding'),
                    (self.compressed('foo.', (b'foo',), 0x3F), 'runs past the end of the buffer'),
            ):
                with self.subTest(given=given), self.assertRaisesRegex(ProtocolError, error):
                    self.build('example.com', given, 'bar')

    def test_behind_ipv6_and_through_an_extraction(self) -> None:
        import pcapkit
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        names = ('example.com.', self.compressed('foo.bar.', (b'foo',), 6), 'bar.')
        frame = ipv6(PACKET)
        with self.mimic('wireshark'):
            with reported() as messages:
                packet = IPv6(io.BytesIO(frame), len(frame))
        self.assertEqual((type(packet.payload).__name__, messages), ('ICMPv6', []))
        self.assertEqual(packet.payload.info.options[31].domain_names, names)
        self.assertRebuilds(packet)

        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-dnssl-wireshark-')
        self.addCleanup(tmpdir.cleanup)
        path = os.path.join(tmpdir.name, 'ra.pcap')
        frame = bytes.fromhex('333300000001' '001122334455' '86dd') + frame
        with open(path, 'wb') as file:
            # little endian, v2.4, LINKTYPE_ETHERNET
            file.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
            file.write(struct.pack('<IIII', 0, 0, len(frame), len(frame)) + frame)
        with self.mimic('wireshark'):
            with reported() as messages:
                extraction = pcapkit.extract(fin=path)
            try:
                (record,) = extraction.frame
                self.assertEqual(str(record.protochain), 'Ethernet:IPv6:ICMPv6')
                self.assertEqual(record.info.ethernet.ipv6.icmpv6.options[31].domain_names, names)
                self.assertEqual([item for item in messages if 'ICMPv6' in item], [])
            finally:
                close_extractor(extraction)


if __name__ == '__main__':
    unittest.main()
