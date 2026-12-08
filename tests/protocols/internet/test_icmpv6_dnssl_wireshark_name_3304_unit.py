# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=wireshark``, the remaining DNSSL name-decoding gaps follow ``get_dns_name``.

GitHub issue #3304, after #3281. Wireshark v4.6.10's ``epan/dissectors/packet-icmpv6.c``
reads each DNS Search List name with ``get_dns_name(..., opt_offset, 0, opt_offset, ...)``
over the whole ICMPv6 message, and ``expand_dns_name`` in ``epan/dissectors/packet-dns.c``
writes it into ``MAX_DNAME_LEN`` octets. Under ``wireshark``, the ``name`` of a
``CompressedName``, a name ending at a compression pointer:

* is None where ``expand_dns_name`` shows ``<Name too long>``: its text fills
  ``MAX_DNAME_LEN``, counting the dot before each plain label, or the NUL it reserves for
  the first, and a bitstring label bare;
* is the root where the name is the pointer alone and its text opens with a zero octet,
  as ``get_dns_name`` keys ``<Root>`` on that octet;
* holds a ``0x41`` bitstring label at a target as ``expand_dns_name`` writes it,
  ``\\[x<hex>/<count>]``, of ``(count - 1) / 8 + 1`` octets in C's division; another
  extended label there is still refused, as Wireshark reads the next name from inside it;
* follows a target into a later option of the message; one past the message is refused.

:func:`wireshark_dnssl` ports that loop, ``get_dns_name`` and ``expand_dns_name`` line by
line, every label type included, as the oracle the reads are held to. Every octet string
is built here.

"""
from __future__ import annotations

import contextlib
import io
import random
import re
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at one
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A Router Advertisement's fixed fields (RFC 4861 section 4.2): type, code, checksum,
#: Cur Hop Limit 64, M and O set, Router Lifetime 1800, Reachable Time and Retrans Timer.
RA = bytes.fromhex('8600' 'abcd' '40' 'c0' '0708' '00007530' '000003e8')

#: An MTU option of 1500 (RFC 4861 section 4.6.4).
MTU = bytes.fromhex('0501' '0000' '000005dc')

#: Wireshark's ``MAX_DNAME_LEN``, in ``epan/dissectors/packet-dns.h``.
MAX_DNAME_LEN = 255

#: What ``expand_dns_name`` and ``get_dns_name`` show in place of a name's text.
LOOP = '<Name contains a pointer that loops>'
LONG = '<Name too long>'
UNKNOWN = '<Unknown extended label>'
ROOT = '<Root>'


class Malformed(Exception):
    """Wireshark's ``ReportedBoundsError``: a read past the ICMPv6 message, shown as malformed."""


def expand_dns_name(tvb: bytes, offset: int, dns_data_offset: int) -> 'tuple[bytes | str, int, int, int]':
    """``expand_dns_name`` with ``max_len`` 0.

    Returns the text written, or what it shows instead; ``name_len``, which counts no
    bitstring label; the octets the name takes where it is; and the offset past the
    last octet read.

    """
    start, length, pointers, reach = offset, -1, 0, offset
    text, name_len, maxname = bytearray(), 0, MAX_DNAME_LEN

    def octet(at: int) -> int:
        """``tvb_get_uint8``."""
        nonlocal reach
        if at >= len(tvb):
            raise Malformed(at)
        reach = max(reach, at + 1)
        return tvb[at]

    def write(piece: bytes) -> None:
        """A ``snprintf`` of ``piece`` into what is left of ``maxname``."""
        nonlocal maxname
        if len(piece) <= maxname:
            text.extend(piece)
            maxname -= len(piece)
        else:
            maxname = 0

    while True:
        component = octet(offset)
        offset += 1
        if component == 0:
            break
        if component & 0xC0 == 0x00:
            if text:
                if maxname > 0:
                    text.extend(b'.')
                    name_len, maxname = name_len + 1, maxname - 1
            else:
                maxname -= 1
            for _ in range(component):
                if maxname > 0:
                    text.append(octet(offset))
                    name_len, maxname = name_len + 1, maxname - 1
                offset += 1
        elif component & 0xC0 == 0x40:
            if component & 0x3F != 0x01:
                return UNKNOWN, len(UNKNOWN), offset - start, reach
            bit_count = octet(offset)
            offset += 1
            label_len = int((bit_count - 1) / 8) + 1  # C's division truncates toward zero
            if maxname > 0:
                write(b'\\[x')
            for _ in range(label_len):
                if maxname > 0:
                    write(b'%02x' % octet(offset))
                offset += 1
            if maxname > 0:
                write(b'/%d]' % bit_count)
        elif component & 0xC0 == 0x80:
            raise Malformed(offset)
        else:
            indir = dns_data_offset + (((component & 0x3F) << 8) | octet(offset))
            offset += 1
            pointers += 1
            if length < 0:
                length = offset - start
            if indir == offset + 2 or pointers > MAX_DNAME_LEN:
                return LOOP, len(LOOP), length, reach
            offset = indir
    if length < 0:
        length = offset - start
    if maxname > 0:
        return bytes(text), name_len, length, reach
    return LONG, len(LONG), length, reach


def get_dns_name(tvb: bytes, offset: int, dns_data_offset: int) -> 'tuple[bytes | str, int, int]':
    """``get_dns_name``: :func:`expand_dns_name`, ``<Root>`` and its ``MIN_DNAME_LEN`` checks."""
    name, name_len, length, reach = expand_dns_name(tvb, offset, dns_data_offset)
    if isinstance(name, bytes) and name[:1] in (b'', b'\x00') and length <= 2:
        return ROOT, length, reach
    if length < 2 or (length > 2 and name_len == 0):
        raise Malformed(offset)
    return name, length, reach


def wireshark_dnssl(tvb: bytes, offset: int) -> 'list[tuple[bytes | str, int, int]]':
    """The names ``dissect_icmpv6_nd_opt`` reads from the DNSSL option at ``offset`` of ``tvb``.

    Each is its text or what Wireshark shows instead, the octets it takes, and the offset
    past the last octet read for it.

    """
    opt_len = tvb[offset + 1] * 8
    opt_offset = offset + 8
    names = []
    while opt_offset < offset + opt_len:
        if tvb[opt_offset] == 0:
            break
        name, used, reach = get_dns_name(tvb, opt_offset, opt_offset)
        names.append((name, used, reach))
        opt_offset += used
    return names


def first(packet: bytes) -> 'bytes | str':
    """What :func:`wireshark_dnssl` reads as the first name of ``packet``'s DNSSL option."""
    return wireshark_dnssl(packet, len(RA))[0][0]


def wireshark_text(name: str) -> bytes:
    """The text ``expand_dns_name`` writes for a ``CompressedName``'s ``name``: a bitstring label bare."""
    from pcapkit.corekit.schema.domain_name import text_to_labels

    text = bytearray()
    for part in re.findall(r'\\\[x[0-9a-f]*/\d+\]|(?:\\\d{3}|\\.|[^.\\])+', name):
        if part.startswith('\\[x'):
            text.extend(part.encode())
        else:
            text.extend((b'.' if text else b'') + text_to_labels(part)[0])
    return bytes(text)


def dnssl(names: bytes) -> bytes:
    """A DNSSL option (RFC 8106 section 5.2): Lifetime 3600, ``names``, then zeros to a whole unit."""
    names += bytes(-(8 + len(names)) % 8)
    return bytes([31, (8 + len(names)) // 8]) + bytes(2) + (3600).to_bytes(4, 'big') + names


def unknown(body: bytes) -> bytes:
    """An option of the unassigned type 200 carrying ``body``, then zeros to a whole unit."""
    body += bytes(-(2 + len(body)) % 8)
    return bytes([200, (2 + len(body)) // 8]) + body


def ipv6(payload: bytes) -> bytes:
    """An IPv6 header carrying ICMPv6, then ``payload``."""
    return (bytes.fromhex('60000000') + len(payload).to_bytes(2, 'big') + bytes([58, 255])
            + bytes.fromhex('fe80' + '0' * 26 + '01') + bytes.fromhex('ff02' + '0' * 26 + '01') + payload)


def label(size: int, fill: bytes = b'a') -> bytes:
    """A plain label of ``size`` octets of ``fill``."""
    return bytes([size]) + fill * size


def pointer(offset: int) -> bytes:
    """A compression pointer to ``offset`` (RFC 1035 section 4.1.4)."""
    return (0xC000 | offset).to_bytes(2, 'big')


def chain(*sizes: int) -> bytes:
    """A name of the pointer alone, behind the zero ending the list, to labels of ``sizes``, one per pointer."""
    out = pointer(3) + b'\x00'
    for index, size in enumerate(sizes):
        out += label(size) + (pointer(len(out) + 1 + size + 2) if index < len(sizes) - 1 else b'\x00')
    return out


class TestDNSSLWiresharkName(unittest.TestCase):
    """Each case of ``get_dns_name`` that a ``CompressedName``'s ``name`` follows under ``wireshark``."""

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

    def compressed(self, name: 'Optional[str]', labels: 'tuple[bytes, ...]', offset: int) -> 'Any':
        """A :class:`~pcapkit.protocols.internet.icmpv6.data.CompressedName`."""
        from pcapkit.protocols.internet.icmpv6.data import CompressedName

        return CompressedName(name=name, labels=labels, pointer=offset)

    def read(self, packet: bytes) -> 'tuple[Any, Any]':
        """``packet`` under ``wireshark``: its layer and the first name of its DNSSL option, reporting nothing."""
        with self.mimic('wireshark'):
            with reported() as messages:
                layer = self.parse(packet)
        self.assertEqual(messages, [])
        return layer, layer.info.options[31].domain_names[0]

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

    def assertReads(self, packet: bytes, expected: 'Optional[str]') -> None:  # pylint: disable=invalid-name
        """``packet``'s first name read as ``expected`` and as :func:`wireshark_dnssl` reads it, and rebuilt."""
        layer, name = self.read(packet)
        self.assertEqual(name.name, expected)
        self.assertEqual(first(packet), LONG if expected is None else ROOT if expected == '.' else
                         wireshark_text(expected))
        self.assertRebuilds(layer)

    def test_a_name_too_long_is_none(self) -> None:
        # The name's own 60-octet label, then a chain of 6 blocks of them: 427 characters.
        names = label(60) + pointer(64) + b'\x00'
        names += b''.join(label(60) + pointer(64 + 63 * index) for index in range(1, 6)) + label(60) + b'\x00'
        layer, name = self.read(RA + dnssl(names))
        self.assertEqual(name, self.compressed(None, (b'a' * 60,), 64))
        self.assertEqual(wireshark_dnssl(RA + dnssl(names), len(RA))[0][:2], (LONG, 63))
        self.assertRebuilds(layer)

        for case, names, expected in (
                # Plain labels: too long past RFC 1035 section 2.3.4's 255 octets on the wire.
                ('255 octets', chain(63, 63, 63, 61), ('a' * 63 + '.') * 3 + 'a' * 61 + '.'),
                ('256 octets', chain(63, 63, 63, 62), None),
                ('its own labels counted', label(63) * 3 + pointer(195) + b'\x00' + label(62) + b'\x00', None),
                # A bitstring label first takes no dot and no reserved NUL: 8 + 3 * 64 + 54 is 254.
                ('a bitstring first, 254', pointer(3) + b'\x00' b'\x41\x08\xab' + label(63) * 3 + label(53) + b'\x00',
                 '\\[xab/8].' + ('a' * 63 + '.') * 3 + 'a' * 53 + '.'),
                ('a bitstring first, 255', pointer(3) + b'\x00' b'\x41\x08\xab' + label(63) * 3 + label(54) + b'\x00',
                 None),
                # Too long, though its text opens with the zero octet <Root> keys on.
                ('over a zero octet', pointer(3) + b'\x00' + label(63, b'\x00') * 4 + b'\x00', None),
        ):
            with self.subTest(case=case):
                self.assertReads(RA + dnssl(names), expected)

    def test_a_pointer_alone_to_a_zero_octet_is_the_root(self) -> None:
        for case, names, expected in (
                ('a zero octet first', pointer(3) + b'\x00' b'\x03\x00ab\x00', '.'),
                ('a zero label', pointer(3) + b'\x00' b'\x01\x00\x01b\x00', '.'),
                ('through a pointer', pointer(3) + b'\x00' + pointer(5) + b'\x01\x00\x00', '.'),
                # get_dns_name's root test needs the 2 octets of the pointer alone.
                ('behind a label', b'\x01q' + pointer(5) + b'\x00' b'\x03\x00ab\x00', 'q.\\000ab.'),
                ('a zero octet later', pointer(3) + b'\x00' b'\x03a\x00b\x00', 'a\\000b.'),
                ('a bitstring first', pointer(3) + b'\x00' b'\x41\x08\x00\x00', '\\[x00/8].'),
        ):
            with self.subTest(case=case):
                self.assertReads(RA + dnssl(names), expected)

    def test_a_bitstring_label_at_a_target(self) -> None:
        for case, names, expected in (
                ('8 bits', pointer(3) + b'\x00' b'\x41\x08\xff\x00', '\\[xff/8].'),
                # One octet for a count of 0, not RFC 2673's 256 bits.
                ('a count of 0', pointer(3) + b'\x00' b'\x41\x00\xab\x00', '\\[xab/0].'),
                ('9 bits', pointer(3) + b'\x00' b'\x41\x09\xab\xcd\x00', '\\[xabcd/9].'),
                ('255 bits', pointer(3) + b'\x00' b'\x41\xff' + bytes(range(32)) + b'\x00',
                 f'\\[x{bytes(range(32)).hex()}/255].'),
                ('between labels', b'\x03foo' + pointer(7) + b'\x00' b'\x41\x08\xab\x03bar\x00', 'foo.\\[xab/8].bar.'),
                ('two', pointer(3) + b'\x00' b'\x41\x01\x80\x41\x02\x40\x00', '\\[x80/1].\\[x40/2].'),
                ('through a pointer', pointer(3) + b'\x00' b'\x01a' + pointer(7) + b'\x41\x04\xf0\x00', 'a.\\[xf0/4].'),
        ):
            with self.subTest(case=case):
                self.assertReads(RA + dnssl(names), expected)

        # Each fills the option to its end, the end of the message.
        for case, names in (
                ('its count past the message', pointer(7) + bytes(5) + b'\x41'),
                ('its octets past the message', pointer(6) + bytes(4) + b'\x41\x10'),
        ):
            with self.subTest(case=case):
                with self.assertRaises(Malformed):
                    wireshark_dnssl(RA + dnssl(names), len(RA))
                self.assertRefused(RA + dnssl(names))

    def test_another_extended_label_at_a_target_is_refused(self) -> None:
        for value in (0x40, 0x42, 0x7F):
            names = b'\x03foo' + pointer(7) + b'\x00' + bytes([value]) + b'\x03bar\x00'
            with self.subTest(label=f'{value:#04x}'):
                # Wireshark takes the name to that label's first octet, then reads bar after it.
                self.assertEqual([item[:2] for item in wireshark_dnssl(RA + dnssl(names), len(RA))],
                                 [(UNKNOWN, 8), (b'bar', 5)])
                self.assertRefused(RA + dnssl(names))

    def test_a_target_in_a_later_option(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        # The DNSSL option's names take 8 octets: a target 10 past the name is the next option's body.
        for case, names, later, expected in (
                ('the next option', b'\x03foo' + pointer(10), unknown(b'\x03bar\x00'), 'foo.bar.'),
                ('an option past it', b'\x03foo' + pointer(18), MTU + unknown(b'\x03baz\x00'), 'foo.baz.'),
                # Not to 18, 4 octets past the second pointer's first, which Wireshark takes as a loop.
                ('a chain across options', b'\x03foo' + pointer(10),
                 unknown(b'\x03bar' + pointer(26) + bytes(8)) + unknown(b'\x03baz\x00'), 'foo.bar.baz.'),
                ('a bitstring there', b'\x03foo' + pointer(10), unknown(b'\x41\x08\xab\x00'), 'foo.\\[xab/8].'),
                ('the root there', pointer(10), unknown(b'\x00'), '.'),
        ):
            packet = RA + dnssl(names) + later
            with self.subTest(case=case):
                self.assertGreater(wireshark_dnssl(packet, len(RA))[0][2], len(RA + dnssl(names)))
                self.assertReads(packet, expected)
                frame = ipv6(packet)
                with self.mimic('wireshark'), reported() as messages:
                    layer = IPv6(io.BytesIO(frame), len(frame))
                self.assertEqual((layer.payload.info.options[31].domain_names[0].name, messages), (expected, []))
                self.assertRebuilds(layer)

        for case, later in (
                ('past the message', b''),
                ('a label past it', unknown(b'\x05ab')),
                ('a pointer past it', unknown(b'\x03bar' + pointer(96))),
        ):
            packet = RA + dnssl(b'\x03foo' + pointer(10)) + later
            with self.subTest(case=case):
                with self.assertRaises(Malformed):
                    wireshark_dnssl(packet, len(RA))
                self.assertRefused(packet)

    def test_an_option_read_outside_the_list(self) -> None:
        # A parser registered for another option may read a DNSSL schema of its own: its
        # targets lie in its names alone, not in the message's options.
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.protocols.internet.icmpv6.schema import DNSSLOption
        from pcapkit.utilities.exceptions import ProtocolError

        later = unknown(b'\x03bar\x00')
        layer, name = self.read(RA + dnssl(b'\x03foo' + pointer(10)) + later)
        self.assertEqual(name.name, 'foo.bar.')
        read = layer._read_opt_dnssl  # pylint: disable=protected-access
        with self.mimic('wireshark'):
            option = read(DNSSLOption.unpack(dnssl(b'\x03foo' + pointer(6))), options=OrderedMultiDict())
            self.assertEqual(option.domain_names, (self.compressed('foo.', (b'foo',), 6),))
            with self.assertRaisesRegex(ProtocolError, 'runs past the end of the buffer'):
                read(DNSSLOption.unpack(dnssl(b'\x03foo' + pointer(10))), options=OrderedMultiDict())

    def test_a_construction(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        later = unknown(b'\x03bar\x00')
        body = {'cur_hop_limit': 64, 'm_flag': True, 'o_flag': True, 'router_lifetime': 1800,
                'reachable_time': 30000, 'retrans_timer': 1000,
                'options': [(31, {'lifetime': 3600, 'domain_names': [{'labels': [b'foo'], 'pointer': 10}]}), later]}
        with self.mimic('wireshark'), reported() as messages:
            made = ICMPv6.from_fields(type=134, checksum=b'\xab\xcd', body=body)
        self.assertEqual((made.data.hex(), messages), ((RA + dnssl(b'\x03foo' + pointer(10)) + later).hex(), []))
        self.assertEqual(made.info.options[31].domain_names, (self.compressed('foo.bar.', (b'foo',), 10),))
        self.assertRebuilds(made)
        with self.mimic(None), self.assertRaisesRegex(ProtocolError, 'compression pointer$'):
            ICMPv6.from_fields(type=134, checksum=b'\xab\xcd', body=body)

    def test_names_in_many_options_cost_linear_work(self) -> None:
        # Counted serializations rather than a clock: a list serialized once per name grows
        # with the square of the options, 4 times the options then costing 16 times the calls.
        from pcapkit.protocols.schema import Schema

        original = Schema.__bytes__
        counts = {}
        for count in (100, 400):
            calls = []

            def counting(schema: 'Any') -> bytes:
                calls.append(None)
                return original(schema)

            packet = RA + dnssl(b'\x03foo' + pointer(6)) * count
            with self.mimic('wireshark'), reported() as messages, mock.patch.object(Schema, '__bytes__', counting):
                layer = self.parse(packet)
            self.assertEqual(([option.domain_names for option in layer.info.options.getlist(31)], messages),
                             ([(self.compressed('foo.', (b'foo',), 6),)] * count, []))
            counts[count] = len(calls)
        self.assertLessEqual(counts[400], 5 * counts[100], counts)

    def test_unset_and_the_other_engines_are_unchanged(self) -> None:
        message = 'ICMPv6: [OptNo 31] invalid DNSSL domain name: compression pointer'
        for names, later in ((chain(63, 63, 63, 62), b''), (pointer(3) + b'\x00' b'\x41\x08\xff\x00', b''),
                             (pointer(3) + b'\x00' b'\x03\x00ab\x00', b''),
                             (b'\x03foo' + pointer(10), unknown(b'\x03bar\x00'))):
            # DomainNameListField.m2i reads such a name under scapy, as #3382's module tests.
            for value in (None, 'dpkt'):
                with self.subTest(names=names.hex(), mimic=value), self.mimic(value):
                    with reported() as messages:
                        option = self.parse(RA + dnssl(names) + later).info.options[31]
                    self.assertEqual((option.domain_names, option.padding), ((), dnssl(names)[8:]))
                    self.assertEqual(messages, [f'logged: {message}', f'warned: {message}'])

    def test_the_oracle(self) -> None:
        """Random names, the zero ending the list, then octets to point to, read as :func:`wireshark_dnssl` does."""
        from pcapkit.corekit.schema.domain_name import text_to_labels
        from pcapkit.utilities.exceptions import ProtocolError

        rng = random.Random(3304)

        def token() -> bytes:
            """Octets to point to: a plain label, a pointer, a zero, a bitstring label or another type."""
            draw = rng.random()
            if draw < 0.35:
                size = rng.choice([1, 2, rng.randint(1, 63), 63])
                fill = bytes(rng.choice(b'ab\x00') for _ in range(size - 1))
                return bytes([size, 0 if rng.random() < 0.2 else 0x61]) + fill
            if draw < 0.6:
                return pointer(rng.randint(0, 96))
            if draw < 0.7:
                return b'\x00'
            if draw < 0.92:
                bit_count = rng.choice([0, 1, 8, 9, rng.randint(0, 255)])
                bits = bytes(rng.randint(0, 255) for _ in range(int((bit_count - 1) / 8) + 1))
                return bytes([0x41, bit_count]) + bits
            return bytes([rng.choice([0x40, 0x42, 0x80, 0xBF])])

        def observed(name: 'Any') -> 'tuple[Optional[bytes | str], int]':
            """A name read, as the text Wireshark writes and the octets it takes; None for a loop or too long."""
            if isinstance(name, str):
                labels = text_to_labels(name)
                return b'.'.join(labels), sum(len(item) + 1 for item in labels) + 1
            used = sum(len(item) + 1 for item in name.labels) + 2
            if name.name is None:
                return None, used
            return ROOT if name.name == '.' else wireshark_text(name.name), used

        outcomes = set()
        for _ in range(600):
            heads = [(b''.join(label(rng.randint(1, 3), b'n') for _ in range(rng.randint(0, 2))), rng.random() < 0.2)
                     for _ in range(rng.randint(1, 3))]
            heads = [(labels or b'\x01n', plain) if plain else (labels, plain) for labels, plain in heads]
            tail = (label(63) * 3 + label(rng.randint(58, 63)) + b'\x00' if rng.random() < 0.3 else b'')
            tail += b''.join(token() for _ in range(rng.randint(0, 8)))
            start = sum(len(labels) + (1 if plain else 2) for labels, plain in heads) + 1
            size = start + len(tail) + -(8 + start + len(tail)) % 8
            names = b''
            for labels, plain in heads:
                # A pointer aims at the octets behind the zero, or at the body of an option after this one.
                aim = rng.choice([start, size + 2]) - len(names) if rng.random() < 0.6 else rng.randint(0, 96)
                names += labels + (b'\x00' if plain else pointer(aim))
            later = b''.join(rng.choice([MTU, unknown(b''.join(token() for _ in range(3)))])
                             for _ in range(rng.randint(0, 2)))
            packet = RA + dnssl(names + b'\x00' + tail) + later
            try:
                expected = [(None if name in (LOOP, LONG) else name, used)
                            for name, used, _ in wireshark_dnssl(packet, len(RA))]  # type: Any
                if any(name == UNKNOWN for name, _ in expected):
                    expected = 'refused'
            except Malformed:
                expected = 'refused'
            with self.subTest(packet=packet.hex()), self.mimic('wireshark'):
                try:
                    with reported() as messages:
                        layer = self.parse(packet)
                except ProtocolError:
                    actual = 'refused'  # type: Any
                else:
                    self.assertEqual(messages, [])
                    actual = [observed(name) for name in layer.info.options[31].domain_names]
                    self.assertRebuilds(layer)
                self.assertEqual(actual, expected)
            if expected == 'refused':
                outcomes.add('refused')
                continue
            for name, _, reach in wireshark_dnssl(packet, len(RA)):
                outcomes.add('later' if reach > len(RA + dnssl(names + b'\x00' + tail)) else
                             name if isinstance(name, str) else 'bitstring' if b'\\[x' in name else 'name')
        self.assertEqual(outcomes, {'refused', LOOP, LONG, ROOT, 'bitstring', 'name', 'later'})


if __name__ == '__main__':
    unittest.main()
