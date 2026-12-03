# -*- coding: utf-8 -*-
"""A domain name whose compression pointer refers to no prior offset is warned of and refused.

GitHub issue #3379, after #3343 and #3349. RFC 1035 section 4.1.4 has a compression
pointer refer to a prior occurrence of a name, so each pointer a name follows, those
its pointers lead to included, points before its own offset. DNS and the DHCP Domain
Search option (RFC 3397 section 2, its instances concatenated per RFC 3396) allow
compression. As ruled on #3234, that is a value rule:

* unset, a parse warns once per such name, the first such pointer named, and reads
  on, a rebuild warns and gives the octets back, and a construction is refused;
* under ``wireshark``, ``expand_dns_name`` in ``epan/dissectors/packet-dns.c`` follows
  such a pointer silently, but takes one to 4 octets past its own first octet as
  looping, follows it no further and names the name ``<Name contains a pointer that
  loops>``, with no expert info: read and built silently, that name with no text;
* under ``dpkt``, ``unpack_name`` in ``dpkt/dns.py`` refuses a pointer at or past the
  start of the labels it ends, so DNS refuses such a name, while ``DHCP.unpack`` in
  ``dpkt/dhcp.py`` keeps the option's octets;
* under ``scapy``, ``dns_get_str`` in ``scapy/layers/dns.py`` follows it silently, and
  ``DHCPOptionsField.m2i`` in ``scapy/layers/dhcp.py`` keeps option 119's octets.

#3304's port of ``expand_dns_name`` is the oracle the ``wireshark`` reads are held to;
tshark 4.6.10 reads the fixed cases as it does. Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import importlib.util
import random
import re
import struct
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import (LONG, LOOP, ROOT,
                                                                                  expand_dns_name,
                                                                                  get_dns_name)

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at one
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Whether DPKT and Scapy are installed, for the tests holding them to the rows.
HAS_DPKT = importlib.util.find_spec('dpkt') is not None
HAS_SCAPY = importlib.util.find_spec('scapy') is not None


def label(text: bytes) -> bytes:
    """A plain label of ``text``."""
    return bytes([len(text)]) + text


def pointer(offset: int) -> bytes:
    """A compression pointer to ``offset``."""
    return struct.pack('!H', 0xC000 | offset)


def header(qdcount: int, ancount: int) -> bytes:
    """A message header counting ``qdcount`` questions and ``ancount`` answers."""
    return struct.pack('!6H', 0x3379, 0x8180 if ancount else 0x0100, qdcount, ancount, 0, 0)


def question(name: bytes) -> bytes:
    """A question for ``name`` A, of class IN."""
    return name + struct.pack('!HH', 1, 1)


def record(name: bytes, rtype: int, rdata: bytes) -> bytes:
    """A resource record of class IN and TTL 300."""
    return name + struct.pack('!HHIH', rtype, 1, 300, len(rdata)) + rdata


#: The question's name a pointer at 12 to the answer's owner at 18.
FORWARD = header(1, 1) + question(pointer(18)) + record(label(b'a') + b'\x00', 1, bytes(4))
#: The question's name a pointer at 12 to 16, 4 octets past it: QCLASS's zero octet.
LOOPED = header(1, 0) + question(pointer(16))
#: :data:`LOOPED`'s question name, as a construction gives it.
LOOPED_NAME = {'labels': (), 'literal': 0, 'pointer': 16}
#: The question's name a label, then a pointer at 14 to 18, 4 octets past it.
LOOPED_LABEL = header(1, 0) + question(label(b'b') + pointer(18))
#: A CNAME whose RDATA is a pointer at 31 to a name the trailer holds, at 33.
CNAME = (header(1, 1) + question(label(b'a') + b'\x00') + record(pointer(12), 5, pointer(33))
         + label(b'z') + b'\x00')
#: A CNAME whose RDATA is a pointer at 31 to 35, 4 octets past it and the message.
CNAME_LOOPED = header(1, 1) + question(label(b'a') + b'\x00') + record(pointer(12), 5, pointer(35))
#: The owner a pointer back to the question, whose own pointer at 14 refers to 36.
CHAIN = (header(1, 1) + question(label(b'q') + pointer(36)) + record(pointer(12), 1, bytes(4))
         + label(b's') + b'\x00')
#: The question's pointer at 14 refers to 20, whose own at 22 refers to 25.
TWICE = (header(1, 0) + question(label(b'q') + pointer(20))
         + label(b'r') + pointer(25) + b'\x00' + label(b's') + b'\x00')
#: Every pointer backward: the owner points to the question.
BACKWARD = header(1, 1) + question(label(b'a') + b'\x00') + record(pointer(12), 1, bytes(4))


def message(offset: int, target: int, prefix: str = 'DNS:') -> str:
    """The warning for a pointer at ``offset`` to ``target``, led by ``prefix``."""
    return (f'{prefix} invalid domain name: compression pointer at offset {offset} '
            f'refers to offset {target}, not a prior one')


def warned(*pointers: 'tuple[int, int]', prefix: str = 'DNS:') -> 'list[str]':
    """What :func:`~tests.protocols._rebuild.reported` collects for ``pointers``: logged, then warned."""
    return ([f'logged: {message(*item, prefix=prefix)}' for item in pointers]
            + [f'warned: {message(*item, prefix=prefix)}' for item in pointers])


def shown(written: 'bytes | str') -> 'Optional[bytes]':
    """What Wireshark writes for a name, as a name's text: None for what it shows instead."""
    if written == ROOT:
        return b''
    return None if written in (LONG, LOOP) else written  # type: ignore[return-value]


def wireshark_names(data: bytes) -> 'list[Optional[bytes]]':
    """Each name of ``data`` as ``expand_dns_name`` writes it, None for a name it shows no text for.

    The questions', then each record's owner and a CNAME's RDATA, as
    ``dissect_dns_answer`` reads them.

    """
    found = []  # type: list[Optional[bytes]]

    def name(offset: int) -> int:
        written, _, used, _ = expand_dns_name(data, offset, 0)
        found.append(shown(written))
        return offset + used

    counts = struct.unpack('!4H', data[4:12])
    pos = 12
    for _ in range(counts[0]):
        pos = name(pos) + 4
    for _ in range(sum(counts[1:])):
        pos = name(pos)
        rtype, _, _, rdlength = struct.unpack('!HHIH', data[pos:pos + 10])
        pos += 10
        if rtype == 5:
            name(pos)
        pos += rdlength
    return found


#: The magic cookie, 99.130.83.99 (RFC 2132 section 2).
COOKIE = bytes((99, 130, 83, 99))

#: A pointer at 0 to the name after it, at 2.
SEARCH_FORWARD = pointer(2) + label(b'a') + b'\x00'
#: A label, then a pointer at 2 to 6, 4 octets past it; two roots and a name follow.
SEARCH_LOOPED = label(b'b') + pointer(6) + b'\x00\x00' + label(b'a') + b'\x00'
#: A label, then a pointer at 2 to 6, 4 octets past it and the data.
SEARCH_LOOPED_PAST = label(b'b') + pointer(6)
#: A pointer at 2 to 5, in the second instance; the data split after the root at 4.
SEARCH_SPLIT = [label(b'b') + pointer(5) + b'\x00', label(b'a') + b'\x00']
#: Every pointer backward.
SEARCH_BACKWARD = label(b'a') + b'\x00' + pointer(0)


def dhcp(*pieces: bytes) -> bytes:
    """A DHCPDISCOVER carrying a Domain Search instance of each of ``pieces``."""
    chaddr = bytes.fromhex('000b8201fc42')
    fixed = (struct.pack('!BBBBIHH', 1, 1, len(chaddr), 0, 0x3379, 0, 0) + bytes(16)
             + chaddr.ljust(16, b'\x00') + bytes(192))
    return fixed + COOKIE + b'\x35\x01\x01' + b''.join(bytes((119, len(piece))) + piece for piece in pieces) + b'\xff'


def fields(*data: 'Any') -> 'dict[str, Any]':
    """The keywords that construct :func:`dhcp`'s message, each instance's data given."""
    return {'xid': 0x3379, 'chaddr': '00:0b:82:01:fc:42',
            'options': [{'code': 53, 'data': {'type': 1}}, *({'code': 119, 'data': item} for item in data),
                        {'code': 255}]}


def search_names(data: bytes) -> 'list[Optional[bytes]]':
    """Each name of the option data ``data``, as ``dissect_dhcpopt_dhcp_domain_search``
    shows it, None for a name it shows no text for."""
    found = []  # type: list[Optional[bytes]]
    offset = 0
    while offset < len(data):
        written, used, _ = get_dns_name(data, offset, 0)
        found.append(shown(written))
        offset += used
    return found


class _Mimic(unittest.TestCase):
    """Setting ``PCAPKIT_MIMIC``, and rebuilding a layer, for the classes below."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @contextlib.contextmanager
    def mimic(self, value: 'Optional[str]') -> 'Iterator[None]':
        """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
        from pcapkit.utilities import config

        with mock.patch.object(config, 'MIMIC', value):
            yield

    def assertRebuilds(self, layer: 'Any', expected: 'list[str]') -> None:  # pylint: disable=invalid-name
        """``layer`` rebuilt from its data model and its dict: its octets and info, reporting ``expected``."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path):
                with reported() as messages:
                    rebuilt = type(layer).from_data(data)
                self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages),
                                 (layer.data.hex(), layer.info, expected))


class TestReadName(unittest.TestCase):
    """:func:`~pcapkit.corekit.schema.domain_name.read_name`'s ``follow``."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_it_follows_a_pointer_past_itself(self) -> None:
        from pcapkit.corekit.schema.domain_name import read_name

        self.assertEqual(read_name(b'\xc0\x02\x01a\x00', 0), ((b'a',), 0, 2, 2))

    def test_a_callable_is_given_each_pointer_and_says(self) -> None:
        from pcapkit.corekit.schema.domain_name import read_name

        data = TWICE
        seen = []  # type: list[tuple[int, int]]
        self.assertEqual(read_name(data, 12, follow=lambda *item: not seen.append(item)),
                         ((b'q', b'r', b's'), 1, 20, 16))
        self.assertEqual(seen, [(14, 20), (22, 25)])
        # The name ends at the first pointer it is not to follow, its labels those before it.
        seen.clear()
        self.assertEqual(read_name(data, 12, follow=lambda *item: not seen.append(item) and item[0] != 22),
                         ((b'q', b'r'), 1, 20, 16))
        self.assertEqual(seen, [(14, 20), (22, 25)])
        self.assertEqual(read_name(data, 12, follow=lambda *item: False), ((b'q',), 1, 20, 16))
        # A Boolean still follows every pointer, or ends the name at the first.
        self.assertEqual(read_name(data, 12, follow=True), ((b'q', b'r', b's'), 1, 20, 16))
        self.assertEqual(read_name(data, 12, follow=False), ((b'q',), 1, 20, 16))
        # A name with no pointer calls it never.
        seen.clear()
        self.assertEqual(read_name(BACKWARD, 12, follow=lambda *item: not seen.append(item)),
                         ((b'a',), 1, None, 15))
        self.assertEqual(seen, [])

    def test_the_shared_read_records_the_first_such_pointer(self) -> None:
        from pcapkit.corekit.schema.domain_name import read_compressed_name
        from pcapkit.protocols.application.dhcp.data import DomainName
        from pcapkit.protocols.application.dns.data import Name
        from pcapkit.utilities import config

        for model in (Name, DomainName):
            with self.subTest(model=model.__name__):
                for value, data, expected in (
                        (None, TWICE, ('q.r.s.', (b'q', b'r', b's'), 1, 20, (14, 20), 16)),
                        (None, BACKWARD, ('a.', (b'a',), 1, None, None, 15)),
                        (None, LOOPED_LABEL, ('b.', (b'b',), 1, 18, (14, 18), 16)),
                        # Wireshark's looping pointer is not followed, and the name has no text.
                        ('wireshark', LOOPED_LABEL, (None, (b'b',), 1, 18, (14, 18), 16)),
                        ('wireshark', TWICE, ('q.r.s.', (b'q', b'r', b's'), 1, 20, (14, 20), 16)),
                ):
                    with mock.patch.object(config, 'MIMIC', value):
                        name, end = read_compressed_name(data, 12, model)
                    self.assertIsInstance(name, model)
                    self.assertEqual((name.name, name.labels, name.literal, name.pointer, name.get('__forward__'), end),
                                     expected)


class TestDNSForwardPointer(_Mimic):
    """Parse, rebuild and construction of such a DNS name, under each ``PCAPKIT_MIMIC`` value."""

    def parse(self, data: bytes) -> 'Any':
        """``data`` parsed as a DNS message."""
        from pcapkit.protocols.application.dns.protocol import DNS

        return DNS(data)

    def datagram(self, data: bytes) -> bytes:
        """``data`` in a UDP datagram to port 53."""
        return struct.pack('!HHHH', 40000, 53, 8 + len(data), 0) + data

    def names(self, layer: 'Any') -> 'list[Any]':
        """Each name of ``layer``'s message, in the order :func:`wireshark_names` gives."""
        from pcapkit.protocols.application.dns.data import Name

        found = [entry.name for entry in layer.info.question]
        for entry in layer.info.answer:
            found.append(entry.name)
            if not isinstance(entry.rdata, bytes):
                found.extend(item for item in entry.rdata.values() if isinstance(item, Name))
        return found

    def texts(self, layer: 'Any') -> 'list[Optional[bytes]]':
        """The text of each name of ``layer``, as :func:`wireshark_names` writes it."""
        return [None if item.name is None else item.name.encode()[:-1] for item in self.names(layer)]

    def test_the_cases(self) -> None:
        # tshark 4.6.10: a pointer past itself followed, one 4 octets past it as looping.
        for data, expected in (
                (FORWARD, [b'a', b'a']),
                (LOOPED, [None]),
                (LOOPED_LABEL, [None]),
                (CNAME, [b'a', b'a', b'z']),
                (CNAME_LOOPED, [b'a', b'a', None]),
                (CHAIN, [b'q.s', b'q.s']),
                (TWICE, [b'q.r.s']),
                (BACKWARD, [b'a', b'a']),
        ):
            with self.subTest(data=data.hex()):
                self.assertEqual(wireshark_names(data), expected)

    def test_backward_pointers_read_silently(self) -> None:
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), self.mimic(value):
                with reported() as messages:
                    layer = self.parse(BACKWARD)
                self.assertEqual((self.texts(layer), messages), ([b'a', b'a'], []))
                self.assertNotIn('__forward__', layer.info.answer[0].name)
                self.assertRebuilds(layer, [])

    def test_a_parse_warns_and_reads_on(self) -> None:
        from pcapkit.protocols.transport.udp.protocol import UDP

        for case, data, texts, pointers in (
                ('a question', FORWARD, [b'a', b'a'], [(12, 18)]),
                ('to 4 octets past it', LOOPED, [b''], [(12, 16)]),
                ('after a label', LOOPED_LABEL, [b'b'], [(14, 18)]),
                ('an RDATA name', CNAME, [b'a', b'a', b'z'], [(31, 33)]),
                # The owner's pointer is backward, but the question's it leads to is not.
                ('a pointer a pointer leads to', CHAIN, [b'q.s', b'q.s'], [(14, 36), (14, 36)]),
                # Warned of once per name, its first such pointer named.
                ('two pointers', TWICE, [b'q.r.s'], [(14, 20)]),
        ):
            with self.subTest(case=case), self.mimic(None):
                with reported() as messages:
                    layer = self.parse(data)
                self.assertEqual((self.texts(layer), messages), (texts, warned(*pointers)))
                self.assertRebuilds(layer, warned(*pointers))
                # The RDATA is decoded, not kept raw.
                self.assertFalse(any(isinstance(entry.rdata, bytes) for entry in layer.info.answer))
                # Behind UDP, it decodes too.
                with reported() as messages:
                    outer = UDP(self.datagram(data))
                self.assertEqual((str(outer.protochain), messages), ('UDP:DNS', warned(*pointers)))
                self.assertRebuilds(outer, warned(*pointers))
        # The name keeps its labels and compression, and records the pointer as metadata.
        with self.mimic(None), reported():
            name = self.parse(CNAME).info.answer[0].rdata.cname
        self.assertEqual((name.labels, name.literal, name.pointer, name['__forward__']), ((b'z',), 0, 33, (31, 33)))
        self.assertNotIn('__forward__', repr(name))
        self.assertNotIn('__forward__', name.to_dict())
        # Over TCP, framed, too: the offsets are the message's.
        with self.mimic(None):
            with reported() as messages:
                layer = self.parse(struct.pack('!H', len(FORWARD)) + FORWARD)
            self.assertEqual((layer.info.length, messages), (len(FORWARD), warned((12, 18))))
            self.assertRebuilds(layer, warned((12, 18)))

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.const.dns.rr_type import RRType
        from pcapkit.protocols.application.dns.protocol import DNS
        from pcapkit.utilities.exceptions import ProtocolError

        with self.mimic(None):
            with reported():
                parsed = self.parse(CNAME)
            ahead = {'labels': (b'a',), 'literal': 0, 'pointer': 18}
            for case, (offset, target), build in (
                    ('a Name', (12, 18), lambda: DNS.from_fields(question=[{'name': ahead}],
                                                                 answer=[{'name': 'a', 'rdata': bytes(4)}])),
                    ('the class', (12, 18), lambda: DNS(question=[{'name': ahead}],
                                                        answer=[{'name': 'a', 'rdata': bytes(4)}])),
                    ('parsed data', (31, 33), lambda: DNS.from_fields(qr=True, question=parsed.info.question,
                                                                      answer=parsed.info.answer,
                                                                      trailer=parsed.info.trailer)),
                    # Refused, not kept as raw RDATA.
                    ('an RDATA name', (25, 27), lambda: DNS.from_fields(
                        answer=[{'name': 'a', 'type': RRType.CNAME,
                                 'rdata': {'cname': {'labels': (b'z',), 'literal': 0, 'pointer': 27}}}],
                        trailer=label(b'z') + b'\x00')),
            ):
                with self.subTest(call=case), reported():
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message(offset, target))}$'):
                        build()

    def test_wireshark_reads_and_builds_it_silently(self) -> None:
        from pcapkit.protocols.application.dns.protocol import DNS
        from pcapkit.protocols.transport.udp.protocol import UDP

        for data in (FORWARD, LOOPED, LOOPED_LABEL, CNAME, CNAME_LOOPED, CHAIN, TWICE):
            with self.subTest(data=data.hex()), self.mimic('wireshark'):
                with reported() as messages:
                    layer = self.parse(data)
                self.assertEqual((self.texts(layer), messages), (wireshark_names(data), []))
                self.assertRebuilds(layer, [])
                with reported() as messages:
                    outer = UDP(self.datagram(data))
                self.assertEqual((str(outer.protochain), messages), ('UDP:DNS', []))
                self.assertRebuilds(outer, [])
        with self.mimic('wireshark'), reported():
            # The pointer 4 octets past the message is not followed, so the RDATA decodes.
            name = self.parse(CNAME_LOOPED).info.answer[0].rdata.cname
            # The labels are those before the pointer taken as looping.
            looped = self.parse(LOOPED_LABEL).info.question[0].name
        self.assertEqual((name.name, name.labels, name.literal, name.pointer), (None, (), 0, 35))
        self.assertEqual((looped.name, looped.labels, looped.literal, looped.pointer), (None, (b'b',), 1, 18))
        # Unset, that pointer runs past the message, and the RDATA is kept raw, quietly.
        with self.mimic(None), reported() as messages:
            self.assertEqual((self.parse(CNAME_LOOPED).info.answer[0].rdata, messages), (pointer(35), []))
        with self.mimic('wireshark'), reported() as messages:
            made = DNS.from_fields(id=0x3379, rd=True, question=[{'name': LOOPED_NAME}])
        self.assertEqual((made.data.hex(), made.info.question[0].name.name, messages), (LOOPED.hex(), None, []))

    def test_dpkt_refuses_it(self) -> None:
        from pcapkit.protocols.application.dns.protocol import DNS
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        with self.mimic('dpkt'):
            for data, (offset, target) in ((FORWARD, (12, 18)), (LOOPED, (12, 16)), (CNAME, (31, 33)),
                                           (CHAIN, (14, 36)), (TWICE, (14, 20))):
                with self.subTest(data=data.hex()):
                    with CaughtByCaller(ProtocolError), reported():
                        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message(offset, target))}$'):
                            self.parse(data)
                    # Behind UDP, the refusal is quiet, and the message kept raw.
                    with reported() as messages:
                        outer = UDP(self.datagram(data))
                    self.assertEqual((str(outer.protochain), messages), ('UDP:Raw', []))
            with reported(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message(12, 16))}$'):
                DNS.from_fields(question=[{'name': LOOPED_NAME}])

        # A rebuild of what a parse read unset is warned of, not refused.
        with self.mimic(None), reported():
            layer = self.parse(CNAME)
        with self.mimic('dpkt'):
            self.assertRebuilds(layer, warned((31, 33)))

    def test_scapy_reads_and_builds_it_silently(self) -> None:
        from pcapkit.protocols.application.dns.protocol import DNS

        with self.mimic('scapy'):
            for data in (FORWARD, LOOPED, CNAME, CHAIN, TWICE):
                with self.subTest(data=data.hex()):
                    with reported() as messages:
                        layer = self.parse(data)
                    self.assertEqual(messages, [])
                    self.assertNotIn(None, self.texts(layer))
                    self.assertRebuilds(layer, [])
            with reported() as messages:
                made = DNS.from_fields(id=0x3379, rd=True, question=[{'name': LOOPED_NAME}])
            self.assertEqual((made.data.hex(), made.info.question[0].name.name, messages), (LOOPED.hex(), '.', []))

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_the_installed_dpkt_agrees(self) -> None:
        import dpkt

        self.assertEqual([entry.name for entry in dpkt.dns.DNS(BACKWARD).an], ['a'])
        for data in (FORWARD, LOOPED, LOOPED_LABEL, CNAME, CHAIN, TWICE):
            with self.subTest(data=data.hex()):
                with self.assertRaisesRegex(dpkt.UnpackError, '^Invalid label compression pointer$'):
                    dpkt.dns.DNS(data)

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_agrees(self) -> None:
        from scapy.layers.dns import DNS

        for data, names in (
                (FORWARD, [b'a.', b'a.']),
                (LOOPED, [b'.']),
                (CNAME, [b'a.', b'a.', b'z.']),
                (CHAIN, [b'q.s.', b'q.s.']),
                (TWICE, [b'q.r.s.']),
        ):
            with self.subTest(data=data.hex()):
                packet = DNS(data)
                found = [entry.qname for entry in packet.qd]
                for entry in packet.an:
                    found.append(entry.rrname)
                    if entry.type == 5:
                        found.append(entry.rdata)
                self.assertEqual(found, names)

    def test_the_oracle(self) -> None:
        """Random names, their pointers backward, forward or 4 octets past themselves, held to
        the port of ``expand_dns_name``, to the rule, and to the installed DPKT."""
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        rng = random.Random(3379)
        seen = set()
        for _ in range(200):
            qlabels = b''.join(label(b'q' * rng.randint(1, 9)) for _ in range(rng.randint(0, 3)))
            olabels = b''.join(label(b'o' * rng.randint(1, 9)) for _ in range(rng.randint(0, 3)))
            qkind = rng.choice(('root', 'forward', 'looped'))
            okind = rng.choice(('root', 'forward', 'backward'))
            # The question, then the owner, then the trailer's name at ``target``.
            qend = 12 + len(qlabels) + (1 if qkind == 'root' else 2)
            target = qend + 4 + len(olabels) + (1 if okind == 'root' else 2) + 14
            qpointer = (12 + len(qlabels), target if qkind == 'forward' else 12 + len(qlabels) + 4)
            opointer = (qend + 4 + len(olabels), target)
            qname = qlabels + (b'\x00' if qkind == 'root' else pointer(qpointer[1]))
            oname = olabels + {'root': b'\x00', 'forward': pointer(target), 'backward': pointer(12)}[okind]
            data = header(1, 1) + question(qname) + record(oname, 1, bytes(4)) + label(b't') + b'\x00'
            self.assertEqual(data[target:], label(b't') + b'\x00')
            expected = [qpointer] if qkind != 'root' else []
            if okind == 'forward':
                expected.append(opointer)
            elif okind == 'backward' and qkind != 'root':
                expected.append(qpointer)
            seen.add(len(expected))
            with self.subTest(data=data.hex()):
                with self.mimic('wireshark'), reported() as messages:
                    layer = self.parse(data)
                self.assertEqual((self.texts(layer), messages), (wireshark_names(data), []))
                with self.mimic(None), reported() as messages:
                    self.parse(data)
                self.assertEqual(messages, warned(*expected))  # type: ignore[arg-type]
                with self.mimic('dpkt'), CaughtByCaller(ProtocolError), reported():
                    try:
                        self.parse(data)
                    except ProtocolError:
                        refused = True
                    else:
                        refused = False
                self.assertEqual(refused, bool(expected))
                if HAS_DPKT:
                    import dpkt

                    try:
                        dpkt.dns.DNS(data)
                    except dpkt.UnpackError:
                        self.assertTrue(refused)
                    else:
                        self.assertFalse(refused)
        self.assertEqual(seen, {0, 1, 2})


class TestDomainSearchForwardPointer(_Mimic):
    """Parse, rebuild and construction of such a DHCP Domain Search name, under each ``PCAPKIT_MIMIC`` value."""

    def parse(self, data: bytes) -> 'Any':
        """``data`` parsed through the family base."""
        from pcapkit.protocols.application.dhcp.protocol import DHCP

        return DHCP(data)

    def datagram(self, data: bytes) -> bytes:
        """``data`` in a UDP datagram from port 68 to 67."""
        return struct.pack('!HHHH', 68, 67, 8 + len(data), 0) + data

    def search(self, layer: 'Any') -> 'Any':
        """The Domain Search data of ``layer``: its split option's, or its one option's."""
        found = ([option.data for option in layer.info.split_options if option.code == 119]
                 or [option.data for option in layer.info.options if option.code == 119])
        self.assertEqual(len(found), 1)
        return found[0]

    def texts(self, layer: 'Any') -> 'list[Optional[bytes]]':
        """The text of each Domain Search name of ``layer``, as :func:`search_names` writes it."""
        return [None if name.name is None else name.name.encode()[:-1] for name in self.search(layer).names]

    def test_the_cases(self) -> None:
        # tshark 4.6.10: a pointer past itself followed, one 4 octets past it as looping.
        for data, expected in (
                (SEARCH_FORWARD, [b'a', b'a']),
                (SEARCH_LOOPED, [None, b'', b'', b'a']),
                (SEARCH_LOOPED_PAST, [None]),
                (b''.join(SEARCH_SPLIT), [b'b.a', b'', b'a']),
                (SEARCH_BACKWARD, [b'a', b'a']),
        ):
            with self.subTest(data=data.hex()):
                self.assertEqual(search_names(data), expected)

    def test_backward_pointers_read_silently(self) -> None:
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), self.mimic(value):
                with reported() as messages:
                    layer = self.parse(dhcp(SEARCH_BACKWARD))
                self.assertEqual((self.texts(layer), messages), ([b'a', b'a'], []))
                self.assertRebuilds(layer, [])

    def test_a_parse_warns_and_reads_on(self) -> None:
        from pcapkit.protocols.transport.udp.protocol import UDP

        for case, pieces, texts, at in (
                ('a pointer to the next name', [SEARCH_FORWARD], [b'a', b'a'], (0, 2)),
                ('to 4 octets past it', [SEARCH_LOOPED], [b'b.a', b'', b'', b'a'], (2, 6)),
                # Into the second instance: the offsets are the concatenated data's.
                ('split', SEARCH_SPLIT, [b'b.a', b'', b'a'], (2, 5)),
        ):
            expected = warned(at, prefix='DHCP: [Option 119]')
            with self.subTest(case=case), self.mimic(None):
                with reported() as messages:
                    layer = self.parse(dhcp(*pieces))
                self.assertEqual((self.texts(layer), messages), (texts, expected))
                self.assertRebuilds(layer, expected)
                with reported() as messages:
                    outer = UDP(self.datagram(dhcp(*pieces)))
                self.assertEqual((str(outer.protochain), messages), ('UDP:DHCP', expected))
                self.assertRebuilds(outer, expected)
        # Unset, a pointer past the data is malformed, and the option kept raw, quietly.
        with self.mimic(None), reported() as messages:
            self.assertEqual((self.search(self.parse(dhcp(SEARCH_LOOPED_PAST))), messages), (SEARCH_LOOPED_PAST, []))

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
        from pcapkit.utilities.exceptions import ProtocolError

        text = message(0, 2, prefix='DHCP: [Option 119]')
        with self.mimic(None):
            with reported():
                parsed = self.parse(dhcp(SEARCH_FORWARD))
            for case, build in (
                    ('octets', lambda: DHCPv4.from_fields(**fields(SEARCH_FORWARD))),
                    ('the class', lambda: DHCPv4(**fields(SEARCH_FORWARD))),
                    ('parsed data', lambda: DHCPv4.from_fields(options=parsed.info.options)),
                    # Refused, not kept as raw octets.
                    ('its fields', lambda: DHCPv4.from_fields(**fields(
                        {'names': [{'labels': (b'a',), 'literal': 0, 'pointer': 2}, 'a']}))),
            ):
                with self.subTest(call=case), reported():
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                        build()

    def test_wireshark_reads_and_builds_it_silently(self) -> None:
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
        from pcapkit.protocols.transport.udp.protocol import UDP

        for pieces in ([SEARCH_FORWARD], [SEARCH_LOOPED], [SEARCH_LOOPED_PAST], SEARCH_SPLIT):
            with self.subTest(pieces=[piece.hex() for piece in pieces]), self.mimic('wireshark'):
                with reported() as messages:
                    layer = self.parse(dhcp(*pieces))
                self.assertEqual((self.texts(layer), messages), (search_names(b''.join(pieces)), []))
                self.assertRebuilds(layer, [])
                with reported() as messages:
                    outer = UDP(self.datagram(dhcp(*pieces)))
                self.assertEqual((str(outer.protochain), messages), ('UDP:DHCP', []))
                self.assertRebuilds(outer, [])
                with reported() as messages:
                    made = DHCPv4.from_fields(**fields(*pieces))
                self.assertEqual((made.data.hex(), messages), (dhcp(*pieces).hex(), []))
        # The pointer past the data is not followed, and the labels are those before it.
        with self.mimic('wireshark'), reported():
            name = self.search(self.parse(dhcp(SEARCH_LOOPED_PAST))).names[0]
        self.assertEqual((name.name, name.labels, name.literal, name.pointer), (None, (b'b',), 1, 6))

    def test_dpkt_and_scapy_read_and_build_it_silently(self) -> None:
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4

        for value in ('dpkt', 'scapy'):
            for pieces in ([SEARCH_FORWARD], [SEARCH_LOOPED], SEARCH_SPLIT):
                with self.subTest(mimic=value, pieces=[piece.hex() for piece in pieces]), self.mimic(value):
                    with reported() as messages:
                        layer = self.parse(dhcp(*pieces))
                        made = DHCPv4.from_fields(**fields(*pieces))
                    self.assertEqual((made.data.hex(), messages), (dhcp(*pieces).hex(), []))
                    self.assertNotIn(None, self.texts(layer))
                    self.assertRebuilds(layer, [])

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_the_installed_dpkt_agrees(self) -> None:
        import dpkt

        for pieces in ([SEARCH_FORWARD], [SEARCH_LOOPED], SEARCH_SPLIT):
            with self.subTest(pieces=[piece.hex() for piece in pieces]):
                packet = dpkt.dhcp.DHCP(dhcp(*pieces))
                self.assertEqual([data for code, data in packet.opts if code == 119], pieces)
                self.assertEqual(bytes(packet), dhcp(*pieces))

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_agrees(self) -> None:
        from scapy.layers.dhcp import BOOTP, DHCP

        for pieces in ([SEARCH_FORWARD], [SEARCH_LOOPED], SEARCH_SPLIT):
            with self.subTest(pieces=[piece.hex() for piece in pieces]):
                packet = BOOTP(dhcp(*pieces))
                self.assertEqual([item[1] for item in packet[DHCP].options
                                  if isinstance(item, tuple) and item[0] == 119], pieces)
                self.assertEqual(bytes(packet), dhcp(*pieces))


if __name__ == '__main__':
    unittest.main()
