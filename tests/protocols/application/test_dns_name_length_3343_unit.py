# -*- coding: utf-8 -*-
"""A DNS name over 255 octets is warned of and refused, and under ``PCAPKIT_MIMIC=wireshark`` has no text.

GitHub issue #3343, after #3340 for DNSSL. RFC 1035 section 2.3.4 caps a name at 255
octets, and section 3.1 counts its label octets and label length octets. The cap
measures the name, not the octets where it is written: the labels its compression
pointers lead to count too, as section 4.1.4 makes a pointer stand for them. As ruled on
#3234, a length cap is a value rule:

* unset, a parse warns once per such name, the question's, an owner's or one an RDATA
  decodes to, and reads on, a rebuild warns and gives the octets back, and a
  construction is refused;
* under ``wireshark``, ``expand_dns_name`` in ``epan/dissectors/packet-dns.c`` names it
  ``<Name too long>``, with no expert info, so it is read and built silently, with no
  text;
* under ``dpkt``, ``unpack_name`` in ``dpkt/dns.py`` raises once a name's labels and
  their length octets pass 255, the root's octet uncounted: a name of 256 octets is read
  and built silently, and a longer one is refused;
* under ``scapy``, ``dns_get_str`` and ``dns_encode`` in ``scapy/layers/dns.py`` check no
  length, so it is read and built silently.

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
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import LONG, expand_dns_name

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at one
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Whether DPKT and Scapy are installed, for the tests holding them to the rows.
HAS_DPKT = importlib.util.find_spec('dpkt') is not None
HAS_SCAPY = importlib.util.find_spec('scapy') is not None


def label(size: int, octet: bytes = b'a') -> bytes:
    """A plain label of ``size`` octets."""
    return bytes([size]) + octet * size


def pointer(offset: int) -> bytes:
    """A compression pointer to ``offset``."""
    return struct.pack('!H', 0xC000 | offset)


#: A name of 255 octets, the most RFC 1035 section 2.3.4 allows.
AT_CAP = label(63) * 3 + label(61) + b'\x00'
#: A name of 256 octets, one past the cap, which DPKT reads.
PAST_CAP = label(63) * 3 + label(62) + b'\x00'
#: A name of 257 octets, the shortest DPKT refuses.
P257 = label(63) * 4 + b'\x00'
#: Five 63-octet labels: 321 octets, a 320-character name.
FIVE = label(63) * 5 + b'\x00'
#: A name well within the cap.
NET = b'\x03net\x00'
#: A name of 203 octets, the question a compressed owner points into.
Q203 = label(63) * 3 + label(9) + b'\x00'
#: Two 30-octet labels, then a pointer to :data:`Q203` at offset 12: 64 octets
#: where it is, and 265 with the labels it points to.
OWNER265 = label(30) * 2 + pointer(12)
#: Labels of 254 octets, then a pointer to the root octet of :data:`NET` at offset
#: 16: 256 octets where it is, but a 255-octet name.
OWNER255 = label(63) * 3 + label(61) + pointer(16)


def header(qdcount: int, ancount: int, ident: int = 0x3343) -> bytes:
    """A message header counting ``qdcount`` questions and ``ancount`` answers."""
    return struct.pack('!6H', ident, 0x8180 if ancount else 0x0100, qdcount, ancount, 0, 0)


def question(name: bytes, qtype: int = 1) -> bytes:
    """A question for ``name``, of class IN."""
    return name + struct.pack('!HH', qtype, 1)


def record(name: bytes, rtype: int, rdata: bytes) -> bytes:
    """A resource record of class IN and TTL 300."""
    return name + struct.pack('!HHIH', rtype, 1, 300, len(rdata)) + rdata


def query(name: bytes) -> bytes:
    """A query for ``name`` A."""
    return header(1, 0) + question(name)


def answer(qname: bytes, *records: bytes) -> bytes:
    """A response to a question for ``qname`` A, carrying ``records``."""
    return header(1, len(records)) + question(qname) + b''.join(records)


#: An A record owned by :data:`OWNER265`.
COMPRESSED = answer(Q203, record(OWNER265, 1, b'\x01\x02\x03\x04'))

#: Every RDATA name over the cap: NS, PTR, MX, SOA's MNAME and RNAME, SRV and CNAME.
RDATA_NAMES = answer(
    NET,
    record(pointer(12), 2, FIVE),
    record(pointer(12), 12, PAST_CAP),
    record(pointer(12), 15, b'\x00\x0a' + P257),
    record(pointer(12), 6, FIVE + PAST_CAP + bytes(20)),
    record(pointer(12), 33, bytes(6) + FIVE),
    record(pointer(12), 5, FIVE),
)


def text(name: bytes) -> str:
    """``name``'s labels in presentation form; every label here is plain ASCII."""
    from pcapkit.corekit.schema.domain_name import name_to_text, read_name

    return name_to_text(read_name(name, 0, follow=False)[0])


def message(octets: int) -> str:
    """The warning for a name of ``octets`` octets."""
    return f'DNS: invalid domain name: {octets} octets, over 255'


def warned(*octets: int) -> 'list[str]':
    """What :func:`~tests.protocols._rebuild.reported` collects for names of ``octets`` octets: logged, then warned."""
    return [f'logged: {message(size)}' for size in octets] + [f'warned: {message(size)}' for size in octets]


def wireshark_names(data: bytes) -> 'list[Optional[bytes | str]]':
    """Each name of ``data`` as ``expand_dns_name`` writes it, None for ``<Name too long>``.

    The questions', then each record's owner and the names of an NS, CNAME, SOA, PTR,
    MX or SRV RDATA, as ``dissect_dns_answer`` reads them.

    """
    found = []  # type: list[Optional[bytes | str]]

    def name(offset: int) -> int:
        written, _, used, _ = expand_dns_name(data, offset, 0)
        found.append(None if written == LONG else written)
        return offset + used

    counts = struct.unpack('!4H', data[4:12])
    pos = 12
    for _ in range(counts[0]):
        pos = name(pos) + 4
    for _ in range(sum(counts[1:])):
        pos = name(pos)
        rtype, _, _, rdlength = struct.unpack('!HHIH', data[pos:pos + 10])
        pos += 10
        if rtype in (2, 5, 12):
            name(pos)
        elif rtype == 6:
            name(name(pos))
        elif rtype in (15, 33):
            name(pos + (2 if rtype == 15 else 6))
        pos += rdlength
    return found


class TestDNSNameLength(unittest.TestCase):
    """Parse, rebuild and construction of a DNS name over 255 octets, under each ``PCAPKIT_MIMIC`` value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @contextlib.contextmanager
    def mimic(self, value: 'Optional[str]') -> 'Iterator[None]':
        """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
        from pcapkit.utilities import config

        with mock.patch.object(config, 'MIMIC', value):
            yield

    def parse(self, data: bytes, **kwargs: 'Any') -> 'Any':
        """``data`` parsed as a DNS message."""
        from pcapkit.protocols.application.dns.protocol import DNS

        return DNS(data, **kwargs)

    def datagram(self, data: bytes) -> bytes:
        """``data`` in a UDP datagram to port 53."""
        return struct.pack('!HHHH', 40000, 53, 8 + len(data), 0) + data

    def names(self, layer: 'Any') -> 'list[Any]':
        """The text of each name of ``layer``'s message, in the order :func:`wireshark_names` gives."""
        from pcapkit.protocols.application.dns.data import Name

        found = [entry.name for entry in layer.info.question]
        for entry in layer.info.answer:
            found.append(entry.name)
            found.extend(item for item in entry.rdata.values() if isinstance(item, Name))
        return [item.name for item in found]

    def assertRebuilds(self, layer: 'Any', expected: 'list[str]') -> None:  # pylint: disable=invalid-name
        """``layer`` rebuilt from its data model and its dict: its octets and info, reporting ``expected``."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path):
                with reported() as messages:
                    rebuilt = type(layer).from_data(data)
                self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages),
                                 (layer.data.hex(), layer.info, expected))

    def test_the_cap_and_the_cases(self) -> None:
        from pcapkit.protocols.application.dns.const import NAME_LIMIT

        self.assertEqual(NAME_LIMIT, 255)
        self.assertEqual((len(AT_CAP), len(PAST_CAP), len(P257), len(FIVE), len(Q203)), (255, 256, 257, 321, 203))
        self.assertEqual((len(OWNER265), len(OWNER255)), (64, 256))
        self.assertEqual(len(text(FIVE)), 320)
        # tshark 4.6.10: the 255-octet names in full, the longer ones as <Name too long>.
        for data, expected in (
                (query(AT_CAP), [text(AT_CAP)[:-1].encode()]),
                (query(PAST_CAP), [None]),
                (COMPRESSED, [text(Q203)[:-1].encode(), None]),
                # The labels of AT_CAP, then a pointer to a root label.
                (answer(NET, record(OWNER255, 1, bytes(4))), [b'net', text(AT_CAP)[:-1].encode()]),
                (RDATA_NAMES, [b'net'] + [b'net', None] * 3 + [b'net', None, None, b'net', None, b'net', None]),
        ):
            with self.subTest(data=data.hex()):
                self.assertEqual(wireshark_names(data), expected)

    def test_a_name_at_the_cap_reads_silently(self) -> None:
        from pcapkit.protocols.application.dns.protocol import DNS

        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            for case, data, made in (
                    ('a question', query(AT_CAP), lambda: DNS.from_fields(id=0x3343, rd=True,
                                                                         question=[{'name': text(AT_CAP)}])),
                    # 256 octets where it is, but the pointer stands for the root label alone.
                    ('an owner', answer(NET, record(OWNER255, 1, bytes(4))), None),
            ):
                with self.subTest(mimic=value, case=case), self.mimic(value):
                    with reported() as messages:
                        layer = self.parse(data)
                    self.assertEqual((self.names(layer)[-1], messages), (text(AT_CAP), []))
                    self.assertRebuilds(layer, [])
                    if made is not None:
                        with reported() as messages:
                            built = made()
                        self.assertEqual((built.data.hex(), messages), (data.hex(), []))

    def test_a_parse_warns_and_reads_on(self) -> None:
        from pcapkit.protocols.transport.udp.protocol import UDP

        for case, data, sizes in (
                ('a question of 256 octets', query(PAST_CAP), (256,)),
                ('a question of 321 octets', query(FIVE), (321,)),
                # 64 octets where it is: the labels it points to count.
                ('a compressed owner', COMPRESSED, (265,)),
                ('every RDATA name', RDATA_NAMES, (321, 256, 257, 321, 256, 321, 321)),
                # Warned of once per name.
                ('two names', answer(FIVE, record(PAST_CAP, 1, bytes(4))), (321, 256)),
        ):
            with self.subTest(case=case), self.mimic(None):
                with reported() as messages:
                    layer = self.parse(data)
                self.assertEqual(messages, warned(*sizes))
                self.assertEqual([item is None for item in self.names(layer)],
                                 [False] * len(wireshark_names(data)))
                self.assertRebuilds(layer, warned(*sizes))
                # The RDATA is decoded, not kept raw.
                self.assertFalse(any(isinstance(entry.rdata, bytes) for entry in layer.info.answer))
                # Behind UDP, it decodes too.
                with reported() as messages:
                    outer = UDP(self.datagram(data))
                self.assertEqual((str(outer.protochain), messages), ('UDP:DNS', warned(*sizes)))
                self.assertRebuilds(outer, warned(*sizes))
        # Over TCP, framed, too.
        with self.mimic(None):
            with reported() as messages:
                layer = self.parse(struct.pack('!H', len(query(FIVE))) + query(FIVE))
            self.assertEqual((layer.info.length, messages), (len(query(FIVE)), warned(321)))
            self.assertRebuilds(layer, warned(321))

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.const.dns.rr_type import RRType
        from pcapkit.protocols.application.dns.protocol import DNS
        from pcapkit.utilities.exceptions import ProtocolError

        with self.mimic(None):
            with reported():
                parsed = self.parse(answer(FIVE, record(pointer(12), 5, NET)))
            name = parsed.info.question[0].name
            long = 'a' * 30 + '.' + 'a' * 30 + '.' + text(Q203)
            for case, size, build in (
                    ('a name', 321, lambda: DNS.from_fields(question=[{'name': text(FIVE)}])),
                    ('its labels', 321, lambda: DNS.from_fields(question=[{'name': name.labels}])),
                    ('a Name', 321, lambda: DNS.from_fields(answer=[{'name': name, 'rdata': bytes(4)}])),
                    ('the class', 256, lambda: DNS(question=[{'name': text(PAST_CAP)}])),
                    ('parsed data', 321, lambda: DNS.from_fields(qr=True, question=parsed.info.question,
                                                                 answer=parsed.info.answer)),
                    # 64 octets once compressed, but the name is 265.
                    ('compressed', 265, lambda: DNS.from_fields(compress=True, question=[{'name': text(Q203)}],
                                                                answer=[{'name': long, 'rdata': bytes(4)}])),
                    # Refused, not kept as raw RDATA.
                    ('an RDATA name', 321, lambda: DNS.from_fields(answer=[{'name': 'net', 'type': RRType.CNAME,
                                                                            'rdata': {'cname': text(FIVE)}}])),
            ):
                with self.subTest(call=case), reported():
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message(size))}$'):
                        build()

    def test_wireshark_reads_it_silently_with_no_text(self) -> None:
        from pcapkit.protocols.transport.udp.protocol import UDP

        for case, data in (
                ('a question of 256 octets', query(PAST_CAP)),
                ('a question of 321 octets', query(FIVE)),
                ('a compressed owner', COMPRESSED),
                ('every RDATA name', RDATA_NAMES),
        ):
            with self.subTest(case=case), self.mimic('wireshark'):
                with reported() as messages:
                    layer = self.parse(data)
                self.assertEqual(messages, [])
                self.assertEqual([item if item is None else item.encode()[:-1] for item in self.names(layer)],
                                 wireshark_names(data))
                self.assertRebuilds(layer, [])
                with reported() as messages:
                    outer = UDP(self.datagram(data))
                self.assertEqual((str(outer.protochain), messages), ('UDP:DNS', []))
                self.assertRebuilds(outer, [])
        # The labels and the compression are kept.
        with self.mimic('wireshark'), reported():
            name = self.parse(COMPRESSED).info.answer[0].name
        self.assertEqual((name.name, name.labels, name.literal, name.pointer),
                         (None, (b'a' * 30,) * 2 + (b'a' * 63,) * 3 + (b'a' * 9,), 2, 12))

    def test_wireshark_builds_it(self) -> None:
        from pcapkit.protocols.application.dns.data import Name
        from pcapkit.protocols.application.dns.protocol import DNS

        labels = (b'a' * 63,) * 5
        with self.mimic('wireshark'):
            for given in (text(FIVE), labels, Name(name=None, labels=labels, literal=5, pointer=None),
                          {'name': None, 'labels': labels}):
                with self.subTest(given=type(given).__name__):
                    with reported() as messages:
                        made = DNS.from_fields(id=0x3343, rd=True, question=[{'name': given}])
                    self.assertEqual((made.data.hex(), made.info.question[0].name.name, messages),
                                     (query(FIVE).hex(), None, []))
                    self.assertRebuilds(made, [])

    def test_dpkt_reads_256_octets_and_refuses_longer(self) -> None:
        from pcapkit.protocols.application.dns.protocol import DNS
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        with self.mimic('dpkt'):
            with reported() as messages:
                layer = self.parse(query(PAST_CAP))
                made = DNS.from_fields(id=0x3343, rd=True, question=[{'name': text(PAST_CAP)}])
            self.assertEqual((self.names(layer), made.data.hex(), messages),
                             ([text(PAST_CAP)], query(PAST_CAP).hex(), []))
            self.assertRebuilds(layer, [])

            for case, data, size in (
                    ('257 octets', query(P257), 257),
                    ('321 octets', query(FIVE), 321),
                    ('a compressed owner', COMPRESSED, 265),
                    ('an RDATA name', answer(NET, record(pointer(12), 5, P257)), 257),
            ):
                with self.subTest(case=case):
                    with CaughtByCaller(ProtocolError), reported():
                        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message(size))}$'):
                            self.parse(data)
                    # Behind UDP, the refusal is quiet, and the message kept raw.
                    with reported() as messages:
                        outer = UDP(self.datagram(data))
                    self.assertEqual((str(outer.protochain), messages), ('UDP:Raw', []))
            with reported(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message(257))}$'):
                DNS.from_fields(question=[{'name': text(P257)}])

        # A rebuild of what a parse read unset is warned of, not refused.
        with self.mimic(None), reported():
            layer = self.parse(query(FIVE))
        with self.mimic('dpkt'):
            self.assertRebuilds(layer, warned(321))

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_the_installed_dpkt_agrees(self) -> None:
        import dpkt

        self.assertEqual(dpkt.dns.DNS(query(PAST_CAP)).qd[0].name, text(PAST_CAP)[:-1])
        for data in (query(P257), query(FIVE), COMPRESSED, answer(NET, record(pointer(12), 5, P257))):
            with self.subTest(data=data.hex()), self.assertRaisesRegex(dpkt.UnpackError, 'name longer than 255'):
                dpkt.dns.DNS(data)

    def test_scapy_reads_and_builds_it_silently(self) -> None:
        from pcapkit.protocols.application.dns.protocol import DNS

        with self.mimic('scapy'):
            for data in (query(FIVE), COMPRESSED, RDATA_NAMES):
                with self.subTest(data=data.hex()):
                    with reported() as messages:
                        layer = self.parse(data)
                    self.assertEqual(messages, [])
                    self.assertNotIn(None, self.names(layer))
                    self.assertRebuilds(layer, [])
            with reported() as messages:
                made = DNS.from_fields(id=0x3343, rd=True, question=[{'name': text(FIVE)}])
            self.assertEqual((made.data.hex(), made.info.question[0].name.name, messages),
                             (query(FIVE).hex(), text(FIVE), []))

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_agrees(self) -> None:
        from scapy.layers.dns import DNS, DNSQR

        packet = DNS(COMPRESSED)
        self.assertEqual((packet.qd[0].qname, packet.an[0].rrname),
                         (text(Q203).encode(), ('a' * 30 + '.' + 'a' * 30 + '.' + text(Q203)).encode()))
        self.assertEqual(DNS(RDATA_NAMES).an[5].rdata, text(FIVE).encode())
        self.assertEqual(bytes(DNSQR(qname=text(FIVE))), question(FIVE))

    def test_the_oracle(self) -> None:
        """Random names around the cap, compressed or not, held to the port of ``expand_dns_name``, to the cap,
        and to the installed DPKT."""
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        rng = random.Random(3343)
        seen = set()
        for _ in range(200):
            target, qname = rng.randint(2, 300), b''
            while len(qname) + 1 < target:
                qname += label(rng.randint(1, min(63, max(1, target - len(qname) - 2))), b'q')
            qname += b'\x00'
            owner = b''.join(label(rng.randint(1, 63), b'o') for _ in range(rng.randint(0, 4)))
            compressed = rng.random() < 0.5
            data = answer(qname, record(owner + (pointer(12) if compressed else b'\x00'), 1, bytes(4)))
            over = [size for size in (len(qname), len(owner) + (len(qname) if compressed else 1)) if size > 255]
            seen.add(bool(over))
            with self.subTest(data=data.hex()):
                with self.mimic('wireshark'), reported() as messages:
                    layer = self.parse(data)
                self.assertEqual(messages, [])
                self.assertEqual([item if item is None else item.encode()[:-1] for item in self.names(layer)],
                                 wireshark_names(data))
                with self.mimic(None), reported() as messages:
                    self.parse(data)
                self.assertEqual(messages, warned(*over))
                if HAS_DPKT:
                    import dpkt

                    try:
                        dpkt.dns.DNS(data)
                    except dpkt.UnpackError:
                        expected = 'refused'
                    else:
                        expected = 'read'
                    with self.mimic('dpkt'), CaughtByCaller(ProtocolError), reported() as messages:
                        try:
                            self.parse(data)
                        except ProtocolError:
                            outcome = 'refused'
                        else:
                            outcome = 'read'
                    self.assertEqual((outcome, messages), (expected, []))
        self.assertEqual(seen, {False, True})


if __name__ == '__main__':
    unittest.main()
