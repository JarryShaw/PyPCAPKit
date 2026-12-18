# -*- coding: utf-8 -*-
"""ICMPv6 reads and makes the Node Information Query and Reply, types 139 and 140. C.f. #3753.

RFC 4620 section 4 gives both one format, a Qtype, Flags and a Nonce, then Data that a
Query's Code and a successful Reply's Qtype lay out: a Subject address or name, a TTL and
names (section 6.2), or addresses each after a TTL (sections 6.3 and 6.4), so a Query
construction whose Subject the Code does not declare is refused. A value rule warns on a
parse and a rebuild and is refused on a construction (#3234), and a structural one keeps
the message as ``Raw`` behind IPv6; under ``PCAPKIT_MIMIC`` each site follows its engine as
the Mimic Mode table of the ICMPv6 page has it. Each value reads a Query or a Reply cut short
of its Nonce's end in a fresh interpreter under it, as Scapy 2.8.0 does under ``scapy``.

"""
from __future__ import annotations

import functools
import io
import ipaddress
import json
import os
import re
import subprocess  # nosec: B404
import sys
import unittest
from typing import TYPE_CHECKING

from tests._support import (HAS_SCAPY, ROOT, VALUES, collect_protocol_warnings, mimic,
                            scale_timeout, skip_unless_pinned)
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

NONCE = bytes(range(1, 9))
V6, V4 = ipaddress.ip_address('2001:db8::1'), ipaddress.ip_address('192.0.2.1')
#: A zero TTL, and a fully-qualified name (RFC 4620 sections 4 and 6.2).
T0, FQDN = bytes(4), b'\x03foo\x07example\x00'
#: A name of five 63-octet labels, 321 octets in all (RFC 1035 section 2.3.4).
LONG = b''.join(b'\x3f' + b'a' * 63 for _ in range(5)) + b'\x00'
QUERY, REPLY = 'ICMPv6: [TypeNo 139]', 'ICMPv6: [TypeNo 140]'


def message(kind: int, code: int, qtype: int, data: bytes = b'', flags: int = 0) -> bytes:
    """A Node Information message of ``kind`` and a zero checksum (RFC 4620 section 4)."""
    return bytes([kind, code, 0, 0]) + qtype.to_bytes(2, 'big') + flags.to_bytes(2, 'big') + NONCE + data


def frame(packet: bytes, length: int) -> bytes:
    """An IPv6 header carrying ICMPv6 and declaring ``length`` payload octets, then ``packet``."""
    return (bytes.fromhex('60000000') + length.to_bytes(2, 'big') + bytes([58, 255])
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + packet)


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6(io.BytesIO(packet), len(packet))


def names(body: 'Any') -> 'tuple[Optional[str], ...]':
    """The text of each name of a Reply."""
    return tuple(item.name for item in body.names)


#: A Query of each Subject, and a NOOP Query (RFC 4620 sections 4 and 6.1).
FRAMES = {
    'name': message(139, 1, 2, FQDN),
    'NOOP': message(139, 1, 0),
    'IPv6': message(139, 0, 3, V6.packed),
    'IPv4': message(139, 2, 4, V4.packed),
}
#: A successful Reply of each Qtype, and a Reply of Code 1 and of Code 2 (RFC 4620 sections 4 and 6).
REPLIES = {
    'names': message(140, 0, 2, T0 + FQDN),
    'addresses': message(140, 0, 3, T0 + V6.packed),
    'IPv4 addresses': message(140, 0, 4, T0 + V4.packed),
    'NOOP Reply': message(140, 0, 0),
    'refused': message(140, 1, 2),
    'unknown': message(140, 2, 3),
}


def readings() -> 'dict[str, Any]':
    """Each cut of :data:`FRAMES` and :data:`REPLIES` as the ``PCAPKIT_MIMIC`` in force reads it.

    ``<case>:<cut>:<declared>`` is the cut behind IPv6 declaring ``declared`` octets: its payload's
    class and octets, whether that reads short and what it rebuilds as, what the read and the
    rebuilds report, and whether the frame rebuilds byte-exactly. ``<case>:<cut>`` is the cut on its
    own, and ``model:<case>:<cut>`` what the data models unset reads of it rebuild as.

    """
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    from pcapkit.protocols.internet.ipv6.protocol import IPv6
    from pcapkit.utilities.exceptions import ProtocolError

    def rebuilt(layer: 'Any') -> 'list[Any]':
        """``layer`` rebuilt from its data model and from :obj:`dict`: the octets, and whether its model is the same."""
        return [[bytes(again).hex(), again.info == layer.info]
                for again in (ICMPv6.from_data(layer.info), ICMPv6.from_data(layer.info.to_dict()))]

    rows = {}  # type: dict[str, Any]
    for case, whole in {**FRAMES, **REPLIES}.items():
        for cut in range(1, len(whole) + 1):
            part = whole[:cut]
            for declared in sorted({len(whole), cut}):
                octets = frame(part, declared)
                with reported() as messages:
                    packet = IPv6(io.BytesIO(octets), len(octets))
                    again = IPv6.from_data(packet.info)
                    layer, icmpv6 = packet.payload, isinstance(packet.payload, ICMPv6)
                    row = {'payload': type(layer).__name__, 'octets': bytes(layer).hex(),
                           'short': layer.info.get('__short_read__') is not None if icmpv6 else None,
                           'rebuilt': rebuilt(layer) if icmpv6 else [],
                           'frame': bytes(again) == octets and again.info == packet.info}
                rows[f'{case}:{cut}:{declared}'] = {**row, 'reported': messages}
            try:
                with reported() as messages:
                    layer = ICMPv6(io.BytesIO(part), len(part))
                    row = {'refused': None, 'short': layer.info.get('__short_read__') is not None,
                           'rebuilt': rebuilt(layer)}
            except ProtocolError as error:
                # a refusal that reaches the caller is loud, as any is
                rows[f'{case}:{cut}'] = {'refused': str(error)}
            else:
                rows[f'{case}:{cut}'] = {**row, 'reported': messages}
        for cut in range(4, len(whole)):
            octets = frame(whole[:cut], len(whole))
            with mimic(None):
                packet = IPv6(io.BytesIO(octets), len(octets))
                # on its own, a message holding its Nonce is not cut
                models = [packet.payload] + ([ICMPv6(io.BytesIO(whole[:cut]), cut)] if cut < 16 else [])
            with reported() as messages:
                again = IPv6.from_data(packet.info)
                row = {'rebuilt': [pair for model in models for pair in rebuilt(model)],
                       'reread': type(again.payload).__name__, 'frame': bytes(again) == octets}
            rows[f'model:{case}:{cut}'] = {**row, 'reported': messages}
    return rows


#: What :func:`child` runs: a cold ``import pcapkit`` from this tree under the ``PCAPKIT_MIMIC``
#: it is given, then :func:`readings`.
CHILD = f'''
import json, os, sys

import pcapkit
from pcapkit.utilities import config

assert os.path.dirname(pcapkit.__file__) == {str(ROOT / 'pcapkit')!r}, pcapkit.__file__
assert config.MIMIC == json.loads(sys.argv[1]), config.MIMIC

from tests.protocols.internet.test_icmpv6_node_information_3753_unit import readings

print(json.dumps(readings()))
'''


@functools.lru_cache(maxsize=None)
def child(value: 'Optional[str]') -> 'dict[str, Any]':
    """:func:`readings` in a fresh interpreter, ``PCAPKIT_MIMIC`` set to ``value``, or unset for :data:`None`."""
    environ = dict(os.environ)
    environ.pop('PYTHONSAFEPATH', None)
    environ.pop('PCAPKIT_MIMIC', None)
    if value is not None:
        environ['PCAPKIT_MIMIC'] = value
    environ['PYTHONPATH'] = os.pathsep.join(
        [str(ROOT), environ['PYTHONPATH']] if environ.get('PYTHONPATH') else [str(ROOT)])
    result = subprocess.run([sys.executable, '-c', CHILD, json.dumps(value)],  # nosec: B603
                            cwd=str(ROOT), env=environ, capture_output=True, text=True,
                            timeout=scale_timeout(300), check=False)
    if result.returncode:
        raise AssertionError(f'child exited {result.returncode}:\n{result.stderr}')
    return json.loads(result.stdout.splitlines()[-1])


class NodeInformationTestCase(unittest.TestCase):
    """Helpers: a parse, its rebuild and a fresh construction, or a refusal."""

    def reads(self, packet: bytes, *warned: str) -> 'Any':
        """``packet`` parses warning ``warned`` and rebuilds byte-exactly warning it again; a fresh
        construction is refused the first of them, or builds ``packet`` silently."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        with collect_protocol_warnings() as messages:
            body = parse(packet).info
        self.assertEqual(messages, list(warned))
        with collect_protocol_warnings() as messages:
            rebuilt = ICMPv6.from_data(body)
        self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), list(warned)))
        with collect_protocol_warnings() as messages:
            if warned:
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warned[0])}$'):
                    ICMPv6.from_fields(type=body.type, code=body.code, body=body)
            else:
                made = ICMPv6.from_fields(type=body.type, code=body.code, body=body)
                self.assertEqual(made.data.hex(), packet.hex())
        return body

    def behind(self, part: bytes, length: int) -> 'Any':
        """``part`` read behind IPv6 declaring ``length`` octets, silently, its frame rebuilt byte-exactly."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        octets = frame(part, length)
        with collect_protocol_warnings() as messages:
            packet = IPv6(io.BytesIO(octets), len(octets))
            again = IPv6.from_data(packet.info)
        self.assertEqual((bytes(again).hex(), again.info, messages), (octets.hex(), packet.info, []))
        return packet.payload

    def refused(self, packet: bytes) -> None:
        """``packet`` is refused, so kept as ``Raw`` behind IPv6."""
        from pcapkit.protocols.misc.raw.protocol import Raw

        layer = self.behind(packet, len(packet))
        self.assertIsInstance(layer, Raw)
        self.assertEqual(bytes(layer).hex(), packet.hex())


class QueryTests(NodeInformationTestCase):
    """The Query, its Subject as its Code declares it."""

    def test_each_subject_reads_rebuilds_and_is_made(self) -> None:
        for case, packet, subject, data in (
                ('IPv6', message(139, 0, 3, V6.packed + b'xy', 0x22), V6, b'xy'),
                ('IPv4', message(139, 2, 4, V4.packed, 0x02), V4, b''),
                ('name', message(139, 1, 2, FQDN), 'foo.example.', b''),
                ('single-component name', message(139, 1, 2, b'\x03foo\x00\x00'), 'foo', b''),
                ('no name', message(139, 1, 2), None, b''),
                # RFC 4620 section 6.1: a NOOP's Code is ignored.
                ('NOOP', message(139, 0, 0, V6.packed), None, V6.packed),
                ('Code 3', message(139, 3, 2, b'abcd'), None, b'abcd'),
        ):
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value):
                    body = self.reads(packet)
                    self.assertEqual((getattr(body.subject, 'name', body.subject), body.data, body.nonce),
                                     (subject, data, NONCE))

    def test_the_flags_its_qtype_defines(self) -> None:
        # RFC 4620 sections 6.3 and 6.4: a Query defines no T flag, and the others are kept as read,
        # reserved bits set (#3808).
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        fields = ('g_flag', 's_flag', 'l_flag', 'c_flag', 'a_flag')
        for qtype, flags, unused in ((3, (True,) * 5, 0xFFC1), (4, (None,) * 4 + (True,), 0xFFFD),
                                     (2, (None,) * 5, 0xFFFF)):
            with self.subTest(qtype=qtype):
                body = self.reads(message(139, 1, qtype, flags=0xFFFF),
                                  f'{QUERY} invalid unused: reserved bits {unused:#x}, not 0')
                self.assertEqual((tuple(body[name] for name in fields), body.unused), (flags, unused))
        made = ICMPv6.from_fields(type=139, code=0, body={'qtype': 3, 's_flag': True, 'nonce': NONCE, 'subject': V6})
        self.assertEqual(made.data.hex(), message(139, 0, 3, V6.packed, 0x10).hex())
        for body, error in (({'qtype': 2, 'g_flag': True}, 'invalid g_flag: Qtype 2 defines no such flag'),
                            ({'qtype': 3, 'unused': 0x20}, 'invalid unused: 0x0020 holds a flag Qtype 3 defines'),
                            ({'qtype': 3, 'unused': 1 << 16}, 'invalid unused: 65536')):
            with self.subTest(body=body), self.assertRaisesRegex(ProtocolError, f'^ICMPv6: {re.escape(error)}$'):
                ICMPv6.from_fields(type=139, code=1, body=body)

    def test_a_query_is_made_from_its_fields(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for subject, data in (('foo.example.', FQDN), ('foo', b'\x03foo\x00\x00')):
            with self.subTest(subject=subject):
                made = ICMPv6.from_fields(type=139, code=1, body={'qtype': 2, 'nonce': NONCE, 'subject': subject})
                self.assertEqual(made.data.hex(), message(139, 1, 2, data).hex())
        for body, error in (
                ({'qtype': 2, 'subject': {'labels': (b'a', b'b'), 'qualified': False}},
                 'ICMPv6: invalid name: single-component but 2 label(s) and pointer None'),
                ({'qtype': 2, 'subject': 5}, "ICMPv6: invalid name type: <class 'int'>"),
                # RFC 4620 section 4: a Query's name holds no pointer.
                ({'qtype': 2, 'subject': {'labels': (b'foo', b'example'), 'literal': 1, 'pointer': 6},
                  'data': b'\x07example\x00'}, f'{QUERY} invalid Subject Name: compression pointer'),
        ):
            with self.subTest(body=body), self.assertRaisesRegex(ProtocolError, f'^{re.escape(error)}$'):
                ICMPv6.from_fields(type=139, code=1, body=body)

    def test_a_subject_its_code_does_not_declare_is_refused(self) -> None:
        # RFC 4620 section 4: Code 0 declares an IPv6 address, 1 a name or none, and 2 an IPv4 address; section
        # 6.1: a NOOP Query has no Data.
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        parsed = parse(message(139, 0, 3, V6.packed)).info
        for code, body, error in (
                (2, {'qtype': 3, 'subject': V6}, 'an IPv6 address, where Code 2 declares an IPv4 address'),
                (2, {'qtype': 3, 'subject': 'foo'}, 'a name, where Code 2 declares an IPv4 address'),
                (0, {'qtype': 4, 'subject': V4}, 'an IPv4 address, where Code 0 declares an IPv6 address'),
                (0, {'qtype': 2, 'subject': 'foo.example.'}, 'a name, where Code 0 declares an IPv6 address'),
                (1, {'qtype': 3, 'subject': V6}, 'an IPv6 address, where Code 1 declares a name'),
                (1, {'qtype': 4, 'subject': V4}, 'an IPv4 address, where Code 1 declares a name'),
                (3, {'qtype': 2, 'subject': 'foo'}, 'a name, where Code 3 declares none'),
                (1, {'qtype': 0, 'subject': 'foo'}, 'a name, where a NOOP Query holds none'),
                (0, {'qtype': 0, 'subject': V6}, 'an IPv6 address, where a NOOP Query holds none'),
                (2, parsed, 'an IPv6 address, where Code 2 declares an IPv4 address'),
        ):
            for value in VALUES:
                with self.subTest(code=code, body=body, mimic=value), mimic(value), self.assertRaisesRegex(
                        ProtocolError, f'^{re.escape(f"{QUERY} invalid Subject: {error}")}$'):
                    ICMPv6.from_fields(type=139, code=code, body=body)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                made = ICMPv6.from_fields(type=139, code=1, body={'qtype': 0, 'nonce': NONCE})
                self.assertEqual(made.data.hex(), message(139, 1, 0).hex())

    def test_a_subject_short_of_its_address(self) -> None:
        for packet in (message(139, 0, 3, V6.packed[:8]), message(139, 2, 4, V4.packed[:2]),
                       message(139, 0, 3), message(139, 2, 4)):
            for value in VALUES:
                with self.subTest(packet=packet.hex(), mimic=value), mimic(value):
                    # dissect_nodeinfo reads no Subject of a Query with no Data.
                    if value == 'wireshark' and len(packet) == 16:
                        self.assertIsNone(self.reads(packet).subject)
                    else:
                        self.refused(packet)

    def test_a_compressed_or_long_subject_name(self) -> None:
        # RFC 4620 section 4: "DNS name compression MUST NOT be used" in a Query.
        compressed = message(139, 1, 2, b'\x03foo\xc0\x06\x07example\x00')
        long = message(139, 1, 2, LONG)
        for value in VALUES:
            strict = value in (None, 'dpkt')
            with self.subTest(mimic=value), mimic(value):
                warned = [f'{QUERY} invalid Subject Name: compression pointer'] if strict else []
                self.assertEqual(self.reads(compressed, *warned).subject.name, 'foo.example.')
                warned = [f'{QUERY} invalid name: 321 octets, over 255'] if strict else []
                subject = self.reads(long, *warned).subject
                self.assertEqual(subject.name, None if value == 'wireshark' else ('a' * 63 + '.') * 5)

    def test_a_name_unset_refuses(self) -> None:
        # A pointer loop, a label past the Data, and a bitstring label (RFC 1035 section 3.1).
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for case, data, kept in (('loop', b'\x03foo\xc0\x04', ('wireshark',)), ('past', b'\x03foo\x07exa', ()),
                                 ('bitstring', b'\x41\x08\xab\x00', ())):
            packet = message(139, 1, 2, data)
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value):
                    if value == 'scapy':
                        body = self.reads(packet)
                        self.assertEqual((body.subject, body.data), (None, data))
                        # the refusal it catches is quiet, on a parse and a rebuild (#2588)
                        with reported() as messages:
                            ICMPv6.from_data(parse(packet).info)
                        self.assertEqual(messages, [])
                    elif value in kept:
                        self.assertIsNone(self.reads(packet).subject.name)
                    else:
                        self.refused(packet)

    def test_a_cut_name_unset_refuses_rebuilds_as_captured(self) -> None:
        # A capture cut is a short read, which rebuilds as captured behind IPv6 too (#2880), at any octet of a
        # pointer loop, a label past the Data or a reserved label type; whole, each reads as
        # ``test_a_name_unset_refuses`` has its kind read (#3875).
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for case, data in (('loop', b'\xc0\x00\x00\x00'), ('past', b'\x09abc'), ('reserved', b'\x80\xab\x00')):
            packet = message(139, 1, 2, data)
            for cut in range(17, len(packet) + 1):
                for value in VALUES:
                    with self.subTest(case=case, cut=cut, mimic=value), mimic(value):
                        if cut < len(packet):
                            layer = self.behind(packet[:cut], len(packet))
                            self.assertIsInstance(layer, ICMPv6)
                            held = packet[16:cut] + bytes(len(packet) - cut)
                            self.assertEqual((layer.info.subject, layer.info.data), (None, held))
                            self.assertEqual(ICMPv6.from_data(layer.info).data.hex(), packet[:cut].hex())
                        elif value == 'scapy':
                            body = self.reads(packet)
                            self.assertEqual((body.subject, body.data), (None, data))
                        elif value == 'wireshark' and case == 'loop':
                            self.assertIsNone(self.reads(packet).subject.name)
                        else:
                            self.refused(packet)

    def test_scapy_reads_another_qtype_as_raw(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for qtype in (1, 5, 300):
            packet = message(139, 0, qtype, V6.packed)
            with self.subTest(qtype=qtype), mimic('scapy'):
                self.refused(packet)
                error = f'{QUERY} Qtype {qtype} refused, as Scapy reads it'
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(error)}$'):
                    ICMPv6.from_fields(type=139, code=1, body={'qtype': qtype})
            with self.subTest(qtype=qtype, mimic=None):
                self.assertEqual(self.reads(packet).subject, V6)


class ReplyTests(NodeInformationTestCase):
    """The Reply, its Data as a successful one's Qtype lays it out."""

    def test_a_node_name_reply(self) -> None:
        # RFC 4620 section 6.2: pointers count from the Data field's first octet, the TTL's.
        cases = {
            'pointer to Data octet 8': (T0 + FQDN + b'\x03bar\xc0\x08', ('foo.example.', 'bar.example.'), b'',
                                        None),
            'pointer to Data octet 4': (T0 + FQDN + b'\x03bar\xc0\x04', ('foo.example.', 'bar.foo.example.'),
                                        b'', (('foo.example.', None), b'')),
            'single-component': (T0 + b'\x03foo\x00\x00\x03bar\x03com\x00', ('foo', 'bar.com.'), b'',
                                 (('foo.',), b'\x00\x03bar\x03com\x00')),
            'zeros past a name': (T0 + b'\x03foo\x03com\x00\x00\x00', ('foo.com.', '.', '.'), b'',
                                  (('foo.com.',), b'\x00\x00')),
            'a TTL alone': (T0, (), b'', ((), b'')),
        }
        for case, (data, read, rest, wireshark) in cases.items():
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value):
                    packet = message(140, 0, 2, data)
                    if value == 'wireshark' and wireshark is None:
                        self.refused(packet)
                        continue
                    body = self.reads(packet)
                    expected = wireshark if value == 'wireshark' else (read, rest)
                    self.assertEqual((body.ttl, names(body), body.data), (0, *expected))

    def test_a_node_name_reply_ttl(self) -> None:
        # RFC 4620 section 6.2: the TTL "MUST be zero"; Scapy reads a short one as ``Raw``.
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        five = message(140, 0, 2, b'\x00\x00\x00\x05' + FQDN)
        for value in VALUES:
            accepts = value in ('wireshark', 'scapy')
            with self.subTest(mimic=value), mimic(value):
                body = self.reads(five, *([] if accepts else [f'{REPLY} invalid TTL: 5, not 0']))
                self.assertEqual((body.ttl, names(body)), (5, ('foo.example.',)))
                fields = {'qtype': 2, 'ttl': 5, 'names': ['foo.example.'], 'nonce': NONCE}
                if accepts:
                    self.assertEqual(ICMPv6.from_fields(type=140, code=0, body=fields).data.hex(), five.hex())
                else:
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(f"{REPLY} invalid TTL: 5, not 0")}$'):
                        ICMPv6.from_fields(type=140, code=0, body=fields)
                self.assertIsNone(self.reads(message(140, 0, 2)).ttl)
                packet = message(140, 0, 2, b'\x00\x00')
                if value == 'scapy':
                    body = self.reads(packet)
                    self.assertEqual((body.ttl, body.data), (None, b'\x00\x00'))
                else:
                    self.refused(packet)

    def test_a_cut_node_name_reply_rebuilds_as_captured(self) -> None:
        # A capture cut is a short read, which rebuilds as captured (#2880), a Data short of its TTL or a name the
        # others refuse included; a fresh construction of the first stays refused, but under ``scapy``.
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for case, data, cut in (('1 octet', b'\x00', 12), ('2 octets', b'\x00\x00', 12),
                                ('3 octets', b'\x00\x00\x00', 12), ('loop', T0 + b'\x03foo\xc0\x08\x00', 26),
                                ('past', T0 + b'\x03foo\x07exa', 26), ('bitstring', T0 + b'\x41\x08\xab\x00', 22)):
            packet = message(140, 0, 2, data)
            held = packet[16:cut] + bytes(len(packet) - max(cut, 16))
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value):
                    layer = self.behind(packet[:cut], len(packet))
                    self.assertIsInstance(layer, ICMPv6)
                    # Scapy 2.8.0 reads the TTL it holds, and keeps the name it fails to read as its octets
                    read = (0, (), held[4:]) if value == 'scapy' and cut >= 20 else (None, (), held)
                    self.assertEqual((layer.info.ttl, layer.info.names, layer.info.data), read)
                    self.assertEqual(ICMPv6.from_data(layer.info).data.hex(), packet[:cut].hex())
        for size in (1, 2, 3):
            fields, made = {'qtype': 2, 'nonce': NONCE, 'data': bytes(size)}, message(140, 0, 2, bytes(size))
            for value in VALUES:
                with self.subTest(size=size, mimic=value), mimic(value):
                    if value == 'scapy':
                        self.assertEqual(ICMPv6.from_fields(type=140, code=0, body=fields).data.hex(), made.hex())
                        continue
                    error = f'{REPLY} invalid format: {size} octet(s) hold no TTL'
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(error)}$'):
                        ICMPv6.from_fields(type=140, code=0, body=fields)

    def test_a_name_the_others_refuse(self) -> None:
        # A pointer loop, a label past the Data, and a bitstring label (RFC 1035 section 3.1).
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for case, data in (('loop', b'\x03foo\xc0\x08'), ('past', b'\x03foo\x07exa'),
                           ('bitstring', b'\x41\x08\xab\x00')):
            packet = message(140, 0, 2, T0 + data)
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value):
                    if value != 'scapy':
                        self.refused(packet)
                        continue
                    body = self.reads(packet)
                    self.assertEqual((body.ttl, names(body), body.data), (0, (), data))
                    # the refusal it catches is quiet, on a parse and a rebuild (#2588)
                    with reported() as messages:
                        ICMPv6.from_data(parse(packet).info)
                    self.assertEqual(messages, [])

    def test_a_cut_name_the_others_refuse_rebuilds_as_captured(self) -> None:
        # A capture cut is a short read, which rebuilds as captured behind IPv6 too (#2880), at any octet past the
        # Nonce of Data holding a pointer loop, a label past the Data or a reserved label type (#3753, #3880).
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for case, data in (('loop', b'\xc0\x04\x00\x00'), ('past', b'\x09abc'), ('reserved', b'\x80\xab\x00')):
            packet = message(140, 0, 2, T0 + data)
            for cut in range(17, len(packet)):
                held = packet[16:cut] + bytes(len(packet) - cut)
                for value in VALUES:
                    with self.subTest(case=case, cut=cut, mimic=value), mimic(value):
                        layer = self.behind(packet[:cut], len(packet))
                        self.assertIsInstance(layer, ICMPv6)
                        # Scapy 2.8.0 reads the TTL it holds, and keeps the name it fails to read as its octets
                        read = (0, (), held[4:]) if value == 'scapy' and cut >= 20 else (None, (), held)
                        self.assertEqual((layer.info.ttl, layer.info.names, layer.info.data), read)
                        self.assertEqual(ICMPv6.from_data(layer.info).data.hex(), packet[:cut].hex())

    def test_an_address_reply(self) -> None:
        # RFC 4620 sections 6.3 and 6.4: each TTL "MUST be zero", and the pairs fill the Data.
        two = T0 + V6.packed + T0 + ipaddress.ip_address('2001:db8::2').packed
        body = self.reads(message(140, 0, 3, two, 0x3F))
        self.assertEqual((body.g_flag, body.t_flag, body.unused, [item.address for item in body.addresses]),
                         (True, True, 0, [V6, ipaddress.ip_address('2001:db8::2')]))
        for value in VALUES:
            accepts = value in ('wireshark', 'scapy')
            with self.subTest(mimic=value), mimic(value):
                body = self.reads(message(140, 0, 3, b'\x00\x00\x00\x05' + V6.packed),
                                  *([] if accepts else [f'{REPLY} invalid TTL: 5, not 0']))
                self.assertEqual([(item.ttl, item.address) for item in body.addresses], [(5, V6)])
                packet = message(140, 0, 4, T0 + V4.packed + b'\x00\x00\x00')
                if value == 'wireshark':
                    self.refused(packet)
                    continue
                body = self.reads(packet, *([] if value == 'scapy' else
                                            [f'{REPLY} invalid format: 3 octet(s) past the whole addresses']))
                self.assertEqual(([item.address for item in body.addresses], body.data), ([V4], b'\x00\x00\x00'))

    def test_other_codes_and_qtypes_keep_their_data(self) -> None:
        # RFC 4620 section 4: Qtype-specific Data is present only when the Code is zero.
        for value in VALUES:
            for case, packet in (('Code 1', message(140, 1, 3, T0 + V6.packed)), ('Code 2', message(140, 2, 3)),
                                 ('NOOP', message(140, 0, 0, b'abcd')), ('Qtype 9', message(140, 0, 9, b'abcd')),
                                 ('Code 3', message(140, 3, 3, T0 + V6.packed))):
                with self.subTest(case=case, mimic=value), mimic(value):
                    # Scapy 2.8.0's ``_niquery_guesser`` reads a Reply of another Code as ``Raw``.
                    if value == 'scapy' and case == 'Code 3':
                        self.refused(packet)
                        continue
                    body = self.reads(packet)
                    self.assertEqual((body.ttl, body.names, body.addresses, body.data), (None, (), (), packet[16:]))

    def test_a_reply_is_made_from_its_fields(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for body, data in (({'qtype': 2, 'names': ['foo.example.', 'bar']}, T0 + FQDN + b'\x03bar\x00\x00'),
                           ({'qtype': 4, 'addresses': [V4, {'ttl': 0, 'address': '192.0.2.1'}]}, (T0 + V4.packed) * 2),
                           ({'qtype': 2, 'ttl': 0}, T0)):
            with self.subTest(body=body):
                made = ICMPv6.from_fields(type=140, code=0, body={**body, 'nonce': NONCE})
                self.assertEqual(made.data.hex(), message(140, 0, body['qtype'], data).hex())
        for body, error in (
                ({'qtype': 3, 'names': ['foo.']}, f'{REPLY} invalid Reply Data: Qtype 3 lays out no names'),
                ({'qtype': 2, 'addresses': [V4]}, f'{REPLY} invalid Reply Data: Qtype 2 lays out no addresses'),
        ):
            with self.subTest(body=body), self.assertRaisesRegex(ProtocolError, f'^{re.escape(error)}$'):
                ICMPv6.from_fields(type=140, code=1, body=body)


class CutTests(NodeInformationTestCase):
    """A message the capture cuts keeps its Data as captured, but under ``scapy``."""

    def test_each_cut_behind_ipv6_rebuilds_as_captured(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for case, packet, cut, field, scapy in (
                ('IPv6 Subject', message(139, 0, 3, V6.packed), 26, 'subject', None),
                ('name', message(139, 1, 2, FQDN + b'xyzw'), 31, 'subject', 'foo.example.'),
                ('names', message(140, 0, 2, T0 + FQDN + b'\x03bar\x00'), 28, 'ttl', 0),
                ('addresses', message(140, 0, 3, (T0 + V6.packed) * 2), 42, 'addresses', 1),
        ):
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value):
                    layer = self.behind(packet[:cut], len(packet))
                    if value == 'scapy' and scapy is None:
                        self.assertNotIsInstance(layer, ICMPv6)
                        continue
                    self.assertEqual(ICMPv6.from_data(layer.info).data.hex(), packet[:cut].hex())
                    found = layer.info[field]
                    found = getattr(found, 'name', len(found) if isinstance(found, tuple) else found)
                    self.assertEqual(found, scapy if value == 'scapy' else (0 if field == 'addresses' else None))


class ScapyCutTests(unittest.TestCase):
    """A Query or Reply cut short of its Nonce's end, each value's reading taken in a fresh interpreter under it."""

    def short_of_its_flags(self, cases: 'dict[str, bytes]', tag: str) -> None:
        """Each of ``cases`` cut short of its Flags is ``Raw`` under ``scapy``, and refused there on its own."""
        for value in VALUES:
            rows = child(value)
            for case, whole in cases.items():
                for cut in range(1, 8):
                    part = whole[:cut]
                    for declared in (len(whole), cut):
                        with self.subTest(mimic=value, case=case, cut=cut, declared=declared):
                            # the others keep a capture's cut past the ICMPv6 header as the built-in short read
                            read = value != 'scapy' and declared > cut >= 4
                            self.assertEqual(rows[f'{case}:{cut}:{declared}'], {
                                'payload': 'ICMPv6' if read else 'Raw', 'octets': part.hex(),
                                'short': True if read else None, 'rebuilt': [[part.hex(), True]] * 2 if read else [],
                                'frame': True, 'reported': [],
                            })
                    with self.subTest(mimic=value, case=case, cut=cut):
                        refused = f'{tag} message cut short: {cut} octet(s) hold no Qtype and Flags'
                        self.assertEqual(rows[f'{case}:{cut}'], {'refused': refused} if value == 'scapy' else {
                            'refused': None, 'short': True, 'rebuilt': [[part.hex(), True]] * 2, 'reported': []})

    def declared_short_of_its_nonce(self, cases: 'dict[str, bytes]', reads: 'tuple[str, ...]') -> None:
        """Each of ``cases`` its frame declares short of its Nonce's end: under ``scapy``, cut if in ``reads``."""
        for value in VALUES:
            rows = child(value)
            for case, whole in cases.items():
                for cut in range(8, 16):
                    part = whole[:cut]
                    with self.subTest(mimic=value, case=case, cut=cut):
                        read = value == 'scapy' and case in reads
                        self.assertEqual(rows[f'{case}:{cut}:{cut}'], {
                            'payload': 'ICMPv6' if read else 'Raw', 'octets': part.hex(),
                            'short': True if read else None, 'rebuilt': [[part.hex(), True]] * 2 if read else [],
                            'frame': True, 'reported': [],
                        })

    def models_rebuild(self, cases: 'dict[str, bytes]', reads: 'tuple[str, ...]', end: 'Optional[int]') -> None:
        """Each of ``cases`` cut from 4 octets up to ``end``, or its own end, rebuilds under ``scapy`` as read unset."""
        rows = child('scapy')
        for case, whole in cases.items():
            for cut in range(4, end or len(whole)):
                with self.subTest(case=case, cut=cut):
                    reread = 'ICMPv6' if cut >= 8 and case in reads else 'Raw'
                    self.assertEqual(rows[f'model:{case}:{cut}'], {
                        'rebuilt': [[whole[:cut].hex(), True]] * (4 if cut < 16 else 2), 'reread': reread,
                        'frame': True, 'reported': [],
                    })

    def test_the_mimic_patch_reads_as_the_variable_does(self) -> None:
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertEqual(readings(), child(value))

    def test_a_query_short_of_its_flags(self) -> None:
        # Scapy 2.8.0's ``_niquery_guesser`` reads 6 octets or fewer as ``Raw``, and its class fails inside 7's Flags
        self.short_of_its_flags(FRAMES, QUERY)

    def test_a_reply_short_of_its_flags(self) -> None:
        # so of a Reply of Code 0, and the class it guesses for Code 1 or 2 fails to dissect one at any such cut
        self.short_of_its_flags(REPLIES, REPLY)

    def test_scapy_reads_a_short_nonce_its_frame_declares(self) -> None:
        # ``extract_padding`` keeps the octets the IPv6 Payload Length counts, and a short Nonce reads; a Subject
        # address none of them holds is ``Raw`` still
        self.declared_short_of_its_nonce(FRAMES, ('name', 'NOOP'))

    def test_scapy_reads_a_reply_its_frame_declares_short_of_its_nonce(self) -> None:
        # a Reply's Data field takes whatever octets follow, so each of them reads
        self.declared_short_of_its_nonce(REPLIES, tuple(REPLIES))

    def test_a_cut_data_model_rebuilds_as_its_parse_read_it(self) -> None:
        # unset keeps a cut Query's Data as captured, and so does the header ``from_data`` makes of it under
        # ``scapy``, which the frame reads again as ``scapy`` reads its payload's octets
        self.models_rebuild(FRAMES, ('name', 'NOOP'), None)

    def test_a_cut_reply_data_model_rebuilds_as_its_parse_read_it(self) -> None:
        # so of a Reply cut short of its Nonce's end, ahead of any Data ``scapy`` decodes where unset keeps it
        self.models_rebuild(REPLIES, tuple(REPLIES), 16)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class ScapyTests(unittest.TestCase):
    """The ``scapy`` rows the installed Scapy backs."""

    def setUp(self) -> None:
        from scapy import VERSION

        skip_unless_pinned(self, 'scapy', VERSION)

    def test_the_installed_scapy_reads_each_raw_row_as_raw(self) -> None:
        from scapy.layers.inet6 import IPv6
        from scapy.packet import Raw

        for packet, cut in ((message(139, 0, 1, V6.packed), None), (message(140, 3, 3, T0 + V6.packed), None),
                            (message(139, 0, 3, V6.packed[:8]), None), (message(139, 0, 3, V6.packed), 26)):
            with self.subTest(packet=packet.hex(), cut=cut):
                self.assertIsInstance(IPv6(frame(packet[:cut], len(packet))).payload, Raw)
        for packet, load in ((message(140, 0, 2, b'\x00\x00'), b'\x00\x00'),
                             (message(140, 0, 4, T0 + V4.packed + b'\x00\x00\x00'), b'\x00\x00\x00')):
            with self.subTest(packet=packet.hex()):
                self.assertEqual(IPv6(frame(packet, len(packet))).payload[Raw].load, load)

    def test_the_installed_scapy_keeps_a_name_as_its_octets(self) -> None:
        from scapy.layers.inet6 import IPv6

        for data in (b'\x03foo\xc0\x04', b'\x03foo\x07exa', LONG):
            packet = message(139, 1, 2, data)
            with self.subTest(data=data[:8].hex()):
                self.assertEqual(IPv6(frame(packet, len(packet))).payload.getfieldval('data'), (1, data))

    def test_the_installed_scapy_reads_each_cut_as_the_mimic_does(self) -> None:
        from scapy.layers.inet6 import IPv6
        from scapy.packet import Raw

        rows = child('scapy')
        for case, whole in {**FRAMES, **REPLIES}.items():
            for cut in range(1, len(whole) + 1):
                for declared in sorted({len(whole), cut}):
                    with self.subTest(case=case, cut=cut, declared=declared):
                        theirs, row = IPv6(frame(whole[:cut], declared)).payload, rows[f'{case}:{cut}:{declared}']
                        self.assertEqual(row['payload'], 'Raw' if isinstance(theirs, Raw) else 'ICMPv6')
                        if isinstance(theirs, Raw):
                            self.assertEqual(theirs.load.hex(), row['octets'])


if __name__ == '__main__':
    unittest.main()
