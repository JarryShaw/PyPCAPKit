# -*- coding: utf-8 -*-
"""HTTP/2 frame rules and HTTP/1 field-line rules warn on a parse and refuse a construction.

GitHub issue #3273: the HTTP sites of #3234, read through
:func:`pcapkit.utilities.conformance.nonconforming`. Each HTTP/2 frame (RFC 9113) and
HTTP/1 message (RFC 9112, RFC 9110) here breaks a format or value rule its RFC sets, so,
extracted from a TCP segment to port 80:

* unset, the parse reads on and warns once, and a rebuild from the data model or its
  dict gives the octets back, reporting the same;
* a construction from fields refuses it;
* under ``PCAPKIT_MIMIC``, the site follows the engine named, as the *Mimic Mode* table
  has it: where the engine reads the value silently, nothing is reported and a
  construction builds it, and where it refuses, the layer stays ``Raw``, quietly
  (#2588), and a construction is refused; a rebuild is never refused.

A frame of fixed size keeps a surplus as ``__remainder__`` and reads a shortfall short,
a Pad Length past the frame has the octets after the fields read as padding, and a
line of the field section that is no field line is kept in ``raw_header``. Every octet
string is built here.

"""
from __future__ import annotations

import contextlib
import io
import re
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire
from tests.protocols._rebuild import reported
from tests.protocols.application._http2 import http2_frame_bytes as frame

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The HTTP/2 connection preface (RFC 9113 Section 3.4), which identifies HTTP/2.
PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
#: The engines ``PCAPKIT_MIMIC`` names.
ENGINES = ('wireshark', 'dpkt', 'scapy')
#: An engine that reads the value silently, or refuses it, at every engine.
ACCEPT = dict.fromkeys(ENGINES, 'accept')
REFUSE = dict.fromkeys(ENGINES, 'refuse')

#: Each HTTP/2 site: its frame, sent after the preface, what is reported, and what each
#: engine does there, ``None`` being as unset.
HTTP2 = {
    'SETTINGS on stream 1': (frame(0x4, 0x0, 1, b''),
                             'HTTP/2: [Type 4] invalid stream identifier: 1', ACCEPT),
    'PING on stream 1': (frame(0x6, 0x0, 1, bytes(8)),
                         'HTTP/2: [Type 6] invalid stream identifier: 1', ACCEPT),
    'GOAWAY on stream 1': (frame(0x7, 0x0, 1, bytes(8)),
                           'HTTP/2: [Type 7] invalid stream identifier: 1', ACCEPT),
    'DATA on stream 0': (frame(0x0, 0x0, 0, b'ab'),
                         'HTTP/2: [Type 0] invalid stream identifier: 0', ACCEPT),
    'SETTINGS ACK with a setting': (frame(0x4, 0x1, 0, bytes.fromhex('000100001000')),
                                    'HTTP/2: [Type 4] invalid length for an ACK: 6', ACCEPT),
    'SETTINGS of 7 octets': (frame(0x4, 0x0, 0, bytes.fromhex('00010000100007')),
                             'HTTP/2: [Type 4] invalid length: 7, not a multiple of 6', REFUSE),
    'PRIORITY of 6 octets': (frame(0x2, 0x0, 1, bytes.fromhex('000000030f00')),
                             'HTTP/2: [Type 2] invalid length: 6, not 5',
                             {'wireshark': 'accept', 'dpkt': 'refuse', 'scapy': 'accept'}),
    'PRIORITY of 3 octets': (frame(0x2, 0x0, 1, bytes.fromhex('800001')),
                             'HTTP/2: [Type 2] invalid length: 3, not 5', REFUSE),
    'RST_STREAM of 5 octets': (frame(0x3, 0x0, 1, bytes.fromhex('0000000800')),
                               'HTTP/2: [Type 3] invalid length: 5, not 4',
                               {'wireshark': 'accept', 'dpkt': 'refuse', 'scapy': 'accept'}),
    'PING of 9 octets': (frame(0x6, 0x0, 0, b'123456789'),
                         'HTTP/2: [Type 6] invalid length: 9, not 8',
                         {'wireshark': 'accept', 'dpkt': 'refuse', 'scapy': 'refuse'}),
    'PING of 7 octets': (frame(0x6, 0x0, 0, b'1234567'),
                         'HTTP/2: [Type 6] invalid length: 7, not 8', REFUSE),
    'WINDOW_UPDATE of 3 octets': (frame(0x8, 0x0, 0, bytes.fromhex('000001')),
                                  'HTTP/2: [Type 8] invalid length: 3, not 4', REFUSE),
    'DATA padded past its payload': (frame(0x0, 0x8, 1, b'\x05abc'),
                                     'HTTP/2: [Type 0] invalid pad length: 5, past the 3 octet(s) left',
                                     REFUSE),
    'HEADERS padded past its fields': (frame(0x1, 0x28, 1, bytes.fromhex('03000000030f6162')),
                                       'HTTP/2: [Type 1] invalid pad length: 3, past the 2 octet(s) left',
                                       REFUSE),
    'PUSH_PROMISE padded past its payload': (frame(0x5, 0xC, 1, bytes.fromhex('0500000002616263')),
                                             'HTTP/2: [Type 5] invalid pad length: 5, past the 3 octet(s) left',
                                             REFUSE),
    'SETTINGS_ENABLE_PUSH of 2': (frame(0x4, 0x0, 0, bytes.fromhex('000200000002')),
                                  'HTTP/2: [Type 4] invalid SETTINGS_ENABLE_PUSH: 2', ACCEPT),
    'SETTINGS_INITIAL_WINDOW_SIZE of 2^31': (frame(0x4, 0x0, 0, bytes.fromhex('000480000000')),
                                             'HTTP/2: [Type 4] invalid SETTINGS_INITIAL_WINDOW_SIZE: 2147483648',
                                             ACCEPT),
    'SETTINGS_MAX_FRAME_SIZE of 256': (frame(0x4, 0x0, 0, bytes.fromhex('000500000100')),
                                       'HTTP/2: [Type 4] invalid SETTINGS_MAX_FRAME_SIZE: 256', ACCEPT),
    'WINDOW_UPDATE of increment 0': (frame(0x8, 0x0, 1, bytes(4)),
                                     'HTTP/2: [Type 8] invalid window size increment: 0', ACCEPT),
    'PUSH_PROMISE promising stream 3': (frame(0x5, 0x4, 1, bytes.fromhex('00000003')),
                                        'HTTP/2: [Type 5] invalid promised stream identifier: 3', ACCEPT),
    'PUSH_PROMISE promising stream 0': (frame(0x5, 0x4, 1, bytes(4)),
                                        'HTTP/2: [Type 5] invalid promised stream identifier: 0', ACCEPT),
    'PRIORITY depending on its own stream': (frame(0x2, 0x0, 1, bytes.fromhex('000000010f')),
                                             'HTTP/2: [Type 2] stream 1 depends on itself', ACCEPT),
    'HEADERS depending on its own stream': (frame(0x1, 0x24, 1, bytes.fromhex('000000010f')),
                                            'HTTP/2: [Type 1] stream 1 depends on itself', ACCEPT),
}

#: Each HTTP/1 site: its message, what is reported, and what each engine does there.
HTTP1 = {
    'whitespace-led line with a colon': (b'GET / HTTP/1.1\r\n Host: x\r\nA: b\r\n\r\n',
                                         "HTTP: whitespace before the first field line: b' Host: x'",
                                         {'wireshark': None, 'dpkt': 'accept', 'scapy': 'accept'}),
    'whitespace-led lines of two words': (b'GET / HTTP/1.1\r\n foo bar\r\n\tbaz\r\nA: b\r\n\r\n',
                                          "HTTP: whitespace before the first field line: b' foo bar\\r\\n\\tbaz'",
                                          {'wireshark': 'accept', 'dpkt': 'refuse', 'scapy': 'accept'}),
    'no colon, one word': (b'GET / HTTP/1.1\r\nHostx\r\nA: b\r\n\r\n',
                           "HTTP: field line with no colon: b'Hostx'", ACCEPT),
    'no colon, two words': (b'HTTP/1.1 200 OK\r\nA: b\r\nHost x\r\n\r\n',
                            "HTTP: field line with no colon: b'Host x'",
                            {'wireshark': 'accept', 'dpkt': 'refuse', 'scapy': 'accept'}),
    'whitespace before the colon': (b'GET / HTTP/1.1\r\nHost : x\r\n\r\n',
                                    "HTTP: invalid field name: b'Host '",
                                    {'wireshark': None, 'dpkt': 'accept', 'scapy': 'accept'}),
    'name with a space': (b'GET / HTTP/1.1\r\nHo st: x\r\n\r\n', "HTTP: invalid field name: b'Ho st'",
                          {'wireshark': None, 'dpkt': 'refuse', 'scapy': 'accept'}),
    'name with a backslash': (b'GET / HTTP/1.1\r\nHo\\st: x\r\n\r\n', "HTTP: invalid field name: b'Ho\\\\st'",
                              ACCEPT),
    'empty name': (b'GET / HTTP/1.1\r\n: x\r\n\r\n', "HTTP: invalid field name: b''",
                   {'wireshark': None, 'dpkt': 'refuse', 'scapy': 'accept'}),
    'CR in a value': (b'GET / HTTP/1.1\r\nA: b\rc\r\n\r\n', "HTTP: CR, LF or NUL in the value of field b'A'",
                      ACCEPT),
    'CR ending a value': (b'GET / HTTP/1.1\r\nA: b\r\r\n\r\n', "HTTP: CR, LF or NUL in the value of field b'A'",
                          ACCEPT),
    'LF before two words in a value': (b'GET / HTTP/1.1\r\nA: b\nc d\r\n\r\n',
                                       "HTTP: CR, LF or NUL in the value of field b'A'",
                                       {'wireshark': 'accept', 'dpkt': 'refuse', 'scapy': 'accept'}),
    # NOTE: dpkt ends its field section at the empty line, so reads the two words as body.
    'LF, an empty line and two words in a value': (b'GET / HTTP/1.1\r\nA: b\n\nc d\r\n\r\n',
                                                   "HTTP: CR, LF or NUL in the value of field b'A'", ACCEPT),
    'NUL in a value':(b'GET / HTTP/1.1\r\nA: b\x00c\r\n\r\n', "HTTP: CR, LF or NUL in the value of field b'A'",
                       {'wireshark': None, 'dpkt': 'accept', 'scapy': 'accept'}),
    'status 600': (b'HTTP/1.1 600 X\r\nA: b\r\n\r\n', 'HTTP: invalid status code: 600', ACCEPT),
    'status 099': (b'HTTP/1.1 099 X\r\n\r\n', 'HTTP: invalid status code: 099', ACCEPT),
}


def segment(payload: bytes) -> bytes:
    """A PCAP savefile of one Ethernet frame carrying ``payload`` to TCP port 80."""
    tcp = wire.tcp(payload, seq=1, ack=1, dport=80)
    return wire.pcap([(0, 0, wire.ethernet(wire.ipv4(tcp, proto=6), 0x0800))])


class ConformanceTestCase(unittest.TestCase):
    """Extract, rebuild and construct each site, unset and under each mimic value."""

    #: The member each site is read as.
    member = 'HTTPv2'
    #: The sites, as :data:`HTTP2` or :data:`HTTP1` lists them.
    sites = {}  # type: dict[str, tuple[bytes, str, dict[str, Optional[str]]]]

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @contextlib.contextmanager
    def mimic(self, value: 'Optional[str]') -> 'Iterator[None]':
        """``PCAPKIT_MIMIC`` at ``value``."""
        from pcapkit.utilities import config

        with mock.patch.object(config, 'MIMIC', value):
            yield

    def payload(self, octets: bytes) -> bytes:
        """The TCP payload carrying a site's ``octets``."""
        return PREFACE + octets if self.member == 'HTTPv2' else octets

    def extract(self, octets: bytes) -> 'tuple[Any, list[str]]':
        """The application layer :func:`pcapkit.extract` reads off a segment, and what it reported."""
        import pcapkit

        with reported() as messages:
            extraction = pcapkit.extract(fin=io.BytesIO(segment(self.payload(octets))))
        layer = extraction.frame[0].payload.payload.payload.payload
        return layer, [message for message in messages if 'EOF reached' not in message]

    def expected(self, behaviour: 'Optional[str]', reason: str) -> 'list[str]':
        """What a parse or a rebuild reports where the site does ``behaviour``."""
        return [] if behaviour == 'accept' else [f'logged: {reason}', f'warned: {reason}']

    def assertRebuilds(self, layer: 'Any', expected: 'list[str]') -> None:  # pylint: disable=invalid-name
        """``layer`` rebuilt from its data model and its dict: its octets and info, reporting ``expected``."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(rebuild=path):
                with reported() as messages:
                    rebuilt = type(layer).from_data(data)
                self.assertEqual((rebuilt.data, rebuilt.info, messages), (layer.data, layer.info, expected))

    def construct(self, info: 'Any') -> 'Any':
        """A construction from fields of the layer ``info`` holds."""
        from pcapkit.protocols.application.httpv1.protocol import HTTPv1
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2

        klass = {'HTTPv1': HTTPv1, 'HTTPv2': HTTPv2}[self.member]
        return klass.from_fields(**klass._make_data(info))  # pylint: disable=protected-access

    def check(self, label: str, value: 'Optional[str]') -> None:
        """Extract, rebuild and construct the site ``label``, ``PCAPKIT_MIMIC`` at ``value``."""
        from pcapkit.utilities.exceptions import ProtocolError

        octets, reason, engines = self.sites[label]
        behaviour = None if value is None else engines[value]
        with self.mimic(None):
            parsed, messages = self.extract(octets)
        self.assertEqual((type(parsed).__name__, messages), (self.member, self.expected(None, reason)))

        with self.mimic(value):
            layer, messages = self.extract(octets)
            if behaviour == 'refuse':
                self.assertEqual((type(layer).__name__, layer.info.error, messages), ('Raw', reason, []))
                # A rebuild is never refused (#3234), and reports what the parse did.
                self.assertRebuilds(parsed, self.expected(None, reason))
            else:
                self.assertEqual((type(layer).__name__, messages), (self.member, self.expected(behaviour, reason)))
                self.assertEqual(layer.data, parsed.data)
                self.assertRebuilds(layer, self.expected(behaviour, reason))

            if behaviour == 'accept':
                with reported() as messages:
                    made = self.construct(parsed.info)
                self.assertEqual((made.data, messages), (parsed.data, []))
            else:
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(reason)}$'):
                    self.construct(parsed.info)

    def check_every_site(self) -> None:
        for label in self.sites:
            for value in (None, *ENGINES):
                with self.subTest(site=label, mimic=value):
                    self.check(label, value)


class HTTP2ConformanceTests(ConformanceTestCase):
    """The HTTP/2 sites (RFC 9113)."""

    member = 'HTTPv2'
    sites = HTTP2

    def test_every_site(self) -> None:
        self.check_every_site()

    def test_a_surplus_is_kept_and_a_shortfall_read_short(self) -> None:
        with self.mimic(None):
            priority, _ = self.extract(HTTP2['PRIORITY of 6 octets'][0])
            ping, _ = self.extract(HTTP2['PING of 7 octets'][0])
            settings, _ = self.extract(HTTP2['SETTINGS of 7 octets'][0])
        self.assertEqual((priority.info.stream_dependency, priority.info.weight, priority.info.__remainder__),
                         (3, 16, b'\x00'))
        self.assertEqual((ping.info.data, '__remainder__' in ping.info.to_dict()), (b'1234567\x00', False))
        self.assertEqual((list(settings.info.settings.items(multi=True)), settings.info.__remainder__),
                         ([(1, 4096)], b'\x07'))
        self.assertEqual(settings.info.to_dict()['__remainder__'], b'\x07')

    def test_padding_past_the_frame_is_what_follows_the_fields(self) -> None:
        with self.mimic(None):
            data, _ = self.extract(HTTP2['DATA padded past its payload'][0])
            headers, _ = self.extract(HTTP2['HEADERS padded past its fields'][0])
        self.assertEqual((data.info.pad_len, data.info.data, data.info.padding), (5, b'', b'abc'))
        self.assertEqual((headers.info.pad_len, headers.info.stream_dependency, headers.info.weight,
                          headers.info.fragment, headers.info.padding), (3, 3, 16, b'', b'ab'))

    def test_a_padding_left_out_is_still_zeros_within_the_length(self) -> None:
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2

        # A data model whose padding is short of a Pad Length its Length holds is zero-filled.
        with self.mimic(None):
            data, _ = self.extract(frame(0x0, 0x8, 1, b'\x02abc\x00\x00'))
        info = data.info.__class__.from_dict({**data.info.to_dict(), 'padding': b''})
        self.assertEqual(HTTPv2.from_data(info).data, data.data)

    def test_defaults_build_and_values_the_rfc_refuses_do_not(self) -> None:
        from pcapkit.const.http.frame import Frame
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2
        from pcapkit.utilities.exceptions import ProtocolError

        # Each type's default payload builds, a type bound to a stream given one (RFC 9113 Section 6).
        bound = ('DATA', 'HEADERS', 'PRIORITY', 'RST_STREAM', 'PUSH_PROMISE', 'CONTINUATION')
        for name in (*bound, 'SETTINGS', 'PING', 'GOAWAY', 'WINDOW_UPDATE'):
            fields = {'sid': 1} if name in bound else {}
            with self.subTest(frame=name), reported() as messages:
                made = HTTPv2.from_fields(type=Frame[name], **fields)
            self.assertEqual((made.info.sid, messages), (fields.get('sid', 0), []))
        for label, fields, reason in (
                ('a default DATA frame, on stream 0', {}, 'invalid stream identifier: 0'),
                ('SETTINGS on stream 1', {'type': Frame.SETTINGS, 'sid': 1}, 'invalid stream identifier: 1'),
                ('increment 0', {'type': Frame.WINDOW_UPDATE, 'frame': {'incr': 0}},
                 'invalid window size increment: 0'),
                ('promised stream 0', {'type': Frame.PUSH_PROMISE, 'sid': 1, 'frame': {'promised_sid': 0}},
                 'invalid promised stream identifier: 0')):
            with self.subTest(fields=label), self.assertRaisesRegex(ProtocolError, reason):
                HTTPv2.from_fields(**fields)

    def test_the_structural_cases_still_refuse(self) -> None:
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2
        from pcapkit.utilities.exceptions import ProtocolError

        for label, octets in (('a Length past the buffer', frame(0x2, 0x0, 1, bytes(5))[:-1]),
                              ('GOAWAY short of its fields', frame(0x7, 0x0, 0, bytes(7))),
                              ('padded DATA with no Pad Length', frame(0x0, 0x8, 1, b'')),
                              ('HEADERS short of its priority', frame(0x1, 0x28, 1, bytes(3)))):
            with self.subTest(case=label):
                with reported(), self.assertRaises(ProtocolError):
                    HTTPv2(octets, len(octets))
                # Inside a frame, the refusal is quiet (#2588).
                layer, messages = self.extract(octets)
                self.assertEqual((type(layer).__name__, messages), ('Raw', []))


class HTTP1ConformanceTests(ConformanceTestCase):
    """The HTTP/1 sites (RFC 9112, RFC 9110)."""

    member = 'HTTPv1'
    sites = HTTP1

    def test_every_site(self) -> None:
        self.check_every_site()

    def test_a_line_that_is_no_field_line_is_kept_in_place(self) -> None:
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.protocols.application.httpv1.protocol import HTTPv1

        with self.mimic(None):
            leading, _ = self.extract(HTTP1['whitespace-led lines of two words'][0])
            trailing, _ = self.extract(HTTP1['no colon, two words'][0])
        self.assertEqual((dict(leading.info.header), leading.info.raw_header),
                         ({'A': 'b'}, (b' foo bar\r\n\tbaz', b'A: b')))
        self.assertEqual((dict(trailing.info.header), trailing.info.raw_header), ({'A': 'b'}, (b'A: b', b'Host x')))

        # NOTE: An edited field is written afresh; the whitespace-led line stays after the
        # start line, where it would not fold into that field.
        http = object.__new__(HTTPv1)
        made = http.make(**{**HTTPv1._make_data(leading.info),  # pylint: disable=protected-access
                            'headers': OrderedMultiDict([('A', 'c'), ('D', 'e')])})
        self.assertEqual(made.data, b'GET / HTTP/1.1\r\n foo bar\r\n\tbaz\r\nA: c\r\nD: e\r\n\r\n')
        made = http.make(**{**HTTPv1._make_data(trailing.info),  # pylint: disable=protected-access
                            'headers': OrderedMultiDict([('A', 'c')])})
        self.assertEqual(made.data, b'HTTP/1.1 200 OK\r\nA: c\r\nHost x\r\n\r\n')
        # A whitespace-led entry past the first field, empty, or broken by a CRLF is dropped.
        made = http.make(method='GET', uri='/', headers=OrderedMultiDict([('A', 'b')]),
                         raw_header=(b'A: b', b' folded', b'', b'x\r\ny'))
        self.assertEqual(made.data, b'GET / HTTP/1.1\r\nA: b\r\n\r\n')


if __name__ == '__main__':
    unittest.main()
