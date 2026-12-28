# -*- coding: utf-8 -*-
"""A PPP control packet's Length below its fixed fields warns on a parse and refuses a construction.

GitHub issue #3235: PPP's control Length check, reported through
:func:`pcapkit.utilities.conformance.report`. A control packet's Length counts its
Code, Identifier, Length and Data fields, so is at least 4. RFC 1661, section 5, discards
an LCP packet with an invalid one, as IPCP and IPv6CP do, sharing LCP's format (RFC 1332,
section 2; RFC 5072, section 3), and PAP and CHAP count the same fields (RFC 1334,
section 2.2; RFC 1994, section 4). As ruled on #3234:

* a parse warns once and reads the packet at its fixed fields, with empty data, and the
  rest of the frame as ``Raw``, inside a PPPoE session too;
* a rebuild from the data model or its dict gives the octets back and reports what the
  parse did;
* a construction from fields, or a call of the class with none, is refused;
* an engine's verdict at the site accepts the value silently, a construction
  included, or refuses it, quietly inside a frame (#2588), but for a rebuild, which
  still warns (#3234 Q3 and Q4).

:class:`~pcapkit.protocols.protocol.Protocol` tells the reader how the layer was built
through :data:`pcapkit.utilities.contextvars.constructing`, which a layer parsed inside
a construction or a rebuild reads as a parse. Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import mimic
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An LCP Configure-Request (RFC 1661 Section 5.1) whose Length of 3 is below its fixed fields.
SHORT = bytes.fromhex('01010003')
#: Octets after the control packet, which the frame keeps as ``Raw``.
TAIL = b'\xaa\xbb'
#: A PPP frame in HDLC-like framing carrying :data:`SHORT`, then :data:`TAIL`.
FRAME = b'\xff\x03\xc0\x21' + SHORT + TAIL
#: What the parse reports of :data:`FRAME`.
WARNED = ['logged: PPP: invalid control packet length: 3', 'warned: PPP: invalid control packet length: 3']


def session(ppp: bytes) -> bytes:
    """A PPPoE session-stage packet (RFC 2516 Section 6) carrying ``ppp``."""
    return bytes.fromhex('11001234') + len(ppp).to_bytes(2, 'big') + ppp


class TestPPPControlLength(unittest.TestCase):
    """Parse, rebuild, construct, and a declared mimic, at PPP's control Length."""

    def parse(self, data: bytes, name: str = 'PPP') -> 'Any':
        """``data`` parsed as ``name``, as a frame's link layer hands it on."""
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.protocols.link.pppoe.protocol import PPPoE

        klass = {'PPP': PPP, 'PPPoE': PPPoE}[name]
        return klass._from_parent(data, len(data))  # type: ignore[attr-defined] # pylint: disable=protected-access

    @contextlib.contextmanager
    def verdict(self, value: 'str') -> 'Iterator[None]':
        """Under ``wireshark``, whose verdict on LCP's Length is set to ``value`` (#3761)."""
        from pcapkit.const.ppp.protocol import Protocol
        from pcapkit.protocols.link.ppp import protocol
        from pcapkit.utilities.conformance import Rule, RuleSet

        lcp = Protocol.Link_Control_Protocol
        table = RuleSet(Rule(lcp, 'wireshark', value),
                        *(rule for rule in protocol._MIMIC_SHORT_LENGTH if rule.site != lcp))
        with mimic('wireshark'), mock.patch.object(protocol, '_MIMIC_SHORT_LENGTH', table):
            yield

    def assertRebuilds(self, layer: 'Any', expected: 'list[str]') -> None:  # pylint: disable=invalid-name
        """``layer`` rebuilt from its data model and its dict: its octets and info, reporting ``expected``."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path):
                with reported() as messages:
                    rebuilt = type(layer).from_data(data)
                self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages),
                                 (layer.data.hex(), layer.info, expected))

    def test_a_parse_warns_and_reads_the_fixed_fields(self) -> None:
        from pcapkit.protocols.link.ppp.data import ControlPacket

        for length in range(4):
            frame = b'\xff\x03\xc0\x21' + SHORT[:2] + length.to_bytes(2, 'big') + TAIL
            with self.subTest(length=length):
                with reported() as messages:
                    ppp = self.parse(frame)
                self.assertEqual(messages, [f'logged: PPP: invalid control packet length: {length}',
                                            f'warned: PPP: invalid control packet length: {length}'])
                self.assertEqual(ppp.info.control_packet,
                                 ControlPacket(code=1, identifier=1, length=length, data=b''))
                self.assertEqual((ppp.length, type(ppp.payload).__name__, ppp.payload.data), (8, 'Raw', TAIL))

    def test_a_parse_rebuilds_byte_exactly(self) -> None:
        with reported():
            ppp = self.parse(FRAME)
        self.assertRebuilds(ppp, WARNED)

    def test_inside_a_pppoe_session(self) -> None:
        packet = session(FRAME[2:])
        with reported() as messages:
            pppoe = self.parse(packet, 'PPPoE')
        self.assertEqual((messages, type(pppoe.payload).__name__), (WARNED, 'PPP'))
        self.assertRebuilds(pppoe, WARNED)

        from pcapkit.protocols.link.pppoe.protocol import PPPoE

        # A layer parsed inside a construction is a parse, so reads on.
        with reported() as messages:
            made = PPPoE.from_fields(session_id=0x1234, payload=FRAME[2:])
        self.assertEqual((made.data, messages), (packet, WARNED))

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.const.ppp.protocol import Protocol
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        for length in range(4):
            fields = {'protocol': Protocol.Link_Control_Protocol,
                      'control_packet': {'code': 1, 'identifier': 1, 'length': length}}
            for label, build in (('from_fields', PPP.from_fields), ('class', PPP)):
                with self.subTest(length=length, call=label), \
                        self.assertRaisesRegex(ProtocolError, rf'^PPP: invalid control packet length: {length}$'):
                    build(**fields)

    def test_the_layer_is_read_as_it_was_built(self) -> None:
        """A parse and a rebuild warn and give the octets, a construction is refused, and a layer
        parsed inside a construction or a rebuild reads as a parse."""
        from pcapkit.const.ppp.protocol import Protocol
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.protocols.link.pppoe.protocol import PPPoE
        from pcapkit.utilities.contextvars import constructing
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        with reported():
            ppp, pppoe = self.parse(FRAME), self.parse(session(FRAME[2:]), 'PPPoE')
        refused = 'PPP: invalid control packet length: 3'
        cases = (
            ('parse', lambda: self.parse(FRAME), FRAME),
            ('from_data', lambda: PPP.from_data(ppp.info), FRAME),
            ('from_fields', lambda: PPP.from_fields(protocol=Protocol.Link_Control_Protocol,
                                                    control_packet={'length': 3}), None),
            ('class', lambda: PPP(protocol=Protocol.Link_Control_Protocol, control_packet={'length': 3}), None),
            ('payload of a construction', lambda: PPPoE.from_fields(payload=FRAME[2:]),
             bytes.fromhex('110000000008') + FRAME[2:]),
            ('payload of a rebuild', lambda: PPPoE.from_data(pppoe.info), session(FRAME[2:])),
        )
        for label, call, octets in cases:
            with self.subTest(call=label):
                if octets is None:
                    with CaughtByCaller(ProtocolError), self.assertRaises(ProtocolError) as context:
                        call()
                    self.assertEqual(str(context.exception), refused)
                else:
                    with reported() as messages:
                        made = call()
                    self.assertEqual((made.data, messages), (octets, WARNED))
        self.assertIsNone(constructing.get())

    def test_a_declared_mimic(self) -> None:
        from pcapkit.const.ppp.protocol import Protocol
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        with reported():
            ppp = self.parse(FRAME)
        fields = {'protocol': Protocol.Link_Control_Protocol, 'control_packet': {'length': 3}}

        with self.subTest(verdict='refuse'), self.verdict('refuse'):
            with self.assertRaisesRegex(ProtocolError, r'^PPP: invalid control packet length: 3$'):
                self.parse(FRAME)
            with reported() as messages:
                pppoe = self.parse(session(FRAME[2:]), 'PPPoE')
            self.assertEqual((type(pppoe.payload).__name__, messages), ('Raw', []))
            self.assertEqual(pppoe.payload.info.error, 'PPP: invalid control packet length: 3')
            self.assertRebuilds(ppp, WARNED)
            with self.assertRaises(ProtocolError):
                PPP.from_fields(**fields)

        with self.subTest(verdict='accept'), self.verdict('accept'):
            with reported() as messages:
                self.assertEqual(self.parse(FRAME).info, ppp.info)
                made = PPP.from_fields(**fields)
            self.assertEqual((made.data, messages), (b'\xff\x03\xc0\x21' + bytes.fromhex('00000003'), []))
            self.assertRebuilds(ppp, [])
            self.assertRebuilds(made, [])


if __name__ == '__main__':
    unittest.main()
