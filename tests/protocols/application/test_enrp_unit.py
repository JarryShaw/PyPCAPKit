# -*- coding: utf-8 -*-
"""ENRP at SCTP payload protocol identifier 12 (#3010).

A layer reads one message of RFC 5353, section 2, with the parameters of RFC 5354,
section 3, and rebuilds byte for byte. A message breaking a format or value rule warns
on a parse and on a rebuild and is refused on a construction, unless ``MIMIC`` is
``wireshark``, whose ``dissect_enrp`` checks none of them. A message whose structure
breaks is refused, and kept as ``Raw`` behind SCTP.

"""
from __future__ import annotations

import re
import unittest

from tests._support import collect_protocol_warnings, mimic

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'


def sctp(raw: bytes, ppid: int = 12) -> 'object':
    """The layer SCTP dispatches a DATA chunk of ``raw`` to."""
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    chunk = bytes([0, 3]) + (16 + len(raw)).to_bytes(2, 'big') + bytes(8) + ppid.to_bytes(4, 'big') + raw
    packet = bytes.fromhex('0d0d0d0d' '00000001' '00000000') + chunk + bytes(-len(chunk) % 4)
    return SCTP(packet, len(packet)).payload


#: A Pool Handle parameter of four octets, which needs no padding (RFC 5354, section 3.9).
HANDLE = bytes.fromhex('0009' '0008') + b'abcd'

#: An ENRP_HANDLE_UPDATE adding a PE, whose last parameter's padding its Message Length
#: does not count (RFC 5353, section 2.4; RFC 5354, section 2).
UPDATE = bytes.fromhex('04000017' '00000001' '00000002' '0000' '0000' '0009' '0007') + b'abc' + b'\x00'

#: Messages breaking a rule, by what each warns.
NONCONFORMING = (
    (bytes.fromhex('0101000c' '00000001' '00000000'), 'ENRP: invalid message flags: 0x01, none of which is defined'),
    (bytes.fromhex('05000014' '00000001' '00000000') + HANDLE,
     'ENRP: invalid message length: 20 for ENRP_LIST_REQUEST, not 12'),
    (bytes.fromhex('04000018' '00000001' '00000002' '0002' '0000') + HANDLE, 'ENRP: invalid update action: 0x0002'),
    (bytes.fromhex('04000018' '00000001' '00000002' '0000' '0001') + HANDLE,
     'ENRP: invalid reserved field: 0x0001, not zero'),
    (bytes.fromhex('03010014' '00000001' '00000002') + HANDLE,
     'ENRP: invalid ENRP_HANDLE_TABLE_RESPONSE: R flag set, but 1 parameter(s) held'),
    (bytes.fromhex('06010024' '00000001' '00000002' '000b0018' '00000009' '00040010' '0f170001' '00010008' '0a000001'),
     'ENRP: invalid ENRP_LIST_RESPONSE: R flag set, but 1 parameter(s) held'),
)

#: Messages whose structure breaks, by what each refusal reads.
MALFORMED = (
    (bytes.fromhex('0b00000c' '00000001' '00000000'), 'ENRP: unsupported message type: 0x0b'),
    (bytes.fromhex('0700000c' '00000001' '00000000'),
     'ENRP: invalid message length: 12, too short for the fields of ENRP_INIT_TAKEOVER'),
    (bytes.fromhex('05000008' '00000001'),
     'ENRP: invalid message length: 8, too short for the fields of ENRP_LIST_REQUEST'),
    (bytes.fromhex('0100000c' '00000001'), 'ENRP: invalid message length: 12 of 8 octet(s)'),
)


class ENRPTests(unittest.TestCase):
    """ENRP messages."""

    def test_an_update_round_trips(self) -> None:
        from pcapkit.const.rserpool.enrp_message_type import ENRPMessageType
        from pcapkit.const.rserpool.update_action import UpdateAction
        from pcapkit.protocols.application.enrp.protocol import ENRP

        with collect_protocol_warnings() as caught:
            layer = sctp(UPDATE)
        self.assertEqual(caught, [])
        self.assertIsInstance(layer, ENRP)
        self.assertIs(layer.info.type, ENRPMessageType.ENRP_HANDLE_UPDATE)
        self.assertEqual((layer.info.sender, layer.info.receiver, layer.info.length), (1, 2, 23))
        self.assertIs(layer.info.update_action, UpdateAction.ADD_PE)
        self.assertEqual(layer.info.parameters[0].handle, b'abc')
        self.assertEqual(layer.info.padding, b'\x00')
        for data in (layer.info, layer.info.to_dict()):
            with self.subTest(data=type(data).__name__):
                self.assertEqual(ENRP.from_data(data).data, UPDATE)

    def test_make_takes_an_enum_or_an_int(self) -> None:
        from pcapkit.const.rserpool.enrp_message_type import ENRPMessageType
        from pcapkit.protocols.application.enrp.protocol import ENRP

        raw = bytes.fromhex('07000010' '00000001' '00000002' '00000009')
        for kind in (ENRPMessageType.ENRP_INIT_TAKEOVER, 7):
            with self.subTest(type=kind):
                self.assertEqual(ENRP.from_fields(type=kind, sender=1, receiver=2, target=9).data, raw)
        self.assertEqual(ENRP(raw, len(raw)).info.target, 9)

    def test_a_construction_gives_the_fields_of_its_type_alone(self) -> None:
        from pcapkit.protocols.application.enrp.protocol import ENRP
        from pcapkit.utilities.exceptions import ProtocolError

        for keywords, refused in (
                ({'type': 4}, 'invalid update action: None for '),
                ({'type': 1, 'update_action': 0}, 'invalid update action: 0 for '),
                ({'type': 1, 'reserved': 0}, 'invalid update action: None for '),
                ({'type': 7}, 'invalid targeting server ID: None for '),
                ({'type': 1, 'target': 9}, 'invalid targeting server ID: 9 for '),
        ):
            with self.subTest(keywords=keywords), self.assertRaisesRegex(ProtocolError, f'^ENRP: {re.escape(refused)}'):
                ENRP.from_fields(**keywords)
        with self.assertRaisesRegex(ProtocolError, "^ENRP: invalid format: no 'type' given$"):
            ENRP.from_fields()

    def test_a_rule_broken_warns_and_is_refused_on_a_construction(self) -> None:
        from pcapkit.protocols.application.enrp.protocol import ENRP
        from pcapkit.utilities.exceptions import ProtocolError

        for value in (None, 'dpkt', 'scapy'):
            for raw, warned in NONCONFORMING:
                with self.subTest(mimic=value, warned=warned), mimic(value):
                    with collect_protocol_warnings() as caught:
                        layer = ENRP(raw, len(raw))
                    self.assertEqual(caught, [warned])
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(ENRP.from_data(layer.info).data, raw)
                    self.assertEqual(caught, [warned])
                    with self.assertRaisesRegex(ProtocolError, '^ENRP: invalid '):
                        ENRP.from_fields(**ENRP._make_data(layer.info))

    def test_wireshark_reads_and_builds_each_rule_silently(self) -> None:
        from pcapkit.protocols.application.enrp.protocol import ENRP

        for raw, warned in NONCONFORMING:
            with self.subTest(warned=warned), mimic('wireshark'):
                with collect_protocol_warnings() as caught:
                    layer = ENRP(raw, len(raw))
                    self.assertEqual(ENRP.from_fields(**ENRP._make_data(layer.info)).data, raw)
                self.assertEqual(caught, [])

    def test_a_broken_structure_is_refused(self) -> None:
        from pcapkit.protocols.application.enrp.protocol import ENRP
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        for raw, refused in MALFORMED:
            with self.subTest(refused=refused):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused)}$'):
                    ENRP(raw, len(raw))
                with collect_protocol_warnings() as caught:
                    self.assertIsInstance(sctp(raw), Raw)
                self.assertEqual(caught, [])

    def test_index_member_is_the_sctp_port(self) -> None:
        from pcapkit.const.reg.apptype.sctp import SCTP
        from pcapkit.protocols.application.enrp.protocol import ENRP

        self.assertIs(ENRP.index_member(), SCTP.enrp_sctp)
        self.assertEqual(ENRP.id(), ('ENRP',))


if __name__ == '__main__':
    unittest.main()
