# -*- coding: utf-8 -*-
"""ForCES at SCTP payload protocol identifiers 21, 22 and 23 (#3010).

A layer reads one message of RFC 5810, section 6, with its TLVs, an LFBselect-TLV read
for its OPER-TLVs (RFC 5810, section 7.1.5), and rebuilds byte for byte. A message
breaking a format or value rule warns on a parse and on a rebuild and is refused on a
construction, unless ``MIMIC`` is ``wireshark``, whose ``dissect_forces`` checks none
of them but flags a top-level TLV or an OPER-TLV of a type it does not name, which
then warns and is built. A message whose structure breaks is refused, and kept as
``Raw`` behind SCTP.

"""
from __future__ import annotations

import re
import unittest

from tests._support import collect_protocol_warnings, mimic

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'


def sctp(raw: bytes, ppid: int) -> 'object':
    """The layer SCTP dispatches a DATA chunk of ``raw`` to."""
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    chunk = bytes([0, 3]) + (16 + len(raw)).to_bytes(2, 'big') + bytes(8) + ppid.to_bytes(4, 'big') + raw
    packet = bytes.fromhex('0d0d0d0d' '00000001' '00000000') + chunk + bytes(-len(chunk) % 4)
    return SCTP(packet, len(packet)).payload


def message(kind: int, tlvs: bytes = b'', first: int = 0x10, correlator: int = 0) -> bytes:
    """A ForCES message from CE 0x40000001 to FE 2 of ``tlvs``."""
    return (bytes([first, kind]) + ((24 + len(tlvs)) // 4).to_bytes(2, 'big') + bytes.fromhex('40000001' '00000002')
            + correlator.to_bytes(8, 'big') + bytes.fromhex('60000000') + tlvs)


#: An OPER-TLV of type SET, its six octets of PATH-DATA padded to eight.
OPER = bytes.fromhex('0001000a') + b'abcdef' + bytes(2)

#: An LFBselect-TLV of LFB Class 1, instance 1, holding that OPER-TLV.
LFB = bytes.fromhex('1000') + (12 + len(OPER)).to_bytes(2, 'big') + bytes.fromhex('00000001' '00000001') + OPER

#: A Config message, correlator 7, of the LFBselect-TLV (RFC 5810, section 7.6.1).
CONFIG = message(0x03, LFB, correlator=7)

#: Messages breaking a rule, by what each warns.
NONCONFORMING = (
    (message(0x0F, first=0x11), 'ForCES: invalid rsvd field: 0x1, not zero'),
    (message(0x02, correlator=5), 'ForCES: invalid correlator: 0x0000000000000005 of AssociationTeardown, not zero'),
    (message(0x03, LFB[:-1] + b'\x01'), "ForCES: invalid padding: b'\\x00\\x01' is not zeros"),
)

#: Messages whose structure breaks, by what each refusal reads.
MALFORMED = (
    (message(0x0F, first=0x20), 'ForCES: unsupported version: 2'),
    (message(0x07), 'ForCES: unsupported message type: 0x07'),
    (message(0x0F) + bytes(4), 'ForCES: invalid length: 6 word(s) of 28 octet(s)'),
    (message(0x0F)[:20], 'ForCES: invalid format: 20 octet(s) for the common header'),
    (message(0x03, bytes.fromhex('10000008' '00000001')),
     'ForCES: invalid LFBselect-TLV: 4 octet(s) of value, not at least 8'),
    (message(0x03, bytes.fromhex('1000000e' '00000001' '00000001' '0000' '0000')),
     'ForCES: invalid format: 2 octet(s) left for a TLV'),
    (message(0x0F, bytes.fromhex('00010002')), 'ForCES: invalid TLV length: 2, of 4 octet(s) left'),
)

#: An AssociationSetupResponse of an ASResult-TLV of success (RFC 5810, section 7.5.2).
RESPONSE = message(0x11, bytes.fromhex('00100008' '00000000'))


class ForCESTests(unittest.TestCase):
    """ForCES messages."""

    def test_a_config_round_trips_on_each_channel(self) -> None:
        from pcapkit.const.forces.message_type import MessageType
        from pcapkit.const.forces.oper_tlv_type import OperTLVType
        from pcapkit.const.forces.tlv_type import TLVType
        from pcapkit.protocols.application.forces.protocol import ForCES

        for ppid in (21, 22, 23):
            with self.subTest(ppid=ppid):
                with collect_protocol_warnings() as caught:
                    layer = sctp(CONFIG, ppid)
                self.assertEqual(caught, [])
                self.assertIsInstance(layer, ForCES)
                info = layer.info
                self.assertIs(info.type, MessageType.Config)
                self.assertEqual((info.version, info.length, info.source, info.destination, info.correlator),
                                 (1, 12, 0x40000001, 2, 7))
                self.assertEqual((info.flags.ack, info.flags.priority), (1, 4))
                lfb, = info.tlvs
                self.assertIs(lfb.type, TLVType.LFBselect_TLV)
                self.assertEqual((lfb.class_id, lfb.instance_id), (1, 1))
                oper, = lfb.operations
                self.assertIs(oper.type, OperTLVType.SET)
                self.assertEqual((oper.value, oper.padding), (b'abcdef', bytes(2)))
                for data in (info, info.to_dict()):
                    self.assertEqual(ForCES.from_data(data).data, CONFIG)

    def test_a_tlv_other_than_an_lfbselect_keeps_its_value(self) -> None:
        from pcapkit.const.forces.tlv_type import TLVType
        from pcapkit.protocols.application.forces.protocol import ForCES

        layer = ForCES(RESPONSE, len(RESPONSE))
        self.assertEqual(layer.name, 'Forwarding and Control Element Separation')
        result, = layer.info.tlvs
        self.assertEqual((result.type, result.length, result.value, result.padding),
                         (TLVType.ASResult_TLV, 8, bytes(4), b''))
        self.assertEqual(ForCES.from_data(layer.info).data, RESPONSE)

    def test_a_construction_is_refused_what_it_cannot_make(self) -> None:
        from pcapkit.protocols.application.forces.protocol import ForCES
        from pcapkit.utilities.exceptions import ProtocolError

        for tlvs, refused in (
                (['x'], "invalid TLV: 'x'"),
                ([{'type': 0x1000, 'operations': ['x']}], "invalid OPER-TLV: 'x'"),
                ([{'type': 0x0001, 'value': 'x'}], "invalid TLV value: 'x'"),
                ([{'type': 0x1000, 'operations': [{'type': 1, 'value': 'x'}]}], "invalid TLV value: 'x'"),
                ([{'type': 0x0001, 'value': b'ab', 'padding': b'\x00'}, {'type': 0x0001}],
                 "invalid TLV: length 6, padding b'\\x00'"),
                ([{'type': 0x0001, 'length': 5}], "invalid TLV: length 5, padding b''"),
                ([{'type': 0x0001, 'value': bytes(0xFFFC)}], "invalid TLV: length 65536, padding b''"),
                ([{'type': 0x0001, 'value': b'ab', 'padding': b''}], 'invalid length: 30 octet(s)'),
                ([{'type': 0x0001, 'value': bytes(0xFFF8)}] * 4, 'invalid length: 262152 octet(s)'),
        ):
            with self.subTest(refused=refused), self.assertRaisesRegex(ProtocolError, f'^ForCES: {re.escape(refused)}$'):
                ForCES.from_fields(type=0x0F, tlvs=tlvs)
        with self.assertRaisesRegex(ProtocolError, "^ForCES: invalid format: no 'type' given$"):
            ForCES.from_fields()

    def test_make_takes_an_enum_or_an_int(self) -> None:
        from pcapkit.const.forces.message_type import MessageType
        from pcapkit.protocols.application.forces.protocol import ForCES

        raw = bytes.fromhex('100f0006' '40000001' '00000002') + bytes(12)
        for kind in (MessageType.Heartbeat, 0x0F):
            with self.subTest(type=kind):
                self.assertEqual(ForCES.from_fields(type=kind, source=0x40000001, destination=2).data, raw)

    def test_a_rule_broken_warns_and_is_refused_on_a_construction(self) -> None:
        from pcapkit.protocols.application.forces.protocol import ForCES
        from pcapkit.utilities.exceptions import ProtocolError

        for value in (None, 'dpkt', 'scapy'):
            for raw, warned in NONCONFORMING:
                with self.subTest(mimic=value, warned=warned), mimic(value):
                    with collect_protocol_warnings() as caught:
                        layer = ForCES(raw, len(raw))
                    self.assertEqual(caught, [warned])
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(ForCES.from_data(layer.info).data, raw)
                    self.assertEqual(caught, [warned])
                    with self.assertRaisesRegex(ProtocolError, '^ForCES: invalid '):
                        ForCES.from_fields(**ForCES._make_data(layer.info))

    def test_wireshark_reads_and_builds_each_rule_silently(self) -> None:
        from pcapkit.protocols.application.forces.protocol import ForCES

        for raw, warned in NONCONFORMING:
            with self.subTest(warned=warned), mimic('wireshark'):
                with collect_protocol_warnings() as caught:
                    layer = ForCES(raw, len(raw))
                    self.assertEqual(ForCES.from_fields(**ForCES._make_data(layer.info)).data, raw)
                self.assertEqual(caught, [])

    def test_wireshark_flags_a_type_it_does_not_name_and_builds_it(self) -> None:
        from pcapkit.protocols.application.forces.protocol import ForCES

        for raw, warned in (
                (message(0x0F, bytes.fromhex('01100008' '00000000')),
                 'ForCES: unknown TLV type: 0x0110 at the top level'),
                (message(0x03, bytes.fromhex('10000010' '00000001' '00000001' '000f0004')),
                 'ForCES: unsupported OPER-TLV type: 0x000f'),
        ):
            with self.subTest(warned=warned):
                with collect_protocol_warnings() as caught:
                    layer = ForCES(raw, len(raw))
                    self.assertEqual(ForCES.from_fields(**ForCES._make_data(layer.info)).data, raw)
                self.assertEqual(caught, [])
                with mimic('wireshark'), collect_protocol_warnings() as caught:
                    layer = ForCES(raw, len(raw))
                    self.assertEqual(ForCES.from_data(layer.info).data, raw)
                    self.assertEqual(ForCES.from_fields(**ForCES._make_data(layer.info)).data, raw)
                self.assertEqual(caught, [warned] * 3)

    def test_a_broken_structure_is_refused(self) -> None:
        from pcapkit.protocols.application.forces.protocol import ForCES
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        for raw, refused in MALFORMED:
            with self.subTest(refused=refused):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused)}$'):
                    ForCES(raw, len(raw))
                with collect_protocol_warnings() as caught:
                    self.assertIsInstance(sctp(raw, 21), Raw)
                self.assertEqual(caught, [])

    def test_index_member_is_the_sctp_port(self) -> None:
        from pcapkit.const.reg.apptype.sctp import SCTP
        from pcapkit.protocols.application.forces.protocol import ForCES

        self.assertIs(ForCES.index_member(), SCTP.frc_hp)
        self.assertEqual(ForCES.id(), ('ForCES',))


if __name__ == '__main__':
    unittest.main()
