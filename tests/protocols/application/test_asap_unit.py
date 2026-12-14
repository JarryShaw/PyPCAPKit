# -*- coding: utf-8 -*-
"""ASAP at SCTP payload protocol identifier 11 (#3010).

A layer reads one message of RFC 5352, section 2, with the parameters of RFC 5354,
section 3, and rebuilds byte for byte. A message breaking a format or value rule warns
on a parse and on a rebuild and is refused on a construction, unless ``MIMIC`` is
``wireshark``, whose ``dissect_asap`` checks none of them. A message whose structure
breaks is refused, and kept as ``Raw`` behind SCTP.

"""
from __future__ import annotations

import re
import unittest

from tests._support import collect_protocol_warnings, mimic

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'


def tlv(code: int, value: bytes, pad: bytes = b'') -> bytes:
    """An RFC 5354 TLV, whose Length counts its header, padded to 4 octets."""
    body = code.to_bytes(2, 'big') + (4 + len(value)).to_bytes(2, 'big') + value
    return body + (pad or bytes(-len(body) % 4))


def message(kind: int, body: bytes, flags: int = 0) -> bytes:
    """An ASAP message of ``body``."""
    return bytes([kind, flags]) + (4 + len(body)).to_bytes(2, 'big') + body


def sctp(raw: bytes, ppid: int = 11) -> 'object':
    """The layer SCTP dispatches a DATA chunk of ``raw`` to."""
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    chunk = bytes([0, 3]) + (16 + len(raw)).to_bytes(2, 'big') + bytes(8) + ppid.to_bytes(4, 'big') + raw
    packet = bytes.fromhex('0d0d0d0d' '00000001' '00000000') + chunk + bytes(-len(chunk) % 4)
    return SCTP(packet, len(packet)).payload


IPV4 = tlv(0x01, bytes([10, 0, 0, 1]))
SCTP_TRANSPORT = tlv(0x04, bytes.fromhex('0f17' '0000') + IPV4)
TCP_TRANSPORT = tlv(0x05, bytes.fromhex('0f17' '0000') + IPV4)
POLICY = tlv(0x08, bytes.fromhex('00000001'))
ELEMENT = bytes.fromhex('00000001' '00000000' 'ffffffff')
HANDLE = tlv(0x09, b'abc')

#: An ASAP_REGISTRATION of a Pool Handle and a Pool Element (RFC 5352, section 2.2.1).
REGISTRATION = message(0x01, HANDLE + tlv(0x0A, ELEMENT + SCTP_TRANSPORT + POLICY + SCTP_TRANSPORT))

#: Messages breaking a rule, by what each warns.
NONCONFORMING = (
    (message(0x01, HANDLE + tlv(0x0A, ELEMENT + SCTP_TRANSPORT + POLICY + SCTP_TRANSPORT), flags=1),
     'ASAP: invalid message flags: 0x01, none of which is defined'),
    (message(0x0A, bytes(4) + tlv(0x06, bytes.fromhex('0f17' '0000') + IPV4)),
     'ASAP: invalid ASAP_SERVER_ANNOUNCE message: holds UDP_Transport, not SCTP and TCP transports'),
    (message(0x01, tlv(0x09, b'abc', b'\x01') + tlv(0x0A, ELEMENT + SCTP_TRANSPORT + POLICY + SCTP_TRANSPORT)),
     "ASAP: invalid padding: b'\\x01' padding the parameter is not zeros"),
    (message(0x01, HANDLE + tlv(0x0A, ELEMENT + tlv(0x04, bytes.fromhex('0f17' '0002') + IPV4)
                                + POLICY + SCTP_TRANSPORT)),
     'ASAP: invalid transport use: 0x0002'),
    (message(0x01, HANDLE + tlv(0x0A, ELEMENT + tlv(0x04, bytes.fromhex('0f17' '0000')) + POLICY + SCTP_TRANSPORT)),
     'ASAP: invalid SCTP_Transport parameter: holds nothing, not address parameters'),
    (message(0x0A, bytes(4) + tlv(0x05, bytes.fromhex('0f17' '0000') + IPV4 + IPV4)),
     'ASAP: invalid TCP_Transport parameter: holds IPv4_Address, IPv4_Address, not an address parameter'),
    (message(0x01, HANDLE + tlv(0x0A, ELEMENT + SCTP_TRANSPORT + tlv(0x08, bytes.fromhex('0000000100'))
                                + SCTP_TRANSPORT)),
     'ASAP: invalid Round_Robin policy: 1 octet(s) of policy-specific data, not 0'),
    (message(0x01, HANDLE + tlv(0x0A, ELEMENT + POLICY)),
     'ASAP: invalid Pool_Element parameter: holds Pool_Member_Selection_Policy, not a user transport, '
     'a selection policy and an SCTP transport'),
    (message(0x0B, tlv(0x0C, b'')), 'ASAP: invalid Operation_Error parameter: holds no error cause'),
)

#: Messages whose structure breaks, by what each refusal reads.
MALFORMED = (
    (message(0x0F, b''), 'ASAP: unsupported message type: 0x0f'),
    (REGISTRATION[:-1], 'ASAP: invalid'),
    (message(0x07, b'\x00\x00'), 'ASAP: invalid message length: 6, too short for the server identifier'),
    (b'\x01\x00', 'ASAP: invalid format: 2 octet(s) for the message header'),
)


class ASAPTests(unittest.TestCase):
    """ASAP messages."""

    def test_a_registration_round_trips(self) -> None:
        from pcapkit.const.rserpool.asap_message_type import ASAPMessageType
        from pcapkit.const.rserpool.policy_type import PolicyType
        from pcapkit.protocols.application.asap.protocol import ASAP

        with collect_protocol_warnings() as caught:
            layer = sctp(REGISTRATION)
        self.assertEqual(caught, [])
        self.assertIsInstance(layer, ASAP)
        self.assertIs(layer.info.type, ASAPMessageType.ASAP_REGISTRATION)
        handle, element = layer.info.parameters
        self.assertEqual(handle.handle, b'abc')
        self.assertEqual(element.identifier, 1)
        user, policy, transport = element.parameters
        self.assertEqual((user.port, user.transport_use), (0x0F17, 0))
        self.assertIs(policy.policy, PolicyType.Round_Robin)
        self.assertEqual(str(transport.parameters[0].address), '10.0.0.1')
        for data in (layer.info, layer.info.to_dict()):
            with self.subTest(data=type(data).__name__):
                self.assertEqual(ASAP.from_data(data).data, REGISTRATION)
        for kind in (ASAPMessageType.ASAP_REGISTRATION, 1):
            with self.subTest(type=kind):
                self.assertEqual(ASAP.from_fields(type=kind, parameters=layer.info.parameters).data, REGISTRATION)

    def test_a_server_identifier_is_read(self) -> None:
        from pcapkit.protocols.application.asap.protocol import ASAP

        raw = message(0x07, bytes.fromhex('12345678') + tlv(0x09, b'abcd'), flags=1)
        with collect_protocol_warnings() as caught:
            layer = ASAP(raw, len(raw))
        self.assertEqual(caught, [])
        self.assertEqual(layer.info.server_id, 0x12345678)
        self.assertEqual(ASAP.from_fields(type=7, flags=1, server_id=0x12345678,
                                          parameters=[{'type': 9, 'handle': b'abcd'}]).data, raw)

    def test_a_server_identifier_is_given_for_its_types_alone(self) -> None:
        from pcapkit.protocols.application.asap.protocol import ASAP
        from pcapkit.utilities.exceptions import ProtocolError

        for keywords, given in (({'type': 7}, None), ({'type': 0x0B, 'server_id': 5}, 5)):
            with self.subTest(keywords=keywords), self.assertRaisesRegex(
                    ProtocolError, f'^ASAP: invalid server identifier: {given!r} for '):
                ASAP.from_fields(**keywords)
        with self.assertRaisesRegex(ProtocolError, "^ASAP: invalid format: no 'type' given$"):
            ASAP.from_fields()

    def test_a_rule_broken_warns_and_is_refused_on_a_construction(self) -> None:
        from pcapkit.protocols.application.asap.protocol import ASAP
        from pcapkit.utilities.exceptions import ProtocolError

        for value in (None, 'dpkt', 'scapy'):
            for raw, warned in NONCONFORMING:
                with self.subTest(mimic=value, warned=warned), mimic(value):
                    with collect_protocol_warnings() as caught:
                        layer = ASAP(raw, len(raw))
                    self.assertEqual(caught, [warned])
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(ASAP.from_data(layer.info).data, raw)
                    self.assertEqual(caught, [warned])
                    with self.assertRaisesRegex(ProtocolError, '^ASAP: invalid '):
                        ASAP.from_fields(**ASAP._make_data(layer.info))

    def test_wireshark_reads_and_builds_each_rule_silently(self) -> None:
        from pcapkit.protocols.application.asap.protocol import ASAP

        for raw, warned in NONCONFORMING:
            with self.subTest(warned=warned), mimic('wireshark'):
                with collect_protocol_warnings() as caught:
                    layer = ASAP(raw, len(raw))
                    self.assertEqual(ASAP.from_fields(**ASAP._make_data(layer.info)).data, raw)
                self.assertEqual(caught, [])

    def test_a_broken_structure_is_refused(self) -> None:
        from pcapkit.protocols.application.asap.protocol import ASAP
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        for raw, refused in MALFORMED:
            with self.subTest(refused=refused):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused)}'):
                    ASAP(raw, len(raw))
                with collect_protocol_warnings() as caught:
                    self.assertIsInstance(sctp(raw), Raw)
                self.assertEqual(caught, [])

    def test_index_member_is_the_sctp_port(self) -> None:
        from pcapkit.const.reg.apptype.sctp import SCTP
        from pcapkit.protocols.application.asap.protocol import ASAP

        self.assertIs(ASAP.index_member(), SCTP.asap_sctp)
        self.assertEqual(ASAP.id(), ('ASAP',))


if __name__ == '__main__':
    unittest.main()
