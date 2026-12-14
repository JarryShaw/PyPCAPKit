# -*- coding: utf-8 -*-
"""The RSerPool parameters ASAP and ENRP share (#3010).

Each parameter of RFC 5354, section 3, reads into its data model and rebuilds byte
for byte, a Pool Member Selection Policy's Policy-specific Data into the fields of
RFC 5356, sections 4 and 5. A Server Information parameter holding other than an
SCTP transport warns, as does a parameter holding one RFC 5354 does not place in it,
and either reads on; so does short padding after a message. A parameter whose
structure breaks, or one nested past
:data:`~pcapkit.protocols.application.rserpool.const.RSERPOOL_DEPTH` levels, is
refused, and a construction is refused a parameter it cannot make.

"""
from __future__ import annotations

import re
import unittest

from tests._support import collect_protocol_warnings, mimic

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'


def tlv(code: int, value: bytes) -> bytes:
    """An RFC 5354 TLV, whose Length counts its header, padded to 4 octets."""
    body = code.to_bytes(2, 'big') + (4 + len(value)).to_bytes(2, 'big') + value
    return body + bytes(-len(body) % 4)


def message(kind: int, body: bytes) -> bytes:
    """An ASAP message of ``body``, whose last parameter ends on a word."""
    return bytes([kind, 0]) + (4 + len(body)).to_bytes(2, 'big') + body


IPV4 = tlv(0x01, bytes([10, 0, 0, 1]))
SCTP_TRANSPORT = tlv(0x04, bytes.fromhex('0f17' '0001') + IPV4)
PE_IDENTIFIER = tlv(0x0E, bytes.fromhex('0000002a'))

#: One parameter of each kind :class:`ASAPTests` and :class:`ENRPTests` leave out,
#: in an ASAP_COOKIE, which RFC 5352 section 2.2.11 gives no other composition.
PARAMETERS = (
    tlv(0x02, bytes(15) + b'\x01')
    + tlv(0x03, bytes.fromhex('0d3d' '0000' '00000007') + IPV4)
    + tlv(0x06, bytes.fromhex('0d3e' '0000') + IPV4)
    + tlv(0x07, bytes.fromhex('0d3f' '0000') + IPV4)
    + tlv(0x08, bytes.fromhex('00000002' '00000005'))
    + tlv(0x08, bytes.fromhex('40000002' '00000010' '00000020'))
    + tlv(0x0B, bytes.fromhex('00000009') + SCTP_TRANSPORT)
    + tlv(0x0C, tlv(0x0001, b'xy') + tlv(0x0003, b''))
    + tlv(0x0D, b'cookie!')
    + tlv(0x0F, bytes.fromhex('beef'))
    + tlv(0x10, b'opaque')
    + tlv(0x11, b'unknown')
    + PE_IDENTIFIER
)
COOKIE = message(0x0B, PARAMETERS)



def nest(levels: int) -> bytes:
    """A PE Identifier nested in ``levels`` Server Information parameters."""
    value = PE_IDENTIFIER
    for _ in range(levels):
        value = tlv(0x0B, bytes.fromhex('00000009') + value)
    return value


#: A Pool Element holding a Server Information parameter, which RFC 5354 section
#: 3.10 does not place in it, with its SCTP transport.
MISPLACED = tlv(0x0A, bytes.fromhex('00000001' '00000000' 'ffffffff')
                + tlv(0x0B, bytes.fromhex('00000009') + SCTP_TRANSPORT))

#: Messages whose structure breaks, by what each refusal reads.
MALFORMED = (
    (message(0x0B, PE_IDENTIFIER) + b'\x00', 'ASAP: invalid format: 1 octet(s) after the message'),
    (message(0x0B, PE_IDENTIFIER + b'\x00\x00'), 'ASAP: invalid format: 2 octet(s) left for a parameter'),
    (message(0x0B, bytes.fromhex('000e0002')), 'ASAP: invalid parameter length: 2, of 4 octet(s) left'),
    (message(0x0B, tlv(0x0E, b'abc') + PE_IDENTIFIER),
     'ASAP: invalid PE_Identifier parameter: 3 octet(s) of value, not 4'),
    (message(0x0B, nest(10)), 'ASAP: invalid format: parameters nested more than 10 levels deep'),
)


class RSerPoolParameterTests(unittest.TestCase):
    """The parameters of RFC 5354."""

    def test_each_parameter_round_trips(self) -> None:
        from pcapkit.const.rserpool.error_cause import ErrorCause
        from pcapkit.const.rserpool.parameter_type import ParameterType
        from pcapkit.const.rserpool.policy_type import PolicyType
        from pcapkit.protocols.application.asap.protocol import ASAP

        with collect_protocol_warnings() as caught:
            layer = ASAP(COOKIE, len(COOKIE))
        self.assertEqual(caught, [])
        (ipv6, dccp, udp, lite, weighted, degraded, server, error, cookie, checksum, opaque, unknown,
         identifier) = layer.info.parameters
        self.assertEqual(str(ipv6.address), '::1')
        self.assertEqual((dccp.port, dccp.reserved, dccp.service_code), (0x0D3D, 0, 7))
        self.assertEqual((udp.type, lite.type), (ParameterType.UDP_Transport, ParameterType.UDP_Lite))
        self.assertEqual((weighted.policy, weighted.weight), (PolicyType.Weighted_Round_Robin, 5))
        self.assertEqual((degraded.load, degraded.load_degradation), (0x10, 0x20))
        self.assertEqual((server.server_id, server.parameters[0].transport_use), (9, 1))
        self.assertEqual([(cause.code, cause.info) for cause in error.causes],
                         [(ErrorCause.Unrecognized_Parameter, b'xy'), (ErrorCause.Invalid_Values, b'')])
        self.assertEqual((cookie.cookie, checksum.checksum, opaque.data), (b'cookie!', 0xBEEF, b'opaque'))
        self.assertEqual((unknown.data, identifier.identifier), (b'unknown', 42))
        for data in (layer.info, layer.info.to_dict()):
            with self.subTest(data=type(data).__name__):
                self.assertEqual(ASAP.from_data(data).data, COOKIE)
        self.assertEqual(ASAP.from_fields(type=0x0B, parameters=layer.info.parameters).data, COOKIE)

    def test_policy_data_builds_where_its_fields_are_not_given(self) -> None:
        from pcapkit.protocols.application.asap.protocol import ASAP

        raw = message(0x0B, tlv(0x08, bytes.fromhex('00000002' '00000005')))
        self.assertEqual(ASAP.from_fields(type=0x0B, parameters=[
            {'type': 8, 'policy': 2, 'data': bytes.fromhex('00000005')}]).data, raw)
        self.assertEqual(ASAP(raw, len(raw)).info.parameters[0].weight, 5)

    def test_a_server_information_holds_an_sctp_transport(self) -> None:
        from pcapkit.protocols.application.asap.protocol import ASAP
        from pcapkit.utilities.exceptions import ProtocolError

        raw = message(0x0B, tlv(0x0B, bytes.fromhex('00000009') + tlv(0x05, bytes.fromhex('0f17' '0000') + IPV4)))
        warned = 'ASAP: invalid Server_Information parameter: holds TCP_Transport, not an SCTP transport'
        for value in (None, 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as caught:
                    layer = ASAP(raw, len(raw))
                self.assertEqual(caught, [warned])
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warned)}$'):
                    ASAP.from_fields(**ASAP._make_data(layer.info))
        with mimic('wireshark'), collect_protocol_warnings() as caught:
            self.assertEqual(ASAP.from_data(ASAP(raw, len(raw)).info).data, raw)
        self.assertEqual(caught, [])

    def test_a_parameter_nested_where_the_rfc_does_not_place_it_is_read_on(self) -> None:
        from pcapkit.protocols.application.asap.protocol import ASAP
        from pcapkit.utilities.exceptions import ProtocolError

        holds = 'holds Server_Information, not an SCTP transport'
        for raw, warned in (
                (message(0x0B, MISPLACED), ['ASAP: invalid Pool_Element parameter: holds Server_Information, '
                                            'not a user transport, a selection policy and an SCTP transport']),
                (message(0x0B, nest(9)), ['ASAP: invalid Server_Information parameter: holds PE_Identifier, '
                                          'not an SCTP transport']
                 + [f'ASAP: invalid Server_Information parameter: {holds}'] * 8),
        ):
            with self.subTest(warned=warned[0]):
                with collect_protocol_warnings() as caught:
                    layer = ASAP(raw, len(raw))
                    self.assertEqual(ASAP.from_data(layer.info).data, raw)
                self.assertEqual(caught, warned * 2)
                with self.assertRaisesRegex(ProtocolError, '^ASAP: invalid '):
                    ASAP.from_fields(**ASAP._make_data(layer.info))
                with mimic('wireshark'), collect_protocol_warnings() as caught:
                    self.assertEqual(ASAP.from_fields(**ASAP._make_data(ASAP(raw, len(raw)).info)).data, raw)
                self.assertEqual(caught, [])

    def test_short_padding_after_a_message_warns(self) -> None:
        from pcapkit.protocols.application.asap.protocol import ASAP
        from pcapkit.utilities.exceptions import ProtocolError

        raw = message(0x0B, tlv(0x0D, b'c')[:5]) + b'\x00'
        warned = 'ASAP: invalid padding: 1 octet(s) padding the message, not 3'
        with collect_protocol_warnings() as caught:
            layer = ASAP(raw, len(raw))
            self.assertEqual(ASAP.from_data(layer.info).data, raw)
        self.assertEqual(caught, [warned, warned])
        self.assertEqual((layer.info.length, layer.info.padding), (9, b'\x00'))
        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warned)}$'):
            ASAP.from_fields(**ASAP._make_data(layer.info))
        with mimic('wireshark'), collect_protocol_warnings() as caught:
            self.assertEqual(ASAP.from_data(ASAP(raw, len(raw)).info).data, raw)
        self.assertEqual(caught, [])

    def test_a_broken_structure_is_refused(self) -> None:
        from pcapkit.protocols.application.asap.protocol import ASAP
        from pcapkit.utilities.exceptions import ProtocolError

        for raw, refused in MALFORMED:
            with self.subTest(refused=refused), self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused)}$'):
                ASAP(raw, len(raw))

    def test_a_construction_is_refused_what_it_cannot_make(self) -> None:
        from pcapkit.protocols.application.asap.protocol import ASAP
        from pcapkit.utilities.exceptions import ProtocolError

        deep = {'type': 0x0E, 'identifier': 1}
        for _ in range(10):
            deep = {'type': 0x0B, 'server_id': 9, 'parameters': [deep]}
        for parameters, refused in (
                (['nope'], "invalid parameter: 'nope'"),
                ([{'type': 0x0C, 'causes': ['nope']}], "invalid error cause: 'nope'"),
                ([{'type': 0x0E}], "invalid format: no 'identifier' given"),
                ([{'type': 0x0D, 'cookie': 'text'}], "invalid cookie: 'text'"),
                ([{'type': 0x0E, 'identifier': 1, 'length': 9}], 'invalid parameter length: 9'),
                ([{'type': 0x0D, 'cookie': bytes(0xFFFC)}], 'invalid parameter length: 65536'),
                ([{'type': 0x0D, 'cookie': bytes(40000)}] * 2, 'invalid message length: 80012'),
                ([deep], 'invalid format: parameters nested more than 10 levels deep'),
        ):
            with self.subTest(refused=refused), self.assertRaisesRegex(ProtocolError, f'^ASAP: {re.escape(refused)}$'):
                ASAP.from_fields(type=0x0B, parameters=parameters)
        with self.assertRaisesRegex(ProtocolError, r"^ASAP: invalid padding: b'\\x00' padding the message$"):
            ASAP.from_fields(type=0x0B, parameters=[{'type': 0x0E, 'identifier': 1}], padding=b'\x00')

    def test_the_family_base_names_its_members(self) -> None:
        from pcapkit.protocols.application.asap.protocol import ASAP
        from pcapkit.protocols.application.enrp.protocol import ENRP
        from pcapkit.protocols.application.rserpool.protocol import RSerPool

        self.assertEqual(RSerPool.id(), ('ASAP', 'ENRP'))
        raw = message(0x0B, PE_IDENTIFIER)
        self.assertEqual(ASAP(raw, len(raw)).name, 'Aggregate Server Access Protocol')
        raw = bytes.fromhex('0500000c' '00000001' '00000000')
        self.assertEqual(ENRP(raw, len(raw)).name, 'Endpoint Handlespace Redundancy Protocol')


if __name__ == '__main__':
    unittest.main()
