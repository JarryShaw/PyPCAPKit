# -*- coding: utf-8 -*-
"""GitHub issue #3546: PPP's OSINLCP, XNSCP, DNCP, ATCP and IPXCP packets.

:class:`~pcapkit.protocols.link.ppp.protocol.PPP` reads the five network control
protocols in LCP's packet format (:rfc:`1661` section 5), a Configure packet's
options typed by the protocol's own registry, or by number for XNSCP and DNCP,
which define none. Every octet string here is built by hand, and every layer
rebuilds byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import struct
import unittest
import warnings

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A control packet of each protocol number #3546 reads, by number.
CONTROL_PACKETS = {
    # OSINLCP Configure-Request with an Align-NPDU of 1 (RFC 1377 Section 3.1).
    0x8023: bytes.fromhex('01010007' '010301'),
    # XNSCP Configure-Request, no option (RFC 1764 Section 2).
    0x8025: bytes.fromhex('01020004'),
    # DNCP Configure-Reject of an option DNCP does not define (RFC 1762 Section 3).
    0x8027: bytes.fromhex('04030008' '01040000'),
    # ATCP Configure-Request with an AppleTalk-Address, net 1, node 2 (RFC 1378 Section 3.1).
    0x8029: bytes.fromhex('0104000a' '010600000102'),
    # IPXCP Configure-Request with an IPX-Network-Number and an IPX-Node-Number
    # (RFC 1552 Sections 3.1 and 3.2).
    0x802B: bytes.fromhex('01050012' '010600000001' '020800000c010203'),
}


class TestPPPNetworkControlProtocols(unittest.TestCase):
    """Pin the network control protocols #3546 reads."""

    def _parse(self, data: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.link.ppp.protocol import PPP
        return PPP(data, len(data))

    def _assert_rebuilds(self, layer) -> None:  # type: ignore[no-untyped-def]
        """``layer`` rebuilds byte-exactly from its info, and from ``info.to_dict()``."""
        for data in (layer.info, layer.info.to_dict()):
            with self.subTest(data=type(data).__name__):
                rebuilt = type(layer).from_data(data)
                self.assertEqual(rebuilt.data.hex(), layer.data.hex())
                self.assertEqual(rebuilt.info, layer.info)

    def test_configure_options_are_typed_by_their_protocol(self) -> None:
        from pcapkit.const.ppp.atcp_option import ATCPOption
        from pcapkit.const.ppp.code import Code
        from pcapkit.const.ppp.ipxcp_option import IPXCPOption
        from pcapkit.const.ppp.osinlcp_option import OSINLCPOption

        cases = (
            (0x8023, Code.Configure_Request, [(OSINLCPOption.Align_NPDU, b'\x01')]),
            (0x8025, Code.Configure_Request, []),
            (0x8027, Code.Configure_Reject, [(1, b'\x00\x00')]),
            (0x8029, Code.Configure_Request, [(ATCPOption.AppleTalk_Address, b'\x00\x00\x01\x02')]),
            (0x802B, Code.Configure_Request, [(IPXCPOption.IPX_Network_Number, b'\x00\x00\x00\x01'),
                                              (IPXCPOption.IPX_Node_Number, bytes.fromhex('00000c010203'))]),
        )
        for protocol, code, options in cases:
            with self.subTest(protocol=hex(protocol)):
                packet = CONTROL_PACKETS[protocol]
                ppp = self._parse(b'\xff\x03' + struct.pack('!H', protocol) + packet + b'\x00\x00')
                control = ppp.info.control_packet
                self.assertIs(control.code, code)
                self.assertEqual((control.identifier, control.length), (packet[1], len(packet)))
                self.assertEqual([(option.type, option.data) for option in control.options], options)
                self.assertEqual([option.length for option in control.options],
                                 [2 + len(data) for _, data in options])
                for (expected, _), option in zip(options, control.options):
                    self.assertIs(type(option.type), type(expected))
                self.assertIsNone(control.data)
                self.assertEqual(ppp.length, 4 + len(packet))
                self.assertEqual(ppp.payload.data, b'\x00\x00')
                self._assert_rebuilds(ppp)

    def test_an_unlisted_option_type_is_unassigned(self) -> None:
        """A type the registry does not list reads as its Unassigned member."""
        from pcapkit.const.ppp.atcp_option import ATCPOption
        from pcapkit.const.ppp.ipxcp_option import IPXCPOption
        from pcapkit.const.ppp.osinlcp_option import OSINLCPOption

        for protocol, namespace in ((0x8023, OSINLCPOption), (0x8029, ATCPOption), (0x802B, IPXCPOption)):
            for value in (min(set(range(256)) - {int(member) for member in namespace}),
                          max(set(range(256)) - {int(member) for member in namespace})):
                with self.subTest(protocol=hex(protocol), value=value):
                    packet = bytes((1, 9, 0, 7, value, 3, 0xAB))
                    ppp = self._parse(b'\xff\x03' + struct.pack('!H', protocol) + packet)
                    (option,) = ppp.info.control_packet.options
                    self.assertIsInstance(option.type, namespace)
                    self.assertEqual((option.type.name, int(option.type), option.data),
                                     ('Unassigned', value, b'\xab'))
                    self._assert_rebuilds(ppp)

    def test_other_codes_keep_their_data(self) -> None:
        """A Terminate-Request's data are octets, as are those of a Code ATCP does not use (RFC 1378 Section 2)."""
        from pcapkit.const.ppp.code import Code

        for protocol, packet, code in ((0x8023, bytes.fromhex('05060006abcd'), Code.Terminate_Request),
                                       (0x8029, bytes.fromhex('09070008' '01020304'), Code.Echo_Request)):
            with self.subTest(protocol=hex(protocol)):
                ppp = self._parse(b'\xff\x03' + struct.pack('!H', protocol) + packet)
                control = ppp.info.control_packet
                self.assertIs(control.code, code)
                self.assertIsNone(control.options)
                self.assertEqual(control.data, packet[4:])
                self._assert_rebuilds(ppp)

    def test_every_cut_rebuilds_as_captured(self) -> None:
        """A capture cut at any octet, the fixed fields' included, rebuilds byte-exactly."""
        for protocol, packet in CONTROL_PACKETS.items():
            for acfc in (False, True):
                frame = (b'' if acfc else b'\xff\x03') + struct.pack('!H', protocol) + packet
                for size in range(1, len(frame) + 1):
                    with self.subTest(protocol=hex(protocol), acfc=acfc, size=size), \
                            warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        ppp = self._parse(frame[:size])
                        if size == len(frame):
                            self.assertIsNotNone(getattr(ppp.info, 'control_packet', None))
                        self._assert_rebuilds(ppp)

    def test_make_round_trips(self) -> None:
        """``make()`` takes an option type as its registry's member or as an int."""
        from pcapkit.const.ppp.atcp_option import ATCPOption
        from pcapkit.const.ppp.code import Code
        from pcapkit.const.ppp.ipxcp_option import IPXCPOption
        from pcapkit.const.ppp.osinlcp_option import OSINLCPOption
        from pcapkit.protocols.link.ppp.protocol import PPP

        cases = (
            (0x8023, {'code': Code.Configure_Request, 'identifier': 1,
                      'options': [(OSINLCPOption.Align_NPDU, b'\x01')]}, CONTROL_PACKETS[0x8023]),
            (0x8023, {'code': 5, 'identifier': 6, 'data': b'\xab\xcd'}, bytes.fromhex('05060006abcd')),
            (0x8025, {'code': 1, 'identifier': 2}, CONTROL_PACKETS[0x8025]),
            (0x8027, {'code': 4, 'identifier': 3, 'options': [(1, b'\x00\x00')]}, CONTROL_PACKETS[0x8027]),
            (0x8029, {'code': 1, 'identifier': 4,
                      'options': [{'type': ATCPOption.AppleTalk_Address, 'data': b'\x00\x00\x01\x02'}]},
             CONTROL_PACKETS[0x8029]),
            (0x802B, {'code': 1, 'identifier': 5,
                      'options': [(1, b'\x00\x00\x00\x01'),
                                  {'type': IPXCPOption.IPX_Node_Number, 'data': bytes.fromhex('00000c010203')}]},
             CONTROL_PACKETS[0x802B]),
        )
        for protocol, fields, packet in cases:
            with self.subTest(protocol=hex(protocol), fields=fields):
                made = PPP.from_fields(protocol=protocol, control_packet=fields)
                frame = b'\xff\x03' + struct.pack('!H', protocol) + packet
                self.assertEqual(made.data.hex(), frame.hex())
                self.assertEqual(PPP.from_data(self._parse(frame).info).data, frame)


if __name__ == '__main__':
    unittest.main()
