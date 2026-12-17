# -*- coding: utf-8 -*-
"""GitHub issue #3546: PPP's network control protocols.

:class:`~pcapkit.protocols.link.ppp.protocol.PPP` reads OSINLCP, XNSCP, DNCP, ATCP,
IPXCP, BCP, BVCP, NBFCP, SDCP, both SNACPs, PPPMuxCP and TNCP in LCP's packet format
(:rfc:`1661` section 5), a Configure packet's options typed by the protocol's own
registry, or by number for XNSCP, DNCP and SNACP, which define none. Every octet
string here is built by hand, and every layer rebuilds byte-exactly.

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
    # BCP Configure-Request with a MAC-Support of IEEE 802.3 (RFC 3518 Section 5.3).
    0x8031: bytes.fromhex('01060007' '030301'),
    # BVCP Configure-Request with a BV-NS-RTP-Link-Type (RFC 1763 Section 3.1).
    0x8035: bytes.fromhex('01070006' '0102'),
    # NBFCP Configure-Ack of an IEEE-MAC-Address-Required (RFC 2097 Section 3.4).
    0x803F: bytes.fromhex('02080006' '0402'),
    # SDCP Configure-Request with a Packet-Format of Header-First (RFC 1963 Section 4.1).
    0x8049: bytes.fromhex('01090007' '010301'),
    # SNACP over LLC 802.2 Configure-Request, no option (RFC 2043 Section 2).
    0x804B: bytes.fromhex('010a0004'),
    # SNACP Configure-Reject of an option SNACP does not define (RFC 2043 Section 2).
    0x804D: bytes.fromhex('040b0007' '010301'),
    # PPPMuxCP Configure-Request with a Default PID of IPv4 (RFC 3153 Section 2).
    0x8059: bytes.fromhex('010c0008' '01040021'),
    # TNCP Configure-Request, no option, as TNCP defines none (RFC 6361 Section 2.1).
    0x805D: bytes.fromhex('010d0004'),
}

#: Each protocol with an option registry of its own, and the module and class of it.
REGISTRIES = {
    0x8023: ('osinlcp_option', 'OSINLCPOption'),
    0x8029: ('atcp_option', 'ATCPOption'),
    0x802B: ('ipxcp_option', 'IPXCPOption'),
    0x8031: ('bcp_option', 'BCPOption'),
    0x8035: ('bvcp_option', 'BVCPOption'),
    0x803F: ('nbfcp_option', 'NBFCPOption'),
    0x8049: ('sdcp_option', 'SDCPOption'),
    0x8059: ('pppmuxcp_option', 'PPPMuxCPOption'),
    0x805D: ('tncp_option', 'TNCPOption'),
}


def _registry(protocol: int):  # type: ignore[no-untyped-def]
    import importlib

    module, name = REGISTRIES[protocol]
    return getattr(importlib.import_module(f'pcapkit.const.ppp.{module}'), name)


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
        from pcapkit.const.ppp.bcp_option import BCPOption
        from pcapkit.const.ppp.bvcp_option import BVCPOption
        from pcapkit.const.ppp.code import Code
        from pcapkit.const.ppp.ipxcp_option import IPXCPOption
        from pcapkit.const.ppp.nbfcp_option import NBFCPOption
        from pcapkit.const.ppp.osinlcp_option import OSINLCPOption
        from pcapkit.const.ppp.pppmuxcp_option import PPPMuxCPOption
        from pcapkit.const.ppp.sdcp_option import SDCPOption

        cases = (
            (0x8023, Code.Configure_Request, [(OSINLCPOption.Align_NPDU, b'\x01')]),
            (0x8025, Code.Configure_Request, []),
            (0x8027, Code.Configure_Reject, [(1, b'\x00\x00')]),
            (0x8029, Code.Configure_Request, [(ATCPOption.AppleTalk_Address, b'\x00\x00\x01\x02')]),
            (0x802B, Code.Configure_Request, [(IPXCPOption.IPX_Network_Number, b'\x00\x00\x00\x01'),
                                              (IPXCPOption.IPX_Node_Number, bytes.fromhex('00000c010203'))]),
            (0x8031, Code.Configure_Request, [(BCPOption.MAC_Support, b'\x01')]),
            (0x8035, Code.Configure_Request, [(BVCPOption.BV_NS_RTP_Link_Type, b'')]),
            (0x803F, Code.Configure_Ack, [(NBFCPOption.IEEE_MAC_Address_Required, b'')]),
            (0x8049, Code.Configure_Request, [(SDCPOption.Packet_Format, b'\x01')]),
            (0x804B, Code.Configure_Request, []),
            (0x804D, Code.Configure_Reject, [(1, b'\x01')]),
            (0x8059, Code.Configure_Request, [(PPPMuxCPOption.Default_PID, b'\x00\x21')]),
            (0x805D, Code.Configure_Request, []),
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
        for protocol in REGISTRIES:
            namespace = _registry(protocol)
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
        """A Terminate or Code-Reject packet's data are octets, as are those of a Code the protocol does not use.

        ATCP, BCP, SNACP and TNCP use Codes 1 to 7 alone (RFC 1378 Section 2, RFC 3518
        Section 4, RFC 2043 Section 2, RFC 6361 Section 2.1).

        """
        from pcapkit.const.ppp.code import Code

        for protocol, packet, code in ((0x8023, bytes.fromhex('05060006abcd'), Code.Terminate_Request),
                                       (0x8029, bytes.fromhex('09070008' '01020304'), Code.Echo_Request),
                                       (0x8031, bytes.fromhex('090d0008' '01020304'), Code.Echo_Request),
                                       (0x8035, bytes.fromhex('06070004'), Code.Terminate_Ack),
                                       (0x804B, bytes.fromhex('070c0008' '01020004'), Code.Code_Reject),
                                       (0x804D, bytes.fromhex('0c0e0008' '05060708'), Code.Identification),
                                       (0x8059, bytes.fromhex('07100008' '01010004'), Code.Code_Reject),
                                       (0x805D, bytes.fromhex('09110008' '01020304'), Code.Echo_Request)):
            with self.subTest(protocol=hex(protocol)):
                ppp = self._parse(b'\xff\x03' + struct.pack('!H', protocol) + packet)
                control = ppp.info.control_packet
                self.assertIs(control.code, code)
                self.assertIsNone(control.options)
                self.assertEqual(control.data, packet[4:])
                self._assert_rebuilds(ppp)

    def test_type_0_is_vendor_specific(self) -> None:
        """Type 0 is the Vendor-Specific option RFC 2153 Section 2.1 gives every control protocol (#3760).

        NBFCP's registry lists it as reserved and TNCP's as Vendor Specific, both citing
        RFC 2153; the others list none, and IANA keeps no registry of PPPMuxCP's. In
        SNACP, which defines no option, it stays the number 0. Its data stay octets.

        """
        from pcapkit.protocols.link.ppp.protocol import PPP

        data = bytes.fromhex('00005e' '01' 'ab')
        packet = bytes.fromhex('010f000b' '0007') + data
        for protocol in (0x8031, 0x8035, 0x803F, 0x8049, 0x804D, 0x8059, 0x805D):
            namespace = _registry(protocol) if protocol in REGISTRIES else None
            kind = 0 if namespace is None else namespace.Vendor_Specific
            frame = b'\xff\x03' + struct.pack('!H', protocol) + packet
            with self.subTest(protocol=hex(protocol)):
                if namespace is not None:
                    self.assertEqual(int(kind), 0)
                    self.assertIs(namespace.get(0), kind)
                ppp = self._parse(frame)
                (option,) = ppp.info.control_packet.options
                self.assertEqual((option.type, option.length, option.data), (kind, 7, data))
                self.assertIs(type(option.type), int if namespace is None else namespace)
                self._assert_rebuilds(ppp)
                for type_ in (kind, 0):
                    made = PPP.from_fields(protocol=protocol, control_packet={
                        'code': 1, 'identifier': 15, 'options': [(type_, data)]})
                    self.assertEqual(made.data, frame)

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
        from pcapkit.const.ppp.bcp_option import BCPOption
        from pcapkit.const.ppp.code import Code
        from pcapkit.const.ppp.ipxcp_option import IPXCPOption
        from pcapkit.const.ppp.nbfcp_option import NBFCPOption
        from pcapkit.const.ppp.osinlcp_option import OSINLCPOption
        from pcapkit.const.ppp.pppmuxcp_option import PPPMuxCPOption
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
            (0x8031, {'code': Code.Configure_Request, 'identifier': 6,
                      'options': [(BCPOption.MAC_Support, b'\x01')]}, CONTROL_PACKETS[0x8031]),
            (0x8035, {'code': 1, 'identifier': 7, 'options': [(1, b'')]}, CONTROL_PACKETS[0x8035]),
            (0x803F, {'code': 2, 'identifier': 8,
                      'options': [{'type': NBFCPOption.IEEE_MAC_Address_Required}]}, CONTROL_PACKETS[0x803F]),
            (0x8049, {'code': 1, 'identifier': 9, 'options': [{'type': 1, 'data': b'\x01'}]},
             CONTROL_PACKETS[0x8049]),
            (0x804B, {'code': 1, 'identifier': 10}, CONTROL_PACKETS[0x804B]),
            (0x804D, {'code': 4, 'identifier': 11, 'options': [(1, b'\x01')]}, CONTROL_PACKETS[0x804D]),
            (0x8059, {'code': 1, 'identifier': 12, 'options': [(PPPMuxCPOption.Default_PID, b'\x00\x21')]},
             CONTROL_PACKETS[0x8059]),
            (0x8059, {'code': Code.Configure_Request, 'identifier': 12,
                      'options': [{'type': 1, 'data': b'\x00\x21'}]}, CONTROL_PACKETS[0x8059]),
            (0x805D, {'code': 1, 'identifier': 13}, CONTROL_PACKETS[0x805D]),
        )
        for protocol, fields, packet in cases:
            with self.subTest(protocol=hex(protocol), fields=fields):
                made = PPP.from_fields(protocol=protocol, control_packet=fields)
                frame = b'\xff\x03' + struct.pack('!H', protocol) + packet
                self.assertEqual(made.data.hex(), frame.hex())
                self.assertEqual(PPP.from_data(self._parse(frame).info).data, frame)


if __name__ == '__main__':
    unittest.main()
