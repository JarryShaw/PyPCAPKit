# -*- coding: utf-8 -*-
"""GitHub issue #3546: PPP's vendor-specific control protocols, VSNCP and VSAP.

:class:`~pcapkit.protocols.link.ppp.protocol.PPP` reads a VSNCP packet in LCP's packet
format after the vendor's OUI (:rfc:`3772` section 2.1), its options typed by number,
as the vendor defines them, and a VSAP packet at header level, its Code a number, as
the vendor defines it too (:rfc:`3772` section 4.2). A VSNCP packet short of its OUI
is refused under every ``PCAPKIT_MIMIC`` value, which
:mod:`tests.protocols.link.test_ppp_control_length_mimic_3761_unit` pins. Every octet
string here is built by hand, and every layer rebuilds byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import struct
import unittest
import warnings

from tests._support import mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The OUI IANA lists for 3GPP2 among the PPP vendor OUIs (``ppp-numbers-26``).
OUI = 0xCF0002
#: A VSNCP Configure-Request under :data:`OUI`, with an option of type 1.
VSNCP_REQUEST = bytes.fromhex('0101000a' 'cf0002' '010301')
#: A VSAP Success, the Code :rfc:`3772` section 4.2 recommends, with data.
VSAP_SUCCESS = bytes.fromhex('03020006' 'abcd')


def _frame(protocol: int, packet: bytes) -> bytes:
    return b'\xff\x03' + struct.pack('!H', protocol) + packet


class TestPPPVendorSpecificProtocols(unittest.TestCase):
    """Pin VSNCP and VSAP."""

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

    def test_vsncp_options_follow_the_oui(self) -> None:
        from pcapkit.const.ppp.code import Code
        from pcapkit.protocols.link.ppp.data import VSNCPPacket

        ppp = self._parse(_frame(0x805B, VSNCP_REQUEST) + b'\x00\x00')
        control = ppp.info.control_packet
        self.assertIsInstance(control, VSNCPPacket)
        self.assertIs(control.code, Code.Configure_Request)
        self.assertEqual((control.identifier, control.length, control.oui), (1, 10, OUI))
        (option,) = control.options
        self.assertEqual((option.type, option.length, option.data), (1, 3, b'\x01'))
        self.assertIs(type(option.type), int)
        self.assertIsNone(control.data)
        self.assertEqual((ppp.length, ppp.payload.data), (14, b'\x00\x00'))
        self._assert_rebuilds(ppp)

    def test_vsncp_other_codes_keep_their_data(self) -> None:
        """Any other Code's data after the OUI are octets, as LCP's are (RFC 3772 section 2.1)."""
        from pcapkit.const.ppp.code import Code

        for packet, code in ((bytes.fromhex('0503000a' 'cf0002' '010301'), Code.Terminate_Request),
                             (bytes.fromhex('06040007' 'cf0002'), Code.Terminate_Ack),
                             (bytes.fromhex('0705000b' 'cf0002' '01010004'), Code.Code_Reject),
                             (bytes.fromhex('0906000b' 'cf0002' '01020304'), Code.Echo_Request)):
            with self.subTest(code=code):
                ppp = self._parse(_frame(0x805B, packet))
                control = ppp.info.control_packet
                self.assertIs(control.code, code)
                self.assertEqual((control.oui, control.options, control.data), (OUI, None, packet[7:]))
                self._assert_rebuilds(ppp)

    def test_vsncp_options_overrunning_the_length_are_refused(self) -> None:
        """The options have the octets the Length leaves past the OUI, here 3."""
        from pcapkit.utilities.exceptions import ProtocolError

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            with self.assertRaisesRegex(ProtocolError,
                                        r'^PPP: options overrun the 3 octet\(s\) the packet length leaves them$'):
                self._parse(_frame(0x805B, bytes.fromhex('010c000a' 'cf0002' '010501')))

    def test_vsncp_short_of_its_oui_reads_no_oui(self) -> None:
        """A packet whose Length leaves out the OUI is refused, the OUI's octets past it unread.

        Those octets are padding (RFC 1661 section 5), so nothing warns ``packet length < 0``;
        a Length below 4 alone is warned of, as for any control packet.

        """
        from pcapkit.utilities.exceptions import ProtocolError

        for length in range(7):
            packet = struct.pack('!BBH', 1, 7, length) + OUI.to_bytes(3, 'big')
            with self.subTest(length=length), mimic(None):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    with self.assertRaisesRegex(ProtocolError,
                                                rf'^PPP: VSNCP packet of {length} octet\(s\) has no OUI$'):
                        self._parse(_frame(0x805B, packet))
                expected = [f'ProtocolWarning: PPP: invalid control packet length: {length}'] if length < 4 else []
                self.assertEqual([f'{item.category.__name__}: {item.message}' for item in caught], expected)

    def test_every_cut_rebuilds_as_captured(self) -> None:
        """A VSNCP or VSAP capture cut at any octet, the fixed fields' and the OUI's included, rebuilds.

        A VSNCP packet has an OUI, zero-filled where the cut falls before it or in it,
        only where the Length it read holds one.

        """
        cases = ((0x805B, VSNCP_REQUEST), (0x805B, bytes.fromhex('05030008' 'cf0002' 'ff')),
                 (0xC05B, VSAP_SUCCESS))
        for protocol, packet in cases:
            for acfc in (False, True):
                frame = (b'' if acfc else b'\xff\x03') + struct.pack('!H', protocol) + packet
                for size in range(1, len(frame) + 1):
                    with self.subTest(protocol=hex(protocol), packet=packet.hex(), acfc=acfc, size=size), \
                            warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        ppp = self._parse(frame[:size])
                        control = getattr(ppp.info, 'control_packet', None)
                        if size == len(frame):
                            self.assertIsNotNone(control)
                        if protocol == 0x805B and control is not None:
                            self.assertEqual(control.oui is None, control.length < 7)
                        self._assert_rebuilds(ppp)

    def test_vsncp_make_round_trips(self) -> None:
        """``make()`` takes the OUI as an int, by default zero, and the Code as a member or an int."""
        from pcapkit.const.ppp.code import Code
        from pcapkit.protocols.link.ppp.protocol import PPP

        frame = _frame(0x805B, VSNCP_REQUEST)
        for fields in ({'code': Code.Configure_Request, 'identifier': 1, 'oui': OUI, 'options': [(1, b'\x01')]},
                       {'code': 1, 'identifier': 1, 'oui': OUI, 'options': [{'type': 1, 'data': b'\x01'}]},
                       {'code': 1, 'identifier': 1, 'length': 10, 'oui': OUI, 'options': [(1, b'\x01')]}):
            with self.subTest(fields=fields):
                self.assertEqual(PPP.from_fields(protocol=0x805B, control_packet=fields).data.hex(), frame.hex())
        made = PPP.from_fields(protocol=0x805B, control_packet={'code': 5, 'identifier': 3, 'data': b'\xab'})
        self.assertEqual(made.data.hex(), _frame(0x805B, bytes.fromhex('05030008' '000000' 'ab')).hex())
        self.assertEqual(PPP.from_data(self._parse(frame).info).data, frame)

    def test_vsncp_make_refuses_what_would_not_read_back(self) -> None:
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        for oui in (-1, 1 << 24, '0xCF0002', None):
            with self.subTest(oui=oui), self.assertRaisesRegex(ProtocolError, rf'^PPP: invalid OUI: {oui!r}$'):
                PPP.from_fields(protocol=0x805B, control_packet={'code': 1, 'oui': oui})
        for length in (7, 11):
            with self.subTest(length=length), self.assertRaisesRegex(
                    ProtocolError, rf'^PPP: control packet length {length} is not the 10 octet\(s\) of its fields$'):
                PPP.from_fields(protocol=0x805B, control_packet={'code': 1, 'length': length,
                                                                 'options': [(1, b'\x01')]})
        with self.assertRaisesRegex(ProtocolError, r'carries options, not data$'):
            PPP.from_fields(protocol=0x805B, control_packet={'code': 1, 'data': b''})

    def test_vsap_code_and_data_are_the_vendors(self) -> None:
        """VSAP is read at header level, its Code a number and its data octets (RFC 3772 section 4.2)."""
        from pcapkit.protocols.link.ppp.data import ControlPacket
        from pcapkit.protocols.link.ppp.protocol import PPP

        for packet in (VSAP_SUCCESS, bytes.fromhex('04030004'), bytes.fromhex('00040005' 'aa'),
                       bytes.fromhex('ff050004')):
            with self.subTest(packet=packet.hex()):
                ppp = self._parse(_frame(0xC05B, packet) + b'\x00')
                control = ppp.info.control_packet
                self.assertIs(type(control), ControlPacket)
                self.assertEqual((control.code, control.identifier, control.length, control.data),
                                 (packet[0], packet[1], len(packet), packet[4:]))
                self.assertIs(type(control.code), int)
                self.assertEqual(ppp.payload.data, b'\x00')
                self._assert_rebuilds(ppp)
                made = PPP.from_fields(protocol=0xC05B, control_packet={
                    'code': packet[0], 'identifier': packet[1], 'data': packet[4:]})
                self.assertEqual(made.data, _frame(0xC05B, packet))


if __name__ == '__main__':
    unittest.main()
