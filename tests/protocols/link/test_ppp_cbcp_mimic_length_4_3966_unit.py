# -*- coding: utf-8 -*-
"""GitHub issue #3966: under ``PCAPKIT_MIMIC=wireshark``, a CBCP option of Length 4 Wireshark reads past is refused.

Wireshark 5.0.1's ``dissect_cbcp`` checks User-Specified Number and List of
Numbers only below 4, and Pre-Specified Number against 4, so passes each at 4,
then reads a Callback Delay, an Address Type and a zero-terminated Callback
Address, which a Length of 4 leaves no octet for, and throws: tshark 5.0.1
reports each frame here malformed, whatever the option's octets, its Code or
an option after it. Under ``wireshark`` the three are refused at 4 alone
(#3296): on a parse, kept as ``Raw`` quietly behind Ethernet, and on a
construction, and warned of on a rebuild, as too short to read. #3962 pins
their other Lengths, and the other values, which are as unset. Each octet
string here is built by hand.

Each test imports :mod:`pcapkit` itself.

"""

import struct
import unittest

from tests._support import collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The option types refused at 4: User-Specified Number, Pre-Specified Number and List of Numbers.
TYPES = (2, 3, 4)
#: CBCP's Codes, Callback-Request, Callback-Response and Callback-Ack.
CODES = (1, 2, 3)
#: The two octets after the Length: zero, and a Callback Delay of 5 with an Address Type of 1.
DATA = (bytes(2), b'\x05\x01')
#: What follows the option: nothing, or a No Callback option.
AFTER = (b'', b'\x01\x02')


def _frame(code: int, type_: int, data: bytes, after: bytes = b'') -> bytes:
    """A CBCP packet of ``code`` in HDLC-like framing, its option of type ``type_`` and Length 4 then ``after``."""
    options = bytes((type_, 4)) + data + after
    return b'\xff\x03\xc0\x29' + struct.pack('!BBH', code, 1, 4 + len(options)) + options


def _message(type_: int) -> str:
    from pcapkit.const.ppp.cbcp_option import CBCPOption
    return f'PPP: {CBCPOption.get(type_)!r} option length 4 is too short to read'


def _cases() -> 'list[tuple[int, int, bytes, bytes]]':
    return [(code, type_, data, after) for code in CODES for type_ in TYPES for data in DATA for after in AFTER]


class TestCBCPLength4UnderWireshark(unittest.TestCase):
    """Each type Wireshark reads past at 4, under every Code."""

    def test_refused_alone_on_a_parse(self) -> None:
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        for code, type_, data, after in _cases():
            frame = _frame(code, type_, data, after)
            with self.subTest(code=code, type=type_, data=data.hex(), after=after.hex()), mimic('wireshark'):
                with collect_protocol_warnings() as caught, self.assertRaises(ProtocolError) as context:
                    PPP(frame, len(frame))
                self.assertEqual(str(context.exception), _message(type_))
                self.assertEqual(caught, [])

    def test_raw_quietly_behind_ethernet(self) -> None:
        """Kept as ``Raw`` under ``wireshark``, where with no engine set it is read as PPP."""
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        for code, type_, data, after in _cases():
            frame = _frame(code, type_, data, after)
            packet = bytes(12) + b'\x88\x0b' + frame
            with self.subTest(code=code, type=type_, data=data.hex(), after=after.hex()):
                with mimic('wireshark'), collect_protocol_warnings() as caught:
                    ethernet = Ethernet(packet, len(packet))
                self.assertEqual((type(ethernet.payload).__name__, ethernet.payload.data, caught), ('Raw', frame, []))
                with mimic(None), collect_protocol_warnings():
                    self.assertEqual(type(Ethernet(packet, len(packet)).payload).__name__, 'PPP')

    def test_warned_of_on_a_rebuild(self) -> None:
        """Data parsed with no engine set rebuilds byte-exactly under ``wireshark``, warning it too short to read."""
        from pcapkit.protocols.link.ppp.protocol import PPP

        for code, type_, data, after in _cases():
            frame = _frame(code, type_, data, after)
            with self.subTest(code=code, type=type_, data=data.hex(), after=after.hex()):
                with mimic(None), collect_protocol_warnings():
                    ppp = PPP(frame, len(frame))
                with mimic('wireshark'), collect_protocol_warnings() as caught:
                    self.assertEqual(PPP.from_data(ppp.info).data, frame)
                self.assertEqual(caught, [_message(type_)])

    def test_refused_on_a_construction(self) -> None:
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        for code in CODES:
            for type_ in TYPES:
                for data in DATA:
                    fields = {'code': code, 'identifier': 1, 'options': [(type_, data)]}
                    with self.subTest(code=code, type=type_, data=data.hex()), mimic('wireshark'):
                        with self.assertRaises(ProtocolError) as context:
                            PPP.from_fields(protocol=0xC029, control_packet=fields)
                        self.assertEqual(str(context.exception), _message(type_))


if __name__ == '__main__':
    unittest.main()
