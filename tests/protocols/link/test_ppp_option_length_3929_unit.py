# -*- coding: utf-8 -*-
"""GitHub issue #3929: a BAP Link-Type or Phone-Delta, or an NBFCP Name-Projection, at a Length its RFC refuses warns.

RFC 2125 Section 6.1 gives a Link-Type a two-octet Link Speed before a Link Type
whose bits a receiver left without them sets to 0, and Section 6.2 a Phone-Delta
Sub-Options, of which Section 6.2.1 requires the Unique-Digits; RFC 2097 Section
3.1 gives a Name-Projection 2 octets plus 17 per NetBIOS name, of which it may
carry none. Unset, a Link-Type or Phone-Delta below 4, or a Name-Projection at
any other Length, warns on a parse and a rebuild and is refused on a
construction, but in a Configure-Reject. Wireshark 5.0.1
(``dissectors/packet-ppp.c``) flags the BAP Lengths #3874 pins, and has no NBFCP
dissector, which is as unset. BCP's LAN-Identification, which RFC 3518 Section 5
lists as obsoleted with no Length, is unchecked unset, and under ``wireshark``,
which checks it against the 3 of RFC 1638 Section 5.5, is warned of and built.
Each frame here is built by hand, its options zero-filled to their Lengths.

Each test imports :mod:`pcapkit` itself.

"""

import re
import struct
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: What a Name-Projection Length other than 2 plus 17 per name is told it is not.
NAMES = 'not 2 plus a multiple of 17'
#: Each ``(protocol, option type, Length, what its specification wants, what
#: Wireshark wants)``.
REFUSED = (
    (0xC02D, 1, 2, 'below 4', 'not 5'), (0xC02D, 1, 3, 'below 4', 'not 5'),
    (0xC02D, 2, 2, 'below 4', 'below 4'), (0xC02D, 2, 3, 'below 4', 'below 4'),
    (0x803F, 1, 3, NAMES, NAMES), (0x803F, 1, 5, NAMES, NAMES), (0x803F, 1, 18, NAMES, NAMES),
    (0x803F, 1, 20, NAMES, NAMES), (0x803F, 1, 241, NAMES, NAMES), (0x803F, 1, 255, NAMES, NAMES),
)
#: Each ``(protocol, option type, Length, what Wireshark wants)`` its
#: specification allows, the last :data:`None` where Wireshark reads it unflagged.
ALLOWED = (
    (0xC02D, 1, 4, 'not 5'), (0xC02D, 1, 5, None), (0xC02D, 1, 6, 'not 5'), (0xC02D, 2, 4, None),
    (0xC02D, 2, 9, None), (0x803F, 1, 2, None), (0x803F, 1, 19, None), (0x803F, 1, 36, None),
    (0x803F, 1, 240, None),
)
#: Each ``(Length, what Wireshark wants)`` of a BCP LAN-Identification, which no
#: Length is checked for unset.
LAN_IDENTIFICATION = ((2, 'not 3'), (3, None), (4, 'not 3'))


def _registry(protocol: int):  # type: ignore[no-untyped-def]
    from pcapkit.const.ppp.bap_option import BAPOption
    from pcapkit.const.ppp.bcp_option import BCPOption
    from pcapkit.const.ppp.nbfcp_option import NBFCPOption

    return {0xC02D: BAPOption, 0x8031: BCPOption, 0x803F: NBFCPOption}[protocol]


def _frame(protocol: int, code: int, *options: 'tuple[int, int]') -> bytes:
    """A packet of ``code``, or a BAP datagram of that Type, carrying the options."""
    data = b''.join(bytes((type_, length)) + bytes(length - 2) for type_, length in options)
    return b'\xff\x03' + struct.pack('!HBBH', protocol, code, 1, 4 + len(data)) + data


class TestPPPOptionLength(unittest.TestCase):
    """Pin the option Lengths each value reports."""

    def _parse(self, data: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.link.ppp.protocol import PPP
        return PPP(data, len(data))

    def _check(self, protocol: int, code: int, type_: int, length: int, wants: 'str | None',
               refused: bool) -> None:
        """Parse, rebuild and construct the option, warned of ``wants`` on each but a refusal."""
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        frame = _frame(protocol, code, (type_, length))
        message = None if wants is None else (f'PPP: {_registry(protocol).get(type_)!r} option length '
                                              f'{length} is {wants}')
        expected = [] if message is None else [message]
        with collect_protocol_warnings() as parsed:
            ppp = self._parse(frame)
        self.assertEqual(parsed, expected)
        self.assertEqual([(int(option.type), option.length, option.data) for option in
                          ppp.info.control_packet.options], [(type_, length, bytes(length - 2))])
        with collect_protocol_warnings() as rebuilt:
            self.assertEqual(PPP.from_data(ppp.info).data, frame)
        self.assertEqual(rebuilt, expected)

        fields = {'type' if protocol == 0xC02D else 'code': code, 'identifier': 1,
                  'options': [(type_, bytes(length - 2))]}
        if refused:
            with self.assertRaisesRegex(ProtocolError, f'^{re.escape(str(message))}$'):
                PPP.from_fields(protocol=protocol, control_packet=fields)
            return
        with collect_protocol_warnings() as made:
            self.assertEqual(PPP.from_fields(protocol=protocol, control_packet=fields).data, frame)
        self.assertEqual(made, expected)

    def test_a_length_its_specification_does_not_allow(self) -> None:
        """Warned of on a parse and a rebuild and refused on a construction, under every value."""
        for protocol, type_, length, wants, wireshark in REFUSED:
            for code in ((1,) if protocol == 0xC02D else (1, 2, 3)):
                for value in VALUES:
                    with self.subTest(protocol=hex(protocol), code=code, type=type_, length=length, mimic=value):
                        with mimic(value):
                            self._check(protocol, code, type_, length,
                                        wireshark if value == 'wireshark' else wants, refused=True)

    def test_a_length_its_specification_allows(self) -> None:
        """Read and built silently, but warned of and built where Wireshark flags it."""
        for protocol, type_, length, wireshark in ALLOWED:
            for value in VALUES:
                with self.subTest(protocol=hex(protocol), type=type_, length=length, mimic=value), mimic(value):
                    self._check(protocol, 1, type_, length, wireshark if value == 'wireshark' else None,
                                refused=False)

    def test_a_configure_reject(self) -> None:
        """A Name-Projection at a Length its specification does not allow is read and built silently there."""
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self._check(0x803F, 4, 1, 5, None, refused=False)

    def test_lan_identification(self) -> None:
        """Unchecked unset, and warned of and built where Wireshark flags it."""
        for length, wireshark in LAN_IDENTIFICATION:
            for value in VALUES:
                with self.subTest(length=length, mimic=value), mimic(value):
                    self._check(0x8031, 1, 5, length, wireshark if value == 'wireshark' else None,
                                refused=False)


if __name__ == '__main__':
    unittest.main()
