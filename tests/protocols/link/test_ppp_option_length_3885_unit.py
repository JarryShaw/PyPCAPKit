# -*- coding: utf-8 -*-
"""GitHub issue #3885: a PPP option at a Length its specification does not allow warns, and is refused on construction.

The Lengths are those ECP's, CCP's, BACP's and BAP's options take (RFC 1968,
1969, 2419, 2420, 1962, 1974, 2118, 1993, 1977, 1967, 1975, 1979 with verified
erratum 527, and 2125). Unset, such a Length warns on a parse and a rebuild and
is refused on a construction, but in a Configure-Reject, which echoes the
options it rejects unmodified (RFC 1661 Section 5.4). Wireshark 5.0.1
(``dissectors/packet-ppp.c``) flags those of CCP, BACP and BAP, a Stac LZS
option only below 5, and Scapy 2.8.0's ``PPP_ECP`` none. Each frame here is
built by hand, its options zero-filled to their Lengths.

Each test imports :mod:`pcapkit` itself.

"""

import re
import struct
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each ``(protocol, option type, Length, what its specification wants)``.
REFUSED = (
    (0x8053, 0, 5, 'below 6'), (0x8053, 1, 9, 'not 10'), (0x8053, 2, 11, 'not 10'), (0x8053, 3, 9, 'not 10'),
    (0x8055, 3, 11, 'not 10'),
    (0x80FD, 0, 5, 'below 6'), (0x80FD, 17, 4, 'not 5'), (0x80FD, 17, 6, 'not 5'), (0x80FD, 18, 7, 'not 6'),
    (0x80FD, 19, 2, 'below 3'), (0x80FD, 21, 4, 'not 3'), (0x80FD, 23, 5, 'not 6'), (0x80FD, 24, 5, 'not 4'),
    (0x80FD, 26, 3, 'not 4'),
    (0x80FB, 17, 6, 'not 5'), (0x80FB, 26, 3, 'not 4'),
    (0xC02B, 1, 5, 'not 6'), (0xC02B, 1, 7, 'not 6'),
    (0xC02D, 3, 3, 'not 2'), (0xC02D, 5, 3, 'not 4'), (0xC02D, 6, 5, 'not 4'),
)
#: Each ``(protocol, option type, Length)`` its specification allows.
ALLOWED = (
    (0x8053, 0, 6), (0x8053, 0, 9), (0x8053, 1, 10), (0x8053, 2, 10), (0x8053, 3, 10), (0x8055, 3, 10),
    (0x80FD, 0, 6), (0x80FD, 17, 5), (0x80FD, 18, 6), (0x80FD, 19, 3), (0x80FD, 19, 8), (0x80FD, 21, 3),
    (0x80FD, 23, 6), (0x80FD, 24, 4), (0x80FD, 26, 4), (0x80FB, 17, 5), (0x80FB, 26, 4),
    (0xC02B, 1, 6), (0xC02D, 3, 2), (0xC02D, 4, 2), (0xC02D, 5, 4), (0xC02D, 6, 4),
)
#: Each ``(protocol, option type, Length)`` of a type no Length is checked for.
UNCHECKED = ((0x80FD, 1, 3), (0x80FD, 27, 3), (0xC02D, 1, 4), (0xC02D, 1, 6), (0xC02D, 2, 3))
#: Each ``(protocol, option type, Length, what Wireshark wants)`` in a
#: Configure-Reject, :data:`None` where Wireshark reads it unflagged.
REJECTED = (
    (0x8053, 3, 9, None), (0x80FB, 26, 3, None), (0x80FD, 17, 4, 'below 5'), (0x80FD, 17, 6, None),
    (0x80FD, 26, 3, 'not 4'), (0xC02B, 1, 5, 'not 6'),
)
#: Each ``(protocol, options, index, what its specification wants)``, ``options``
#: the ``(type, Length)`` of each, and ``index`` the one at a Length it does not allow.
CUT = (
    (0xC02B, ((1, 5),), 0, 'not 6'), (0x80FD, ((26, 4), (21, 4)), 1, 'not 3'),
    (0x8053, ((3, 9), (1, 10)), 0, 'not 10'),
)


def _registry(protocol: int):  # type: ignore[no-untyped-def]
    from pcapkit.const.ppp.bacp_option import BACPOption
    from pcapkit.const.ppp.bap_option import BAPOption
    from pcapkit.const.ppp.ccp_option import CCPOption
    from pcapkit.const.ppp.ecp_option import ECPOption

    return {0x8053: ECPOption, 0x8055: ECPOption, 0x80FB: CCPOption, 0x80FD: CCPOption,
            0xC02B: BACPOption, 0xC02D: BAPOption}[protocol]


def _wants(value: 'str | None', protocol: int, type_: int, length: int, wants: str) -> 'str | None':
    """What ``value`` wants of a Length its specification does not allow, :data:`None` where it reads it silently."""
    if value == 'scapy' and protocol == 0x8053:
        return None
    if value == 'wireshark' and (protocol, type_) == (0x80FD, 17):
        return 'below 5' if length < 5 else None
    return wants


def _frame(protocol: int, code: int, *options: 'tuple[int, int]') -> bytes:
    """A packet of ``code``, or a BAP datagram of that Type, carrying the options."""
    data = b''.join(bytes((type_, length)) + bytes(length - 2) for type_, length in options)
    return b'\xff\x03' + struct.pack('!HBBH', protocol, code, 1, 4 + len(data)) + data


def _fields(protocol: int, code: int, type_: int, length: int) -> dict:
    return {'type' if protocol == 0xC02D else 'code': code, 'identifier': 1,
            'options': [(type_, bytes(length - 2))]}


class TestPPPOptionLength(unittest.TestCase):
    """Pin the option Lengths each value reports."""

    def _parse(self, data: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.link.ppp.protocol import PPP
        return PPP(data, len(data))

    def _check(self, protocol: int, code: int, type_: int, length: int, message: 'str | None',
               refused: bool) -> None:
        """Parse, rebuild and construct the option, ``message`` warned of on each but a refusal."""
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        frame = _frame(protocol, code, (type_, length))
        expected = [] if message is None else [message]
        with collect_protocol_warnings() as parsed:
            ppp = self._parse(frame)
        self.assertEqual(parsed, expected)
        self.assertEqual([(int(option.type), option.length, option.data) for option in
                          ppp.info.control_packet.options], [(type_, length, bytes(length - 2))])
        with collect_protocol_warnings() as rebuilt:
            self.assertEqual(PPP.from_data(ppp.info).data, frame)
        self.assertEqual(rebuilt, expected)

        fields = _fields(protocol, code, type_, length)
        if refused:
            with self.assertRaisesRegex(ProtocolError, f'^{re.escape(str(message))}$'):
                PPP.from_fields(protocol=protocol, control_packet=fields)
            return
        with collect_protocol_warnings() as made:
            self.assertEqual(PPP.from_fields(protocol=protocol, control_packet=fields).data, frame)
        self.assertEqual(made, expected)

    def test_a_length_its_specification_does_not_allow(self) -> None:
        """Warned of on a parse and a rebuild and refused on a construction, but where the engine reads it silently."""
        for protocol, type_, length, wants in REFUSED:
            registry = _registry(protocol)
            for code in ((1,) if protocol == 0xC02D else (1, 2, 3)):
                for value in VALUES:
                    with self.subTest(protocol=hex(protocol), code=code, type=type_, length=length, mimic=value):
                        reported = _wants(value, protocol, type_, length, wants)
                        message = (None if reported is None else
                                   f'PPP: {registry.get(type_)!r} option length {length} is {reported}')
                        with mimic(value):
                            self._check(protocol, code, type_, length, message, refused=reported is not None)

    def test_a_length_its_specification_allows(self) -> None:
        """Read and built silently under every value."""
        for protocol, type_, length in ALLOWED:
            for value in VALUES:
                with self.subTest(protocol=hex(protocol), type=type_, length=length, mimic=value), mimic(value):
                    self._check(protocol, 1, type_, length, None, refused=False)

    def test_an_unchecked_type(self) -> None:
        """A type whose specification gives no Length is read and built silently, unset."""
        for protocol, type_, length in UNCHECKED:
            with self.subTest(protocol=hex(protocol), type=type_, length=length), mimic(None):
                self._check(protocol, 1, type_, length, None, refused=False)

    def test_a_configure_reject(self) -> None:
        """Read and built silently, but warned of and built where Wireshark flags it."""
        for protocol, type_, length, wants in REJECTED:
            registry = _registry(protocol)
            for value in VALUES:
                with self.subTest(protocol=hex(protocol), type=type_, length=length, mimic=value), mimic(value):
                    message = None
                    if value == 'wireshark' and wants is not None:
                        message = f'PPP: {registry.get(type_)!r} option length {length} is {wants}'
                    self._check(protocol, 4, type_, length, message, refused=False)

    def test_a_cut_capture_warns_where_it_holds_the_length(self) -> None:
        """A capture cut short warns of a Length it holds, and not of one past the cut, read as zero."""
        from pcapkit.protocols.link.ppp.protocol import PPP

        for protocol, options, index, wants in CUT:
            frame = _frame(protocol, 1, *options)
            type_, length = options[index]
            message = f'PPP: {_registry(protocol).get(type_)!r} option length {length} is {wants}'
            # The option's Length octet, past the 8 octets of the frame and packet headers and its Type.
            at = 9 + sum(length for _, length in options[:index])
            for size in range(1, len(frame)):
                expected = [message] if size > at else []
                for value in (None, 'wireshark'):
                    with self.subTest(protocol=hex(protocol), options=options, size=size, mimic=value), mimic(value):
                        with collect_protocol_warnings() as parsed:
                            ppp = self._parse(frame[:size])
                        self.assertEqual([item for item in parsed if 'option length' in item], expected)
                        with collect_protocol_warnings() as rebuilt:
                            self.assertEqual(PPP.from_data(ppp.info).data, frame[:size])
                        self.assertEqual([item for item in rebuilt if 'option length' in item], expected)


if __name__ == '__main__':
    unittest.main()
