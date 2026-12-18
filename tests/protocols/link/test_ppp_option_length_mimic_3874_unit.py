# -*- coding: utf-8 -*-
"""GitHub issue #3874: under ``PCAPKIT_MIMIC=wireshark``, a PPP option warns at a Length Wireshark flags.

Wireshark 5.0.1 (``dissectors/packet-ppp.c``) checks the Length of an OSINLCP,
BCP, PPPMuxCP or CBCP option, of BAP's Link-Type and Phone-Delta, and of two
CCP types, against the size its type takes; #3885 pins those of CCP's other
types, BACP and BAP. Under ``wireshark``, a Length it flags warns on a parse and
a rebuild and is refused on a construction, but is built and warned of where
the option's specification gives it, or constrains none, and one it reads
unflagged is read and built silently. Every other value is as unset. Each frame
here is built by hand, its options zero-filled to their Lengths, and was read by
tshark 5.0.1, which flags the Lengths of :data:`FLAGGED` and none of
:data:`SILENT`, and those of :data:`CUT` at each size the capture is cut to
where it holds the Length.

Each test imports :mod:`pcapkit` itself.

"""

import re
import struct
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each ``(protocol, option type, Length, what Wireshark wants, given)``, ``given``
#: where the option's specification gives that Length, or constrains none.
FLAGGED = (
    (0x8023, 1, 2, 'not 3', False), (0x8023, 1, 4, 'not 3', False),
    (0x8031, 1, 3, 'not 4', False), (0x8031, 2, 5, 'not 4', False), (0x8031, 3, 2, 'not 3', False),
    (0x8031, 4, 4, 'not 3', False), (0x8031, 5, 2, 'not 3', False), (0x8031, 6, 7, 'not 8', False),
    (0x8031, 8, 2, 'not 3', False), (0x8031, 9, 2, 'not 3', True), (0x8031, 9, 4, 'not 3', False),
    (0x8031, 10, 2, 'not 3', True), (0x8031, 10, 5, 'not 3', False),
    (0x8059, 1, 3, 'not 4', False),
    (0xC029, 2, 3, 'below 4', False), (0xC029, 3, 2, 'not 4', True), (0xC029, 3, 3, 'not 4', True),
    (0xC029, 3, 5, 'not 4', False), (0xC029, 4, 3, 'below 4', False),
    (0xC02D, 1, 2, 'not 5', False), (0xC02D, 1, 3, 'not 5', False), (0xC02D, 1, 4, 'not 5', True),
    (0xC02D, 1, 6, 'not 5', True), (0xC02D, 1, 20, 'not 5', True), (0xC02D, 2, 2, 'below 4', False),
    (0xC02D, 2, 3, 'below 4', False),
    (0x80FD, 25, 2, 'not 3', True), (0x80FD, 25, 4, 'not 3', True),
    (0x80FD, 27, 2, 'below 4', True), (0x80FD, 27, 3, 'below 4', True),
)
#: Each ``(protocol, option type, Length)`` Wireshark reads unflagged.
SILENT = (
    (0x8023, 1, 3), (0x8031, 1, 4), (0x8031, 7, 2), (0x8031, 9, 3), (0x8031, 10, 3), (0x8059, 1, 4),
    (0xC029, 1, 2), (0xC029, 1, 3), (0xC02D, 1, 5),
    (0x80FD, 25, 3), (0x80FD, 27, 4), (0x80FD, 27, 6), (0x80FB, 25, 2), (0x80FB, 27, 3),
)
#: Each ``(protocol, options, flagged, what Wireshark wants)``, ``options`` the
#: ``(type, Length)`` of each, and ``flagged`` the index of the one Wireshark
#: flags, checked where the capture holds its Length octet and not past it.
CUT = (
    (0x8031, ((6, 7),), 0, 'not 8'), (0xC029, ((3, 3),), 0, 'not 4'), (0xC02D, ((1, 4),), 0, 'not 5'),
    (0x8031, ((6, 7), (4, 3)), 0, 'not 8'), (0x8031, ((4, 3), (6, 7)), 1, 'not 8'),
)


def _registry(protocol: int):  # type: ignore[no-untyped-def]
    from pcapkit.const.ppp.bap_option import BAPOption
    from pcapkit.const.ppp.bcp_option import BCPOption
    from pcapkit.const.ppp.cbcp_option import CBCPOption
    from pcapkit.const.ppp.ccp_option import CCPOption
    from pcapkit.const.ppp.osinlcp_option import OSINLCPOption
    from pcapkit.const.ppp.pppmuxcp_option import PPPMuxCPOption

    return {0x8023: OSINLCPOption, 0x8031: BCPOption, 0x8059: PPPMuxCPOption, 0xC029: CBCPOption,
            0xC02D: BAPOption, 0x80FD: CCPOption, 0x80FB: CCPOption}[protocol]


def _frame(protocol: int, *options: 'tuple[int, int]') -> bytes:
    """A Configure-Request, Callback Request or BAP Call-Request carrying the options."""
    data = b''.join(bytes((type_, length)) + bytes(length - 2) for type_, length in options)
    return b'\xff\x03' + struct.pack('!HBBH', protocol, 1, 1, 4 + len(data)) + data


def _fields(protocol: int, type_: int, length: int) -> dict:
    return {'type' if protocol == 0xC02D else 'code': 1, 'identifier': 1,
            'options': [(type_, bytes(length - 2))]}


class TestPPPOptionLengthMimic(unittest.TestCase):
    """Pin the option Lengths each value flags."""

    def _parse(self, data: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.link.ppp.protocol import PPP
        return PPP(data, len(data))

    def _results(self, protocol: int, type_: int, length: int) -> 'tuple[list[str], list[str], object]':
        """The warnings of a parse and a rebuild, and the construction's frame or refusal."""
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        frame = _frame(protocol, (type_, length))
        with collect_protocol_warnings() as parsed:
            ppp = self._parse(frame)
        self.assertEqual([(int(option.type), option.length) for option in ppp.info.control_packet.options],
                         [(type_, length)])
        with collect_protocol_warnings() as rebuilt:
            self.assertEqual(PPP.from_data(ppp.info).data, frame)
        try:
            with collect_protocol_warnings() as made:
                data = PPP.from_fields(protocol=protocol, control_packet=_fields(protocol, type_, length)).data
        except ProtocolError as error:
            return parsed, rebuilt, ('refused', str(error))
        return parsed, rebuilt, (data, made)

    def test_a_flagged_length_under_wireshark(self) -> None:
        """Wireshark's flag warns, and refuses a construction unless the specification gives the Length."""
        for protocol, type_, length, wants, given in FLAGGED:
            message = f'PPP: {_registry(protocol).get(type_)!r} option length {length} is {wants}'
            with self.subTest(protocol=hex(protocol), type=type_, length=length), mimic('wireshark'):
                parsed, rebuilt, made = self._results(protocol, type_, length)
                self.assertEqual(parsed, [message])
                self.assertEqual(rebuilt, [message])
                if given:
                    self.assertEqual(made, (_frame(protocol, (type_, length)), [message]))
                else:
                    self.assertEqual(made[0], 'refused')
                    self.assertRegex(made[1], f'^{re.escape(message)}$')

    def test_an_unflagged_length_under_wireshark(self) -> None:
        """A Length Wireshark reads unflagged is read and built silently."""
        for protocol, type_, length in SILENT:
            with self.subTest(protocol=hex(protocol), type=type_, length=length), mimic('wireshark'):
                self.assertEqual(self._results(protocol, type_, length),
                                 ([], [], (_frame(protocol, (type_, length)), [])))

    def test_every_other_value_is_as_unset(self) -> None:
        """DPKT and Scapy dissect none of these options, so each reads and builds them as unset does."""
        for protocol, type_, length, *_ in FLAGGED + SILENT:
            with mimic(None):
                unset = self._results(protocol, type_, length)
            for value in VALUES:
                if value in (None, 'wireshark'):
                    continue
                with self.subTest(protocol=hex(protocol), type=type_, length=length, mimic=value), mimic(value):
                    self.assertEqual(self._results(protocol, type_, length), unset)

    def test_a_cut_capture_warns_where_it_holds_the_length(self) -> None:
        """A capture cut short warns of a Length it holds, and not of one past the cut, read as zero."""
        from pcapkit.protocols.link.ppp.protocol import PPP

        for protocol, options, flagged, wants in CUT:
            frame = _frame(protocol, *options)
            type_, length = options[flagged]
            message = f'PPP: {_registry(protocol).get(type_)!r} option length {length} is {wants}'
            # The flagged option's Length octet, past the 8 octets of the frame and packet headers and its Type.
            at = 9 + sum(length for _, length in options[:flagged])
            for size in range(1, len(frame)):
                expected = [message] if size > at else []
                with self.subTest(protocol=hex(protocol), options=options, size=size), mimic('wireshark'):
                    with collect_protocol_warnings() as parsed:
                        ppp = self._parse(frame[:size])
                    self.assertEqual([item for item in parsed if 'option length' in item], expected)
                    with collect_protocol_warnings() as rebuilt:
                        self.assertEqual(PPP.from_data(ppp.info).data, frame[:size])
                    self.assertEqual([item for item in rebuilt if 'option length' in item], expected)


if __name__ == '__main__':
    unittest.main()
