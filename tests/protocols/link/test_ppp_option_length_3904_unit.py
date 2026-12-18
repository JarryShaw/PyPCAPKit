# -*- coding: utf-8 -*-
"""GitHub issue #3904: a PPP NCP option at a Length its RFC does not allow warns, and is refused on construction.

The options are those of OSINLCP, ATCP, IPXCP, BCP, BVCP, NBFCP, SDCP and
PPPMuxCP, and their Lengths those RFC 2153, 1377, 1378, 1552, 3518, 1763, 2097, 1963 and
3153 give. Unset, such a Length warns on a parse and a rebuild and is refused on
a construction, but in a Configure-Reject, which echoes the options it rejects
unmodified (RFC 1661 Section 5.4). Wireshark 5.0.1 (``dissectors/packet-ppp.c``)
dissects OSINLCP, BCP and PPPMuxCP, flagging the Lengths #3874 pins and none of
a Vendor-Specific option, and none of the rest, which are as unset. Each frame
here is built by hand, its options zero-filled to their Lengths.

Each test imports :mod:`pcapkit` itself.

"""

import re
import struct
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each ``(protocol, option type, Length, what its specification wants, what
#: Wireshark wants)``, the last :data:`None` where Wireshark reads it unflagged.
REFUSED = (
    (0x8023, 0, 5, 'below 6', None), (0x8023, 1, 2, 'not 3', 'not 3'), (0x8023, 1, 4, 'not 3', 'not 3'),
    (0x8029, 0, 5, 'below 6', 'below 6'), (0x8029, 1, 5, 'not 6', 'not 6'), (0x8029, 2, 3, 'below 4', 'below 4'),
    (0x8029, 4, 3, 'below 4', 'below 4'), (0x8029, 6, 7, 'below 8', 'below 8'),
    (0x8029, 7, 2, 'below 3', 'below 3'), (0x8029, 8, 7, 'not 6', 'not 6'),
    (0x802B, 0, 5, 'below 6', 'below 6'), (0x802B, 1, 5, 'not 6', 'not 6'), (0x802B, 2, 7, 'not 8', 'not 8'),
    (0x802B, 3, 3, 'below 4', 'below 4'), (0x802B, 4, 3, 'below 4', 'below 4'),
    (0x802B, 5, 2, 'below 3', 'below 3'), (0x802B, 6, 3, 'not 2', 'not 2'),
    (0x8031, 0, 5, 'below 6', None), (0x8031, 1, 3, 'not 4', 'not 4'), (0x8031, 2, 5, 'not 4', 'not 4'),
    (0x8031, 3, 2, 'not 3', 'not 3'), (0x8031, 4, 4, 'not 3', 'not 3'), (0x8031, 6, 9, 'not 8', 'not 8'),
    (0x8031, 8, 2, 'not 3', 'not 3'), (0x8031, 9, 3, 'not 2', None), (0x8031, 9, 4, 'not 2', 'not 3'),
    (0x8031, 10, 3, 'not 2', None), (0x8031, 10, 4, 'not 2', 'not 3'),
    (0x8035, 0, 5, 'below 6', 'below 6'), (0x8035, 1, 3, 'not 2', 'not 2'), (0x8035, 2, 3, 'not 2', 'not 2'),
    (0x8035, 3, 4, 'not 2', 'not 2'), (0x8035, 4, 3, 'not 2', 'not 2'),
    (0x803F, 0, 5, 'below 6', 'below 6'), (0x803F, 2, 7, 'below 8', 'below 8'),
    (0x803F, 3, 4, 'not 5', 'not 5'), (0x803F, 3, 6, 'not 5', 'not 5'), (0x803F, 4, 3, 'not 2', 'not 2'),
    (0x8049, 0, 5, 'below 6', 'below 6'), (0x8049, 1, 2, 'not 3', 'not 3'), (0x8049, 2, 4, 'not 3', 'not 3'),
    (0x8049, 3, 2, 'not 3', 'not 3'), (0x8049, 4, 4, 'not 3', 'not 3'), (0x8049, 5, 3, 'not 4', 'not 4'),
    (0x8049, 6, 6, 'not 7', 'not 7'), (0x8049, 7, 2, 'not 3', 'not 3'), (0x8049, 8, 5, 'not 4', 'not 4'),
    (0x8049, 9, 4, 'not 5', 'not 5'),
    (0x8059, 0, 5, 'below 6', None), (0x8059, 1, 3, 'not 4', 'not 4'), (0x8059, 1, 5, 'not 4', 'not 4'),
)
#: Each ``(protocol, option type, Length, what Wireshark wants)`` its
#: specification allows, the last :data:`None` where Wireshark reads it unflagged.
ALLOWED = (
    (0x8023, 0, 6, None), (0x8023, 0, 9, None), (0x8023, 1, 3, None),
    (0x8029, 0, 6, None), (0x8029, 1, 6, None), (0x8029, 2, 4, None), (0x8029, 2, 7, None),
    (0x8029, 4, 4, None), (0x8029, 6, 8, None), (0x8029, 7, 3, None), (0x8029, 8, 6, None),
    (0x802B, 0, 6, None), (0x802B, 1, 6, None), (0x802B, 2, 8, None), (0x802B, 3, 4, None),
    (0x802B, 4, 4, None), (0x802B, 5, 3, None), (0x802B, 5, 10, None), (0x802B, 6, 2, None),
    (0x8031, 0, 6, None), (0x8031, 1, 4, None), (0x8031, 2, 4, None), (0x8031, 3, 3, None),
    (0x8031, 4, 3, None), (0x8031, 6, 8, None), (0x8031, 8, 3, None), (0x8031, 9, 2, 'not 3'),
    (0x8031, 10, 2, 'not 3'),
    (0x8035, 0, 6, None), (0x8035, 1, 2, None), (0x8035, 2, 2, None), (0x8035, 3, 2, None), (0x8035, 4, 2, None),
    (0x803F, 0, 6, None), (0x803F, 2, 8, None), (0x803F, 2, 12, None), (0x803F, 3, 5, None), (0x803F, 4, 2, None),
    (0x8049, 0, 6, None), (0x8049, 1, 3, None), (0x8049, 2, 3, None), (0x8049, 3, 3, None), (0x8049, 4, 3, None),
    (0x8049, 5, 4, None), (0x8049, 6, 7, None), (0x8049, 7, 3, None), (0x8049, 8, 4, None), (0x8049, 9, 5, None),
    (0x8059, 0, 6, None), (0x8059, 1, 4, None),
)
#: Each ``(protocol, option type, Length)`` of a type no Length is checked for.
UNCHECKED = (
    (0x8029, 3, 2), (0x8029, 3, 5), (0x8029, 5, 3), (0x8031, 5, 2), (0x8031, 7, 2), (0x8031, 7, 5),
    (0x803F, 1, 2), (0x803F, 1, 5), (0x803F, 1, 19),
)
#: Each ``(protocol, option type, Length, what Wireshark wants)`` in a
#: Configure-Reject, :data:`None` where Wireshark reads it unflagged.
REJECTED = (
    (0x8023, 0, 5, None), (0x8023, 1, 2, 'not 3'), (0x8029, 1, 5, None), (0x802B, 2, 7, None),
    (0x8031, 9, 3, None), (0x8031, 9, 4, 'not 3'), (0x8049, 6, 6, None), (0x8059, 1, 3, 'not 4'),
)
#: Each ``(protocol, options, index, what its specification wants)``, ``options``
#: the ``(type, Length)`` of each, and ``index`` the one at a Length it does not
#: allow, which Wireshark wants the same of.
CUT = (
    (0x802B, ((2, 7),), 0, 'not 8'), (0x8049, ((1, 3), (6, 6)), 1, 'not 7'),
    (0x8023, ((1, 4), (0, 6)), 0, 'not 3'), (0x803F, ((4, 2), (2, 7)), 1, 'below 8'),
)


def _registry(protocol: int):  # type: ignore[no-untyped-def]
    from pcapkit.const.ppp.atcp_option import ATCPOption
    from pcapkit.const.ppp.bcp_option import BCPOption
    from pcapkit.const.ppp.bvcp_option import BVCPOption
    from pcapkit.const.ppp.ipxcp_option import IPXCPOption
    from pcapkit.const.ppp.nbfcp_option import NBFCPOption
    from pcapkit.const.ppp.osinlcp_option import OSINLCPOption
    from pcapkit.const.ppp.pppmuxcp_option import PPPMuxCPOption
    from pcapkit.const.ppp.sdcp_option import SDCPOption

    return {0x8023: OSINLCPOption, 0x8029: ATCPOption, 0x802B: IPXCPOption, 0x8031: BCPOption,
            0x8035: BVCPOption, 0x803F: NBFCPOption, 0x8049: SDCPOption, 0x8059: PPPMuxCPOption}[protocol]


def _frame(protocol: int, code: int, *options: 'tuple[int, int]') -> bytes:
    """A packet of ``code`` carrying the options."""
    data = b''.join(bytes((type_, length)) + bytes(length - 2) for type_, length in options)
    return b'\xff\x03' + struct.pack('!HBBH', protocol, code, 1, 4 + len(data)) + data


def _fields(code: int, type_: int, length: int) -> dict:
    return {'code': code, 'identifier': 1, 'options': [(type_, bytes(length - 2))]}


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

        fields = _fields(code, type_, length)
        if refused:
            with self.assertRaisesRegex(ProtocolError, f'^{re.escape(str(message))}$'):
                PPP.from_fields(protocol=protocol, control_packet=fields)
            return
        with collect_protocol_warnings() as made:
            self.assertEqual(PPP.from_fields(protocol=protocol, control_packet=fields).data, frame)
        self.assertEqual(made, expected)

    def _message(self, protocol: int, type_: int, length: int, wants: 'str | None') -> 'str | None':
        return None if wants is None else f'PPP: {_registry(protocol).get(type_)!r} option length {length} is {wants}'

    def test_a_length_its_specification_does_not_allow(self) -> None:
        """Warned of on a parse and a rebuild and refused on a construction, but where Wireshark reads it silently."""
        for protocol, type_, length, wants, wireshark in REFUSED:
            for code in (1, 2, 3):
                for value in VALUES:
                    with self.subTest(protocol=hex(protocol), code=code, type=type_, length=length, mimic=value):
                        reported = wireshark if value == 'wireshark' else wants
                        message = self._message(protocol, type_, length, reported)
                        with mimic(value):
                            self._check(protocol, code, type_, length, message, refused=reported is not None)

    def test_a_length_its_specification_allows(self) -> None:
        """Read and built silently, but warned of and built where Wireshark flags it."""
        for protocol, type_, length, wireshark in ALLOWED:
            for value in VALUES:
                with self.subTest(protocol=hex(protocol), type=type_, length=length, mimic=value), mimic(value):
                    message = self._message(protocol, type_, length, wireshark if value == 'wireshark' else None)
                    self._check(protocol, 1, type_, length, message, refused=False)

    def test_an_unchecked_type(self) -> None:
        """A type whose specification gives no Length, or one no check expresses, is read and built silently, unset."""
        for protocol, type_, length in UNCHECKED:
            with self.subTest(protocol=hex(protocol), type=type_, length=length), mimic(None):
                self._check(protocol, 1, type_, length, None, refused=False)

    def test_a_configure_reject(self) -> None:
        """Read and built silently, but warned of and built where Wireshark flags it."""
        for protocol, type_, length, wants in REJECTED:
            for value in VALUES:
                with self.subTest(protocol=hex(protocol), type=type_, length=length, mimic=value), mimic(value):
                    message = self._message(protocol, type_, length, wants if value == 'wireshark' else None)
                    self._check(protocol, 4, type_, length, message, refused=False)

    def test_a_cut_capture_warns_where_it_holds_the_length(self) -> None:
        """A capture cut short warns of a Length it holds, and not of one past the cut, read as zero."""
        from pcapkit.protocols.link.ppp.protocol import PPP

        for protocol, options, index, wants in CUT:
            frame = _frame(protocol, 1, *options)
            type_, length = options[index]
            message = self._message(protocol, type_, length, wants)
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
