# -*- coding: utf-8 -*-
"""GitHub issue #3928: under ``PCAPKIT_MIMIC=wireshark``, a VSNCP option warns at a Length Wireshark flags.

Wireshark 5.0.1's ``dissect_vsncp`` (``dissectors/packet-ppp.c``) reads a VSNCP
packet's options as 3GPP2's whatever its OUI, and checks the Lengths of types 1,
3, 4, 6, 7, 8, 9 and 11. RFC 3772 Section 2 leaves the options to the vendor, so
under ``wireshark`` a Length it flags warns on a parse, a rebuild and a
construction, and is built, and one it reads unflagged is read and built
silently. Every other value is as unset, which checks no VSNCP option. Each frame
here is built by hand, its options zero-filled to their Lengths, and was read by
tshark 5.0.1 under both OUIs of :data:`OUIS`, which flags the Lengths of
:data:`FLAGGED` and none of :data:`SILENT` in a packet of each Code of
:data:`CODES`.

Each test imports :mod:`pcapkit` itself.

"""

import struct
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The Configure Codes, whose data is options.
CODES = (1, 2, 3, 4)
#: 3GPP2's OUI, and one of no vendor.
OUIS = (0xCF0002, 0x000000)
#: Each ``(option type, Length, what Wireshark wants)``.
FLAGGED = (
    (1, 2, 'not 3'), (1, 4, 'not 3'), (3, 2, 'not 3'), (3, 12, 'not 3'), (4, 2, 'below 3'),
    (6, 2, 'below 3'), (7, 2, 'not 3'), (7, 4, 'not 3'), (8, 5, 'not 6'), (8, 7, 'not 6'),
    (9, 2, 'not 3'), (9, 4, 'not 3'), (11, 9, 'not 10'), (11, 11, 'not 10'),
)
#: Each ``(option type, Length)`` Wireshark reads unflagged.
SILENT = (
    (0, 5), (1, 3), (2, 2), (2, 9), (3, 3), (4, 3), (4, 7), (5, 2), (5, 6), (6, 3), (6, 4), (7, 3),
    (8, 6), (9, 3), (10, 2), (10, 6), (11, 10), (12, 4),
)
#: Each ``(options, flagged, what Wireshark wants)``, ``options`` the ``(type,
#: Length)`` of each, and ``flagged`` the index of the one Wireshark flags.
CUT = (
    (((8, 5),), 0, 'not 6'), (((1, 3), (11, 9)), 1, 'not 10'),
)


def _frame(code: int, oui: int, *options: 'tuple[int, int]') -> bytes:
    """A VSNCP packet of ``code`` carrying the options."""
    data = b''.join(bytes((type_, length)) + bytes(length - 2) for type_, length in options)
    return b'\xff\x03' + struct.pack('!HBBH', 0x805B, code, 1, 7 + len(data)) + oui.to_bytes(3, 'big') + data


class TestPPPVSNCPOptionLengthMimic(unittest.TestCase):
    """Pin the VSNCP option Lengths each value flags."""

    def _parse(self, data: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.link.ppp.protocol import PPP
        return PPP(data, len(data))

    def _results(self, code: int, oui: int, type_: int, length: int) -> 'tuple[list[str], list[str], object]':
        """The warnings of a parse, a rebuild and a construction, and the construction's frame."""
        from pcapkit.protocols.link.ppp.protocol import PPP

        frame = _frame(code, oui, (type_, length))
        with collect_protocol_warnings() as parsed:
            ppp = self._parse(frame)
        self.assertEqual([(option.type, option.length) for option in ppp.info.control_packet.options],
                         [(type_, length)])
        with collect_protocol_warnings() as rebuilt:
            self.assertEqual(PPP.from_data(ppp.info).data, frame)
        fields = {'code': code, 'identifier': 1, 'oui': oui, 'options': [(type_, bytes(length - 2))]}
        with collect_protocol_warnings() as made:
            data = PPP.from_fields(protocol=0x805B, control_packet=fields).data
        return parsed, rebuilt, (data, made)

    def test_a_flagged_length_under_wireshark(self) -> None:
        """Wireshark's flag warns on a parse, a rebuild and a construction, which builds it."""
        for code in CODES:
            for oui in OUIS:
                for type_, length, wants in FLAGGED:
                    message = f'PPP: {type_} option length {length} is {wants}'
                    with self.subTest(code=code, oui=hex(oui), type=type_, length=length), mimic('wireshark'):
                        self.assertEqual(self._results(code, oui, type_, length),
                                         ([message], [message], (_frame(code, oui, (type_, length)), [message])))

    def test_an_unflagged_length_under_wireshark(self) -> None:
        """A Length Wireshark reads unflagged is read and built silently."""
        for code in CODES:
            for type_, length in SILENT:
                with self.subTest(code=code, type=type_, length=length), mimic('wireshark'):
                    self.assertEqual(self._results(code, OUIS[0], type_, length),
                                     ([], [], (_frame(code, OUIS[0], (type_, length)), [])))

    def test_every_other_value_is_as_unset(self) -> None:
        """Unset checks no VSNCP option, and DPKT and Scapy dissect none."""
        for type_, length, *_ in FLAGGED + SILENT:
            for value in VALUES:
                if value == 'wireshark':
                    continue
                with self.subTest(type=type_, length=length, mimic=value), mimic(value):
                    self.assertEqual(self._results(1, OUIS[0], type_, length),
                                     ([], [], (_frame(1, OUIS[0], (type_, length)), [])))

    def test_a_cut_capture_warns_where_it_holds_the_length(self) -> None:
        """A capture cut short warns of a Length it holds, and not of one past the cut, read as zero."""
        from pcapkit.protocols.link.ppp.protocol import PPP

        for options, flagged, wants in CUT:
            frame = _frame(1, OUIS[0], *options)
            type_, length = options[flagged]
            message = f'PPP: {type_} option length {length} is {wants}'
            # The flagged option's Length octet, past the 11 octets of the frame and packet headers and its Type.
            at = 12 + sum(length for _, length in options[:flagged])
            for size in range(1, len(frame)):
                expected = [message] if size > at else []
                with self.subTest(options=options, size=size), mimic('wireshark'):
                    with collect_protocol_warnings() as parsed:
                        ppp = self._parse(frame[:size])
                    self.assertEqual([item for item in parsed if 'option length' in item], expected)
                    with collect_protocol_warnings() as rebuilt:
                        self.assertEqual(PPP.from_data(ppp.info).data, frame[:size])
                    self.assertEqual([item for item in rebuilt if 'option length' in item], expected)


if __name__ == '__main__':
    unittest.main()
