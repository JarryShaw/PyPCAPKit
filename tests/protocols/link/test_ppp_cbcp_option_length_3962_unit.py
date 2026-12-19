# -*- coding: utf-8 -*-
"""GitHub issue #3962: a CBCP option's Length is checked with no engine set, as [MS-CBCP] gives it.

[MS-CBCP] gives No Callback no Callback Delay or Callback Address, so a Length
of 2; User-Specified Number a Callback Delay, an Address Type and an Address
of at least its terminating zero, so at least 5; and Pre-Specified Number an
optional Callback Delay and no Callback Address, so 2 or 3 (sections 2.2.3,
2.2.4.1 and 2.2.4.2). It defines no List of Numbers, whose Length is left
unchecked. With no engine set, a Length it refuses warns on a parse and a
rebuild and is refused on a construction. Under ``wireshark`` each reads as
#3874 pins it: ``dissect_cbcp`` checks No Callback not at all, User-Specified
Number and List of Numbers only below 4, and Pre-Specified Number against 4,
building with a warning the 2 and 3 the specification gives, and a List of
Numbers below 4, which it does not define (#3966); #3966 pins those refused at
4. DPKT and Scapy dissect no CBCP, so are as unset. Each octet string here is
built by hand.

Each test imports :mod:`pcapkit` itself.

"""

import re
import struct
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each ``(option type, Length, what [MS-CBCP] wants)`` it refuses.
REFUSED = (
    (1, 3, 'not 2'), (1, 4, 'not 2'), (1, 12, 'not 2'),
    (2, 2, 'below 5'), (2, 3, 'below 5'), (2, 4, 'below 5'),
    (3, 4, 'not 2 or 3'), (3, 5, 'not 2 or 3'), (3, 12, 'not 2 or 3'),
)
#: Each ``(option type, Length)`` it allows, or does not constrain.
ALLOWED = (
    (1, 2), (2, 5), (2, 6), (2, 12), (3, 2), (3, 3),
    (4, 2), (4, 3), (4, 4), (4, 12), (0, 2), (0, 5), (5, 3), (255, 2),
)
#: Under ``wireshark``, each ``(option type, Length, what Wireshark wants)`` it
#: flags and refuses on a construction, or ``built`` with a warning.
FLAGGED = ((2, 2, 'below 4'), (2, 3, 'below 4'), (3, 5, 'not 4'), (3, 12, 'not 4'))
BUILT = ((3, 2, 'not 4'), (3, 3, 'not 4'), (4, 2, 'below 4'), (4, 3, 'below 4'))
#: Under ``wireshark``, each ``(option type, Length)`` read and built silently: an odd
#: Length past 4 zero-fills the octets after the Callback Delay with whole Addresses (#3972).
SILENT = ((1, 2), (1, 3), (1, 4), (1, 12), (2, 5), (2, 13), (4, 5), (4, 13))


def _packet(code: int, *options: 'tuple[int, int]') -> bytes:
    """A CBCP packet of ``code`` carrying the options, zero-filled to their Lengths."""
    data = b''.join(bytes((type_, length)) + bytes(length - 2) for type_, length in options)
    return struct.pack('!BBH', code, 1, 4 + len(data)) + data


def _frame(packet: bytes) -> bytes:
    return b'\xff\x03\xc0\x29' + packet


def _message(type_: int, length: int, wants: str) -> str:
    from pcapkit.const.ppp.cbcp_option import CBCPOption
    return f'PPP: {CBCPOption.get(type_)!r} option length {length} is {wants}'


class TestPPPCBCPOptionLength(unittest.TestCase):
    """Pin each CBCP option type's Length rule."""

    def _results(self, type_: int, length: int, code: int = 1) -> 'tuple[list[str], list[str], object]':
        """The warnings of a parse and a rebuild, and the construction's frame or refusal."""
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        frame = _frame(_packet(code, (type_, length)))
        with collect_protocol_warnings() as parsed:
            ppp = PPP(frame, len(frame))
        options = ppp.info.control_packet.options
        self.assertEqual([(int(option.type), option.length, option.data) for option in options],
                         [(type_, length, bytes(length - 2))])
        with collect_protocol_warnings() as rebuilt:
            self.assertEqual(PPP.from_data(ppp.info).data, frame)
        fields = {'code': code, 'identifier': 1, 'options': [(type_, bytes(length - 2))]}
        try:
            with collect_protocol_warnings() as made:
                data = PPP.from_fields(protocol=0xC029, control_packet=fields).data
        except ProtocolError as error:
            return parsed, rebuilt, ('refused', str(error))
        return parsed, rebuilt, (data, made)

    def test_a_refused_length_with_no_engine_set(self) -> None:
        """It warns on a parse and a rebuild, its data kept, and is refused on a construction."""
        for code in (1, 2, 3):
            for type_, length, wants in REFUSED:
                message = _message(type_, length, wants)
                with self.subTest(code=code, type=type_, length=length), mimic(None):
                    parsed, rebuilt, made = self._results(type_, length, code)
                    self.assertEqual(parsed, [message])
                    self.assertEqual(rebuilt, [message])
                    self.assertEqual(made[0], 'refused')
                    self.assertRegex(made[1], f'^{re.escape(message)}$')

    def test_an_allowed_length_with_no_engine_set(self) -> None:
        """A Length [MS-CBCP] allows, or a type it defines no Length for, is read and built silently."""
        for code in (1, 2, 3):
            for type_, length in ALLOWED:
                # NOTE: Zero-filled, a User-Specified Number's Callback Address breaks [MS-CBCP] (#3972).
                if type_ == 2:
                    continue
                with self.subTest(code=code, type=type_, length=length), mimic(None):
                    self.assertEqual(self._results(type_, length, code),
                                     ([], [], (_frame(_packet(code, (type_, length))), [])))

    def test_a_user_specified_number_with_its_address(self) -> None:
        """At 5 and above, one holding a Callback Address [MS-CBCP] allows is read and built silently (#3972)."""
        from pcapkit.protocols.link.ppp.protocol import PPP

        for code, length in ((1, 5), (2, 5), (2, 6), (2, 12), (3, 6), (3, 12)):
            option = bytes((2, length, 0, 1)) + b'1' * (length - 5) + b'\x00'
            frame = _frame(struct.pack('!BBH', code, 1, 4 + length) + option)
            fields = {'code': code, 'identifier': 1, 'options': [(2, option[2:])]}
            with mimic(None), collect_protocol_warnings() as caught:
                ppp = PPP(frame, len(frame))
                built = PPP.from_data(ppp.info).data, PPP.from_fields(protocol=0xC029, control_packet=fields).data
            with self.subTest(code=code, length=length):
                self.assertEqual((built, caught), ((frame, frame), []))

    def test_the_wireshark_rows_read_as_before(self) -> None:
        """Wireshark's flag warns, building only the Lengths [MS-CBCP] gives, and the rest read silently."""
        for type_, length, wants in FLAGGED + BUILT:
            message = _message(type_, length, wants)
            with self.subTest(type=type_, length=length), mimic('wireshark'):
                parsed, rebuilt, made = self._results(type_, length)
                self.assertEqual(parsed, [message])
                self.assertEqual(rebuilt, [message])
                if (type_, length, wants) in BUILT:
                    self.assertEqual(made, (_frame(_packet(1, (type_, length))), [message]))
                else:
                    self.assertEqual(made[0], 'refused')
                    self.assertRegex(made[1], f'^{re.escape(message)}$')
        for type_, length in SILENT:
            with self.subTest(type=type_, length=length), mimic('wireshark'):
                self.assertEqual(self._results(type_, length), ([], [], (_frame(_packet(1, (type_, length))), [])))

    def test_dpkt_and_scapy_are_as_unset(self) -> None:
        for type_, length, *_ in REFUSED + ALLOWED:
            with mimic(None):
                unset = self._results(type_, length)
            for value in VALUES:
                if value in (None, 'wireshark'):
                    continue
                with self.subTest(type=type_, length=length, mimic=value), mimic(value):
                    self.assertEqual(self._results(type_, length), unset)

    def test_another_code_keeps_its_data_unchecked(self) -> None:
        """A Code [MS-CBCP] does not define keeps its data as octets, so warns of its Code alone."""
        from pcapkit.protocols.link.ppp.protocol import PPP

        frame = _frame(_packet(4, (1, 3)))
        with collect_protocol_warnings() as parsed, mimic(None):
            ppp = PPP(frame, len(frame))
        self.assertEqual(parsed, ['PPP: invalid CBCP code: 4, not 1 to 3'])
        self.assertEqual(ppp.info.control_packet.data, bytes.fromhex('010300'))


if __name__ == '__main__':
    unittest.main()
