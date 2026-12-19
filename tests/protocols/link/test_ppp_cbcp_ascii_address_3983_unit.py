# -*- coding: utf-8 -*-
"""GitHub issue #3983: with no engine set, a CBCP User-Specified Number's Callback Address not ASCII is checked.

[MS-CBCP] section 2.2.2 gives a Callback Address as a null-terminated ASCII
string, so an Address octet above 0x7F warns on a parse and a rebuild and is
refused on a construction, under ``dpkt`` and ``scapy`` too, which read no
CBCP. Wireshark 5.0.1's ``dissect_cbcp_callback_opt_common`` reads the Address
as ``ENC_ASCII``, which shows such an octet as U+FFFD unflagged, so under
``wireshark`` it is read and built silently, but an Address it reads past,
which #3971 refuses. An octet above 0x7F after the Address, a List of Numbers,
which [MS-CBCP] does not define, and a capture cut short are unchecked. Each
octet string here is built by hand.

Each test imports :mod:`pcapkit` itself.

"""

import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic
from tests.protocols.link.test_ppp_cbcp_callback_address_3972_unit import (_NAME, _TYPE, _frame,
                                                                           _results, _silent,
                                                                           _warned)

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

_ASCII = f'{_NAME} Address is not ASCII'

#: ``(code, option, messages)``: a CBCP Code, an option as hexadecimal octets,
#: and what each rule it breaks reports, which Wireshark reads unflagged.
FLAGGED = (
    (2, '0207000141ff00', [_ASCII]),
    (3, '020600018000', [_ASCII]),
    (1, '02060001ff00', [_ASCII, f'{_NAME} Address is not empty in a Callback Request']),
    (2, '02070002c18000', [_TYPE.format(2), _ASCII]),
    (2, '020900014180004200', [f'{_NAME} has 2 octet(s) after its Address', _ASCII]),
    (2, '020800014100ff00', [f'{_NAME} has 2 octet(s) after its Address']),
)
#: Likewise, each with an Address Wireshark reads past, which #3971 refuses.
READ_PAST = (
    (2, '020600014180', [f'{_NAME} Address has no terminating zero', _ASCII]),
)
#: ``(code, option)``, each as [MS-CBCP] gives it, or unchecked.
CLEAN = (
    (2, '020600017f00'), (2, '02070a01303900'), (2, '04060001ff00'), (1, '04070001418000'),
)


class TestCBCPASCIIAddress(unittest.TestCase):
    """Each option, on every path, under every ``PCAPKIT_MIMIC`` value."""

    def test_an_address_not_ascii_warns_and_refuses_construction_but_under_wireshark(self) -> None:
        for code, option, messages in FLAGGED:
            for value in VALUES:
                with self.subTest(code=code, option=option, mimic=value), mimic(value):
                    expected = _silent() if value == 'wireshark' else _warned(messages)
                    self.assertEqual(_results(code, bytes.fromhex(option)), expected)

    def test_an_address_wireshark_reads_past_is_refused_there_alone(self) -> None:
        refused = f'{_NAME} Address has no terminating zero'
        for code, option, messages in READ_PAST:
            for value in VALUES:
                with self.subTest(code=code, option=option, mimic=value), mimic(value):
                    expected = ({'parse': (refused, []), 'rebuild': (True, [refused]), 'construction': (refused, [])}
                                if value == 'wireshark' else _warned(messages))
                    self.assertEqual(_results(code, bytes.fromhex(option)), expected)

    def test_an_ascii_address_or_one_unchecked_is_silent(self) -> None:
        for code, option in CLEAN:
            for value in VALUES:
                with self.subTest(code=code, option=option, mimic=value), mimic(value):
                    self.assertEqual(_results(code, bytes.fromhex(option)), _silent())

    def test_a_cut_capture_is_unchecked(self) -> None:
        """The cut reads the octets it leaves out as zeros, so its Address is not that sent."""
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        for code, option, _ in FLAGGED + READ_PAST:
            frame = _frame(code, bytes.fromhex(option))
            for size in range(10, len(frame)):
                cut = frame[:size]
                refused = []
                with mimic(None), collect_protocol_warnings() as caught:
                    try:
                        PPP(cut, len(cut))
                    except ProtocolError as error:
                        refused.append(str(error))
                with self.subTest(code=code, option=option, size=size):
                    self.assertFalse([message for message in caught + refused if 'Address' in message])


if __name__ == '__main__':
    unittest.main()
