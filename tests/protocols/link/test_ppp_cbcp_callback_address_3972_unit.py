# -*- coding: utf-8 -*-
"""GitHub issue #3972: with no engine set, a CBCP User-Specified Number's Callback Address is checked.

[MS-CBCP] gives the option a Callback Delay, then one Address Type, of 0x01,
and an Address whose first zero is the option's last octet (sections 2.2.2 and
2.2.3), empty in a Callback Request (section 2.2.4.1). Each rule it breaks warns
on a parse and a rebuild and is refused on a construction, under ``dpkt`` and
``scapy`` too, which read no CBCP. Wireshark 5.0.1's
``dissect_cbcp_callback_opt_common`` reads each one unflagged, whatever the
Code, so under ``wireshark`` it is read and built silently, but an Address it
reads past, which #3971 refuses. A List of Numbers, which [MS-CBCP] does not
define, a Length below 5, which the Length check reports (#3962), and a capture
cut short are unchecked. Each octet string here is built by hand.

Each test imports :mod:`pcapkit` itself.

"""

import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

_NAME = 'PPP: <CBCPOption.User_Specified_Number: 2> option'
_TYPE = 'PPP: invalid <CBCPOption.User_Specified_Number: 2> option Address Type: {}, not 1'

#: ``(code, option, messages)``: a CBCP Code, an option as hexadecimal octets,
#: and what each rule it breaks reports, which Wireshark reads unflagged.
FLAGGED = (
    (2, '020600024100', [_TYPE.format(2)]),
    (2, '020600004100', [_TYPE.format(0)]),
    (3, '020600ff4100', [_TYPE.format(255)]),
    (2, '020900014100014200', [f'{_NAME} has 3 octet(s) after its Address']),
    (1, '020600014100', [f'{_NAME} Address is not empty in a Callback Request']),
    (1, '02070002414200', [_TYPE.format(2), f'{_NAME} Address is not empty in a Callback Request']),
    (1, '020800010001ff00', [f'{_NAME} has 3 octet(s) after its Address']),
)
#: Likewise, each with an Address Wireshark reads past, which #3971 refuses.
READ_PAST = (
    (2, '020600014142', [f'{_NAME} Address has no terminating zero']),
    (1, '02050001ff', [f'{_NAME} Address has no terminating zero', f'{_NAME} Address is not ASCII']),
    (2, '0207000141004b', [f'{_NAME} has 1 octet(s) after its Address']),
    (1, '020600020000', [_TYPE.format(2), f'{_NAME} has 1 octet(s) after its Address']),
)
#: ``(code, option)``, each as [MS-CBCP] gives it, or unchecked.
CLEAN = (
    (1, '0205000100'), (1, '02050a0100'), (2, '02070a01313200'), (3, '02070a01313200'), (2, '0205000100'),
    (1, '0405000100'), (1, '040600024100'), (2, '040900014100024200'),
)


def _frame(code: int, option: bytes) -> bytes:
    """A CBCP packet of ``code`` carrying ``option``, in HDLC-like framing."""
    return b'\xff\x03\xc0\x29' + bytes((code, 1)) + (4 + len(option)).to_bytes(2, 'big') + option


def _results(code: int, option: bytes) -> 'dict[str, object]':
    """A parse, a rebuild of data parsed with no engine set, and a construction."""
    from pcapkit.protocols.link.ppp.protocol import PPP
    from pcapkit.utilities import config
    from pcapkit.utilities.exceptions import ProtocolError

    frame = _frame(code, option)
    results = {}  # type: dict[str, object]
    try:
        with collect_protocol_warnings() as caught:
            PPP(frame, len(frame))
        results['parse'] = (None, caught)
    except ProtocolError as error:
        results['parse'] = (str(error), caught)
    value = config.MIMIC
    with mimic(None), collect_protocol_warnings():
        parsed = PPP(frame, len(frame))
    with mimic(value), collect_protocol_warnings() as caught:
        results['rebuild'] = (PPP.from_data(parsed.info).data == frame, caught)
    fields = {'code': code, 'identifier': 1, 'options': [(option[0], option[2:])]}
    try:
        with collect_protocol_warnings() as caught:
            results['construction'] = (PPP.from_fields(protocol=0xC029, control_packet=fields).data == frame, caught)
    except ProtocolError as error:
        results['construction'] = (str(error), caught)
    return results


def _silent() -> 'dict[str, object]':
    return {'parse': (None, []), 'rebuild': (True, []), 'construction': (True, [])}


def _warned(messages: 'list[str]') -> 'dict[str, object]':
    return {'parse': (None, messages), 'rebuild': (True, messages), 'construction': (messages[0], [])}


class TestCBCPCallbackAddress(unittest.TestCase):
    """Each option, on every path, under every ``PCAPKIT_MIMIC`` value."""

    def test_each_rule_warns_and_refuses_construction_but_under_wireshark(self) -> None:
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

    def test_an_address_as_given_or_unchecked_is_silent(self) -> None:
        for code, option in CLEAN:
            for value in VALUES:
                with self.subTest(code=code, option=option, mimic=value), mimic(value):
                    self.assertEqual(_results(code, bytes.fromhex(option)), _silent())

    def test_a_length_below_5_is_the_length_checks_to_report(self) -> None:
        from pcapkit.protocols.link.ppp.protocol import PPP

        frame = _frame(1, bytes.fromhex('02040002'))
        with mimic(None), collect_protocol_warnings() as caught:
            PPP(frame, len(frame))
        self.assertEqual(caught, [f'{_NAME} length 4 is below 5'])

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
