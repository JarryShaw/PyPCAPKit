# -*- coding: utf-8 -*-
"""GitHub issue #3972: under ``PCAPKIT_MIMIC=wireshark``, a CBCP option whose Address lacks its zero is refused.

Wireshark 5.0.1's ``dissect_cbcp_callback_opt_common`` reads a User-Specified
Number's or a List of Numbers' Callback Delay, then each Address Type and its
Address with ``tvb_strsize``, which throws where an Address has no zero before
the option ends, a lone Address Type after a terminated Address included:
tshark 5.0.1 reports each frame of :data:`REFUSED` malformed, and reads those
of :data:`CLEAN` clean. Under ``wireshark`` such an option is refused there
alone (#3296): on a parse, kept as ``Raw`` quietly behind Ethernet, and on a
construction, and warned of on a rebuild. With no engine set, and under
``dpkt`` and ``scapy``, a List of Numbers is read and built silently, and a
User-Specified Number is checked as ``test_ppp_cbcp_callback_address_3972_unit``
pins; a capture cut short under ``wireshark`` is as unset. #3966 pins a Length of 4. Each octet string here is built by hand, the first
three of :data:`REFUSED` and the first of :data:`CLEAN` those #3972 lists.

Each test imports :mod:`pcapkit` itself.

"""

import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Options, as hexadecimal octets, an Address of which has no terminating zero.
REFUSED = ('020600014142', '040600014142', '0207000141004b', '02070001414243', '0208000141000142',
           '020600000000')
#: Options each of whose Addresses has its zero.
CLEAN = ('020600014100', '020900014100014200', '0405000100', '040900014100014200')


def _frame(option: bytes) -> bytes:
    """A Callback Request carrying ``option``, in HDLC-like framing."""
    return b'\xff\x03\xc0\x29\x01\x01' + (4 + len(option)).to_bytes(2, 'big') + option


def _message(option: bytes) -> str:
    from pcapkit.const.ppp.cbcp_option import CBCPOption
    return f'PPP: {CBCPOption.get(option[0])!r} option Address has no terminating zero'


def _results(option: bytes) -> 'dict[str, object]':
    """A parse, a frame behind Ethernet, a rebuild of data parsed with no engine set, and a construction."""
    from pcapkit.protocols.link.ethernet.protocol import Ethernet
    from pcapkit.protocols.link.ppp.protocol import PPP
    from pcapkit.utilities import config
    from pcapkit.utilities.exceptions import ProtocolError

    frame = _frame(option)
    results = {}  # type: dict[str, object]
    try:
        with collect_protocol_warnings() as caught:
            PPP(frame, len(frame))
        results['parse'] = (None, caught)
    except ProtocolError as error:
        results['parse'] = (str(error), caught)
    packet = bytes(12) + b'\x88\x0b' + frame
    with collect_protocol_warnings() as caught:
        ethernet = Ethernet(packet, len(packet))
    results['ethernet'] = (type(ethernet.payload).__name__, ethernet.payload.data == frame, caught)
    value = config.MIMIC
    with mimic(None), collect_protocol_warnings():
        parsed = PPP(frame, len(frame))
    with mimic(value), collect_protocol_warnings() as caught:
        results['rebuild'] = (PPP.from_data(parsed.info).data == frame, caught)
    fields = {'code': 1, 'identifier': 1, 'options': [(option[0], option[2:])]}
    try:
        with collect_protocol_warnings() as caught:
            results['construction'] = (PPP.from_fields(protocol=0xC029, control_packet=fields).data == frame, caught)
    except ProtocolError as error:
        results['construction'] = (str(error), caught)
    return results


def _silent() -> 'dict[str, object]':
    return {'parse': (None, []), 'ethernet': ('PPP', True, []), 'rebuild': (True, []), 'construction': (True, [])}


def _unset(option: bytes) -> 'dict[str, object]':
    """As with no engine set: a List of Numbers silent, a User-Specified Number checked (#3972)."""
    if option[0] == 4:
        return _silent()
    with mimic(None):
        return _results(option)


def _refused(option: bytes) -> 'dict[str, object]':
    message = _message(option)
    return {'parse': (message, []), 'ethernet': ('Raw', True, []), 'rebuild': (True, [message]),
            'construction': (message, [])}


class TestCBCPAddressWithNoZero(unittest.TestCase):
    """Each option, on every path, under every ``PCAPKIT_MIMIC`` value."""

    def test_refused_under_wireshark_alone(self) -> None:
        for option in map(bytes.fromhex, REFUSED):
            for value in VALUES:
                with self.subTest(option=option.hex(), mimic=value), mimic(value):
                    self.assertEqual(_results(option), _refused(option) if value == 'wireshark' else _unset(option))

    def test_an_address_with_its_zero_is_silent_under_wireshark(self) -> None:
        for option in map(bytes.fromhex, CLEAN):
            for value in VALUES:
                with self.subTest(option=option.hex(), mimic=value), mimic(value):
                    self.assertEqual(_results(option), _silent() if value == 'wireshark' else _unset(option))

    def test_a_cut_capture_is_as_unset(self) -> None:
        """A capture cut short is as unset, as the cut reads the octets it leaves out as zeros."""
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        for option in map(bytes.fromhex, REFUSED + CLEAN):
            frame = _frame(option)
            for size in range(10, len(frame)):
                cut = frame[:size]
                outcomes = []
                for value in (None, 'wireshark'):
                    with mimic(value), collect_protocol_warnings() as caught:
                        try:
                            PPP(cut, len(cut))
                            refused = None
                        except ProtocolError as error:
                            refused = str(error)
                    outcomes.append((refused, caught))
                with self.subTest(option=option.hex(), size=size):
                    self.assertEqual(outcomes[1], outcomes[0])

    def test_a_pre_specified_number_has_no_address_read(self) -> None:
        """``dissect_cbcp`` checks it against 4 and reads no Address past that, so its Length alone warns."""
        from pcapkit.protocols.link.ppp.protocol import PPP

        frame = _frame(bytes.fromhex('030600014142'))
        with mimic('wireshark'), collect_protocol_warnings() as caught:
            PPP(frame, len(frame))
        self.assertEqual(caught, ['PPP: <CBCPOption.Pre_Specified_Number: 3> option length 6 is not 4'])


if __name__ == '__main__':
    unittest.main()
