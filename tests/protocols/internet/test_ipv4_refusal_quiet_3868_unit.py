# -*- coding: utf-8 -*-
"""GitHub issue #3868: an IPv4 header refused raises its ``ProtocolError`` alone.

A refusal is its own signal (#2588, #3234), so the header holds the warnings of the
options its list keeps until it is kept, as HIP holds its parameters' (#3828) and TCP its
options' (#3830): a header refused takes them with it, and one kept reports them. The
three hold through :class:`~pcapkit.utilities.warnings.hold_warnings`'s
``discard_on_error``, which drops what a block holds when an exception leaves it.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import contextlib
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, mimic

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): exercises the warning machinery, which free-threaded builds make
#: context-aware.
__tier__ = 'ALL'

#: An IPv4 header whose IHL of 6 leaves 4 octets of options.
HEADER = '46000018' '00004000' '403b0000' '0a000001' '0a000002'
#: What a Router Alert whose Length is short of its fields warns, by that Length.
DISAGREES = ('Field options has an option whose Length disagrees with its fields: <OptionNumber.RTRALT: 148> '
             'at offset 0 of 4 declares {} octet(s), fewer than its fields take')
#: What a Router Alert after it is refused as, by its offset.
RUNS_PAST = ('Field options has an option that runs past the end of the data: <OptionNumber.RTRALT: 148> '
             'at offset {} of 4, with only 1 octet(s) of it present')

#: Headers refused after such a Router Alert, by name: the octets, and the refusal under
#: each ``PCAPKIT_MIMIC`` value, ``None`` where it is kept. Wireshark refuses the first
#: Router Alert itself, and Scapy frames the second by its fields.
REFUSED = {
    'Length 3, then a type': (HEADER + '94030094', {None: RUNS_PAST.format(3), 'wireshark': DISAGREES.format(3),
                                                    'dpkt': RUNS_PAST.format(3), 'scapy': None}),
    # The data ends in the second, whose fields the area left cannot hold (#3830).
    'Length 2, then a type, cut': (HEADER + '940294', {None: RUNS_PAST.format(2), 'wireshark': DISAGREES.format(2),
                                                       'dpkt': RUNS_PAST.format(2), 'scapy': None}),
}

#: A header kept, its Router Alert of Length 3.
KEPT = HEADER + '94030000'


def parse(octets: str, action: str = 'always') -> 'tuple[Optional[str], list[str]]':
    """Parse ``octets`` on its own as IPv4, with its refusal and the messages it warns."""
    from pcapkit.protocols.internet.ipv4.protocol import IPv4
    from pcapkit.utilities.exceptions import ProtocolError

    data = bytes.fromhex(octets)
    error = None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter(action)
        try:
            IPv4(data, len(data))
        except ProtocolError as exc:
            error = str(exc)
    return error, [str(item.message) for item in caught]


class RefusalTests(unittest.TestCase):
    """Each header on its own, and behind Ethernet."""

    def test_only_a_refused_header_is_quiet(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.protocols.misc.raw.protocol import Raw

        for value in VALUES:
            for label, (octets, refusals) in REFUSED.items():
                with self.subTest(header=label, mimic=value), mimic(value):
                    self.assertEqual(parse(octets), (refusals[value], []))

        # Behind Ethernet a header refused is ``Raw``, and one kept reports what it warns there too.
        frames = [(label, octets, Raw, []) for label, (octets, _) in REFUSED.items()]
        frames.append(('kept', KEPT, IPv4, [DISAGREES.format(3)]))
        with mimic(None):
            self.assertEqual(parse(KEPT), (None, [DISAGREES.format(3)]))
            for label, octets, layer, messages in frames:
                with self.subTest(header=label, behind='Ethernet'):
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter('always')
                        payload = Ethernet(bytes(12) + b'\x08\x00' + bytes.fromhex(octets)).payload
                    self.assertIs(type(payload), layer)
                    self.assertEqual([str(item.message) for item in caught], messages)

    def test_an_error_filter_raises_the_refusal(self) -> None:
        with mimic(None):
            for label, (octets, refusals) in REFUSED.items():
                with self.subTest(header=label):
                    self.assertEqual(parse(octets, 'error'), (refusals[None], []))


class DiscardOnErrorTests(unittest.TestCase):
    """A block that drops what it holds when an exception leaves it."""

    def report(self, error: 'bool', hand_on: 'bool', **keywords: 'bool') -> 'list[str]':
        """What reaches the caller of a block warning ``inner``, left by a ``KeyError`` if
        ``error``, inside an outer block warning ``outer`` first, holding only for ``hand_on``."""
        from pcapkit.utilities.warnings import SchemaWarning, hold_warnings, warn

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            with hold_warnings(hand_on):
                warn('outer', SchemaWarning)
                with contextlib.suppress(KeyError), hold_warnings(hand_on=hand_on, **keywords):
                    warn('inner', SchemaWarning)
                    if error:
                        raise KeyError('refused')
        return [str(item.message) for item in caught]

    def test_an_exception_drops_what_it_holds(self) -> None:
        for hand_on in (False, True):
            with self.subTest(hand_on=hand_on):
                self.assertEqual(self.report(True, hand_on, discard_on_error=True), ['outer'])
                self.assertEqual(self.report(True, hand_on), ['outer', 'inner'])

    def test_an_end_reports_or_hands_on_what_it_holds(self) -> None:
        for hand_on in (False, True):
            with self.subTest(hand_on=hand_on):
                self.assertEqual(self.report(False, hand_on, discard_on_error=True), ['outer', 'inner'])


if __name__ == '__main__':
    unittest.main()
