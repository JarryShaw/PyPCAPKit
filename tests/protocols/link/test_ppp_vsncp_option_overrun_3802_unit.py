# -*- coding: utf-8 -*-
"""GitHub issue #3802: a VSNCP option running past its packet's Length is refused quietly.

:class:`~pcapkit.protocols.link.ppp.schema.VSNCPPacket` reads its options with
:class:`~pcapkit.protocols.link.ppp.schema.OptionListField`, as PPP's other option
lists do (#3791), so :class:`~pcapkit.protocols.link.ppp.protocol.PPP` refuses an
option running past the octets the Length leaves after the OUI with no
``SchemaWarning: packet length < 0`` before it, under every ``PCAPKIT_MIMIC`` value.
Every octet string here is built by hand.

Each test imports :mod:`pcapkit` itself.

"""

import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, mimic

if TYPE_CHECKING:
    from typing import Literal, Optional

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each VSNCP packet whose options are refused, after a PPP header: its octets, and the refusal.
REFUSED = {
    'an option overrunning the Length': (
        '010c000a' 'cf0002' '010501', 'PPP: options overrun the 3 octet(s) the packet length leaves them'),
    # The data ends inside the option, but its captured Length runs past the packet's.
    'an option the data ends inside, by a Length captured': (
        '0101000e' 'cf0002' '011478', 'PPP: options overrun the 7 octet(s) the packet length leaves them'),
    'an option of Length 1': ('0101000a' 'cf0002' '010178', 'PPP: invalid option length: 1'),
    'an option header the Length ends inside': ('0101000a' 'cf0002' '010201', 'PPP: invalid option length: 0'),
}


class TestVSNCPOptionOverrun(unittest.TestCase):
    """Pin VSNCP's option overruns, refused with no warning."""

    def _parse(self, packet: 'str', action: 'Literal["always", "error"]') -> 'tuple[Optional[str], list[str]]':
        """Parse ``packet`` behind a VSNCP PPP header under the filter ``action``, with its
        refusal and every warning it issues."""
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        frame = bytes.fromhex('ff03805b' + packet)
        error = None
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter(action)
            try:
                PPP(frame, len(frame))
            except ProtocolError as exc:
                error = str(exc)
        return error, [f'{item.category.__name__}: {item.message}' for item in caught]

    def test_an_overrun_is_refused_without_a_warning(self) -> None:
        for value in VALUES:
            for label, (packet, refusal) in REFUSED.items():
                with self.subTest(site=label, mimic=value), mimic(value):
                    self.assertEqual(self._parse(packet, 'always'), (refusal, []))

    def test_an_error_filter_raises_the_refusal(self) -> None:
        for label, (packet, refusal) in REFUSED.items():
            with self.subTest(site=label):
                self.assertEqual(self._parse(packet, 'error'), (refusal, []))


if __name__ == '__main__':
    unittest.main()
