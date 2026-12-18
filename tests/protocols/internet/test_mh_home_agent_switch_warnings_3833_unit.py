# -*- coding: utf-8 -*-
"""Which cut Home Agent Switch messages hand on the warnings of their read (#3833).

The Mobility Header refuses a Home Agent Switch message counting addresses past its
Header Len, cut or not, and keeps one a cut leaves short of addresses its Header Len
holds (#3833). Its ``MessageField`` takes the warnings of a refused message's read with
it and hands on those of a kept one (#3798, #3834), deciding by the count and the
Header Len, not by the addresses read: a kept message the cut leaves short holds fewer
than it counts, and a refused one counting an address past a Header Len of one holds
that address, zero-filled.

A kept message's read warns of nothing, so it is made to warn :data:`READ` too.

Every case builds its own octets and reads no capture.

"""

import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): one protocol's rule; the warning machinery runs on every leg in
#: ``tests/corekit/test_fields_refusable_schema_3834_unit.py``.
__tier__ = 'LATEST'

#: A home agent address.
ADDRESS = bytes.fromhex('20010db8' + '00' * 12)
#: What the message's read warns, besides what it warns of itself.
READ = 'the Home Agent Switch message was read'


def parse(raw: bytes, *, outer: 'Optional[bool]' = None) -> 'tuple[bool, list[str], list[str]]':
    """Parse ``raw`` as a Mobility Header whose Home Agent Switch message read warns :data:`READ`.

    Args:
        raw: The Mobility Header.
        outer: Whether an enclosing block that holds drops what it holds; :data:`None`
            for no enclosing block.

    Returns:
        Whether the message was kept, the warnings reported before the enclosing block
        is left, and those reported after.

    """
    from pcapkit.protocols.internet.mh.protocol import MH
    from pcapkit.protocols.internet.mh.schema import HomeAgentSwitchMessage
    from pcapkit.utilities.exceptions import ProtocolError
    from pcapkit.utilities.warnings import ProtocolWarning, hold_warnings, warn

    read = HomeAgentSwitchMessage.post_process

    def post_process(self: 'Any', packet: 'dict[str, Any]') -> 'Any':
        warn(READ, ProtocolWarning)
        return read(self, packet)

    def kept() -> bool:
        try:
            MH(raw, len(raw))
        except ProtocolError:
            return False
        return True

    with mock.patch.object(HomeAgentSwitchMessage, 'post_process', post_process), \
            warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        if outer is None:
            result = kept()
            inside = [str(item.message) for item in caught]
        else:
            with hold_warnings() as block:
                result = kept()
                inside = [str(item.message) for item in caught]
                block.discard = outer
    return result, inside, [str(item.message) for item in caught][len(inside):]


class TestHomeAgentSwitchWarnings(unittest.TestCase):
    """Where the warnings of a cut Home Agent Switch message's read go."""

    def test_a_cut_message_counting_what_its_header_len_holds_hands_them_on(self) -> None:
        # two addresses counted in a Header Len holding them, cut anywhere in them
        whole = bytes([59, 4, 12, 0, 0, 0, 2, 0]) + ADDRESS * 2
        for keep in range(8, len(whole)):
            with self.subTest(keep=keep):
                self.assertEqual(parse(whole[:keep]), (True, [READ], []))
                # held by the enclosing block, which reports or drops them with its own
                self.assertEqual(parse(whole[:keep], outer=False), (True, [], [READ]))
                self.assertEqual(parse(whole[:keep], outer=True), (True, [], []))

    def test_a_message_counting_past_its_header_len_drops_them(self) -> None:
        # one address counted in a Header Len holding half of it, whole or cut anywhere
        # past the count; the read warns ``packet length < 0`` of it too
        whole = bytes([59, 1, 12, 0, 0, 0, 1, 0]) + ADDRESS[:8]
        for keep in range(7, len(whole) + 1):
            with self.subTest(keep=keep):
                self.assertEqual(parse(whole[:keep]), (False, [], []))
                self.assertEqual(parse(whole[:keep], outer=False), (False, [], []))


if __name__ == '__main__':
    unittest.main()
