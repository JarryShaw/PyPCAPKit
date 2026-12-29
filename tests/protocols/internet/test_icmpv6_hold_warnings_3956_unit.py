# -*- coding: utf-8 -*-
"""GitHub issue #3956: ICMPv6's holds hand the warnings they keep to the enclosing hold.

Under ``PCAPKIT_MIMIC=scapy``, a Neighbor Discovery message behind IPv6 is read by a
trial parse inside ``ICMPv6.unpack``'s own hold, and any other message by that hold
alone. Each hands on what it keeps, as TLS's record trial does, so a rebuild behind
IPv6 reports a warning once, as #2711 rules. Opted out of holding, the parse holds
nothing itself, so ``ICMPv6.unpack``'s hold alone drops a refused message's warnings.
``read`` is patched to warn, since that mimic reads the Neighbor Discovery anomalies
silently.

"""

import unittest
import unittest.mock
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): pins how ICMPv6's holds hand on the warnings they keep, the
#: warning machinery free-threaded builds make context-aware.
__tier__ = 'ALL'

#: The warning the patched ``read`` gives.
NEEDLE = 'hold 3956: read'
#: A Router Solicitation with a Source Link-layer Address option (RFC 4861, sections
#: 4.1 and 4.6.1), which the trial reads under ``scapy``.
SOLICITATION = bytes.fromhex('8500abcd' '00000000' '0101' '020000000001')
#: An Echo Request (RFC 4443, section 4.1), which it does not.
ECHO = bytes.fromhex('8000abcd' '00010002') + b'ping'


def ipv6(payload: bytes) -> bytes:
    """An IPv6 header carrying ICMPv6, then ``payload``."""
    return (bytes.fromhex('60000000') + len(payload).to_bytes(2, 'big') + bytes([58, 255])
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def count(caught: 'list[warnings.WarningMessage]') -> int:
    """The warnings in ``caught`` the patched ``read`` gave."""
    return sum(NEEDLE in str(item.message) for item in caught)


class HandOnTests(unittest.TestCase):
    """A rebuild behind IPv6 reports what ICMPv6's parse warned of once."""

    def reports(self, message: bytes, value: 'Any' = 'scapy') -> 'tuple[str, bool, int, bool, int]':
        """``message`` parsed behind IPv6 under ``value``, ``read`` warning, then rebuilt: the chain, whether
        the trial read it, the parse's count, whether the rebuild is byte-exact, and its count."""
        from pcapkit.protocols.internet.icmpv6 import protocol
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.warnings import ProtocolWarning, warn

        read, trial, tried = ICMPv6.read, protocol._unpack_like_scapy, []  # pylint: disable=protected-access

        def warning_read(self: 'Any', *args: 'Any', **kwargs: 'Any') -> 'Any':
            warn(NEEDLE, ProtocolWarning)
            return read(self, *args, **kwargs)

        def spied_trial(*args: 'Any', **kwargs: 'Any') -> 'Any':
            tried.append(True)
            return trial(*args, **kwargs)

        frame = ipv6(message)
        with mimic(value), unittest.mock.patch.object(ICMPv6, 'read', warning_read), \
                unittest.mock.patch.object(protocol, '_unpack_like_scapy', spied_trial):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                packet = IPv6(frame, len(frame))
            parsed = count(caught)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                rebuilt = IPv6.from_data(packet.info)
        return str(packet.protochain), bool(tried), parsed, rebuilt.data == frame, count(caught)

    def test_a_message_the_trial_reads_warns_once_on_a_rebuild(self) -> None:
        # NOTE: The payload's own rebuild drops what IPv6's parse of the same octets reports (#2711).
        self.assertEqual(self.reports(SOLICITATION), ('IPv6:ICMPv6', True, 1, True, 1))

    def test_a_message_the_outer_hold_alone_reads_warns_once_on_a_rebuild(self) -> None:
        self.assertEqual(self.reports(ECHO), ('IPv6:ICMPv6', False, 1, True, 1))

    def test_each_value_warns_once_on_a_rebuild(self) -> None:
        for message in (SOLICITATION, ECHO):
            for value in VALUES:
                with self.subTest(message=message.hex(), mimic=value):
                    chain, _, parsed, exact, rebuilt = self.reports(message, value)
                    self.assertEqual((chain, parsed, exact, rebuilt), ('IPv6:ICMPv6', 1, True, 1))


class OptedOutTests(unittest.TestCase):
    """Opted out, ICMPv6's parse holds nothing itself, so ``ICMPv6.unpack``'s hold keeps or drops."""

    def test_its_own_hold_drops_a_refused_message_s_warnings(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning, warn

        read = ICMPv6.read

        def warning_read(refuse: bool) -> 'Any':
            def patched(self: 'Any', *args: 'Any', **kwargs: 'Any') -> 'Any':
                warn(NEEDLE, ProtocolWarning)
                if refuse:
                    raise ProtocolError('hold 3956: refused')
                return read(self, *args, **kwargs)
            return patched

        # NOTE: ``Protocol.unpack`` then holds nothing, and on its own no next layer's hold drops them
        # first, so the hold alone drops a refused message's warnings and hands on a kept one's.
        for refuse, reported in ((True, 0), (False, 1)):
            for value in VALUES:
                with self.subTest(refuse=refuse, mimic=value), mimic(value), \
                        unittest.mock.patch.object(ICMPv6, '__hold_warnings__', False), \
                        unittest.mock.patch.object(ICMPv6, 'read', warning_read(refuse)):
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter('always')
                        if refuse:
                            with self.assertRaisesRegex(ProtocolError, 'hold 3956: refused'):
                                ICMPv6(ECHO, len(ECHO))
                        else:
                            ICMPv6(ECHO, len(ECHO))
                    self.assertEqual(count(caught), reported)


if __name__ == '__main__':
    unittest.main()
