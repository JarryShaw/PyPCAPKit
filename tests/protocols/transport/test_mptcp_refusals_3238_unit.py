# -*- coding: utf-8 -*-
"""TCP refuses an MP_JOIN or ADD_ADDR option it has no layout for with ``ProtocolError``
(GitHub issue #3238).

RFC 8684 lays out MP_JOIN only for a SYN, a SYN/ACK and an ACK (section 3.2), and gives
ADD_ADDR's address family by its option length alone (section 3.4.1), so an MP_JOIN in a
segment with neither SYN nor ACK, or an ADD_ADDR of another length, has nothing to be read
as: a structural refusal. The schema selectors raised ``FieldError``, which a next-layer
fallback keeps loud (#2588); a ``ProtocolError`` keeps the TCP layer raw quietly. A real
pcapkit bug at the same site stays loud.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import struct
import unittest
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire

#: Test tier (#1958): a per-protocol field-by-field table.
__tier__ = 'LATEST'

#: TCP flags.
FIN, SYN, ACK = 0x01, 0x02, 0x10

#: An MP_JOIN option in its SYN form (RFC 8684, section 3.2): Length 12, subtype 1,
#: address ID 1, token and nonce.
JOIN = bytes.fromhex('1e0c1001' '01020304' '05060708')


def add_addr(length: int) -> bytes:
    """An ADD_ADDR option (RFC 8684, section 3.4.1) of ``length``, address ID 1, zero-filled."""
    return bytes([30, length, 0x30, 1]) + bytes(length - 4)


def segment(flags: int, option: bytes) -> bytes:
    """A TCP header carrying ``option``, padded with End of Option List."""
    option += bytes(-len(option) % 4)
    return (struct.pack('!HHII', 40000, 9, 1, 2) + bytes([(5 + len(option) // 4) << 4, flags])
            + b'\xff\xff\x00\x00\x00\x00' + option)


#: Segments whose MPTCP option has no layout, by name: flags, option, error.
REFUSED = {
    'MP_JOIN, no flags': (0, JOIN, 'TCP: [OptNo 30] 1 invalid flags'),
    'MP_JOIN, FIN alone': (FIN, JOIN, 'TCP: [OptNo 30] 1 invalid flags'),
    **{f'ADD_ADDR, Length {length}': (ACK, add_addr(length), 'TCP: [OptNo 30] 3 invalid length')
       for length in (9, 12, 19, 24, 31)},
}


class MPTCPRefusalTests(unittest.TestCase):
    """An MPTCP option with no layout is refused with ``ProtocolError``, quietly behind IPv4."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_direct_parse_raises_protocol_error(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import FieldError, ProtocolError

        for name, (flags, option, error) in REFUSED.items():
            raw = segment(flags, option)
            with self.subTest(case=name):
                with self.assertLogs('pcapkit', level='CRITICAL'):
                    with self.assertRaises(ProtocolError) as context:
                        TCP(raw, len(raw))
                self.assertNotIsInstance(context.exception, FieldError)
                self.assertEqual(str(context.exception), error)

    def test_refused_under_ipv4_is_quiet(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.raw.protocol import Raw

        for name, (flags, option, error) in REFUSED.items():
            raw = wire.ipv4(segment(flags, option), proto=6)
            with self.subTest(case=name):
                with self.assertNoLogs('pcapkit', level='DEBUG'):
                    ipv4 = IPv4(raw, len(raw))
                    rebuilt = IPv4.from_data(ipv4.info).data
                self.assertIsInstance(ipv4.payload, Raw)
                self.assertEqual(ipv4.payload.info.error, error)
                self.assertEqual(rebuilt.hex(), raw.hex())

    def test_laid_out_options_are_the_control(self) -> None:
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for flags, option in ((SYN, JOIN), (ACK, add_addr(8)), (ACK, add_addr(20))):
            raw = wire.ipv4(segment(flags, option), proto=6)
            with self.subTest(flags=flags, option=option.hex()):
                with self.assertNoLogs('pcapkit', level='DEBUG'):
                    ipv4 = IPv4(raw, len(raw))
                self.assertIsInstance(ipv4.payload, TCP)
                self.assertIn(Option.Multipath_TCP, ipv4.payload.info.options)
                self.assertEqual(IPv4.from_data(ipv4.info).data.hex(), raw.hex())

    def test_selectors_on_their_own(self) -> None:
        from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
        from pcapkit.protocols.transport.tcp import schema
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, 'invalid flags'):
            schema.mptcp_data_selector({'test': {'subtype': MPTCPOption.MP_JOIN.value, 'length': 12},
                                        'flags': {'syn': 0, 'ack': 0}})
        for length in (0, 9, 21):
            with self.subTest(length=length):
                with self.assertRaisesRegex(ProtocolError, 'invalid length'):
                    schema.mptcp_add_address_selector({'length': length})

    def test_a_pcapkit_bug_at_the_site_stays_loud(self) -> None:
        # a FieldError the MP_JOIN reader raises is no input refusal, so it logs (#2588)
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import FieldError

        def broken(*args: object, **kwargs: object) -> None:
            raise FieldError('TCP: a schema bug')

        raw = wire.ipv4(segment(SYN, JOIN), proto=6)
        with mock.patch.object(TCP, '_read_mptcp_join', broken):
            with self.assertLogs('pcapkit', level='CRITICAL') as logs:
                ipv4 = IPv4(raw, len(raw))
        self.assertIsInstance(ipv4.payload, Raw)
        self.assertIn('FieldError: TCP: a schema bug', '\n'.join(logs.output))


if __name__ == '__main__':
    unittest.main()
