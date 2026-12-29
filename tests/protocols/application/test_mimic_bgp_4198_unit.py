# -*- coding: utf-8 -*-
"""BGP's Mimic Mode verdicts, read through its members' tables, under every engine and unset (#4198).

BGP-2 and BGP-3 read their verdicts through the table of
:mod:`pcapkit.protocols.application.bgp.protocol`, a Type they do not assign by
BGP-4's verdicts, and BGP-4 through that of
:mod:`pcapkit.protocols.application.bgpv4.protocol`, a callable entry worked out
from the octets the site reads. Unset, and under ``dpkt``, whose ``TCP`` dispatches
no port to its ``BGP``, no site has a verdict.

"""
from __future__ import annotations

import struct
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')

#: Each site of BGP-2's and BGP-3's table, what it is given, and each engine's verdict.
CLASSFUL = (
    (('marker', False), {'wireshark': 'refuse', 'scapy': 'refuse'}),
    (('marker', True), {'wireshark': 'flag', 'scapy': 'refuse'}),
    (('classful_marker', False), {'wireshark': 'refuse', 'scapy': 'refuse'}),
    (('classful_marker', True), {'wireshark': 'flag', 'scapy': 'refuse'}),
    (('type', 6, 4097, b''), {'wireshark': 'flag', 'scapy': 'accept'}),
    (('type', 5, 21, b'\x00\x01'), {'wireshark': 'refuse', 'scapy': 'refuse'}),
    (('type', 7, 19, b''), {'wireshark': 'accept', 'scapy': 'accept'}),
    (('length', 1), {'wireshark': 'flag', 'scapy': 'accept'}),
    (('length', 4), {'wireshark': 'flag', 'scapy': 'accept'}),
    (('length', 6), {'wireshark': 'flag', 'scapy': 'accept'}),
    (('length', 2), {'wireshark': 'accept', 'scapy': 'accept'}),
    (('short',), {'wireshark': 'refuse', 'scapy': 'refuse'}),
    # An UPDATE: path attributes read as withdrawn routes of a prefix length over 32; ones whose last runs
    # past their length, with the Total Path Attribute Length read where it ends, as tshark 5.0.1 reads
    # it (#4214), an octet short of the message twice and of 0; then no Total Path Attribute Length, one
    # past the message, and one of 0.
    (('update', bytes.fromhex('000e400101004002004003040a000001')), {'wireshark': 'flag'}),
    (('update', bytes.fromhex('0004400101000a000000')), {'wireshark': 'refuse'}),
    (('update', bytes.fromhex('0004400101010ab0c700')), {'wireshark': 'refuse'}),
    (('update', bytes.fromhex('00044001010008010000')), {'wireshark': 'accept'}),
    (('update', bytes.fromhex('000118')), {'wireshark': 'refuse'}),
    (('update', bytes.fromhex('0000')), {'wireshark': 'refuse'}),
    (('update', bytes.fromhex('0000c0000200')), {'wireshark': 'refuse'}),
    (('update', bytes.fromhex('00000000')), {'wireshark': 'accept'}),
    # Then the networks read as BGP-4's path attributes and NLRI, as tshark 5.0.1 reads them (#4214):
    # an ORIGIN; one of a length past them, flagged, and past the message, which throws; an AS_PATH
    # it throws on; a head past the message; and an NLRI past it.
    (('update', bytes.fromhex('0000000440010100' '0000')), {'wireshark': 'accept'}),
    (('update', bytes.fromhex('0000000140010100' '0000')), {'wireshark': 'flag'}),
    (('update', bytes.fromhex('00000003ffffff00' '0000')), {'wireshark': 'refuse'}),
    (('update', bytes.fromhex('000000074002' '04fde9fdea000000')), {'wireshark': 'refuse'}),
    (('update', bytes.fromhex('000100000100')), {'wireshark': 'refuse'}),
    (('update', bytes.fromhex('00000004400101000018')), {'wireshark': 'refuse'}),
    (('rule',), {'wireshark': 'accept', 'scapy': 'accept'}),
)  # type: tuple[tuple[tuple[Any, ...], dict[str, str]], ...]

#: Each site of BGP-4's table, what it is given past a reader, if it takes one,
#: and each engine's verdict.
BGPV4 = (
    (('marker', False), {'wireshark': 'refuse', 'scapy': 'refuse'}),
    (('marker', True), {'wireshark': 'flag', 'scapy': 'refuse'}),
    (('type', ..., 6, 4097, b''), {'wireshark': 'flag', 'scapy': 'accept'}),
    (('type', ..., 5, 21, b'\x00\x01'), {'wireshark': 'refuse', 'scapy': 'accept'}),
    (('type', ..., 5, 23, b'\x00\x01\x00\x01'), {'wireshark': 'accept', 'scapy': 'accept'}),
    (('flagged',), {'wireshark': 'flag', 'scapy': 'accept'}),
    (('rule',), {'wireshark': 'accept', 'scapy': 'accept'}),
    (('notification', ..., 2, 2, bytes(5)), {'wireshark': 'flag'}),
    (('notification', ..., 2, 2, bytes(4)), {'wireshark': 'accept'}),
    (('notification', ..., 6, 1, b'\x00'), {'wireshark': 'accept'}),
    (('orfs', b''), {'wireshark': 'accept', 'scapy': 'accept'}),
    (('orfs', b'\x00\x01'), {'wireshark': 'refuse', 'scapy': 'refuse'}),
    (('orfs', b'\x00\x01\x00\x00'), {'wireshark': 'flag', 'scapy': 'accept'}),
    (('extended', True), {'wireshark': 'flag', 'scapy': 'accept'}),
    (('extended', False), {'wireshark': 'accept', 'scapy': 'accept'}),
    (('parameter', False, 0), {'wireshark': 'accept', 'scapy': 'accept'}),
    (('parameter', False, 3), {'wireshark': 'flag', 'scapy': 'accept'}),
    (('parameter', True, 0), {'wireshark': 'flag', 'scapy': 'accept'}),
    (('capability_past', False, True, 1, 3), {'wireshark': 'refuse', 'scapy': 'refuse'}),
    (('capability_past', False, False, 1, 6), {'wireshark': 'flag', 'scapy': 'accept'}),
    (('capability_past', True, True, 2, None), {'wireshark': 'flag', 'scapy': 'accept'}),
    (('capability', ..., b'\x00\x01\x00\x01', b'', False, 1, 6), {'wireshark': 'accept', 'scapy': 'accept'}),
    (('capability', ..., b'\x00\x01', b'', False, 1, 4), {'wireshark': 'flag', 'scapy': 'refuse'}),
    (('capability', ..., b'\x00\x01', b'', True, 1, None), {'wireshark': 'flag', 'scapy': 'accept'}),
    (('capability_rule', True, 64, 3), {'wireshark': 'flag', 'scapy': 'refuse'}),
    (('capability_rule', False, 64, 4), {'wireshark': 'accept', 'scapy': 'accept'}),
    (('capability_rule', False, 2, None), {'wireshark': 'accept', 'scapy': 'accept'}),
    (('error_code', 7), {}),
    (('error_code', 8), {'wireshark': 'flag'}),
    (('helper_mode', False), {'wireshark': 'flag'}),
    (('helper_mode', True), {}),
    (('attribute', ..., 1, b'\x00', b''), {'wireshark': 'accept', 'scapy': 'accept'}),
    (('attribute', ..., 3, b'\x0a\x00', b''), {'wireshark': 'flag', 'scapy': 'refuse'}),
    (('routes', b'\x18\x0a\x00\x01', b'', True, True), {'wireshark': 'accept', 'scapy': 'accept'}),
    (('routes', b'\x18\x0a', b'', True, True), {'wireshark': 'refuse', 'scapy': 'accept'}),
    (('routes', b'\x18\x0a', b'', True, False), {'wireshark': 'accept', 'scapy': 'accept'}),
)  # type: tuple[tuple[tuple[Any, ...], dict[str, str]], ...]


def keepalive(marker: bytes = b'\xff' * 16) -> bytes:
    """A KEEPALIVE message of ``marker`` (RFC 4271 section 4.4)."""
    return marker + struct.pack('!HB', 19, 4)


class BGPTableTests(unittest.TestCase):
    """Each site's entry, a callable one by the octets it is given."""

    def test_classful(self) -> None:
        from pcapkit.protocols.application.bgp.mimic import MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        for args, verdicts in CLASSFUL:
            for value in ENGINES:
                with self.subTest(site=args, mimic=value), mimic(value):
                    self.assertEqual(engine_verdict(MIMIC_RULES[args[0]], *args[1:]), verdicts.get(value))  # type: ignore[arg-type]

    def test_bgpv4(self) -> None:
        from pcapkit.protocols.application.bgpv4.mimic import MIMIC_RULES
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.utilities.conformance import engine_verdict

        reader = BGPv4(keepalive())
        for args, verdicts in BGPV4:
            given = tuple(reader if arg is ... else arg for arg in args)
            for value in ENGINES:
                with self.subTest(site=args, mimic=value), mimic(value):
                    expected = verdicts.get(value)  # type: ignore[arg-type]
                    self.assertEqual(engine_verdict(MIMIC_RULES[given[0]], *given[1:]), expected)


class BGPClassfulMarkerTests(unittest.TestCase):
    """The Marker of a BGP-3 message other than an OPEN, which the RFCs allow (RFC 1267 section 4.1)."""

    def test_chained(self) -> None:
        """Warned of and read after another message under ``wireshark``, as ``dissect_bgp_pdu`` flags it
        (#4213), and as ``Raw`` under ``scapy``."""
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3

        raw = keepalive() + keepalive(bytes(16))
        for value in ENGINES:
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as caught:
                    layer = BGPv3(raw)
                self.assertEqual(caught, ['BGP-3: invalid marker: ' + '00' * 16] if value == 'wireshark' else [])
                self.assertEqual(str(layer.protochain), 'BGP-3:Raw' if value == 'scapy' else 'BGP-3:BGP-3')

    def test_first(self) -> None:
        """Refused in a segment's first message under both engines, and read as unset otherwise."""
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3
        from pcapkit.utilities.exceptions import ProtocolError

        raw = keepalive(bytes(16))
        for value in ENGINES:
            with self.subTest(mimic=value), mimic(value):
                if value in ('wireshark', 'scapy'):
                    with self.assertRaises(ProtocolError):
                        BGPv3(raw)
                    continue
                with collect_protocol_warnings() as caught:
                    self.assertEqual(BGPv3(raw).data, raw)
                self.assertEqual(caught, [])


if __name__ == '__main__':
    unittest.main()
