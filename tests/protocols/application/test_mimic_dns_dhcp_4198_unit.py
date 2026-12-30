# -*- coding: utf-8 -*-
"""Each DNS and DHCP Mimic Mode verdict, read through ``engine_verdict``, under every engine and unset (#4198).

Each site of DNS's and DHCP's ``MIMIC_RULES`` is reported on a parse, a rebuild and
a construction: a value its engine accepts is read and built silently, one it refuses
is refused on a parse and a construction and warned of on a rebuild, and, as unset,
one an engine leaves out warns on a parse and a rebuild and is refused on a
construction. A DNS name's length under DPKT, and a Client Network Interface
Identifier's or a Subnet Selection's length under Wireshark, are worked out from the
octets.

"""
from __future__ import annotations

import types
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any, Callable, Optional

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')

#: What a verdict does on a parse, a rebuild and a construction.
OUTCOMES = {
    'accept': ('quiet', 'quiet', 'quiet'),
    None: ('warn', 'warn', 'raise'),
    'refuse': ('raise', 'warn', 'raise'),
}

#: Every engine accepting.
ACCEPTING = {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'}


class Name(dict):
    """A domain name as the checks read it: its ``labels``, and ``__forward__`` if given."""

    def __init__(self, size: int, forward: 'Optional[tuple[int, int]]' = None) -> None:
        super().__init__()
        # NOTE: A label of n octets counts n + 1, and the root 1 more.
        self.labels = [b'a' * 63] * ((size - 2) // 64)
        self.labels.append(b'b' * (size - 2 - 64 * len(self.labels)))
        if forward is not None:
            self['__forward__'] = forward


class VerdictTests(unittest.TestCase):
    """Each DNS and DHCP site, under each engine, on each build path."""

    def outcome(self, func: 'Callable[[], Any]', path: 'Optional[str]') -> str:
        """What ``func`` does with ``constructing`` at ``path``: ``'quiet'``, ``'warn'`` or ``'raise'``."""
        from pcapkit.utilities.contextvars import constructing
        from pcapkit.utilities.exceptions import ProtocolError

        token = constructing.set(path)
        try:
            with collect_protocol_warnings() as caught:
                func()
        except ProtocolError:
            return 'raise'
        finally:
            constructing.reset(token)
        return 'warn' if caught else 'quiet'

    def assertVerdicts(self, func: 'Callable[[], Any]',  # pylint: disable=invalid-name
                       verdicts: 'dict[Optional[str], Optional[str]]') -> None:
        """``func`` gives each engine's verdict of ``verdicts`` on a parse, a rebuild and a construction."""
        for value in ENGINES:
            for index, path in enumerate((None, 'data', 'fields')):
                with self.subTest(mimic=value, path=path), mimic(value):
                    self.assertEqual(self.outcome(func, path), OUTCOMES[verdicts.get(value)][index])

    def test_the_tables_hold_literal_verdicts(self) -> None:
        from pcapkit.const.dhcp.option import Option
        from pcapkit.protocols.application.dhcp.mimic import MIMIC_RULES as DHCP_RULES
        from pcapkit.protocols.application.dhcp.mimic import _wireshark_client_ndi, _wireshark_subnet_selection
        from pcapkit.protocols.application.dns.mimic import MIMIC_RULES as DNS_RULES
        from pcapkit.protocols.application.dns.mimic import _dpkt_name_length
        from pcapkit.utilities.conformance import Rule

        for table in (DNS_RULES, DHCP_RULES):
            for rule in table:
                with self.subTest(site=rule.site, engines=rule.engines):
                    self.assertLessEqual(set(rule.engines), set(ENGINES[1:]))
                    # NOTE: a name's text layout is no report verdict, and is pinned by
                    # test_mimic_pcapng_corekit_sites_4338_unit, which replays the old branch (#4338).
                    if rule.site not in ('name_text', 'domain_name_text'):
                        self.assertIn(rule.verdict, ('accept', 'flag', 'refuse'))
        self.assertEqual([rule for rule in DNS_RULES if rule.site == 'name_length' and 'dpkt' in rule.engines],
                         [Rule('name_length', 'dpkt', 'accept', when=_dpkt_name_length),
                          Rule('name_length', 'dpkt', 'refuse')])
        self.assertEqual((_dpkt_name_length(256), _dpkt_name_length(257)), (True, False))
        self.assertEqual([rule for rule in DHCP_RULES if rule.site == Option.Client_NDI],
                         [Rule(Option.Client_NDI, 'wireshark', 'refuse', when=_wireshark_client_ndi),
                          Rule(Option.Client_NDI, 'wireshark', 'accept')])
        self.assertEqual([rule for rule in DHCP_RULES if rule.site == Option.Subnet_Selection_Option],
                         [Rule(Option.Subnet_Selection_Option, 'wireshark', 'accept', when=_wireshark_subnet_selection)])
        self.assertEqual([_wireshark_client_ndi(data) for data in (b'', b'\x01\x00', b'\x00\x00', b'\x01\x00\x00\x00')],
                         [True, True, False, False])
        self.assertEqual([_wireshark_subnet_selection(bytes(size)) for size in (0, 2, 5, 6, 8)],
                         [True, False, False, False, True])

    def test_a_dns_name_with_a_forward_pointer(self) -> None:
        from pcapkit.protocols.application.dns.protocol import DNS

        stub = types.SimpleNamespace(alias='DNS')
        self.assertVerdicts(lambda: DNS._check_dns_name(stub, Name(20, (12, 20))),  # type: ignore[arg-type]
                            {'wireshark': 'accept', 'dpkt': 'refuse', 'scapy': 'accept'})

    def test_a_dns_name_over_255_octets(self) -> None:
        from pcapkit.protocols.application.dns.protocol import DNS

        stub = types.SimpleNamespace(alias='DNS')
        for size, dpkt in ((256, 'accept'), (257, 'refuse'), (300, 'refuse')):
            with self.subTest(size=size):
                self.assertVerdicts(lambda size=size: DNS._check_dns_name(stub, Name(size)),  # type: ignore[arg-type]
                                    {'wireshark': 'accept', 'dpkt': dpkt, 'scapy': 'accept'})

    def test_a_dhcp_domain_search_name(self) -> None:
        from pcapkit.const.dhcp.option import Option
        from pcapkit.protocols.application.dhcp.protocol import DHCP

        stub = types.SimpleNamespace(alias='DHCP')
        for name in (Name(20, (12, 20)), Name(256), Name(300)):
            with self.subTest(size=len(name.labels)):
                self.assertVerdicts(lambda name=name: DHCP._check_dhcp_name(stub, Option.Domain_Search, name),  # type: ignore[arg-type]
                                    ACCEPTING)

    def test_a_dhcp_option_of_a_fixed_size_under_wireshark(self) -> None:
        from pcapkit.const.dhcp.option import Option
        from pcapkit.protocols.application.dhcp.protocol import DHCP

        stub = types.SimpleNamespace(alias='DHCP')
        for code, data, wireshark in ((Option.Client_NDI, b'', 'refuse'), (Option.Client_NDI, b'\x01\x00', 'refuse'),
                                      (Option.Client_NDI, b'\x00\x00', 'accept'),
                                      (Option.Client_NDI, b'\x01\x00\x00\x00', 'accept'),
                                      (Option.Subnet_Selection_Option, bytes(8), 'accept'),
                                      (Option.Subnet_Selection_Option, bytes(5), None)):
            with self.subTest(code=code, data=data):
                self.assertVerdicts(lambda code=code, data=data: DHCP._check_dhcp_size(stub, code, data),  # type: ignore[arg-type]
                                    {'wireshark': wireshark, 'dpkt': 'accept', 'scapy': 'accept'})


if __name__ == '__main__':
    unittest.main()
