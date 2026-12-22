# -*- coding: utf-8 -*-
"""Each link-layer Mimic Mode verdict moved onto ``engine_verdict``, under every engine and unset (#4198).

L2TPv3, MPLS and PPP read each site's verdict from a table. A value breaking a rule
reads and builds silently under an engine accepting it, and is otherwise as unset:
a parse and a rebuild warn, and a construction is refused. A value its
specification allows warns on a parse, a rebuild and a construction, and is built,
under an engine flagging it, and is otherwise silent. Every octet string is built
here.

"""
from __future__ import annotations

import importlib
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, mimic

if TYPE_CHECKING:
    from typing import Any, Callable, Optional

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An IPv4 header (protocol UDP) and an 8-octet UDP header, 10.0.0.1 to 10.0.0.2.
IPV4 = bytes.fromhex('4500001c00010000401166ce' '0a000001' '0a000002') + bytes.fromhex('3039003500080000')
#: The same, as PPP's tests carry it.
PPP_IPV4 = bytes.fromhex('4500001c000100004011f9d10a0000010a000002' '04d2162e00080000')


def entry(label: int, s: int = 0, ttl: int = 64) -> bytes:
    """A label stack entry (RFC 3032 Section 2.1)."""
    return struct.pack('!I', label << 12 | s << 8 | ttl)


def load(module: str, name: str) -> Any:
    """``name`` of :mod:`pcapkit.protocols.link` ``module``."""
    return getattr(importlib.import_module(f'pcapkit.protocols.link.{module}'), name)


def cases() -> 'list[dict[str, Any]]':
    """Each moved site's case: its table, its verdicts, and a parse, a rebuild and a construction."""
    l2tpv3, mpls, ppp = load('l2tpv3.protocol', 'L2TPv3'), load('mpls.protocol', 'MPLS'), load('ppp.protocol', 'PPP')
    control = bytes.fromhex('8803' '00000001' '0002' '0003') + b'avps'
    session = bytes.fromhex('0003' '0000' '00000000') + b'frame'
    eli, gal = entry(7, s=1) + IPV4, entry(13) + entry(0, s=1) + IPV4
    el13 = entry(7) + entry(13, ttl=0) + entry(0, s=1) + IPV4
    lcp, chap = b'\xff\x03\xc0\x21' + bytes.fromhex('01070002'), b'\xff\x03\xc2\x23' + bytes.fromhex('01070002')
    multilink = b'\xff\x03\x00\x3d' + struct.pack('!I', 0xC1 << 24 | 1) + b'\x21' + PPP_IPV4
    cbcp = struct.pack('!BBH', 4, 9, 10) + bytes.fromhex('010400000000')

    def mpls_case(raw: bytes) -> 'dict[str, Any]':
        return {'parse': lambda: mpls(raw, len(raw)), 'build': lambda layer: mpls.from_fields(
            **mpls._make_data(layer.info))}  # pylint: disable=protected-access

    return [
        {'name': 'L2TPv3, a control message with L clear', 'table': ('l2tpv3.const', 'control_bits'),
         'verdicts': {'wireshark': 'accept'}, 'refused': True, 'raw': control,
         'message': 'L2TPv3: invalid L bit: 0, which a control message sets',
         'parse': lambda: l2tpv3(control, udp=True),
         'build': lambda _: l2tpv3.from_fields(type=1, flags={'len': False}, ccid=1, ns=2, nr=3, payload=b'avps')},
        {'name': 'L2TPv3, a data message of Session ID 0 over UDP', 'table': ('l2tpv3.const', 'session_id'),
         'verdicts': {'wireshark': 'accept'}, 'refused': True, 'raw': session, 'built': session[:8],
         'message': 'L2TPv3: invalid Session ID: 0, which is reserved for control messages',
         'parse': lambda: l2tpv3(session), 'build': lambda _: l2tpv3.from_fields(session_id=0)},
        {'name': 'MPLS, an ELI at the bottom', 'table': ('mpls.const', 'stack'),
         'verdicts': {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'}, 'refused': True, 'raw': eli,
         'message': 'MPLS: an Entropy Label Indicator is at the bottom of the stack', **mpls_case(eli)},
        {'name': 'MPLS, an Entropy Label of 13', 'table': ('mpls.const', 'label_13'),
         'verdicts': {'wireshark': 'flag', 'dpkt': 'accept', 'scapy': 'accept'}, 'refused': True, 'raw': el13,
         'message': 'MPLS: Entropy Label 13 is in the special-purpose range', **mpls_case(el13)},
        {'name': 'MPLS, a GAL above the bottom', 'table': ('mpls.const', 'gal_off_bottom'),
         'verdicts': {'wireshark': 'flag'}, 'refused': None, 'raw': gal,
         'message': 'MPLS: a Generic Associated Channel Label is off the bottom of the stack, which Wireshark flags',
         **mpls_case(gal)},
        {'name': 'PPP, an LCP packet of Length 2', 'table': ('ppp.const', 0xC021, '_MIMIC_SHORT_LENGTH'),
         'verdicts': {'wireshark': 'accept', 'scapy': 'accept'}, 'refused': True, 'raw': lcp,
         'message': 'PPP: invalid control packet length: 2', 'parse': lambda: ppp(lcp, len(lcp)),
         'build': lambda _: ppp.from_fields(protocol=0xC021, control_packet={'code': 1, 'identifier': 7, 'length': 2})},
        {'name': 'PPP, a CHAP packet of Length 2', 'table': ('ppp.const', 0xC223, '_MIMIC_SHORT_LENGTH'),
         'verdicts': {'scapy': 'accept'}, 'refused': True, 'raw': chap,
         'message': 'PPP: invalid control packet length: 2', 'parse': lambda: ppp(chap, len(chap)),
         'build': lambda _: ppp.from_fields(protocol=0xC223, control_packet={'code': 1, 'identifier': 7, 'length': 2})},
        {'name': "PPP, a Multilink header's reserved bits", 'table': ('ppp.const', 'multilink_reserved'),
         'verdicts': {'wireshark': 'accept'}, 'refused': True, 'raw': multilink,
         'message': 'PPP: invalid Multilink reserved bits: 0x1, not zero',
         'parse': lambda: ppp(multilink, len(multilink)),
         'build': lambda _: ppp.from_fields(protocol=0x3D, multilink={'reserved': 1, 'sequence': 1},
                                            payload=b'\x21' + PPP_IPV4)},
        {'name': 'PPP, a CBCP Code of 4', 'table': ('ppp.const', 'cbcp_code'),
         'verdicts': {'wireshark': 'accept'}, 'refused': True, 'raw': b'\xff\x03\xc0\x29' + cbcp,
         'message': 'PPP: invalid CBCP code: 4, not 1 to 3',
         'parse': lambda: ppp(b'\xff\x03\xc0\x29' + cbcp, 4 + len(cbcp)),
         'build': lambda _: ppp.from_fields(protocol=0xC029,
                                            control_packet={'code': 4, 'identifier': 9, 'data': cbcp[4:]})},
    ]


def outcome(case: 'dict[str, Any]', value: 'Optional[str]') -> 'dict[str, Any]':
    """What ``case``'s parse, rebuild and construction give under ``value``: octets, warnings, refusal."""
    from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError
    from pcapkit.utilities.warnings import ProtocolWarning

    result = {}  # type: dict[str, Any]
    layer = None
    steps = (('parse', case.get('parse')), ('rebuild', lambda: type(layer).from_data(layer.info)),
             ('build', lambda: case['build'](layer)))  # type: tuple[tuple[str, Optional[Callable[[], Any]]], ...]
    with mimic(value):
        for step, call in steps:
            if call is None or (step == 'rebuild' and layer is None):
                continue
            made, raised = None, None
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                try:
                    with CaughtByCaller(ProtocolError):
                        made = call()
                except ProtocolError as error:
                    raised = str(error)
            if step == 'parse':
                layer = made
            result[step] = (None if made is None else made.data.hex(),
                            [str(item.message) for item in caught if issubclass(item.category, ProtocolWarning)],
                            raised)
    return result


def expected(case: 'dict[str, Any]', value: 'Optional[str]') -> 'dict[str, Any]':
    """What ``case`` gives under ``value``, by its verdicts, as :func:`report` reports them."""
    verdict = case['verdicts'].get(value) if value else None
    raw, built, message = case.get('raw'), case.get('built', case.get('raw')), case['message']
    if case.get('structural'):
        return {'build': (None, [], message) if verdict == 'refuse' else (built.hex(), [], None)}
    if case['refused'] is None:
        warned = [message] if verdict == 'flag' else []
        return {'parse': (raw.hex(), warned, None), 'rebuild': (raw.hex(), warned, None),
                'build': (built.hex(), warned, None)}
    if verdict == 'accept':
        return {'parse': (raw.hex(), [], None), 'rebuild': (raw.hex(), [], None), 'build': (built.hex(), [], None)}
    return {'parse': (raw.hex(), [message], None), 'rebuild': (raw.hex(), [message], None),
            'build': (None, [], message)}


class LinkVerdictTests(unittest.TestCase):
    """Each moved site's verdict, read from its table and reported on each path."""

    def test_each_table_gives_the_verdicts(self) -> None:
        from pcapkit.utilities.conformance import engine_verdict

        for case in cases():
            module, site, *name = case['table']
            table = load(module, name[0] if name else '_MIMIC_RULES')
            for value in VALUES:
                with self.subTest(case=case['name'], mimic=value), mimic(value):
                    self.assertEqual(engine_verdict(table, site), case['verdicts'].get(value) if value else None)

    def test_each_site_reports_its_verdict(self) -> None:
        for case in cases():
            for value in VALUES:
                with self.subTest(case=case['name'], mimic=value):
                    self.assertEqual(outcome(case, value), expected(case, value))


if __name__ == '__main__':
    unittest.main()
