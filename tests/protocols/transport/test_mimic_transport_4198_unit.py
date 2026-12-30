# -*- coding: utf-8 -*-
"""Each transport-layer Mimic Mode verdict moved onto ``engine_verdict``, under every engine and unset (#4198).

UDP and TCP read each site's verdict from a table. A value breaking a rule reads and
builds silently under an engine accepting it, and is otherwise as unset: a parse and
a rebuild warn, and a construction is refused. A value its specification allows
warns on a parse, a rebuild and a construction, and is built, under an engine
flagging it, and is otherwise silent. A 32-bit ExID is refused on a construction
under Wireshark alone. Every octet string is built here.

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

SYN, ACK = 0x02, 0x10
#: A segment's fields but its flags and options.
FIELDS = {'srcport': 40000, 'dstport': 9, 'seq_no': 1, 'ack_no': 2, 'window': 0xffff, 'checksum': b'\x00\x00'}
#: The octets after a UDP header.
DATA = b'\xde\xad\xbe\xef\x01\x02\x03\x04'
#: An experimental option of 16-bit ExID ``0x75EC`` whose data opens with ``0xFFEE``, the 32-bit
#: ExID ``0x75ECFFEE`` read back unless in 16 bits, as Wireshark reads it.
WIDE_DATA = bytes.fromhex('fe0675ecffee')
#: What a construction of :data:`WIDE_DATA` is refused with, unless under Wireshark.
WIDE_DATA_MESSAGE = ('TCP: invalid [OptNo 254] data: ffee first, read back with the ExID as the 32-bit '
                     'Timestamp_Interval')


def segment(flags: int, option: bytes, pad: bytes = b'') -> bytes:
    """A TCP header of ``flags`` carrying ``option``, then ``pad`` and End of Option List to a word."""
    option += pad + bytes(-(len(option) + len(pad)) % 4)
    return (struct.pack('!HHII', 40000, 9, 1, 2) + bytes([(5 + len(option) // 4) << 4, flags])
            + b'\xff\xff\x00\x00\x00\x00' + option)


def made(flags: int, option: bytes) -> bytes:
    """A TCP header carrying ``option``, aligned as a construction aligns it: NOPs, then End of Option List."""
    pad = -len(option) % 4
    return segment(flags, option, b'\x01' * (pad - 1)) if pad else segment(flags, option)


def load(module: str, name: str) -> Any:
    """``name`` of :mod:`pcapkit.protocols.transport` ``module``."""
    return getattr(importlib.import_module(f'pcapkit.protocols.transport.{module}'), name)


def cases() -> 'list[dict[str, Any]]':
    """Each moved site's case: its table, its verdicts, and a parse, a rebuild and a construction."""
    udp, tcp = load('udp.protocol', 'UDP'), load('tcp.protocol', 'TCP')
    datagram = struct.pack('!HHHH', 40000, 9, 4, 0) + DATA

    def tcp_case(flags: int, option: bytes) -> 'dict[str, Any]':
        raw = segment(flags, option)
        return {'raw': raw, 'parse': lambda: tcp(raw, len(raw)),
                'build': lambda layer: tcp.from_fields(options=layer.info.options, syn=bool(flags & SYN),
                                                       ack=bool(flags & ACK), **FIELDS)}

    every = {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'}
    return [
        {'name': 'UDP, a Length of 4', 'table': ('udp.mimic', 'length'),
         'verdicts': {'wireshark': 'flag', 'dpkt': 'accept', 'scapy': 'accept'}, 'refused': True, 'raw': datagram,
         'message': 'UDP: Length 4 is below its header length 8, so the rest of the data is its payload, '
                    'kept raw as no Length bounds it',
         'parse': lambda: udp(datagram),
         'build': lambda _: udp.from_fields(srcport=40000, dstport=9, total_length=4, checksum=b'\x00\x00',
                                            payload=DATA)},
        {'name': 'TCP, an SCPS Capabilities option with SN2 set without SN1', 'table': ('tcp.mimic', 'scps'),
         'verdicts': every, 'refused': True, 'message': 'TCP: [OptNo 20] invalid bit-vector: 0x20, SN2 set without SN1',
         **tcp_case(SYN, bytes([20, 4, 0x20, 0x00]))},
        {'name': 'TCP, a TCP-ENO global suboption with a zero bit set', 'table': ('tcp.mimic', 'eno'),
         'verdicts': every, 'refused': True,
         'message': 'TCP: [OptNo 69] invalid global suboption: 0x04 at octet 0, a zero bit set',
         **tcp_case(SYN, bytes([69, 3, 0x04]))},
        {'name': 'TCP, an MP_TCPRST option with W set', 'table': ('tcp.mimic', 'option_reserved'),
         'verdicts': every, 'refused': True, 'message': 'TCP: [OptNo 30] invalid reserved: reserved bits 0x1, not 0',
         **tcp_case(ACK, bytes([30, 4, 0x82, 0x00]))},
        {'name': 'TCP, an AccECN option of Length 3', 'table': ('tcp.mimic', 'accecn_length'),
         'verdicts': {'wireshark': 'flag', 'dpkt': 'accept', 'scapy': 'accept'}, 'refused': True,
         'message': 'TCP: [OptNo 172] invalid length: 3, not 2, 5, 8 or 11', **tcp_case(ACK, bytes([172, 3, 0x00]))},
        {'name': 'TCP, a SNACK option with a bit-vector', 'table': ('tcp.mimic', 'snack_bitvector'),
         'verdicts': {'wireshark': 'flag'}, 'refused': None,
         'message': 'TCP: [OptNo 21] SNACK bit-vector: Length 8, not 6',
         **tcp_case(ACK, bytes([21, 8, 0x00, 0x01, 0x00, 0x02, 0xf0, 0x0f]))},
        {'name': 'TCP, an experimental option of Length 3', 'table': ('tcp.mimic', 'exp_length'),
         'verdicts': {'wireshark': 'flag'}, 'refused': None,
         'message': 'TCP: [OptNo 253] invalid length: 3, below 4, which holds no ExID',
         **tcp_case(SYN, bytes.fromhex('fd0301'))},
        {'name': 'TCP, an experimental option of ExID 0x00AC and Length 6', 'table': ('tcp.mimic', 'exp_length'),
         'verdicts': {'wireshark': 'flag'}, 'refused': None,
         'message': 'TCP: [OptNo 254] invalid length: 6, not 4 or 5 for ExID 0x00ac',
         **tcp_case(SYN, bytes.fromhex('fe0600ac0102'))},
        {'name': 'TCP, a 32-bit ExID built', 'table': ('tcp.mimic', 'exp_wide_exid'),
         'verdicts': {'wireshark': 'refuse'}, 'refused': None, 'structural': True,
         'built': made(SYN, bytes.fromhex('fe0675ecffee')),
         'message': 'TCP: invalid [OptNo 254] ExID: 0x75ecffee, where Wireshark reads 16 bits',
         'build': lambda _: tcp.from_fields(options=[(254, {'exid': 0x75ECFFEE})], syn=True, **FIELDS)},
        {'name': 'TCP, a 16-bit ExID built with data reading back as a 32-bit one',
         'table': ('tcp.mimic', 'exp_wide_data'), 'verdicts': {'wireshark': 'accept'}, 'refused': True,
         'structural': True, 'built': made(SYN, WIDE_DATA), 'message': WIDE_DATA_MESSAGE,
         'build': lambda _: tcp.from_fields(options=[(254, {'exid': 0x75EC, 'data': b'\xff\xee'})], syn=True,
                                            **FIELDS)},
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
            built, raised = None, None
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                try:
                    with CaughtByCaller(ProtocolError):
                        built = call()
                except ProtocolError as error:
                    raised = str(error)
            if step == 'parse':
                layer = built
            result[step] = (None if built is None else built.data.hex(),
                            [str(item.message) for item in caught if issubclass(item.category, ProtocolWarning)],
                            raised)
    return result


def expected(case: 'dict[str, Any]', value: 'Optional[str]') -> 'dict[str, Any]':
    """What ``case`` gives under ``value``, by its verdicts, as :func:`report` reports them."""
    verdict = case['verdicts'].get(value) if value else None
    raw, built, message = case.get('raw'), case.get('built', case.get('raw')), case['message']
    if case.get('structural'):
        refused = verdict == 'refuse' or (verdict is None and case['refused'])
        return {'build': (None, [], message) if refused else (built.hex(), [], None)}
    if case['refused'] is None:
        warned = [message] if verdict == 'flag' else []
        return {'parse': (raw.hex(), warned, None), 'rebuild': (raw.hex(), warned, None),
                'build': (built.hex(), warned, None)}
    if verdict == 'accept':
        return {'parse': (raw.hex(), [], None), 'rebuild': (raw.hex(), [], None), 'build': (built.hex(), [], None)}
    return {'parse': (raw.hex(), [message], None), 'rebuild': (raw.hex(), [message], None),
            'build': (None, [], message)}


class TransportVerdictTests(unittest.TestCase):
    """Each moved site's verdict, read from its table and reported on each path."""

    def test_each_table_gives_the_verdicts(self) -> None:
        from pcapkit.utilities.conformance import engine_verdict

        for case in cases():
            module, site = case['table']
            table = load(module, 'MIMIC_RULES')
            for value in VALUES:
                with self.subTest(case=case['name'], mimic=value), mimic(value):
                    self.assertEqual(engine_verdict(table[site]), case['verdicts'].get(value) if value else None)

    def test_each_site_reports_its_verdict(self) -> None:
        for case in cases():
            for value in VALUES:
                with self.subTest(case=case['name'], mimic=value):
                    self.assertEqual(outcome(case, value), expected(case, value))

    def test_a_rebuild_reaching_the_wide_data_guard_is_refused_but_under_wireshark(self) -> None:
        """Data parsed under Wireshark, as a 16-bit ExID, rebuilds under it alone, as a construction does."""
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        raw = segment(SYN, WIDE_DATA)
        with mimic('wireshark'):
            info = TCP(raw, len(raw)).info
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                if value == 'wireshark':
                    self.assertEqual(TCP.from_data(info).data, raw)
                else:
                    with CaughtByCaller(ProtocolError), self.assertRaises(ProtocolError) as context:
                        TCP.from_data(info)
                    self.assertEqual(str(context.exception), WIDE_DATA_MESSAGE)


if __name__ == '__main__':
    unittest.main()
