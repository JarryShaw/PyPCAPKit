# -*- coding: utf-8 -*-
"""HOPOPT and IPv6-Opts read on past an SMF TaggerID whose TidLen RFC 6621 rules out,
and warn (GitHub issue #3238).

RFC 6621 section 6.1.1 has a NULL TaggerID's TidLen set to zero, an IPv4 one's to 3 and an
IPv6 one's to 15, and every TaggerID but NULL is TidLen + 1 octets: a value rule the reader
can read past. So a parse reads the TaggerID as its octets and warns once, a rebuild gives
the octets back and reports what its parse did, and a construction refuses it. The shared
selector raised ``FieldValueError``, which a next-layer fallback keeps loud (#2588), and a
NULL TaggerID's TidLen was neither checked nor rebuilt. Wireshark's ``dissect_opt_smf_dpd``
reads every such TaggerID the same way, silently, so under ``PCAPKIT_MIMIC=wireshark``
neither warns nor refuses; dpkt and Scapy keep the option raw, so their values are as unset.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import contextlib
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): a per-protocol field-by-field table.
__tier__ = 'LATEST'


def header(tid_type: int, tid_len: int, tid: bytes, ident: bytes) -> bytes:
    """An extension header, next header 59, of one I-DPD ``SMF_DPD`` option, padded."""
    data = bytes([(tid_type << 4) | tid_len]) + tid + ident
    body = bytes([0x08, len(data)]) + data
    pad = -(2 + len(body)) % 8
    body += b'\x00' if pad == 1 else (bytes([1, pad - 2]) + bytes(pad - 2) if pad else b'')
    return bytes([59, (2 + len(body)) // 8 - 1]) + body


#: Headers whose TidLen RFC 6621 rules out, by name: TidTy, TidLen, the TaggerID octets.
NONCONFORMING = {
    'NULL, TidLen 2': (0, 2, b''),
    'NULL, TidLen 15': (0, 15, b''),
    'IPv4, TidLen 1': (2, 1, b'\xc0\x00'),
    'IPv4, TidLen 5': (2, 5, bytes.fromhex('c00002010203')),
    'IPv6, TidLen 3': (3, 3, bytes.fromhex('20010db8')),
    'IPv6, TidLen 0': (3, 0, b'\x20'),
}
#: The identifier after the TaggerID.
IDENT = b'\x01\x02\x03'


def classes() -> 'dict[str, tuple[Any, int]]':
    """The headers sharing the SMF helpers, by alias, with their IPv6 Next Header code."""
    from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
    from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

    return {'HOPOPT': (HOPOPT, 0), 'IPv6-Opts': (IPv6_Opts, 60)}


def messages(caught: 'list[warnings.WarningMessage]') -> 'list[str]':
    """The text of every warning ``caught``."""
    return [str(item.message) for item in caught]


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


class SMFTaggerIDLengthTests(unittest.TestCase):
    """A TidLen RFC 6621 rules out warns on parse and rebuild, and is refused on construction."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_parse_reads_on_and_warns_once(self) -> None:
        from pcapkit.const.ipv6.option import Option
        from pcapkit.const.ipv6.tagger_id import TaggerID
        from pcapkit.utilities.warnings import ProtocolWarning

        for alias, (cls, _) in classes().items():
            for name, (tid_type, tid_len, tid) in NONCONFORMING.items():
                raw = header(tid_type, tid_len, tid, IDENT)
                warning = (f'{alias}: [OptNo {Option.SMF_DPD}] invalid TaggerID length: {tid_len} '
                           f'for type {TaggerID(tid_type).name}')
                with self.subTest(header=alias, case=name):
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter('always')
                        parsed = cls(raw, len(raw))
                    self.assertEqual(messages(caught), [warning])
                    self.assertIs(caught[0].category, ProtocolWarning)
                    option = parsed.info.options[Option.SMF_DPD]
                    self.assertEqual((option.tid_type, option.tid_len), (TaggerID(tid_type), tid_len))
                    # the TaggerID is TidLen + 1 octets but for NULL, which has none (RFC 6621)
                    self.assertEqual((option.tid, option.id), (tid or None, IDENT))

                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter('always')
                        rebuilt = cls.from_data(parsed.info).data
                    self.assertEqual(rebuilt.hex(), raw.hex())
                    self.assertEqual(messages(caught), [warning])

    def test_under_ipv6_reads_on_without_a_refusal(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for alias, (cls, code) in classes().items():
            for name, (tid_type, tid_len, tid) in NONCONFORMING.items():
                raw = wire.ipv6(header(tid_type, tid_len, tid, IDENT), nxt=code)
                with self.subTest(header=alias, case=name):
                    with warnings.catch_warnings(record=True):
                        warnings.simplefilter('always')
                        with self.assertLogs('pcapkit', level='DEBUG') as logs:
                            ipv6 = IPv6(raw, len(raw))
                        rebuilt = IPv6.from_data(ipv6.info).data
                    self.assertEqual([record.levelname for record in logs.records], ['WARNING'])
                    self.assertEqual([type(ext) for _, ext in ipv6.extension_headers.items(multi=True)],
                                     [cls])
                    self.assertEqual(rebuilt.hex(), raw.hex())

    def test_construction_refuses(self) -> None:
        from pcapkit.const.ipv6.option import Option
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.utilities.exceptions import ProtocolError

        for alias, (cls, _) in classes().items():
            for tid_type, tid in ((2, b'\xc0\x00'), (2, bytes(6)), (2, bytes(16)), (3, bytes(4))):
                with self.subTest(header=alias, tid_type=tid_type, tid=tid.hex()):
                    with self.assertRaisesRegex(ProtocolError, 'invalid TaggerID length'):
                        cls.from_fields(next=TransType.IPv6_NoNxt, payload=b'', options=[
                            (Option.SMF_DPD, {'tid_type': tid_type, 'tid': tid, 'id': IDENT}),
                        ])
            for name, (tid_type, tid_len, tid) in NONCONFORMING.items():
                raw = header(tid_type, tid_len, tid, IDENT)
                with self.subTest(header=alias, case=name, path='parsed options'):
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        options = cls(raw, len(raw)).info.options
                    with self.assertRaisesRegex(ProtocolError, 'invalid TaggerID length'):
                        cls.from_fields(next=TransType.IPv6_NoNxt, payload=b'', options=options)
            with self.subTest(header=alias, case='octets for a NULL TaggerID'):
                with self.assertRaisesRegex(ProtocolError, 'invalid TaggerID length 1 for type'):
                    cls.from_fields(next=TransType.IPv6_NoNxt, payload=b'', options=[
                        (Option.SMF_DPD, {'tid_type': 0, 'tid': b'\x01', 'id': IDENT}),
                    ])

    def test_wireshark_reads_and_builds_silently(self) -> None:
        from pcapkit.const.ipv6.option import Option
        from pcapkit.const.reg.transtype import TransType

        for alias, (cls, _) in classes().items():
            for name, (tid_type, tid_len, tid) in NONCONFORMING.items():
                raw = header(tid_type, tid_len, tid, IDENT)
                with self.subTest(header=alias, case=name), mimic('wireshark'):
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter('always')
                        parsed = cls(raw, len(raw))
                        rebuilt = cls.from_data(parsed.info).data
                        built = cls.from_fields(next=TransType.IPv6_NoNxt, payload=b'',
                                                options=parsed.info.options).data
                    self.assertEqual(messages(caught), [])
                    self.assertEqual(parsed.info.options[Option.SMF_DPD].tid, tid or None)
                    self.assertEqual((rebuilt.hex(), built.hex()), (raw.hex(), raw.hex()))
            with self.subTest(header=alias, case='IPv4 of six octets, made'), mimic('wireshark'):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    made = cls.from_fields(next=TransType.IPv6_NoNxt, payload=b'', options=[
                        (Option.SMF_DPD, {'tid_type': 2, 'tid': bytes(6), 'id': IDENT}),
                    ]).data
                self.assertEqual(messages(caught), [])
                self.assertEqual(made.hex(), header(2, 5, bytes(6), IDENT).hex())

    def test_dpkt_and_scapy_warn_as_unset(self) -> None:
        from pcapkit.const.ipv6.option import Option
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.utilities.exceptions import ProtocolError

        for mimicked in ('dpkt', 'scapy'):
            for alias, (cls, _) in classes().items():
                raw = header(*NONCONFORMING['IPv4, TidLen 5'], IDENT)
                with self.subTest(mimic=mimicked, header=alias), mimic(mimicked):
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter('always')
                        options = cls(raw, len(raw)).info.options
                    self.assertEqual(len(caught), 1)
                    self.assertIn('invalid TaggerID length: 5 for type IPv4', str(caught[0].message))
                    with self.assertRaisesRegex(ProtocolError, 'invalid TaggerID length'):
                        cls.from_fields(next=TransType.IPv6_NoNxt, payload=b'', options=options)
                    self.assertIn(Option.SMF_DPD, options)

    def test_conforming_tagger_ids_are_the_control(self) -> None:
        from pcapkit.const.ipv6.option import Option
        from pcapkit.const.reg.transtype import TransType

        for alias, (cls, _) in classes().items():
            for tid_type, tid_len, tid in ((0, 0, b''), (1, 1, b'\x0a\x0b'), (2, 3, bytes.fromhex('c0000201')),
                                           (3, 15, bytes.fromhex('20010db8') + bytes(12))):
                raw = header(tid_type, tid_len, tid, IDENT)
                with self.subTest(header=alias, tid_type=tid_type):
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter('always')
                        parsed = cls(raw, len(raw))
                        rebuilt = cls.from_data(parsed.info).data
                        built = cls.from_fields(next=TransType.IPv6_NoNxt, payload=b'',
                                                options=parsed.info.options).data
                    self.assertEqual(messages(caught), [])
                    self.assertEqual((rebuilt.hex(), built.hex()), (raw.hex(), raw.hex()))
                    self.assertEqual(parsed.info.options[Option.SMF_DPD].tid_len, tid_len)


if __name__ == '__main__':
    unittest.main()
