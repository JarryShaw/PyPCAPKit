# -*- coding: utf-8 -*-
"""Each PCAP-NG Mimic Mode verdict, read through ``engine_verdict``, under every engine and unset (#4198).

Each site of ``pcapng.mimic.MIMIC_RULES`` is reported on a parse, a rebuild and a construction:
a value its engine accepts is read and built silently, one it refuses is refused on a
parse and a construction and warned of on a rebuild, and, as unset, one an engine
leaves out warns on a parse and a rebuild and is refused on a construction. A Minor
Version's verdict under Wireshark is worked out from the version.

"""
from __future__ import annotations

import struct
import types
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic
from tests.protocols.misc._pcapng import make_context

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

#: A block type no registry holds, so its body is read as octets.
UNKNOWN = 0x8000_1234


class Record:
    """A record data model, keeping what a check writes onto it."""

    def __init__(self) -> None:
        self.updates = []  # type: list[tuple[str, Any]]

    def __update__(self, items: 'list[tuple[str, Any]]') -> None:
        self.updates.extend(items)


class PCAPNGVerdictTests(unittest.TestCase):
    """Each PCAP-NG site, under each engine, on each build path."""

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

    def assertVerdicts(self, func: 'Callable[[], Any]', verdicts: 'dict[Optional[str], Optional[str]]',  # pylint: disable=invalid-name
                       paths: 'tuple[Optional[str], ...]' = (None, 'data', 'fields')) -> None:
        """``func`` gives each engine's verdict of ``verdicts`` on each of ``paths``."""
        for value in ENGINES:
            for index, path in enumerate((None, 'data', 'fields')):
                if path not in paths:
                    continue
                with self.subTest(mimic=value, path=path), mimic(value):
                    self.assertEqual(self.outcome(func, path), OUTCOMES[verdicts.get(value)][index])

    def test_the_table_holds_literal_verdicts(self) -> None:
        from pcapkit.protocols.misc.pcapng.mimic import MIMIC_RULES, _wireshark_minor
        from pcapkit.utilities.conformance import Rule

        for rule in MIMIC_RULES:
            with self.subTest(site=rule.site, engines=rule.engines):
                self.assertLessEqual(set(rule.engines), set(ENGINES[1:]))
                # NOTE: the unaligned block's padding layout is no report verdict, and is pinned by
                # test_mimic_pcapng_corekit_sites_4338_unit, which replays the old branch (#4338); nor
                # is an area's framing, pinned by test_option_length_sites_4356_unit (#4356).
                if rule.site != 'unaligned_padding' and not rule.site.endswith(('_option_length', '_record_length')):
                    self.assertIn(rule.verdict, ('accept', 'flag', 'refuse'))
        self.assertEqual([rule for rule in MIMIC_RULES if rule.site == 'minor_version' and 'wireshark' in rule.engines],
                         [Rule('minor_version', 'wireshark', 'accept', when=_wireshark_minor),
                          Rule('minor_version', 'wireshark', 'refuse')])
        self.assertEqual((_wireshark_minor(2), _wireshark_minor(1), _wireshark_minor(3)), (True, False, False))

    def test_a_minor_version_other_than_0_or_2(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        self.assertVerdicts(lambda: PCAPNG._check_minor_version(None, 3),  # type: ignore[arg-type]
                            {'wireshark': 'refuse', 'dpkt': 'accept', 'scapy': 'accept'})

    def test_a_minor_version_of_2_is_checked_on_construction_alone(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        check = lambda: PCAPNG._check_minor_version(None, 2)  # type: ignore[arg-type]  # noqa: E731
        self.assertVerdicts(check, {engine: 'accept' for engine in ENGINES}, paths=(None, 'data'))
        self.assertVerdicts(check, {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'}, paths=('fields',))

    def test_reserved_flags_bits(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        self.assertVerdicts(lambda: PCAPNG._check_flags_reserved(None, 0x1, 'epb_flags'),  # type: ignore[arg-type]
                            {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'})

    def test_name_resolution_data(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        for resol, verdicts in (('a', {'wireshark': 'refuse'}), ('', {'wireshark': 'accept'})):
            schema = types.SimpleNamespace(resol=resol, type=types.SimpleNamespace(name='nrb_record_ipv4'))
            with self.subTest(resol=resol):
                self.assertVerdicts(lambda schema=schema: PCAPNG._check_record_names(None, schema, Record()),  # type: ignore[arg-type]
                                    verdicts)

    def test_a_repeated_once_only_option(self) -> None:
        from pcapkit.const.pcapng.option_type import OptionType
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        stub = types.SimpleNamespace(_opt={OptionType.if_name: 1})
        self.assertVerdicts(lambda: PCAPNG._check_option_once(stub, OptionType.if_name, 'if_name'),  # type: ignore[arg-type]
                            {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'})

    def test_padding_that_is_not_all_zeros(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        schema = types.SimpleNamespace(padding=b'\x00\x01')
        self.assertVerdicts(lambda: PCAPNG._read_padding(schema, Record(), 'padding', where='epb'),  # type: ignore[arg-type]
                            {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'})

    def test_a_block_length_off_a_multiple_of_4_on_construction(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.utilities.exceptions import ProtocolError

        # NOTE: Wireshark and Scapy read the block to the next multiple, dpkt and the default as it says.
        exact = struct.pack('<I', 14) + b'xy' + struct.pack('<I', 14)
        padded = struct.pack('<I', 14) + b'xy\x00\x00' + struct.pack('<I', 14)
        for value in ENGINES:
            body = padded if value in ('wireshark', 'scapy') else exact
            with self.subTest(mimic=value), mimic(value):
                if value in ('wireshark', 'dpkt'):
                    with collect_protocol_warnings() as caught:
                        built = PCAPNG.from_fields(num=1, sct=1, ctx=make_context(), type=UNKNOWN, block=body)
                    self.assertEqual((built.info.length, caught), (14, []))
                else:
                    with self.assertRaisesRegex(ProtocolError, r'block length 14 is not a multiple of 4'):
                        PCAPNG.from_fields(num=1, sct=1, ctx=make_context(), type=UNKNOWN, block=body)


if __name__ == '__main__':
    unittest.main()
