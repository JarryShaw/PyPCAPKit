# -*- coding: utf-8 -*-
"""GitHub issue #3791: an option, TLV or tag running past its Length is refused quietly.

Parsed on its own, a layer whose option or tag ran past the octets its Length leaves it
warned ``SchemaWarning: packet length < 0`` from the item's :meth:`Schema.unpack
<pcapkit.protocols.schema.Schema.unpack>` before its reader refused the overrun with a
:exc:`~pcapkit.utilities.exceptions.ProtocolError`. A handled refusal is its own signal
(#2588), so an option :class:`~pcapkit.corekit.fields.collections.OptionField` refuses
takes the warnings of its read with it, and so does an item running past a list whose
reader refuses it, as PPP's options and PPPoE's tags are. The refusals are unchanged.

An item that is kept still warns, as a field running past its length does (#2749), and a
kept option hands its warnings to the trial parse around it, which drops them with a
layer it replaces (#1580, #2308), as a TCP header refused on its own does (#3830).

Each site is parsed in a fresh interpreter per ``PCAPKIT_MIMIC`` value, since the value
is read at import; the rest import :mod:`pcapkit` inside each test.

"""

import json
import os
import pathlib
import struct
import subprocess
import sys
import textwrap
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, scale_timeout

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): exercises the warning machinery, which free-threaded builds make
#: context-aware.
__tier__ = 'ALL'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: What an overrun warns before the fix.
NEGATIVE = 'packet length < 0'


def tcp(options: 'bytes', flags: 'int' = 0x02) -> 'bytes':
    """A TCP header carrying ``options``, a whole number of 32-bit words."""
    return (bytes.fromhex('0001' '0002' '00000000' '00000000')
            + struct.pack('>H', ((5 + len(options) // 4) << 12) | flags) + bytes(6) + options)


def ipv4(options: 'bytes', proto: 'int' = 6, payload: 'bytes' = b'') -> 'bytes':
    """An IPv4 header carrying ``options``, a whole number of 32-bit words, and ``payload``."""
    return (bytes([0x40 | (5 + len(options) // 4), 0]) + struct.pack('>H', 20 + len(options) + len(payload))
            + bytes.fromhex('00000000') + bytes([64, proto]) + bytes(2)
            + bytes.fromhex('0a000001' '0a000002') + options + payload)


#: An MP_FAIL option shorter than its fields, which is kept and warns (#3258).
MP_FAIL = bytes([30, 9, 0x60, 0]) + bytes(5)

#: PPP's refusal of an option running past the octets a 7-octet Length leaves.
PPP_OVERRUN = 'PPP: options overrun the 3 octet(s) the packet length leaves them'
#: OptionField's refusal of an option of ``code`` running past the octets of an area.
RUNS_PAST = ('Field {field} has an option that runs past the end of the data: {code} at offset '
             '{offset} of {area}, with only {left} octet(s) of it present')

#: Each layer parsed on its own that warned before refusing an overrun: its module, its
#: class, its octets, and the refusal.
REFUSED = {
    'CCP': ('link.ppp', 'PPP', 'ff0380fd' '01010007' '1a0478', PPP_OVERRUN),
    'ECP': ('link.ppp', 'PPP', 'ff038053' '01010007' '010478', PPP_OVERRUN),
    'ILECP': ('link.ppp', 'PPP', 'ff038055' '01010007' '010478', PPP_OVERRUN),
    'SLCP': ('link.ppp', 'PPP', 'ff0380fb' '01010007' '010478', PPP_OVERRUN),
    'MPLSCP': ('link.ppp', 'PPP', 'ff038281' '01010007' '010478', PPP_OVERRUN),
    'BACP': ('link.ppp', 'PPP', 'ff03c02b' '01010007' '010478', PPP_OVERRUN),
    'BAP Call-Request': ('link.ppp', 'PPP', 'ff03c02d' '01010007' '030478', PPP_OVERRUN),
    'BAP Call-Response': ('link.ppp', 'PPP', 'ff03c02d' '02010008' '00' '030478', PPP_OVERRUN),
    'CCP option of Length 1': ('link.ppp', 'PPP', 'ff0380fd' '01010007' '1a0178',
                               'PPP: invalid option length: 1'),
    'CCP option header the Length ends inside': ('link.ppp', 'PPP', 'ff0380fd' '01010007' '1a0201',
                                                 'PPP: invalid option length: 0'),
    'CCP the data ends inside, by a Length captured': (
        'link.ppp', 'PPP', 'ff0380fd' '0101000b' '1a1478',
        'PPP: options overrun the 7 octet(s) the packet length leaves them'),
    'PPPoE tag': ('link.pppoe', 'PPPoE', '1109' '0000' '0005' '01010003' '61',
                  'PPPoE: length 5 ends inside a tag'),
    'PPPoE tag header the Length ends inside': ('link.pppoe', 'PPPoE', '1109' '0000' '0006' '01010000' '0101',
                                                'PPPoE: length 6 ends inside a tag'),
    'PPPoE tag of Length 0xffff': ('link.pppoe', 'PPPoE', '1109' '0000' '0006' '0101ffff' '6161',
                                   'PPPoE: length 6 ends inside a tag'),
    'IPv4 Record Route': ('internet.ipv4', 'IPv4', ipv4(bytes.fromhex('07080400')).hex(),
                          RUNS_PAST.format(field='options', code='<OptionNumber.RR: 7>', offset=0, area=4, left=4)),
    'IPv4 unassigned option': ('internet.ipv4', 'IPv4', ipv4(bytes.fromhex('9e090000')).hex(),
                               RUNS_PAST.format(field='options', code='<OptionNumber.EXP_158: 158>',
                                                offset=0, area=4, left=4)),
    'TCP Timestamps': ('transport.tcp', 'TCP', tcp(bytes.fromhex('080a0000')).hex(),
                       RUNS_PAST.format(field='options', code='<Option.Timestamps: 8>', offset=0, area=4, left=4)),
    'TCP unassigned option': ('transport.tcp', 'TCP', tcp(bytes.fromhex('fe080000')).hex(),
                              RUNS_PAST.format(field='options', code='<Option.RFC3692_style_Experiment_2: 254>',
                                               offset=0, area=4, left=4)),
    'TCP SACK': ('transport.tcp', 'TCP', tcp(bytes.fromhex('05120000')).hex(),
                 RUNS_PAST.format(field='options', code='<Option.SACK: 5>', offset=0, area=4, left=4)),
    'HOPOPT option': ('internet.hopopt', 'HOPOPT', '3b00' '1e07' '00000000',
                      RUNS_PAST.format(field='options', code='<Option.RFC3692_style_Experiment_0x1E: 30>',
                                       offset=0, area=6, left=6)),
    'IPv6-Opts option': ('internet.ipv6_opts', 'IPv6_Opts', '3b00' '1e07' '00000000',
                         RUNS_PAST.format(field='options', code='<Option.RFC3692_style_Experiment_0x1E: 30>',
                                          offset=0, area=6, left=6)),
    'HIP parameter': ('internet.hip', 'HIP', '3b05' '0111' '0000' '0001' + '00' * 32 + '0200' '0010' '00000000',
                      RUNS_PAST.format(field='param', code='<Parameter.Unassigned_512: 512>',
                                       offset=0, area=8, left=8)),
    'DCCP option': ('transport.dccp', 'DCCP', '0001' '0002' '05' '00' '0000' '00' '000001' '00000000' '200a' '0000',
                    RUNS_PAST.format(field='options', code='<Option.Change_L: 32>', offset=0, area=4, left=4)),
    # The data ends inside the option, but its captured Length runs past the area (#3799).
    'DCCP option the data ends inside': (
        'transport.dccp', 'DCCP', '0001' '0002' '06' '00' '0000' '00' '000001' '00000000' '200a',
        RUNS_PAST.format(field='options', code='<Option.Change_L: 32>', offset=0, area=8, left=2)),
    # The data ends inside the tag, but its captured Length runs past the packet's (#3800).
    'PPPoE tag the data ends inside, by a Length captured': (
        'link.pppoe', 'PPPoE', '1109' '0000' '000b' '01010014' '61', 'PPPoE: length 11 ends inside a tag'),
    # A TCP header refused takes the warnings of an option it kept before with it (#3830).
    'TCP MP_FAIL, then Timestamps past the area': (
        'transport.tcp', 'TCP', tcp(MP_FAIL + bytes.fromhex('080a00'), 0x10).hex(),
        RUNS_PAST.format(field='options', code='<Option.Timestamps: 8>', offset=9, area=12, left=3)),
}

#: Each layer parsed on its own that refused an overrun quietly already.
QUIET = {
    'TCP Length past its area': (
        'transport.tcp', 'TCP', tcp(bytes.fromhex('02090000')).hex(),
        'Field options has an option whose Length runs past its area: <Option.Maximum_Segment_Size: 2> '
        'at offset 0 of 4 declares 9 octet(s), with 4 left'),
    'MH Binding Refresh Request option': (
        'internet.mh', 'MH', '3b01' '0000' '0000' '0000' '0410' '000000000000',
        'Field options has an option whose Length runs past its area: <Option.Nonce_Indices: 4> '
        'at offset 0 of 8 declares 18 octet(s), with 8 left'),
    'RADIUS attribute': ('application.radius', 'RADIUS', '0101' '0018' + '00' * 16 + '010a' '6161',
                         'RADIUS: invalid attribute length at octet 0'),
}

#: Each layer parsed on its own that keeps an item running past its length: its module,
#: its class, its octets, the refusal if any, and the ``SchemaWarning`` messages.
KEPT = {
    'TCP MP_FAIL short of its fields': (
        'transport.tcp', 'TCP', tcp(MP_FAIL + bytes(3), 0x10).hex(), None, [f'{NEGATIVE}: -3'] * 2),
}

#: Wireshark's refusal of an option whose Length disagrees with its fields.
DISAGREES = ('Field options has an option whose Length disagrees with its fields: <Option.Multipath_TCP: 30> '
             'at offset 0 of 12 declares 9 octet(s), fewer than its fields take')

#: The refusal and ``SchemaWarning`` messages of a site under a ``PCAPKIT_MIMIC`` value
#: where they differ from the unset value's.
MIMICKED = {
    ('wireshark', 'TCP MP_FAIL short of its fields'): [DISAGREES, []],
    ('wireshark', 'TCP MP_FAIL, then Timestamps past the area'): [DISAGREES, []],
    ('scapy', 'MH Binding Refresh Request option'): [None, []],
}


def expected(value: 'Optional[str]', label: 'str') -> 'list[Any]':
    """The refusal and ``SchemaWarning`` messages of the site ``label`` under ``PCAPKIT_MIMIC`` ``value``."""
    if (value, label) in MIMICKED:
        return MIMICKED[value, label]
    if label in KEPT:
        return list(KEPT[label][3:])
    return [{**REFUSED, **QUIET}[label][3], []]


CHILD = '''
import importlib, json, sys, warnings
import pcapkit
assert pcapkit.__file__.startswith({root!r}), pcapkit.__file__
from pcapkit.utilities import config
from pcapkit.utilities.warnings import SchemaWarning
results = {{}}
for label, (path, name, octets) in json.loads(sys.argv[1]).items():
    cls = getattr(importlib.import_module('pcapkit.protocols.' + path), name)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        try:
            cls(bytes.fromhex(octets))
            error = None
        except Exception as exc:
            error = str(exc)
    results[label] = [error, [str(item.message) for item in caught if issubclass(item.category, SchemaWarning)]]
print(json.dumps({{'mimic': config.MIMIC, 'results': results}}))
'''


def parse_under(value: 'Optional[str]', sites: 'dict[str, tuple[str, str, str]]') -> 'dict[str, Any]':
    """Parse each of ``sites`` on its own in a fresh interpreter under ``PCAPKIT_MIMIC`` ``value``."""
    environ = dict(os.environ)
    environ.pop('PYTHONSAFEPATH', None)
    environ.pop('PCAPKIT_MIMIC', None)
    if value is not None:
        environ['PCAPKIT_MIMIC'] = value
    environ['PYTHONPATH'] = os.pathsep.join(
        [str(ROOT), environ['PYTHONPATH']] if environ.get('PYTHONPATH') else [str(ROOT)])
    result = subprocess.run([sys.executable, '-c', textwrap.dedent(CHILD.format(root=str(ROOT))),  # nosec: B603
                             json.dumps(sites)], cwd=str(ROOT), env=environ, capture_output=True, text=True,
                            timeout=scale_timeout(300), check=False)
    if result.returncode != 0:
        raise AssertionError(f'child exited {result.returncode}:\n{result.stderr}')
    return json.loads(result.stdout.splitlines()[-1])


def parse(path: 'str', name: 'str', octets: 'str', action: 'str' = 'always') -> 'tuple[Optional[str], list[str]]':
    """Parse ``octets`` on its own as ``name`` of ``path``, with its refusal and ``SchemaWarning`` messages."""
    import importlib

    from pcapkit.utilities.exceptions import ProtocolError
    from pcapkit.utilities.warnings import SchemaWarning

    cls = getattr(importlib.import_module('pcapkit.protocols.' + path), name)
    error = None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter(action)
        try:
            cls(bytes.fromhex(octets))
        except ProtocolError as exc:
            error = str(exc)
    return error, [str(item.message) for item in caught if issubclass(item.category, SchemaWarning)]


class MimicProcessTests(unittest.TestCase):
    """Each site, parsed on its own under every ``PCAPKIT_MIMIC`` value."""

    @classmethod
    def setUpClass(cls) -> None:
        sites = {label: site[:3] for table in (REFUSED, QUIET, KEPT) for label, site in table.items()}
        cls.runs = {value: parse_under(value, sites) for value in VALUES}

    def test_an_overrun_refused_warns_nothing(self) -> None:
        for value, run in self.runs.items():
            self.assertEqual(run['mimic'], value)
            for label in {**REFUSED, **QUIET}:
                with self.subTest(site=label, mimic=value):
                    self.assertEqual(run['results'][label], expected(value, label))

    def test_an_overrun_kept_still_warns(self) -> None:
        for value, run in self.runs.items():
            self.assertEqual(run['mimic'], value)
            for label in KEPT:
                with self.subTest(site=label, mimic=value):
                    self.assertEqual(run['results'][label], expected(value, label))


class InProcessTests(unittest.TestCase):
    """The same sites here, and under a filter turning warnings into errors."""

    def test_an_overrun_refused_warns_nothing(self) -> None:
        for label in ('CCP', 'BAP Call-Request', 'PPPoE tag', 'TCP Timestamps', 'IPv4 Record Route'):
            path, name, octets, refusal = REFUSED[label]
            with self.subTest(site=label):
                self.assertEqual(parse(path, name, octets), (refusal, []))

    def test_an_overrun_kept_still_warns(self) -> None:
        from pcapkit.utilities import config

        for label, (path, name, octets, *_) in KEPT.items():
            with self.subTest(site=label):
                self.assertEqual(list(parse(path, name, octets)), expected(config.MIMIC, label))

    def test_an_error_filter_raises_the_refusal(self) -> None:
        from pcapkit.utilities import config

        for label in ('CCP', 'PPPoE tag', 'TCP Timestamps', 'TCP MP_FAIL, then Timestamps past the area'):
            path, name, octets, _ = REFUSED[label]
            with self.subTest(site=label):
                self.assertEqual(list(parse(path, name, octets, 'error')), expected(config.MIMIC, label))

    def test_what_a_kept_option_warns_leaves_with_its_layer(self) -> None:
        """A TCP refused after an option kept warns nothing of that option, on its own (#3830)
        and behind Ethernet, where it is ``Raw``."""
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities import config

        label = 'TCP MP_FAIL, then Timestamps past the area'
        self.assertEqual(list(parse(*REFUSED[label][:3])), expected(config.MIMIC, label))
        frame = bytes(6) + bytes(range(1, 7)) + b'\x08\x00' + ipv4(b'', 6, bytes.fromhex(REFUSED[label][2]))
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            parsed = Ethernet(frame, len(frame))
        self.assertEqual(str(parsed.protochain), 'Ethernet:IPv4:TCP')  # type: ignore[attr-defined]
        self.assertIs(type(parsed.payload.payload), Raw)  # type: ignore[attr-defined]
        self.assertEqual(parsed.payload.payload.info.error, expected(config.MIMIC, label)[0])  # type: ignore[attr-defined]
        self.assertEqual([str(item.message) for item in caught], [])


class ListOverrunHookTests(unittest.TestCase):
    """Which lists' readers refuse an item running past them."""

    def test_a_list_whose_reader_reads_on_still_warns(self) -> None:
        """PPP's and PPPoE's lists say their readers refuse; a list sized short of its item, the
        data whole, whose reader reads on, is a malformed length (#2749), and warns."""
        from pcapkit.corekit.fields.collections import ListField
        from pcapkit.corekit.fields.misc import PayloadField, SchemaField
        from pcapkit.corekit.fields.numbers import UInt8Field, UInt16Field
        from pcapkit.protocols.link.ppp.schema import OptionListField
        from pcapkit.protocols.link.pppoe.schema import TagListField
        from pcapkit.protocols.schema import Schema, schema_final
        from pcapkit.utilities.warnings import SchemaWarning

        self.assertEqual([(field._refuses_overrun(False), field._refuses_overrun(True))  # pylint: disable=protected-access
                          for field in (ListField(), OptionListField(), TagListField())],
                         [(False, False), (True, True), (True, True)])

        @schema_final
        class Item(Schema):
            kind = UInt8Field()
            value = UInt16Field()

        @schema_final
        class Sized(Schema):
            size = UInt16Field()
            items = ListField(length=lambda pkt: pkt['size'], item_type=SchemaField(schema=Item))
            rest = PayloadField()

        data = b'\x00\x02' + b'\x01\x00\x02' + b'\xee\xee'
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            parsed = Sized.unpack(data, len(data), {})
        self.assertEqual([str(item.message) for item in caught if issubclass(item.category, SchemaWarning)],
                         [f'{NEGATIVE}: -1'])
        self.assertEqual(parsed.rest, b'\x02\xee\xee')


class HandOnTests(unittest.TestCase):
    """A block that hands on what it keeps."""

    def report(self, outer: 'Optional[bool]', discard: 'bool' = False,
               outer_discard: 'bool' = False) -> 'list[str]':
        """What reaches the caller of an inner ``hand_on`` block warning ``inner``, inside an outer
        block warning ``outer`` first, holding as ``outer`` says, or inside none."""
        from pcapkit.utilities.warnings import SchemaWarning, hold_warnings, warn

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            if outer is None:
                with hold_warnings(hand_on=True) as held:
                    warn('inner', SchemaWarning)
                    held.discard = discard
            else:
                with hold_warnings(outer) as block:
                    warn('outer', SchemaWarning)
                    with hold_warnings(hand_on=True) as held:
                        warn('inner', SchemaWarning)
                        held.discard = discard
                    warn('after', SchemaWarning)
                    block.discard = outer_discard
        return [str(item.message) for item in caught]

    def test_alone_it_reports_what_it_keeps(self) -> None:
        self.assertEqual(self.report(None), ['inner'])
        self.assertEqual(self.report(None, discard=True), [])

    def test_the_block_holding_it_reports_or_drops_them_with_its_own(self) -> None:
        self.assertEqual(self.report(True), ['outer', 'inner', 'after'])
        self.assertEqual(self.report(True, outer_discard=True), [])
        self.assertEqual(self.report(True, discard=True), ['outer', 'after'])

    def test_a_block_holding_nothing_takes_nothing(self) -> None:
        self.assertEqual(self.report(False), ['outer', 'inner', 'after'])


if __name__ == '__main__':
    unittest.main()
