# -*- coding: utf-8 -*-
"""GitHub issue #3296: every item a Length disagrees with, under every :envvar:`PCAPKIT_MIMIC` value.

The items are those the #3258 and #3259 sweeps build, each a Length off its fields
and followed by well-formed items, in every list that frames by ``option_length``:
TCP, IPv4, HOPOPT, IPv6-Opts, ICMPv6 Neighbor Discovery, SCTP chunks, parameters and
causes, Mobility Header options and HIP parameters. For each item the list reports
unset, a parse under each engine is one of what
:meth:`OptionField._mimic_length <pcapkit.corekit.fields.collections.OptionField._mimic_length>`
returns:

* *as unset* -- it warns once, and a construction is refused;
* *accepted* -- it warns nothing, and the item ends at its Length, those after it read
  where they begin;
* *by its fields* -- it warns nothing, and the item takes its fields, the octets after
  them read as the next item, which the list may refuse on its own account;
* *refused* -- the layer, or for an SCTP parameter or cause its list, is refused.

Each that stands rebuilds the octets read, from its data and from its :obj:`dict`. A
construction of the item alone that is refused for its Length under an engine that
accepts it is so because a parse of the item alone is refused there too. DPKT frames no
item by its fields, nor Wireshark in these lists, and Scapy refuses only an SCTP list whose
item after one framed by its fields fails to frame. Every octet string is built here or by
the two sweeps.

"""
from __future__ import annotations

import collections
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.protocols import test_option_length_fixed_refusals_sweep_3258_unit as fixed_sweep
from tests.protocols import test_option_length_remaining_lists_sweep_3259_unit as remaining_sweep

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator, Optional

#: Test tier (#1958): a sweep over every reported item, under every engine.
__tier__ = 'LATEST'

#: What a parse of an item whose Length disagrees with its fields warns.
WARNED = 'has an option whose Length disagrees with its fields: '

#: The items of the #3259 lists to follow the one swept, and how many.
TRAILERS = {
    'mh-option': (b'\x00', 8),
    'hip-parameter': (bytes.fromhex('ffff000000000000'), 1),
    'sctp-parameter': (bytes.fromhex('80000004'), 2),
    'sctp-cause': (bytes.fromhex('00040004'), 2),
}

#: The outcomes each engine shows, over every list here.
OUTCOMES = {
    'wireshark': {'unset', 'accept', 'refuse'},
    'dpkt': {'unset', 'accept'},
    'scapy': {'unset', 'accept', 'fields', 'refuse'},
}


class Case:
    """An item swept, framed alone and followed by items, and how to read and construct it."""

    def __init__(self, label: str, name: str, raw: bytes, alone: bytes, declared: int,
                 read: 'Callable[[bytes], Any]', construct: 'Callable[[], Any]',
                 follows: 'Callable[[Any], bool]') -> None:
        self.label, self.name, self.raw, self.alone, self.declared = label, name, raw, alone, declared
        #: How to read and construct it, and whether a parse reads the items after it where they begin.
        self.read, self.construct, self.follows = read, construct, follows

    def items(self, layer: 'Any') -> 'list[Any]':
        """The items of its list, in ``layer`` as parsed."""
        header = layer.__header__
        if self.label in ('icmpv6-nd-option', 'mh-option'):
            return list(header.data.options)
        if self.label == 'sctp-chunk':
            return list(header.chunks)
        if self.label == 'sctp-parameter':
            return list(header.chunks[0].parameters)
        if self.label == 'sctp-cause':
            return list(header.chunks[0].error)
        if self.label == 'hip-parameter':
            return list(header.param)
        return list(header.options)


def _fixed_cases() -> 'Iterator[Case]':
    """The #3258 lists' items, each followed by as many items as complete its fields, and one."""
    generator = fixed_sweep._load_generator()  # pylint: disable=protected-access
    for family in fixed_sweep._families():  # pylint: disable=protected-access
        source = generator.FAMILY_MAP[family.label]
        for case in generator.cases((source,)):
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                try:
                    made = source.build(case.code, case.kwargs)
                except Exception:  # pylint: disable=broad-except
                    continue  # a code that does not construct is the option sweep's (#1203)
            listed = family.items(made)
            if not listed:
                continue
            item, offset, width = bytes(listed[0]), 1 + family.width // 2, family.width
            length = int.from_bytes(item[offset:offset + width], 'big')
            for declared in range(family.least, length + 2):
                if declared == length:
                    continue
                total = family.total(declared)
                octets = item[:offset] + declared.to_bytes(width, 'big') + item[offset + width:total]
                octets += bytes(max(total - len(octets), 0))
                count = -(-max(len(item) - total, 0) // len(family.trailer)) + 1
                raw, alone = family.frame(made, octets + family.trailer * count), family.frame(made, octets)
                if raw is None or alone is None:
                    continue
                yield Case(family.label, case.name, raw, alone, total, family.read,
                           lambda family=family, made=made, octets=octets: family.construct(made, octets),
                           lambda layer, family=family, count=count: (
                               family.codes(layer)[1:1 + count] == [family.trailer[0]] * count))


def _remaining_cases() -> 'Iterator[Case]':
    """The #3259 lists' items, each a Length off by one, followed by well-formed items."""
    generator = remaining_sweep._load_generator()  # pylint: disable=protected-access
    for family in remaining_sweep._families():  # pylint: disable=protected-access
        if family.label not in TRAILERS:
            continue
        trailer, count = TRAILERS[family.label]
        source = generator.FAMILY_MAP[family.label]
        for case in generator.cases((source,)):
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                try:
                    made = source.build(case.code, case.kwargs)
                except Exception:  # pylint: disable=broad-except
                    continue  # a code that does not construct is the option sweep's (#1203)
            listed = family.items(made)
            if not listed:
                continue
            item, width = bytes(listed[0]), family.width
            length = int.from_bytes(item[width:2 * width], 'big')
            for declared in (length - 1, length + 1):
                if declared < 0:
                    continue
                total = family.total(listed[0], declared)
                octets = item[:width] + declared.to_bytes(width, 'big') + item[2 * width:total]
                octets += bytes(max(total - len(octets), 0))
                alone = family.frame(bytes(made), octets)
                yield Case(family.label, case.name, family.frame(bytes(made), octets + trailer * count), alone,
                           len(octets), family.read,
                           lambda family=family, made=made, alone=alone: family.construct(made, alone),
                           lambda layer, count=count: True)


class Outcome:
    """What a call returned, its error and how often it warned of a Length."""

    def __init__(self, call: 'Callable[[], Any]') -> None:
        from pcapkit.utilities.exceptions import BaseError

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            try:
                self.value, self.error = call(), None  # type: Optional[Any], Optional[str]
            except BaseError as exc:
                self.value, self.error = None, str(exc)
        self.count = sum(WARNED in str(item.message) for item in caught)


class MimicSweepTests(unittest.TestCase):
    """Every reported item, read under every engine, is one of the four outcomes."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def outcome(case: Case, layer: 'Outcome', unset: 'Outcome') -> str:
        """Which outcome ``layer``, a parse of ``case`` under an engine, is, ``unset`` its parse unset."""
        if layer.value is None:
            # NOTE: Only a framing by the fields reads the items after it where unset did not.
            return 'refuse' if WARNED in (layer.error or '') else 'fields'
        if layer.count:
            return 'unset'
        first = case.items(layer.value)[0]
        if isinstance(first, bytes):
            # NOTE: An SCTP list kept raw unset too is the list's own refusal (#3221), not the engine's.
            return 'accept' if isinstance(case.items(unset.value)[0], bytes) else 'refuse'
        taken = len(bytes(first)) + len(first.__dict__.get('__remainder__', b''))
        return 'accept' if taken == case.declared else 'fields'

    def test_every_item_under_every_engine(self) -> None:
        from pcapkit.utilities import config

        seen = collections.defaultdict(set)  # type: dict[str, set[str]]
        for case in [*_fixed_cases(), *_remaining_cases()]:
            unset = Outcome(lambda: case.read(case.raw))  # pylint: disable=cell-var-from-loop
            if unset.value is None or unset.count != 1:
                continue
            for engine in OUTCOMES:
                with self.subTest(family=case.label, code=case.name, engine=engine, raw=case.raw.hex()), \
                        mock.patch.object(config, 'MIMIC', engine):
                    layer = Outcome(lambda: case.read(case.raw))  # pylint: disable=cell-var-from-loop
                    self.assertLessEqual(layer.count, 1)
                    outcome = self.outcome(case, layer, unset)
                    seen[engine].add(outcome)
                    self.assertIn(outcome, OUTCOMES[engine])
                    if engine == 'scapy' and outcome == 'refuse':
                        self.assertIn(case.label, ('sctp-parameter', 'sctp-cause'))
                    if outcome == 'accept' and not isinstance(case.items(layer.value)[0], bytes):
                        self.assertTrue(case.follows(layer.value))
                    if layer.value is not None:
                        cls = type(layer.value)
                        for data in (layer.value.info, layer.value.info.to_dict()):
                            rebuilt = Outcome(lambda: cls.from_data(data))  # pylint: disable=cell-var-from-loop
                            self.assertIsNone(rebuilt.error)
                            self.assertEqual(bytes(rebuilt.value).hex(), case.raw.hex())
                            self.assertLessEqual(rebuilt.count, layer.count)
                    built = Outcome(case.construct)
                    if outcome == 'unset':
                        self.assertIn(WARNED, built.error or '')
                    elif WARNED in (built.error or ''):
                        alone = Outcome(lambda: case.read(case.alone))  # pylint: disable=cell-var-from-loop
                        self.assertEqual(self.outcome(case, alone, unset), 'refuse')
        self.assertEqual(dict(seen), OUTCOMES)


if __name__ == '__main__':
    unittest.main()
