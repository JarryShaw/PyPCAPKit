# -*- coding: utf-8 -*-
"""GitHub issues #3830 and #3832: every TCP, IPv4 and DCCP option, cut at each octet inside it, reads short.

Each case :file:`examples/generators/options.py` builds of the ``tcp-option``,
``tcp-mptcp``, ``ipv4-option`` and ``dccp-option`` families is built with the generator's
own arguments, alone in its header, and cut after each octet of its option but the last.
Parsed on its own, each cut reads short inside the options, warns nothing, and rebuilds
as captured from its data and from that data's ``to_dict()``, the rebuild reading the
same data. The public helper telling such a cut, which TCP and IPv4 read short without it,
is checked last. Every octet string is built here.

"""
from __future__ import annotations

import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import collect_warnings
from tests.protocols import _model_items

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every code of the option generator families below.
__tier__ = 'LATEST'

#: Where the options of each family's header start, and the type octet of its first one,
#: by its case's code.
FAMILIES = {
    'tcp-option': (20, int),
    'tcp-mptcp': (20, lambda code: 30),
    'ipv4-option': (20, int),
    'dccp-option': (24, int),
}


class OptionCutSweepTests(unittest.TestCase):
    """Every option of the families, cut inside."""

    generator = None  # type: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.generator = _model_items.generator()

    def test_every_option_cut_inside_reads_short(self) -> None:
        swept = 0
        for case in self.generator.cases():
            if case.family not in FAMILIES:
                continue
            start, kind = FAMILIES[case.family]
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                layer = self.generator.FAMILY_MAP[case.family].build(case.code, dict(case.kwargs))
            whole = bytes(layer.data)
            options = list(layer.info.options.items(multi=True)) if 'options' in layer.info else []
            if not options or options[0][1].length < 2:
                continue
            self.assertEqual(whole[start], kind(case.code), case.label)
            for cut in range(1, options[0][1].length):
                data = whole[:start + cut]
                with self.subTest(case.label, cut=cut):
                    with collect_warnings() as messages:
                        parsed = type(layer)(data, len(data))
                        rebuilt = [type(layer).from_data(each) for each in (parsed.info, parsed.info.to_dict())]
                    self.assertEqual(parsed.info.get('__short_read__'), ('options', cut))
                    self.assertEqual([bytes(each.data).hex() for each in rebuilt], [data.hex()] * 2)
                    self.assertEqual([each.info for each in rebuilt], [parsed.info] * 2)
                    self.assertEqual(messages, [])
                swept += 1
        self.assertTrue(swept)


class EndsInsideOptionTests(unittest.TestCase):
    """:func:`~pcapkit.corekit.schema.short_read.ends_inside_option`, public though no reader calls it."""

    def test_a_count_ending_inside_an_option(self) -> None:
        from pcapkit.corekit.schema.short_read import ends_inside_option
        from pcapkit.protocols.transport.tcp.protocol import TCP

        # A Maximum Segment Size, then four NOPs, in an ACK of Data Offset 7.
        data = bytes.fromhex('0050' 'c350' '00000001' '00000000' '7010' 'ffff' '0000' '0000' '020405b4' '01010101')
        options = TCP(data, len(data)).info.options
        self.assertEqual([ends_inside_option(options, count) for count in range(9)],
                         [False, True, True, True, False, False, False, False, False])


if __name__ == '__main__':
    unittest.main()
