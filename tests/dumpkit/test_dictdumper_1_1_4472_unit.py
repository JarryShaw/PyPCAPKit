# -*- coding: utf-8 -*-
"""The ``jsonl``, ``toml`` and ``yaml`` reports, by DictDumper 1.1's writers. C.f. #4472.

``DumpFormat.JSONL``, ``TOML`` and ``YAML`` key DictDumper 1.1's ``JSONL``, ``TOML``
and ``YAML`` writers in ``Extractor.__output__`` and ``TraceFlow.__output__``. These
pin the text each registered writer makes of two blocks, and that a report of
:file:`in.pcap`, and of its traced TCP flow, reads back as the ``json`` report of the
same capture does: ``jsonl`` with :mod:`json`, a line at a time, ``toml`` with
:mod:`tomllib` and ``yaml`` with PyYAML's ``safe_load_all``.

YAML carries :class:`bytes` and a timestamp natively, where JSON writes a record of
the bytes and the ISO text of the time, so a ``yaml`` report is compared in JSON's
spelling of those. TOML has no null, and as of DictDumper 1.1 a ``toml`` report leaves a
:data:`None` value out (JarryShaw/DictDumper#623): the one exception #4472 records, pinned
as the keys the report lacks, so a DictDumper that writes a record for it instead, as
PLIST does, turns these red.

Classes are imported inside each test.

"""

import datetime
import importlib.util
import json
import os
import tempfile
import tomllib
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import sample_path

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): the hand-picked round trips, which run on every leg.
__tier__ = 'ALL'

HAS_RUNTIME = all(importlib.util.find_spec(name) is not None
                  for name in ('tbtrim', 'aenum', 'chardet', 'dictdumper'))
HAS_YAML = importlib.util.find_spec('yaml') is not None

#: Each format, the DictDumper writer it names, and its file extension.
FORMATS = (('jsonl', 'JSONL', '.jsonl'), ('toml', 'TOML', '.toml'), ('yaml', 'YAML', '.yaml'))


def load(fmt: 'str', path: 'str') -> 'dict[str, object]':
    """The blocks of the ``fmt`` report at ``path``, by name, in the order written."""
    if fmt == 'json':
        with open(path, encoding='utf-8') as file:
            return json.load(file)
    if fmt == 'jsonl':
        with open(path, encoding='utf-8') as file:
            return {line['name']: line['value'] for line in map(json.loads, file)}
    if fmt == 'toml':
        with open(path, 'rb') as file:
            return tomllib.load(file)
    import yaml  # pylint: disable=import-outside-toplevel
    with open(path, encoding='utf-8') as file:
        return {document['name']: document['value'] for document in yaml.safe_load_all(file)}


def as_json(value: 'object') -> 'object':
    """``value`` with each :class:`bytes` and time spelt as the ``json`` report spells it."""
    if isinstance(value, dict):
        return {key: as_json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [as_json(item) for item in value]
    if isinstance(value, bytes):
        return {'type': 'bytes', 'value': value.decode(errors='replace'), 'hex': value.hex()}
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    return value


def nulls(value: 'object', path: 'str' = '') -> 'list[str]':
    """The path of each key under ``value`` that maps to :data:`None`."""
    found = []  # type: list[str]
    if isinstance(value, dict):
        for key, item in value.items():
            where = f'{path}/{key}'
            found.extend([where] if item is None else nulls(item, where))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(nulls(item, f'{path}[{index}]'))
    return found


def without_nulls(value: 'object') -> 'object':
    """``value`` less each key that maps to :data:`None`; an item of a list is kept."""
    if isinstance(value, dict):
        return {key: without_nulls(item) for key, item in value.items() if item is not None}
    if isinstance(value, list):
        return [without_nulls(item) for item in value]
    return value


def writer_class(entry: 'Any') -> 'type':
    """Return the writer an output registry entry names, whether or not a dump has resolved it yet."""
    from pcapkit.corekit.module import ModuleDescriptor

    return entry.klass if isinstance(entry, ModuleDescriptor) else entry


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RegistryTests(unittest.TestCase):
    """Each format is a member keying its writer in both output registries, and a format macro."""

    def test_each_format_keys_its_writer_and_extension(self) -> 'None':
        import dictdumper

        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.dumpkit.common import DumpFormat
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.options import DumpOptions
        from pcapkit.foundation.traceflow.traceflow import TraceFlow
        from pcapkit.interface import core

        for fmt, writer, ext in FORMATS:
            with self.subTest(format=fmt):
                member = DumpFormat.lookup(fmt)
                self.assertIs(type(member), DumpFormat)
                self.assertEqual((member.name, member.value), (fmt.upper(), fmt))
                self.assertIs(getattr(core, member.name), member)
                for registry in (Extractor.__output__, TraceFlow.__output__):
                    # NOTE: the first dump in a format swaps its descriptor for the class it names, so a
                    # test run earlier in the same process may already have done it.
                    entry, suffix = registry[member]
                    self.assertIn(entry, (ModuleDescriptor('dictdumper', writer), getattr(dictdumper, writer)))
                    self.assertIs(writer_class(entry), getattr(dictdumper, writer))
                    self.assertEqual(suffix, ext)
                with tempfile.TemporaryDirectory() as root:
                    names = Extractor.make_name(sample_path('in.pcap'), DumpOptions(fout=os.path.join(root, 'out'),
                                                                                    format=fmt))
                    self.assertEqual(names[1:4], (os.path.join(root, 'out' + ext), member, fmt))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class WriterTextTests(unittest.TestCase):
    """The text the writer each format registers makes of two blocks."""

    def write(self, fmt: 'str') -> 'str':
        """Dump an :class:`~pcapkit.corekit.infoclass.Info` and a :class:`dict` as ``fmt``; return the file."""
        import decimal
        import ipaddress

        from pcapkit.const.reg.transtype import TransType
        from pcapkit.corekit.infoclass import Info
        from pcapkit.dumpkit.common import DumpFormat, make_dumper
        from pcapkit.foundation.extraction import Extractor

        output = Extractor.__output__[DumpFormat.lookup(fmt)][0]
        value = Info.from_dict({'name': 'caf\u00e9', 'port': 80, 'proto': TransType.TCP,
                                'src': ipaddress.ip_address('192.0.2.1'), 'ratio': decimal.Decimal('0.5'),
                                'error': None, 'flags': {'syn': True, 'ack': False}, 'data': b'\x00A',
                                'options': [1, 2]})
        # NOTE: DictDumper 1.1.2 warns on the None TOML drops, and 1.1.1 does not
        # (JarryShaw/DictDumper#625), so any warning is caught and none is asserted.
        with tempfile.TemporaryDirectory() as root, warnings.catch_warnings(record=True):
            warnings.simplefilter('always')
            path = os.path.join(root, 'out')
            dumper = make_dumper(writer_class(output))(path)
            dumper(value, name='Frame 1')
            dumper({'number': 2}, name='Frame 2')
            with open(path, encoding='utf-8', newline='') as file:
                return file.read()

    def test_jsonl(self) -> 'None':
        self.assertEqual(self.write('jsonl'), (
            '{"name": "Frame 1", "value": {"name": "caf\\u00e9", "port": 80, "proto": "TransType::TCP [6]", '
            '"src": "192.0.2.1", "ratio": "0.5", "error": null, "flags": {"syn": true, "ack": false}, '
            '"data": {"type": "bytes", "value": "\\u0000A", "hex": "0041"}, "options": [1, 2]}}\n'
            '{"name": "Frame 2", "value": {"number": 2}}\n'
        ))

    def test_toml_leaves_the_none_out_as_of_dictdumper_1_1(self) -> 'None':
        self.assertEqual(self.write('toml'), (
            '["Frame 1"]\nname = "caf\u00e9"\nport = 80\nproto = "TransType::TCP [6]"\nsrc = "192.0.2.1"\n'
            'ratio = "0.5"\noptions = [ 1, 2 ]\n\n'
            '["Frame 1".flags]\nsyn = true\nack = false\n\n'
            '["Frame 1".data]\ntype = "bytes"\nvalue = "\\u0000A"\nhex = "0041"\n\n'
            '["Frame 2"]\nnumber = 2\n'
        ))

    def test_yaml(self) -> 'None':
        self.assertEqual(self.write('yaml'), (
            '---\nname: "Frame 1"\nvalue:\n  "name": "caf\u00e9"\n  "port": 80\n  "proto": "TransType::TCP [6]"\n'
            '  "src": "192.0.2.1"\n  "ratio": "0.5"\n  "error": null\n  "flags":\n    "syn": true\n'
            '    "ack": false\n  "data": !!binary "AEE="\n  "options":\n    - 1\n    - 2\n'
            '---\nname: "Frame 2"\nvalue:\n  "number": 2\n'
        ))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class CaptureRoundTripTests(unittest.TestCase):
    """A report of :file:`in.pcap`, and of its traced TCP flow, reads back as its ``json`` report."""

    reports = {}  # type: dict[str, dict[str, object]]
    flows = {}  # type: dict[str, list[dict[str, object]]]

    @classmethod
    def setUpClass(cls) -> 'None':
        import pcapkit
        from pcapkit.foundation.options import DumpOptions, TraceFlowOptions

        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.reports, cls.flows = {}, {}
        for fmt in ('json', *(fmt for fmt, _, _ in FORMATS if fmt != 'yaml' or HAS_YAML)):
            # NOTE: ignores, among the rest, the warning DictDumper 1.1.2 gives on a None
            # TOML drops (JarryShaw/DictDumper#625), which 1.1.1 does not give.
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                extraction = pcapkit.extract(
                    fin=sample_path('in.pcap'), store=False,
                    dump=DumpOptions(fout=os.path.join(tmp.name, 'report'), format=fmt),
                    traceflow=TraceFlowOptions(protocols=['tcp'], format=fmt,
                                               fout=os.path.join(tmp.name, f'{fmt}-flows')),
                )
            cls.reports[fmt] = load(fmt, extraction.output)
            cls.flows[fmt] = [load(fmt, flow.fpout) for flow in extraction.traceflow.tcp]

    def test_the_json_report_is_one_to_compare_against(self) -> 'None':
        self.assertEqual(list(self.reports['json']), ['Global Header', *(f'Frame {number}' for number in range(1, 7))])
        self.assertEqual([list(flow) for flow in self.flows['json']], [['Frame 3', 'Frame 4'], ['Frame 5']])

    def test_jsonl_reads_back_as_json(self) -> 'None':
        for got, want in ((self.reports['jsonl'], self.reports['json']), (self.flows['jsonl'], self.flows['json'])):
            self.assertEqual(json.dumps(got), json.dumps(want))

    @unittest.skipUnless(HAS_YAML, 'PyYAML not installed')
    def test_yaml_reads_back_as_json(self) -> 'None':
        for got, want in ((self.reports['yaml'], self.reports['json']), (self.flows['yaml'], self.flows['json'])):
            self.assertEqual(json.dumps(as_json(got)), json.dumps(want))

    def test_toml_reads_back_as_json_but_for_the_none_values_dictdumper_1_1_drops(self) -> 'None':
        # TOML has no null, and DictDumper 1.1 leaves a None key out (JarryShaw/DictDumper#623): the one
        # exception #4472 records, so exactly the None keys are missing, and nothing else differs. TOML tables
        # carry no order, so the report is compared as a mapping, unlike jsonl and yaml (#4472): as JSON text
        # with its keys sorted, where ``==`` would take 1, 1.0 and True for one another.
        self.assertEqual(nulls(self.reports['json']), ['/Frame 6/ethernet/ipv4/udp/raw/error'])
        for got, want in ((self.reports['toml'], self.reports['json']), (self.flows['toml'], self.flows['json'])):
            self.assertEqual(json.dumps(as_json(got), sort_keys=True), json.dumps(without_nulls(want), sort_keys=True))


if __name__ == '__main__':
    unittest.main()
