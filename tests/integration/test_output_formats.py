# -*- coding: utf-8 -*-
"""End-to-end extraction into every output format.

Translates the demonstration scripts that only ever checked that
:func:`pcapkit.interface.extract` did not raise --
:file:`examples/legacy_smoke/test_extractor.py` (``tree``, ``json`` and
``plist`` reports), :file:`test_basic.py` (``verbose``),
:file:`test_api.py` and :file:`test_ipv6.py` (``files=True``) and
:file:`test_file.py` (an already-open binary stream) -- into assertions about
the file that lands on disk.

Every report is written into the test's own temporary directory. The captures
under :file:`examples/captures/` are inputs only.

"""
from __future__ import annotations

import importlib.util
import json
import struct
import tomllib
import unittest
import warnings
from unittest import mock

from tests._support import sample_path
from tests.integration._helpers import (HAS_RUNTIME, EndToEndTestCase, plist_keys, read_json,
                                        report_stems, section_counts)

#: Sections a report of :file:`in.pcap` has: the global header and six frames.
IN_PCAP_SECTIONS = ['Global Header', 'Frame 1', 'Frame 2', 'Frame 3', 'Frame 4', 'Frame 5', 'Frame 6']
#: Protocol chain of the first frame of :file:`in.pcap`.
IN_PCAP_FIRST_CHAIN = 'Ethernet:IPv6:ICMPv6'


def load_report(fmt: str, path: str) -> 'dict':
    """The blocks of the ``jsonl``, ``toml`` or ``yaml`` report at ``path``, by name, in order."""
    if fmt == 'toml':
        with open(path, 'rb') as file:
            return tomllib.load(file)
    with open(path, encoding='utf-8') as file:
        if fmt == 'jsonl':
            return {line['name']: line['value'] for line in map(json.loads, file)}
        import yaml  # pylint: disable=import-outside-toplevel
        return {document['name']: document['value'] for document in yaml.safe_load_all(file)}


def pcap_records(data: bytes) -> 'list[tuple[int, int, bytes]]':
    """Every ``(ts_sec, ts_usec, packet)`` record of a little-endian microsecond PCAP file."""
    assert data[:4] == bytes.fromhex('d4c3b2a1'), data[:4].hex()
    records, offset = [], 24
    while offset < len(data):
        ts_sec, ts_usec, incl_len, _ = struct.unpack_from('<IIII', data, offset)
        records.append((ts_sec, ts_usec, data[offset + 16:offset + 16 + incl_len]))
        offset += 16 + incl_len
    return records


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TreeReportTests(EndToEndTestCase):
    """``format='tree'``, the human-readable report."""

    def test_tree_report_describes_the_global_header_and_every_frame(self) -> None:
        from pcapkit.foundation.options import DumpOptions

        extractor = self.extract(fin=sample_path('in.pcap'),
                                 dump=DumpOptions(fout=self.out('report'), format='tree'),
                                 store=False)

        self.assertEqual(extractor.length, 6)
        self.assertEqual(extractor.output, self.out('report.txt'))

        report = (self.tmp_path / 'report.txt').read_text(encoding='utf-8')
        self.assertIn('Global Header', report)
        for number in range(1, 7):
            self.assertIn(f'Frame {number}', report)
        self.assertIn(IN_PCAP_FIRST_CHAIN, report)

    def test_extension_flag_decides_whether_a_suffix_is_appended(self) -> None:
        from pcapkit.foundation.options import DumpOptions

        appended = self.extract(fin=sample_path('arp.pcap'),
                                dump=DumpOptions(fout=self.out('with-suffix'), format='tree'),
                                store=False)
        verbatim = self.extract(fin=sample_path('arp.pcap'),
                                dump=DumpOptions(fout=self.out('verbatim'), format='tree', extension=False),
                                store=False)

        self.assertEqual(appended.output, self.out('with-suffix.txt'))
        self.assertEqual(verbatim.output, self.out('verbatim'))
        self.assertTrue((self.tmp_path / 'with-suffix.txt').is_file())
        self.assertTrue((self.tmp_path / 'verbatim').is_file())

    def test_report_directory_is_created_on_demand(self) -> None:
        from pcapkit.foundation.options import DumpOptions

        extractor = self.extract(fin=sample_path('arp.pcap'),
                                 dump=DumpOptions(fout=self.out('nested/deeper/report'), format='tree'),
                                 store=False)

        self.assertEqual(extractor.length, 2)
        self.assertTrue((self.tmp_path / 'nested' / 'deeper' / 'report.txt').is_file())


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class JsonReportTests(EndToEndTestCase):
    """``format='json'``, the machine-readable report."""

    def test_json_report_parses_and_holds_one_section_per_frame(self) -> None:
        from pcapkit.foundation.options import DumpOptions

        extractor = self.extract(fin=sample_path('in.pcap'),
                                 dump=DumpOptions(fout=self.out('report'), format='json'),
                                 store=False)

        self.assertEqual(extractor.output, self.out('report.json'))

        report = read_json(extractor.output)
        self.assertEqual(list(report), IN_PCAP_SECTIONS)
        self.assertEqual(section_counts(report), {'Global Header': 1, 'Frame': 6})

    def test_json_report_records_the_protocol_chain_of_each_frame(self) -> None:
        from pcapkit.foundation.options import DumpOptions

        extractor = self.extract(fin=sample_path('in.pcap'),
                                 dump=DumpOptions(fout=self.out('report'), format='json'),
                                 store=False)
        report = read_json(extractor.output)

        self.assertEqual(report['Frame 1']['protocols'], IN_PCAP_FIRST_CHAIN)
        self.assertEqual(report['Frame 6']['protocols'], 'Ethernet:IPv4:UDP:Raw')
        self.assertEqual(report['Frame 1']['number'], 1)
        self.assertIn('ethernet', report['Frame 1'])
        self.assertIn('ipv6', report['Frame 1']['ethernet'])

    def test_json_global_header_records_the_capture_byte_order(self) -> None:
        from pcapkit.foundation.options import DumpOptions

        extractor = self.extract(fin=sample_path('in.pcap'),
                                 dump=DumpOptions(fout=self.out('report'), format='json'),
                                 store=False)
        report = read_json(extractor.output)

        self.assertEqual(extractor.magic_number, b'\xd4\xc3\xb2\xa1')
        self.assertEqual(report['Global Header']['magic_number']['byteorder'], 'little')
        self.assertFalse(report['Global Header']['magic_number']['nanosecond'])


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class PlistReportTests(EndToEndTestCase):
    """``format='plist'``, the macOS property list report."""

    def test_plist_report_is_well_formed_xml_with_one_key_per_frame(self) -> None:
        from pcapkit.foundation.options import DumpOptions

        extractor = self.extract(fin=sample_path('in.pcap'),
                                 dump=DumpOptions(fout=self.out('report'), format='plist'),
                                 store=False)

        self.assertEqual(extractor.output, self.out('report.plist'))
        self.assertEqual(plist_keys(extractor.output), IN_PCAP_SECTIONS)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class PlistRoundTripTests(EndToEndTestCase):
    """The property list report against a real property list reader."""

    def test_plist_report_round_trips_through_plistlib(self) -> None:
        """A ``plist`` report is readable by :func:`plistlib.load` (GitHub issue #1448).

        ``dictdumper`` 0.8.5 writes a ``<date>`` in whole seconds, since
        :mod:`plistlib` rejects fractional ones (DictDumper#124). The exact
        value stays in ``time_epoch`` regardless. The date is compared as
        naive UTC, since ``aware_datetime`` is new in Python 3.13.

        """

        from pcapkit.foundation.options import DumpOptions
        import datetime
        import decimal
        import plistlib

        extractor = self.extract(fin=sample_path('in.pcap'),
                                 dump=DumpOptions(fout=self.out('report'), format='plist'),
                                 store=False)

        with open(extractor.output, 'rb') as stream:
            report = plistlib.load(stream)

        self.assertEqual(list(report), IN_PCAP_SECTIONS)
        self.assertEqual(report['Frame 1']['protocols'], IN_PCAP_FIRST_CHAIN)
        self.assertEqual(report['Frame 1']['time'],
                         datetime.datetime(2017, 11, 19, 15, 49, 5))
        self.assertEqual(decimal.Decimal(report['Frame 1']['time_epoch']), decimal.Decimal('1511106545.471719'))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class DictDumper11ReportTests(EndToEndTestCase):
    """``format='jsonl'``, ``'toml'`` and ``'yaml'``, DictDumper 1.1's writers (#4472)."""

    def report(self, fmt: str) -> 'dict':
        """Extract :file:`in.pcap` as ``fmt``; check the file's name and return its blocks by name."""
        from pcapkit.foundation.options import DumpOptions

        # NOTE: DictDumper 1.1.2 warns on the None TOML drops, and 1.1.1 does not
        # (JarryShaw/DictDumper#625), so any warning is caught and none is asserted.
        with warnings.catch_warnings(record=True):
            warnings.simplefilter('always')
            extractor = self.extract(fin=sample_path('in.pcap'),
                                     dump=DumpOptions(fout=self.out('report'), format=fmt),
                                     store=False)
        self.assertEqual(extractor.output, self.out(f'report.{fmt}'))
        return load_report(fmt, extractor.output)

    def test_each_report_holds_one_block_per_section(self) -> None:
        for fmt in ('jsonl', 'toml', 'yaml'):
            with self.subTest(format=fmt):
                if fmt == 'yaml' and importlib.util.find_spec('yaml') is None:
                    self.skipTest('PyYAML not installed')
                report = self.report(fmt)
                self.assertEqual(list(report), IN_PCAP_SECTIONS)
                self.assertEqual(report['Frame 1']['protocols'], IN_PCAP_FIRST_CHAIN)
                self.assertEqual(report['Frame 6']['protocols'], 'Ethernet:IPv4:UDP:Raw')

    def test_the_toml_report_leaves_a_none_out_as_of_dictdumper_1_1(self) -> None:
        """TOML has no null, so the ``error`` the ``jsonl`` report holds as ``null`` is absent.

        The one exception #4472 records; as of DictDumper 1.1 a None is left out (JarryShaw/DictDumper#623).

        """
        raw = ('Frame 6', 'ethernet', 'ipv4', 'udp', 'raw')
        json_raw, toml_raw = self.report('jsonl'), self.report('toml')
        for key in raw:
            json_raw, toml_raw = json_raw[key], toml_raw[key]
        self.assertIsNone(json_raw['error'])
        # NOTE: as JSON text with its keys sorted: TOML tables carry no order (#4472), and ``==``
        # would take 1, 1.0 and True for one another.
        want = {key: value for key, value in json_raw.items() if value is not None}
        self.assertEqual(json.dumps(want, sort_keys=True), json.dumps(toml_raw, sort_keys=True))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class SplitReportTests(EndToEndTestCase):
    """``files=True``, one report file per frame."""

    def test_split_json_reports_are_written_one_per_section(self) -> None:
        from pcapkit.foundation.options import DumpOptions

        extractor = self.extract(fin=sample_path('in.pcap'),
                                 dump=DumpOptions(fout=self.out('frames'), format='json', files=True),
                                 store=False)

        self.assertEqual(extractor.output, self.out('frames'))
        self.assertTrue(self.tmp_path.joinpath('frames').is_dir())
        self.assertEqual(report_stems(extractor.output), sorted(IN_PCAP_SECTIONS))

    def test_every_split_report_is_parseable_on_its_own(self) -> None:
        from pcapkit.foundation.options import DumpOptions

        extractor = self.extract(fin=sample_path('in.pcap'),
                                 dump=DumpOptions(fout=self.out('frames'), format='json', files=True),
                                 store=False)

        for report in sorted(self.tmp_path.joinpath('frames').iterdir()):
            with self.subTest(report=report.name):
                section = read_json(str(report))
                self.assertIsInstance(section, dict)
                self.assertTrue(section)

        self.assertEqual(extractor.length, 6)

    def test_split_tree_reports_cover_a_sixteen_frame_capture(self) -> None:
        # ``examples/legacy_smoke/test_ipv6.py`` used ipv6.pcap for exactly this,
        # and at 16 frames it is still small enough to be a cheap check that the
        # frame numbering does not collide once it passes single digits.
        from pcapkit.foundation.options import DumpOptions

        extractor = self.extract(fin=sample_path('ipv6.pcap'),
                                 dump=DumpOptions(fout=self.out('ipv6'), format='tree', files=True),
                                 store=False)

        expected = ['Global Header'] + [f'Frame {number}' for number in range(1, 17)]
        self.assertEqual(extractor.length, 16)
        self.assertEqual(report_stems(extractor.output), sorted(expected))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class InputAndProgressTests(EndToEndTestCase):
    """How the capture gets in, and what the caller is told while it does."""

    def test_extraction_accepts_an_already_open_binary_stream(self) -> None:
        # ``examples/legacy_smoke/test_file.py``: hand ``fin`` a file object
        # rather than a path.
        with open(sample_path('in.pcap'), 'rb') as stream:
            extractor = self.extract(fin=stream, store=True)

            self.assertEqual(extractor.length, 6)
            self.assertEqual(extractor.input, sample_path('in.pcap'))
            self.assertEqual(str(extractor.frame[0].protochain), IN_PCAP_FIRST_CHAIN)

    def test_verbose_handler_is_called_once_per_frame(self) -> None:
        # ``verbose`` also takes a callable, which is the only form of it that
        # can be asserted on without capturing stdout.
        seen = []  # type: list[tuple[int, str]]
        extractor = self.extract(fin=sample_path('in.pcap'), store=False,
                                 verbose=lambda ext, frame: seen.append(
                                     (ext.length, str(frame.protochain))))

        self.assertEqual(extractor.length, 6)
        self.assertEqual([number for number, _ in seen], [1, 2, 3, 4, 5, 6])
        self.assertEqual(seen[0][1], IN_PCAP_FIRST_CHAIN)
        self.assertEqual(seen[-1][1], 'Ethernet:IPv4:UDP:Raw')

    def test_report_attributes_are_refused_when_no_report_is_written(self) -> None:
        from pcapkit.utilities.exceptions import UnsupportedCall

        extractor = self.extract(fin=sample_path('arp.pcap'), store=False)

        with self.assertRaises(UnsupportedCall):
            extractor.output  # pylint: disable=pointless-statement
        with self.assertRaises(UnsupportedCall):
            extractor.frame  # pylint: disable=pointless-statement



@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class PCAPNGReportTests(EndToEndTestCase):
    """``format='pcapng'``, the PCAP-NG capture (#2835)."""

    def records(self, path: str) -> 'list[tuple]':
        """Each frame of ``path`` as its packet, timestamp and protocol chain."""
        extractor = self.extract(fin=path, store=True)
        return [(frame.info.packet, frame.info.get('timestamp_epoch', frame.info.get('time_epoch')),
                 str(frame.protochain)) for frame in extractor.frame]

    def test_a_pcapng_capture_of_header_interfaces_and_epbs_is_written_back_as_is(self) -> None:
        # ``dhcp.pcapng`` holds an option-less section header, its interface and EPBs alone.
        from pcapkit.foundation.options import DumpOptions

        extractor = self.extract(fin=sample_path('dhcp.pcapng'),
                                 dump=DumpOptions(fout=self.out('report'), format='pcapng'), store=False)

        self.assertEqual(extractor.format, 'pcapng')
        self.assertEqual(extractor.output, self.out('report.pcapng'))
        with open(extractor.output, 'rb') as file, open(sample_path('dhcp.pcapng'), 'rb') as source:
            self.assertEqual(file.read(), source.read())

    def test_a_pcap_capture_reads_back_frame_for_frame(self) -> None:
        from pcapkit.foundation.options import DumpOptions

        extractor = self.extract(fin=sample_path('in.pcap'),
                                 dump=DumpOptions(fout=self.out('report'), format='pcapng'), store=False)

        self.assertEqual(self.records(extractor.output), self.records(sample_path('in.pcap')))
        self.assertEqual(self.records(extractor.output)[0][2], IN_PCAP_FIRST_CHAIN)

    def test_a_traced_flow_holds_its_frames(self) -> None:
        from pcapkit.foundation.options import TraceFlowOptions

        source = self.records(sample_path('http.pcap'))
        extractor = self.extract(fin=sample_path('http.pcap'), store=False,
                                 traceflow=TraceFlowOptions(protocols=['tcp'], format='pcapng', fout=self.out('flows')))

        flows = extractor.traceflow.tcp
        self.assertTrue(flows)
        for flow in flows:
            with self.subTest(flow=flow.label):
                self.assertTrue(flow.fpout.endswith('.pcapng'))
                self.assertEqual(self.records(flow.fpout), [source[number - 1] for number in flow.index])


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TracedFlowOutputTests(EndToEndTestCase):
    """A traced flow's report, written through the file the tracer keeps open (#2815)."""

    def trace(self, fmt: str, limit: int, name: str) -> 'tuple':
        """Trace :file:`http.pcap` into ``name`` at ``limit``: the tracer and its flows."""

        from pcapkit.foundation.options import TraceFlowOptions
        from pcapkit.utilities import config

        with mock.patch.object(config, 'TRACE_OPEN_FILE_LIMIT', limit):
            extractor = self.extract(fin=sample_path('http.pcap'), store=False,
                                     traceflow=TraceFlowOptions(protocols=['tcp'], fout=self.out(name), format=fmt,
                                                                byteorder='little'))
        tracer = extractor._trace.tcp  # pylint: disable=protected-access
        return tracer, extractor.traceflow.tcp

    def test_a_kept_open_pcap_flow_holds_its_frames_as_a_reopen_writes_them(self) -> None:
        with open(sample_path('http.pcap'), 'rb') as file:
            source = pcap_records(file.read())
        tracer, flows = self.trace('pcap', 64, 'kept')
        self.assertEqual(tracer._fopen, {})  # pylint: disable=protected-access
        _, reopened = self.trace('pcap', 0, 'reopened')
        self.assertEqual([flow.label for flow in flows], [flow.label for flow in reopened])

        for flow, other in zip(flows, reopened):
            with self.subTest(flow=flow.label):
                with open(flow.fpout, 'rb') as file, open(other.fpout, 'rb') as reference:
                    data = file.read()
                    self.assertEqual(data, reference.read())
                self.assertEqual(pcap_records(data), [source[number - 1] for number in flow.index])

    def test_a_kept_open_json_flow_report_parses_with_one_section_per_frame(self) -> None:
        tracer, flows = self.trace('json', 64, 'kept')
        self.assertEqual(tracer._fopen, {})  # pylint: disable=protected-access

        for flow in flows:
            with self.subTest(flow=flow.label):
                self.assertEqual(list(read_json(flow.fpout)), [f'Frame {number}' for number in flow.index])


if __name__ == '__main__':
    unittest.main()
