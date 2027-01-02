from __future__ import annotations

import importlib.util
import os
import tempfile
import unittest

from tests._support import sample_path

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RuntimeExtractionTests(unittest.TestCase):
    def setUp(self) -> None:
        # A flow tracer makes its ./tmp output root as it is built: here, not in the checkout (#4443).
        tmp = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        cwd = os.getcwd()
        os.chdir(tmp.name)
        self.addCleanup(os.chdir, cwd)

    def test_extract_reads_small_pcap_sample(self) -> None:
        from pcapkit.interface import extract

        extractor = extract(fin=sample_path('in.pcap'), store=True)

        self.assertEqual(extractor.length, 6)
        self.assertEqual(len(extractor.frame), 6)
        self.assertEqual(extractor.magic_number, b'\xd4\xc3\xb2\xa1')

    def test_extract_reads_arp_sample(self) -> None:
        from pcapkit.interface import extract

        extractor = extract(fin=sample_path('arp.pcap'), store=True)

        self.assertEqual(extractor.length, 2)
        self.assertEqual(len(extractor.frame), 2)

    def test_manual_iteration_mode_yields_frames(self) -> None:
        from pcapkit.interface import extract

        extractor = extract(fin=sample_path('in.pcap'), store=False, auto=False)
        first = next(extractor)
        second = extractor()

        self.assertEqual(type(first).__name__, 'Frame')
        self.assertEqual(type(second).__name__, 'Frame')

    def test_reassemble_and_trace_factories_build_runtime_objects(self) -> None:
        from pcapkit.interface import reassemble, trace

        self.assertEqual(type(reassemble('IPv4')).__name__, 'IPv4')
        self.assertEqual(type(reassemble('IPv6')).__name__, 'IPv6')
        self.assertEqual(type(reassemble('TCP')).__name__, 'TCP')
        self.assertEqual(type(trace('TCP')).__name__, 'TCP')
        self.assertTrue(os.path.isdir('tmp'), 'the default output root is not made in the working directory')


if __name__ == '__main__':
    unittest.main()
