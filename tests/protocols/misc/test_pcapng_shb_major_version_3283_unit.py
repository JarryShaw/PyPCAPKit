# -*- coding: utf-8 -*-
"""GitHub issue #3283: a PCAP-NG Section Header Block whose Major Version is not 1 is refused.

The Major Version names the layout of the section that follows, and the current one is 1
(draft-ietf-opsawg-pcapng-06 section 4.1), so #3234 rules another one structural: the
block is refused on a parse and on a construction alike, and under every ``PCAPKIT_MIMIC``
value, since Wireshark refuses it too, and dpkt and Scapy in the first section. The
refusal ends the extraction. The Minor Version is no discriminator, and is checked apart
(#3302); a Major Version that the block or the file leaves out reads as zero, unchecked.

Each case writes a PCAP-NG file and extracts it with :func:`pcapkit.extract`, or builds
a block. Every octet string is built here. :mod:`pcapkit` is imported inside each test,
after :func:`~tests._support.reimport_once_per_class`.

"""
from __future__ import annotations

import io
import os
import struct
import tempfile
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): a process variable's switch over a protocol's rule site, pure Python.
__tier__ = 'LATEST'

#: Every ``PCAPKIT_MIMIC`` value, unset first.
MIMICS = (None, 'wireshark', 'dpkt', 'scapy')

#: Major Versions other than 1, the field's ends among them.
OTHERS = (0, 2, 0xFFFF)


def block(endian: str, type_: int, body: bytes) -> bytes:
    """A block of ``type_`` around ``body`` in ``endian`` byte order."""
    length = len(body) + 12
    return struct.pack(f'{endian}II', type_, length) + body + struct.pack(f'{endian}I', length)


def shb(endian: str, major: int, minor: int = 0, size: int = 28) -> bytes:
    """A Section Header Block of version ``major``.``minor``, its fixed fields cut to ``size`` octets."""
    return block(endian, 0x0A0D0D0A, struct.pack(f'{endian}IHHq', 0x1A2B3C4D, major, minor, -1)[:size - 12])


def section(endian: str, major: int, minor: int = 0, options: bytes = b'') -> bytes:
    """A section of version ``major``.``minor``: its header holding ``options``, an Ethernet interface and a packet."""
    header = block(endian, 0x0A0D0D0A, struct.pack(f'{endian}IHHq', 0x1A2B3C4D, major, minor, -1) + options)
    idb = block(endian, 1, struct.pack(f'{endian}HHI', 1, 0, 0x40000))
    epb = block(endian, 6, struct.pack(f'{endian}IIIII', 0, 0, 0, 4, 4) + b'abcd')
    return header + idb + epb


class Pipe(io.RawIOBase):
    """A non-seekable stream of ``data``, as a pipe reads it."""

    def __init__(self, data: bytes) -> None:
        super().__init__()
        self._data = data
        self._pos = 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: 'bytearray | memoryview') -> int:  # type: ignore[override]
        size = min(len(buffer), len(self._data) - self._pos)
        buffer[:size] = self._data[self._pos:self._pos + size]
        self._pos += size
        return size


class PCAPNGMajorVersionTests(unittest.TestCase):
    """A Section Header Block's Major Version, read and built, unset and under each mimic."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def extract(self, octets: bytes, mimic: 'Optional[str]') -> 'tuple[Any, list[str]]':
        """Extract a file of ``octets`` under ``mimic``: the extractor, or the error it raised, and what it reported."""
        import pcapkit
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        with tempfile.TemporaryDirectory(prefix='pcapkit-3283-') as tmp:
            path = os.path.join(tmp, 'version.pcapng')
            with open(path, 'wb') as file:
                file.write(octets)
            with mock.patch.object(config, 'MIMIC', mimic), reported() as messages:
                try:
                    result = pcapkit.extract(fin=path, store=True)  # type: Any
                except ProtocolError as error:
                    result = error
        return result, messages

    def assertRefused(self, result: 'Any', major: int) -> None:  # pylint: disable=invalid-name
        """``result`` is the refusal of Major Version ``major``."""
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertIsInstance(result, ProtocolError)
        self.assertEqual(str(result), f'PCAP-NG: [SHB] unsupported major version: {major}')

    def test_a_first_section_of_another_major_version_is_refused(self) -> None:
        for endian in '<>':
            for major in OTHERS:
                for mimic in MIMICS:
                    with self.subTest(endian=endian, major=major, mimic=mimic):
                        result, messages = self.extract(section(endian, major), mimic)
                        self.assertRefused(result, major)
                        self.assertEqual([text for text in messages if text.startswith('warned:')], [])

    def test_a_later_section_of_another_major_version_ends_the_extraction(self) -> None:
        import pcapkit
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        octets = section('<', 1) + section('<', 2) + section('<', 1)
        for mimic in MIMICS:
            with self.subTest(mimic=mimic, auto=True):
                result, _ = self.extract(octets, mimic)
                self.assertRefused(result, 2)
            # Iterated, the frames ahead of the refused section come out, then the refusal ends the reading.
            with self.subTest(mimic=mimic, auto=False), tempfile.TemporaryDirectory(prefix='pcapkit-3283-') as tmp:
                path = os.path.join(tmp, 'version.pcapng')
                with open(path, 'wb') as file:
                    file.write(octets)
                with mock.patch.object(config, 'MIMIC', mimic), reported(), \
                        pcapkit.extract(fin=path, auto=False) as extractor:
                    self.assertEqual(next(extractor).info.packet, b'abcd')
                    with self.assertRaisesRegex(ProtocolError, r'\[SHB\] unsupported major version: 2'):
                        next(extractor)
                    self.assertEqual(len(extractor.engine._ctx_list), 1)  # pylint: disable=protected-access

    def test_a_section_header_longer_than_a_stream_buffer(self) -> None:
        # From a stream that cannot seek, the check reads the octets the block was read as, and
        # does not measure the stream ahead, which slides the header out of the buffer.
        import pcapkit
        from pcapkit.utilities.exceptions import ProtocolError

        options = (struct.pack('<HH', 1, 60000) + b'x' * 60000) * (io.DEFAULT_BUFFER_SIZE // 60000 + 1) + bytes(4)
        self.assertGreater(len(options), io.DEFAULT_BUFFER_SIZE)
        for major in (1, 2):
            octets = section('<', major, options=options) + section('<', 1)
            with self.subTest(major=major), reported():
                if major == 1:
                    frames = pcapkit.extract(fin=Pipe(octets), store=True).frame
                    self.assertEqual([frame.info.packet for frame in frames], [b'abcd', b'abcd'])
                    continue
                with self.assertRaisesRegex(ProtocolError, r'\[SHB\] unsupported major version: 2'):
                    pcapkit.extract(fin=Pipe(octets), store=True)

    def test_major_version_1_reads_whatever_its_minor_version(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.utilities import config

        for minor in (0, 1, 2, 0xFFFF):
            for mimic in MIMICS:
                if mimic == 'wireshark' and minor not in (0, 2):
                    continue  # Wireshark refuses the Minor Version (#3302).
                with self.subTest(minor=minor, mimic=mimic):
                    extractor, _ = self.extract(section('<', 1, minor), mimic)
                    header = extractor.engine._ctx_list[0].section  # pylint: disable=protected-access
                    self.assertEqual((header.version.major, header.version.minor), (1, minor))
                    with mock.patch.object(config, 'MIMIC', mimic), reported():
                        rebuilt = PCAPNG.from_data(header, num=0, sct=1, ctx=None).data
                    self.assertEqual(rebuilt.hex(), shb('<', 1, minor).hex())

    def test_a_major_version_the_block_holds_is_checked_however_short(self) -> None:
        # A block of 20 or 24 octets holds the Major Version ahead of its trailing length.
        for endian in '<>':
            for size in (20, 24):
                with self.subTest(endian=endian, size=size):
                    idb = block(endian, 1, struct.pack(f'{endian}HHI', 1, 0, 0x40000))
                    result, _ = self.extract(shb(endian, 2, size=size) + idb, None)
                    self.assertRefused(result, 2)

    def test_a_major_version_the_block_leaves_out_is_not_checked(self) -> None:
        # A block of 12 or 16 octets ends before the Major Version, which reads as zero.
        for endian in '<>':
            for size in (12, 16):
                with self.subTest(endian=endian, size=size):
                    octets = shb(endian, 2, size=size)
                    extractor, _ = self.extract(octets, None)
                    header = extractor.engine._ctx_list[0].section  # pylint: disable=protected-access
                    self.assertEqual((header.version.major, header.version.minor), (0, 0))
                    self.assertEqual(header.block_raw, octets[8:-4])

    def test_a_cut_section_header_is_checked_where_the_file_holds_the_version(self) -> None:
        # The file is cut inside the block: past octet 14 the Major Version it holds is checked,
        # and short of it the version reads as zero and the block is kept as captured.
        octets = shb('>', 2)
        for size in (12, 13, 14, 20):
            with self.subTest(size=size):
                result, messages = self.extract(octets[:size], None)
                if size >= 14:
                    self.assertRefused(result, 2)
                    continue
                header = result.engine._ctx_list[0].section  # pylint: disable=protected-access
                self.assertEqual(header.version.major, 0)
                self.assertIn(f'warned: PCAP-NG: [Block 168627466] block length 28 exceeds the {size} octet(s) '
                              'left in the file; block truncated', messages)

    def test_construction_refuses_another_major_version(self) -> None:
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.corekit.version import VersionInfo
        from pcapkit.protocols.misc.pcapng.data import SectionHeaderBlock as Data_SectionHeaderBlock
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.protocols.misc.pcapng.schema import \
            SectionHeaderBlock as Schema_SectionHeaderBlock
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        def model(major: int, length: int = 28) -> 'Any':
            return Data_SectionHeaderBlock(type=BlockType.Section_Header_Block, length=length, byteorder='little',
                                           version=VersionInfo(major, 0), section_length=-1, options=[])

        # NOTE: A short block's body is what its maker writes and its read decodes, not its version.
        short = model(1, 20)
        short.__update__([('block_raw', shb('<', 2, size=20)[8:-4])])
        given = {
            'major_version': (2, {'major_version': 2}),
            'version': (2, {'version': (2, 0)}),
            'bool': (True, {'major_version': True}),
            'data model': (2, model(2)),
            'short data model': (2, short),
            'schema': (2, Schema_SectionHeaderBlock(length=28, magic=0x1A2B3C4D, major=2, minor=0,
                                                    section_length=-1, options=[], length2=28)),
            'octets': (2, shb('<', 2)[4:]),
        }
        for form, (major, value) in given.items():
            for mimic in MIMICS:
                with self.subTest(form=form, mimic=mimic), mock.patch.object(config, 'MIMIC', mimic), reported():
                    with self.assertRaisesRegex(ProtocolError, rf'\[SHB\] unsupported major version: {major}$'):
                        PCAPNG.from_fields(num=0, sct=1, ctx=None, type=BlockType.Section_Header_Block, block=value)

    def test_construction_builds_major_version_1(self) -> None:
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.utilities import config

        for mimic in MIMICS:
            with self.subTest(mimic=mimic), mock.patch.object(config, 'MIMIC', mimic), reported():
                built = PCAPNG.from_fields(num=0, sct=1, ctx=None, type=BlockType.Section_Header_Block,
                                           block={'major_version': 1, 'minor_version': 0, 'byteorder': 'little'})
                self.assertEqual(built.data.hex(), shb('<', 1, 0).hex())
                parsed = PCAPNG(built.data, len(built.data), num=0, sct=1, ctx=None)
                self.assertEqual(parsed.info.version, built.info.version)


if __name__ == '__main__':
    unittest.main()
