# -*- coding: utf-8 -*-
"""GitHub issue #3302: a PCAP-NG Section Header Block whose Minor Version is not 0.

A writer MUST NOT write a Minor Version other than 0, and a reader MUST treat 2 as 0
(draft-ietf-opsawg-pcapng-06 section 4.1). Unset, a parse reads 2 silently and warns
of any other, a rebuild keeps it, and a fresh construction refuses anything but 0.
Under ``PCAPKIT_MIMIC=wireshark`` a section whose Minor Version is
neither 0 nor 2 is refused, as ``pcapng_read_section_header_block`` refuses it in
``wiretap/pcapng.c``, and 2 is built; under ``dpkt`` and ``scapy`` any value reads
silently and is built, as neither checks the field.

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

#: Minor Versions Wireshark refuses, the field's ends among them.
REFUSED = (1, 3, 0xFFFF)


def block(endian: str, type_: int, body: bytes) -> bytes:
    """A block of ``type_`` around ``body`` in ``endian`` byte order."""
    length = len(body) + 12
    return struct.pack(f'{endian}II', type_, length) + body + struct.pack(f'{endian}I', length)


def shb(endian: str, minor: int, size: int = 28, options: bytes = b'') -> bytes:
    """A Section Header Block of version 1.``minor`` holding ``options``, its fixed fields cut to ``size`` octets."""
    fields = struct.pack(f'{endian}IHHq', 0x1A2B3C4D, 1, minor, -1)[:size - 12]
    return block(endian, 0x0A0D0D0A, fields + options)


def section(endian: str, minor: int, options: bytes = b'') -> bytes:
    """A section of version 1.``minor``: its header holding ``options``, an Ethernet interface and a packet."""
    idb = block(endian, 1, struct.pack(f'{endian}HHI', 1, 0, 0x40000))
    epb = block(endian, 6, struct.pack(f'{endian}IIIII', 0, 0, 0, 4, 4) + b'abcd')
    return shb(endian, minor, options=options) + idb + epb


def warned(messages: 'list[str]') -> 'list[str]':
    """What ``messages`` warn of a Minor Version."""
    return [text for text in messages if text.startswith('warned:') and 'minor version' in text]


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


class PCAPNGMinorVersionTests(unittest.TestCase):
    """A Section Header Block's Minor Version, read and built, unset and under each mimic."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def extract(self, octets: bytes, mimic: 'Optional[str]') -> 'tuple[Any, list[str]]':
        """Extract a file of ``octets`` under ``mimic``: the extractor, or the error it raised, and what it reported."""
        import pcapkit
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        with tempfile.TemporaryDirectory(prefix='pcapkit-3302-') as tmp:
            path = os.path.join(tmp, 'version.pcapng')
            with open(path, 'wb') as file:
                file.write(octets)
            with mock.patch.object(config, 'MIMIC', mimic), reported() as messages:
                try:
                    result = pcapkit.extract(fin=path, store=True)  # type: Any
                except ProtocolError as error:
                    result = error
        return result, messages

    def rebuild(self, header: 'Any', mimic: 'Optional[str]') -> 'tuple[bytes, list[str]]':
        """Rebuild the parsed ``header`` under ``mimic``: its octets, and what it reported."""
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.utilities import config

        with mock.patch.object(config, 'MIMIC', mimic), reported() as messages:
            octets = PCAPNG.from_data(header, num=0, sct=1, ctx=None).data
        return octets, messages

    def assertRefused(self, result: 'Any', minor: int) -> None:  # pylint: disable=invalid-name
        """``result`` is the refusal of Minor Version ``minor``."""
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertIsInstance(result, ProtocolError)
        self.assertEqual(str(result), f'PCAP-NG: [SHB] minor version {minor} is not 0')

    def test_wireshark_refuses_a_first_section_of_another_minor_version(self) -> None:
        for endian in '<>':
            for minor in REFUSED:
                with self.subTest(endian=endian, minor=minor):
                    result, messages = self.extract(section(endian, minor), 'wireshark')
                    self.assertRefused(result, minor)
                    self.assertEqual(warned(messages), [])

    def test_wireshark_refuses_a_later_section_of_another_minor_version(self) -> None:
        import pcapkit
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        octets = section('<', 0) + section('>', 1) + section('<', 0)
        result, _ = self.extract(octets, 'wireshark')
        self.assertRefused(result, 1)
        # Iterated, the frames ahead of the refused section come out, then the refusal ends the reading.
        with tempfile.TemporaryDirectory(prefix='pcapkit-3302-') as tmp:
            path = os.path.join(tmp, 'version.pcapng')
            with open(path, 'wb') as file:
                file.write(octets)
            with mock.patch.object(config, 'MIMIC', 'wireshark'), reported(), \
                    pcapkit.extract(fin=path, auto=False) as extractor:
                self.assertEqual(next(extractor).info.packet, b'abcd')
                with self.assertRaisesRegex(ProtocolError, r'\[SHB\] minor version 1 is not 0$'):
                    next(extractor)
                self.assertEqual(len(extractor.engine._ctx_list), 1)  # pylint: disable=protected-access

    def test_a_minor_version_read_rebuilds_byte_exactly(self) -> None:
        # Unset, 2 reads as 0 does and another is warned of; dpkt and Scapy read any silently,
        # and Wireshark reads 0 and 2 so. A rebuild keeps the octets and reports what its parse did.
        for mimic in MIMICS:
            for minor in (0, 2) + REFUSED:
                if mimic == 'wireshark' and minor in REFUSED:
                    continue
                with self.subTest(mimic=mimic, minor=minor):
                    octets = section('<', minor) + section('>', minor)
                    extractor, messages = self.extract(octets, mimic)
                    self.assertEqual([frame.info.packet for frame in extractor.frame], [b'abcd', b'abcd'])
                    report = [f'warned: PCAP-NG: [SHB] minor version {minor} is not 0'] \
                        if mimic is None and minor in REFUSED else []
                    self.assertEqual(warned(messages), report * 2)
                    for index, endian in enumerate('<>'):
                        header = extractor.engine._ctx_list[index].section  # pylint: disable=protected-access
                        self.assertEqual((header.version.major, header.version.minor), (1, minor))
                        rebuilt, messages = self.rebuild(header, mimic)
                        self.assertEqual(rebuilt.hex(), shb(endian, minor).hex())
                        self.assertEqual(warned(messages), report)

    def test_wireshark_rebuilds_a_parsed_section_it_would_refuse(self) -> None:
        # Parsed unset, a rebuild under Wireshark keeps the octets and warns: a rebuild is never refused.
        extractor, _ = self.extract(section('<', 1), None)
        header = extractor.engine._ctx_list[0].section  # pylint: disable=protected-access
        rebuilt, messages = self.rebuild(header, 'wireshark')
        self.assertEqual(rebuilt.hex(), shb('<', 1).hex())
        self.assertEqual(warned(messages), ['warned: PCAP-NG: [SHB] minor version 1 is not 0'])

    def test_a_section_header_longer_than_a_stream_buffer(self) -> None:
        # From a stream that cannot seek, the check reads the octets the block was read as.
        import pcapkit
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        options = (struct.pack('<HH', 1, 60000) + b'x' * 60000) * (io.DEFAULT_BUFFER_SIZE // 60000 + 1) + bytes(4)
        self.assertGreater(len(options), io.DEFAULT_BUFFER_SIZE)
        for minor in (2, 1):
            octets = section('<', minor, options=options) + section('<', 0)
            with self.subTest(minor=minor), mock.patch.object(config, 'MIMIC', 'wireshark'), reported():
                if minor == 2:
                    frames = pcapkit.extract(fin=Pipe(octets), store=True).frame
                    self.assertEqual([frame.info.packet for frame in frames], [b'abcd', b'abcd'])
                    continue
                with self.assertRaisesRegex(ProtocolError, r'\[SHB\] minor version 1 is not 0$'):
                    pcapkit.extract(fin=Pipe(octets), store=True)

    def test_a_minor_version_the_block_holds_is_checked_however_short(self) -> None:
        # A block of 20 or 24 octets holds the Minor Version ahead of its trailing length.
        for endian in '<>':
            for size in (20, 24):
                idb = block(endian, 1, struct.pack(f'{endian}HHI', 1, 0, 0x40000))
                with self.subTest(endian=endian, size=size, mimic='wireshark'):
                    result, _ = self.extract(shb(endian, 1, size=size) + idb, 'wireshark')
                    self.assertRefused(result, 1)
                with self.subTest(endian=endian, size=size, mimic=None):
                    extractor, messages = self.extract(shb(endian, 1, size=size) + idb, None)
                    header = extractor.engine._ctx_list[0].section  # pylint: disable=protected-access
                    self.assertEqual(header.version.minor, 1)
                    self.assertIn('warned: PCAP-NG: [SHB] minor version 1 is not 0', messages)

    def test_a_minor_version_the_block_leaves_out_is_not_checked(self) -> None:
        # A block of 12 or 16 octets ends before the Minor Version, which reads as zero.
        for endian in '<>':
            for size in (12, 16):
                with self.subTest(endian=endian, size=size):
                    octets = shb(endian, 1, size=size)
                    extractor, messages = self.extract(octets, 'wireshark')
                    header = extractor.engine._ctx_list[0].section  # pylint: disable=protected-access
                    self.assertEqual(header.version.minor, 0)
                    self.assertEqual(header.block_raw, octets[8:-4])
                    self.assertEqual(warned(messages), [])

    def test_a_cut_section_header_is_checked_where_the_file_holds_the_version(self) -> None:
        # The file is cut inside the block: from octet 16 the Minor Version it holds is checked,
        # and short of it the version reads as zero and the block is kept as captured.
        octets = shb('>', 1)
        for size in (14, 15, 16, 20):
            with self.subTest(size=size):
                result, messages = self.extract(octets[:size], 'wireshark')
                if size >= 16:
                    self.assertRefused(result, 1)
                    continue
                header = result.engine._ctx_list[0].section  # pylint: disable=protected-access
                self.assertEqual((header.version.major, header.version.minor), (1, 0))
                self.assertIn(f'warned: PCAP-NG: [Block 168627466] block length 28 exceeds the {size} octet(s) '
                              'left in the file; block truncated', messages)

    def test_construction_refuses_a_minor_version_its_value_does_not_read(self) -> None:
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.corekit.version import VersionInfo
        from pcapkit.protocols.misc.pcapng.data import SectionHeaderBlock as Data_SectionHeaderBlock
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.protocols.misc.pcapng.schema import \
            SectionHeaderBlock as Schema_SectionHeaderBlock
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        def given(minor: int) -> 'dict[str, Any]':
            model = Data_SectionHeaderBlock(type=BlockType.Section_Header_Block, length=28, byteorder='little',
                                            version=VersionInfo(1, minor), section_length=-1, options=[])
            # NOTE: A short block's body is what its maker writes and its read decodes, not its version.
            short = Data_SectionHeaderBlock(type=BlockType.Section_Header_Block, length=20, byteorder='little',
                                            version=VersionInfo(1, 0), section_length=0, options=[])
            short.__update__([('block_raw', shb('<', minor, size=20)[8:-4])])
            return {
                'minor_version': {'minor_version': minor},
                'version': {'version': (1, minor)},
                'data model': model,
                'short data model': short,
                'schema': Schema_SectionHeaderBlock(length=28, magic=0x1A2B3C4D, major=1, minor=minor,
                                                    section_length=-1, options=[], length2=28),
                'octets': shb('<', minor)[4:],
            }

        # Unset, a writer writes 0 alone; Wireshark reads 2 as well; dpkt and Scapy read any.
        for mimic, refused in ((None, (2,) + REFUSED), ('wireshark', REFUSED), ('dpkt', ()), ('scapy', ())):
            for minor in (0, 2) + REFUSED:
                for form, value in given(minor).items():
                    with self.subTest(mimic=mimic, minor=minor, form=form), \
                            mock.patch.object(config, 'MIMIC', mimic), reported() as messages:
                        if minor in refused:
                            with self.assertRaisesRegex(ProtocolError, rf'\[SHB\] minor version {minor} is not 0$'):
                                PCAPNG.from_fields(num=0, sct=1, ctx=None, type=BlockType.Section_Header_Block,
                                                   block=value)
                            continue
                        built = PCAPNG.from_fields(num=0, sct=1, ctx=None, type=BlockType.Section_Header_Block,
                                                   block=value)
                        parsed = PCAPNG(built.data, len(built.data), num=0, sct=1, ctx=None)
                        self.assertEqual(parsed.info.version.minor, minor)
                        self.assertEqual(parsed.data, built.data)
                    self.assertEqual(warned(messages), [])


if __name__ == '__main__':
    unittest.main()
