# -*- coding: utf-8 -*-
"""HOPOPT and IPv6-Opts verify and compute the CALIPSO option's CRC-16.

GitHub issue #2970: the CALIPSO option's Checksum is the CRC-16 of RFC 1662
Appendix C over the whole option, the field zeroed (:rfc:`5570#section-5.1.7`).
Parsing verifies it under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` and
records a :class:`~pcapkit.corekit.checksum.internet.ChecksumStatus` as the option's
``checksum_status``; construction computes one left out unless
:data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is off, and writes one given as
given, so a rebuild stays byte for byte. No engine :envvar:`PCAPKIT_MIMIC` names
verifies it, so each value is as unset.

The expected fields come from the :func:`binascii.crc_hqx` reference of
:mod:`tests.corekit.test_checksum_crc_2970_unit`, not from :mod:`pcapkit`.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests.corekit.test_checksum_crc_2970_unit import reference

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked parse -> rebuild and make -> parse round trips.
__tier__ = 'ALL'

#: The protocol classes sharing the option code, by module and class name.
PROTOCOLS = (
    ('pcapkit.protocols.internet.hopopt.protocol', 'HOPOPT'),
    ('pcapkit.protocols.internet.ipv6_opts.protocol', 'IPv6_Opts'),
)

#: Each protocol's alias, which names it in the warning.
ALIASES = {'HOPOPT': 'HOPOPT', 'IPv6_Opts': 'IPv6-Opts'}


def option(domain: int = 1, level: int = 5, bitmap: bytes = b'', pad: bytes = b'', *,
           field: 'bytes | None' = None) -> bytes:
    """A CALIPSO option, its Checksum ``field`` or, by default, the right one."""
    body = struct.pack('!BBIBB', 0x07, 8 + len(bitmap) + len(pad), domain, len(bitmap) // 4, level)
    zeroed = body + b'\x00\x00' + bitmap + pad
    if field is None:
        field = reference(zeroed).to_bytes(2, 'little')
    return body + field + bitmap + pad


def header(opt: bytes) -> bytes:
    """A header of No Next Header holding ``opt``, padded with a PadN to 8 octets."""
    area = opt
    short = (-(len(area) + 2)) % 8
    if short == 1:
        area += b'\x00'
    elif short:
        area += bytes([0x01, short - 2]) + bytes(short - 2)
    return bytes([59, (len(area) + 2) // 8 - 1]) + area


#: Headers holding a CALIPSO option with a right Checksum.
HEADERS = {
    'no bitmap': header(option()),
    'one word': header(option(bitmap=b'\xaa\xbb\xcc\xdd')),
    'two words and a pad': header(option(0x12345678, 0xFF, bytes(range(8)), b'\x00\x00\x00\x00')),
}


class CALIPSOChecksumTests(unittest.TestCase):
    """Reading and making the CALIPSO option's Checksum."""

    def setUp(self) -> None:
        import importlib

        from pcapkit.const.ipv6.option import Option
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ChecksumWarning, ProtocolWarning

        self.classes = [getattr(importlib.import_module(module), name) for module, name in PROTOCOLS]
        self.Option = Option
        self.Status = ChecksumStatus
        self.config = config
        self.ChecksumWarning = ChecksumWarning
        self.ProtocolWarning = ProtocolWarning

    def parse(self, cls: 'Any', octets: bytes, *, verify: bool = True,
              mimic: 'str | None' = None) -> 'tuple[Any, list[tuple[type, str]]]':
        """``octets`` parsed as ``cls``, and its ProtocolWarnings as ``(category, message)``."""
        with mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), \
                mock.patch.object(self.config, 'MIMIC', mimic), \
                warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            layer = cls(octets)
        return layer, [(item.category, str(item.message))
                       for item in caught if issubclass(item.category, self.ProtocolWarning)]

    def status(self, cls: 'Any', octets: bytes, **kwargs: 'Any') -> 'tuple[Any, list[tuple[type, str]]]':
        """The CALIPSO option's checksum status in ``octets``, and the ProtocolWarnings."""
        layer, messages = self.parse(cls, octets, **kwargs)
        return layer.info.options[self.Option.CALIPSO].get('checksum_status'), messages

    def make(self, cls: 'Any', *, compute: bool = True, **fields: 'Any') -> bytes:
        """A header of ``cls`` built with one CALIPSO option of ``fields``."""
        with mock.patch.object(self.config, 'CHECKSUM_COMPUTE', compute):
            return cls.from_fields(next=59, options=[(self.Option.CALIPSO, fields)]).data

    def test_a_construction_computes_a_checksum_left_out(self) -> None:
        cases = {
            'no bitmap': ({}, option()),
            'one word': ({'bitmap': b'\xaa\xbb\xcc\xdd'}, option(bitmap=b'\xaa\xbb\xcc\xdd')),
            'tuple bitmap and pad': ({'domain': 0x12345678, 'level': 0xFF, 'bitmap': tuple(range(8)),
                                      'pad': b'\x00\x00\x00\x00'},
                                     option(0x12345678, 0xFF, bytes(range(8)), b'\x00\x00\x00\x00')),
        }
        for cls in self.classes:
            for name, (fields, expected) in cases.items():
                fields.setdefault('domain', 1)
                fields.setdefault('level', 5)
                with self.subTest(cls=cls.__name__, case=name):
                    self.assertEqual(self.make(cls, **fields), header(expected))
                    self.assertEqual(self.status(cls, self.make(cls, **fields)), (self.Status.VALID, []))

    def test_a_checksum_given_or_compute_off_is_written_as_is(self) -> None:
        for cls in self.classes:
            with self.subTest(cls=cls.__name__):
                self.assertEqual(self.make(cls, domain=1, level=5, compute=False),
                                 header(option(field=b'\x00\x00')))
                self.assertEqual(self.make(cls, domain=1, level=5, checksum=b'\xbe\xef'),
                                 header(option(field=b'\xbe\xef')))

    def test_a_good_checksum_verifies(self) -> None:
        for cls in self.classes:
            for name, octets in HEADERS.items():
                with self.subTest(cls=cls.__name__, case=name):
                    self.assertEqual(self.status(cls, octets), (self.Status.VALID, []))
                    self.assertEqual(self.status(cls, octets, verify=False), (None, []))

    def test_a_bad_checksum_is_recorded_and_warns(self) -> None:
        good = option()[8:10]
        for cls in self.classes:
            for field in (bytes([good[0] ^ 0x80, good[1]]), good[::-1], b'\x00\x00'):
                with self.subTest(cls=cls.__name__, field=field.hex()):
                    octets = header(option(field=field))
                    self.assertEqual(self.status(cls, octets), (self.Status.INVALID, [
                        (self.ChecksumWarning,
                         f'{ALIASES[cls.__name__]}: CALIPSO checksum {field.hex()} is wrong; {good.hex()} expected'),
                    ]))
                    # Off, a wrong checksum is not looked at.
                    self.assertEqual(self.status(cls, octets, verify=False), (None, []))

    def test_a_cut_option_is_truncated(self) -> None:
        octets = HEADERS['one word']
        for cls in self.classes:
            for cut in range(6, 16):
                with self.subTest(cls=cls.__name__, cut=cut):
                    layer, messages = self.parse(cls, octets[:cut])
                    self.assertEqual(messages, [])
                    self.assertIs(layer.info.options[self.Option.CALIPSO].checksum_status,
                                  self.Status.TRUNCATED)
                    with mock.patch.object(self.config, 'CHECKSUM_VERIFY', True):
                        self.assertEqual(cls.from_data(layer.info).data, octets[:cut])

    def test_parse_rebuild_is_exact(self) -> None:
        cases = [(octets, self.Status.VALID) for octets in HEADERS.values()]
        cases += [(header(option(field=b'\xbe\xef')), self.Status.INVALID),
                  (header(option(field=b'\x00\x00')), self.Status.INVALID)]
        for cls in self.classes:
            for octets, status in cases:
                for verify in (True, False):
                    with self.subTest(cls=cls.__name__, octets=octets.hex(), verify=verify):
                        layer, messages = self.parse(cls, octets, verify=verify)
                        self.assertEqual(len(messages), int(verify and status is self.Status.INVALID))
                        if verify:
                            self.assertIs(layer.info.options[self.Option.CALIPSO].checksum_status, status)
                        # A rebuild writes the parsed checksum as given, right or wrong.
                        with mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), \
                                warnings.catch_warnings():
                            warnings.simplefilter('ignore')
                            rebuilt = cls.from_data(layer.info)
                        self.assertEqual(rebuilt.data, octets)
                        self.assertEqual(rebuilt.info, layer.info)

    def test_behind_ipv6(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        # HOPOPT, then IPv6-Opts as a Destination Options header, carrying the option.
        for proto, cls in ((0, self.classes[0]), (60, self.classes[1])):
            for field, status in ((None, self.Status.VALID), (b'\xbe\xef', self.Status.INVALID)):
                ext = header(option(field=field))
                packet = struct.pack('!IHBB', 0x60000000, len(ext), proto, 64) + bytes(15) + b'\x01' \
                    + bytes(15) + b'\x02' + ext
                with self.subTest(cls=cls.__name__, status=status):
                    layer, messages = self.parse(IPv6, packet)
                    exthdr = layer.extension_headers.getlist(proto)[0]
                    self.assertIsInstance(exthdr, cls)
                    self.assertIs(exthdr.info.options[self.Option.CALIPSO].checksum_status, status)
                    self.assertEqual(len(messages), 0 if status is self.Status.VALID else 1)

    def test_every_mimic_value_is_as_unset(self) -> None:
        bad = header(option(field=b'\xbe\xef'))
        for cls in self.classes:
            unset = [self.status(cls, octets) for octets in (*HEADERS.values(), bad)]
            made = self.make(cls, domain=1, level=5)
            for mimic in ('wireshark', 'dpkt', 'scapy'):
                with self.subTest(cls=cls.__name__, mimic=mimic):
                    self.assertEqual([self.status(cls, octets, mimic=mimic)
                                      for octets in (*HEADERS.values(), bad)], unset)
                    with mock.patch.object(self.config, 'MIMIC', mimic):
                        self.assertEqual(self.make(cls, domain=1, level=5), made)


if __name__ == '__main__':
    unittest.main()
