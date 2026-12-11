# -*- coding: utf-8 -*-
"""The CRC-16 of the CALIPSO option, in :mod:`pcapkit.corekit.checksum.crc`.

GitHub issue #2970: RFC 5570 section 5.1.7 has the CALIPSO option carry "a CRC-16
checksum as defined in Appendix C of RFC 1662", over the whole option with the
field zeroed. These tests pin :func:`crc16` against RFC 1662 Appendix C's table and
good-FCS value, the CRC-16/X-25 check value, and an independent reference built on
:func:`binascii.crc_hqx`, the same polynomial taken most significant bit first; and
the CALIPSO field helpers against the octets Linux's ``calipso_genopt`` writes,
least significant octet first.

"""
from __future__ import annotations

import binascii
import random
import unittest
import warnings

#: Test tier (#1958): exercises bytes and int edge cases of the table-driven CRC.
__tier__ = 'ALL'

#: The first and last rows of the ``fcstab`` table RFC 1662 Appendix C.2 prints.
FIRST_ROW = (0x0000, 0x1189, 0x2312, 0x329b, 0x4624, 0x57ad, 0x6536, 0x74bf)
LAST_ROW = (0x7bc7, 0x6a4e, 0x58d5, 0x495c, 0x3de3, 0x2c6a, 0x1ef1, 0x0f78)

#: A CALIPSO option of DOI 1, a compartment word and Sens Level 5, its Checksum zeroed.
OPTION = bytes.fromhex('070c' '00000001' '0105' '0000' 'aabbccdd')


def _reflect(value: int, width: int) -> int:
    """``value`` with its ``width`` bits in reverse order."""
    return int(f'{value:0{width}b}'[::-1], 2)


def reference(data: bytes) -> int:
    """The CRC-16 of ``data``, through :func:`binascii.crc_hqx` rather than a table of its own.

    RFC 1662's FCS takes each octet least significant bit first, which ``crc_hqx``
    does not, so each octet goes in reversed and the result comes out reversed;
    then it is complemented, as RFC 1662 Appendix C.2 has a sender do.

    """
    value = binascii.crc_hqx(bytes(_reflect(octet, 8) for octet in data), 0xFFFF)
    return _reflect(value, 16) ^ 0xFFFF


class CRC16Tests(unittest.TestCase):
    """:func:`crc16` is RFC 1662 Appendix C's 16-bit FCS."""

    def setUp(self) -> None:
        from pcapkit.corekit.checksum import crc

        self.crc = crc

    def test_table_is_rfc_1662s(self) -> None:
        table = self.crc._FCS16_TABLE  # pylint: disable=protected-access
        self.assertEqual(len(table), 256)
        self.assertEqual(table[:8], FIRST_ROW)
        self.assertEqual(table[-8:], LAST_ROW)

    def test_check_value(self) -> None:
        # The CRC-16/X-25 (CRC-16/IBM-SDLC) catalogue's check value.
        self.assertEqual(self.crc.crc16(b'123456789'), 0x906E)
        self.assertEqual(self.crc.crc16(b''), 0x0000)

    def test_good_fcs(self) -> None:
        # RFC 1662 Appendix C.2: the FCS over the frame and its complemented FCS,
        # least significant octet first, is PPPGOODFCS16, 0xf0b8, uncomplemented.
        rng = random.Random(2970)
        for size in (0, 1, 9, 64, 257):
            data = bytes(rng.randrange(256) for _ in range(size))
            with self.subTest(size=size):
                frame = data + self.crc.crc16(data).to_bytes(2, 'little')
                self.assertEqual(self.crc.crc16(frame) ^ 0xFFFF, 0xF0B8)

    def test_agrees_with_an_independent_reference(self) -> None:
        rng = random.Random(1662)
        for size in (1, 2, 10, 255, 257, 1500):
            data = bytes(rng.randrange(256) for _ in range(size))
            with self.subTest(size=size):
                self.assertEqual(self.crc.crc16(data), reference(data))

    def test_exported_from_the_package(self) -> None:
        from pcapkit.corekit import checksum

        for name in self.crc.__all__:
            with self.subTest(name=name):
                self.assertIs(getattr(checksum, name), getattr(self.crc, name))
                self.assertIn(name, checksum.__all__)


class CALIPSOChecksumTests(unittest.TestCase):
    """:func:`calipso_checksum` and :func:`verify_calipso`."""

    def setUp(self) -> None:
        from pcapkit.corekit.checksum import crc
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities.warnings import ChecksumWarning, ProtocolWarning

        self.crc = crc
        self.Status = ChecksumStatus
        self.ChecksumWarning = ChecksumWarning
        self.ProtocolWarning = ProtocolWarning

    def verify(self, option: bytes) -> 'tuple[object, list[tuple[type, str]]]':
        """The status of ``option``, and its ProtocolWarnings as ``(category, message)``."""
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            status = self.crc.verify_calipso('TEST', option)
        return status, [(item.category, str(item.message))
                        for item in caught if issubclass(item.category, self.ProtocolWarning)]

    def test_covers_the_option_with_the_field_zeroed(self) -> None:
        # Linux's calipso_genopt: crc = ~crc_ccitt(0xffff, calipso, len), written
        # as calipso[8] = crc & 0xff, calipso[9] = crc >> 8.
        field = reference(OPTION).to_bytes(2, 'little')
        self.assertEqual(field, bytes.fromhex('c56d'))
        self.assertEqual(self.crc.calipso_checksum(OPTION), field)
        # The field's own octets are not read.
        self.assertEqual(self.crc.calipso_checksum(OPTION[:8] + b'\xff\xff' + OPTION[10:]), field)
        # The option's type and length octets are covered.
        self.assertNotEqual(self.crc.calipso_checksum(b'\x08' + OPTION[1:]), field)

    def test_a_good_checksum_verifies(self) -> None:
        rng = random.Random(5570)
        for words in (0, 1, 2, 61):
            body = bytes(rng.randrange(256) for _ in range(4 * words))
            option = bytes([0x07, 8 + len(body)]) + OPTION[2:8] + b'\x00\x00' + body
            option = option[:8] + reference(option).to_bytes(2, 'little') + option[10:]
            with self.subTest(words=words):
                self.assertEqual(self.verify(option), (self.Status.VALID, []))

    def test_a_bad_checksum_is_invalid_and_warns(self) -> None:
        good = self.crc.calipso_checksum(OPTION)
        for field in (bytes([good[0] ^ 1, good[1]]), good[::-1], b'\x00\x00'):
            with self.subTest(field=field.hex()):
                option = OPTION[:8] + field + OPTION[10:]
                self.assertEqual(self.verify(option), (self.Status.INVALID, [
                    (self.ChecksumWarning, f'TEST: CALIPSO checksum {field.hex()} is wrong; {good.hex()} expected'),
                ]))

    def test_rebuilding_does_not_warn(self) -> None:
        from pcapkit.utilities.contextvars import rebuilding

        token = rebuilding.set(True)
        try:
            self.assertEqual(self.verify(OPTION), (self.Status.INVALID, []))
        finally:
            rebuilding.reset(token)

    def test_fewer_octets_than_the_length_counts_are_truncated(self) -> None:
        option = OPTION[:8] + self.crc.calipso_checksum(OPTION) + OPTION[10:]
        for cut in range(len(option)):
            with self.subTest(cut=cut):
                self.assertEqual(self.verify(option[:cut]), (self.Status.TRUNCATED, []))
        # Octets past the length are not covered.
        self.assertEqual(self.verify(option + b'\xff'), (self.Status.VALID, []))


if __name__ == '__main__':
    unittest.main()
