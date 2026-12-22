# -*- coding: utf-8 -*-
"""IPv4 checks its header checksum through ``__checksum__``.

GitHub issue #3945 (item 4) moves the header checksum onto
:class:`~pcapkit.corekit.checksum.spec.Checksum`, with no change in behaviour: the
Internet checksum of the header alone, options and padding included
(:rfc:`791#section-3.1`), a zero one read as header checksum offload's. The captured
cases are in ``test_ipv4_checksum_2472_unit``; this module pins the declaration under
each flag, with and without options, in a fragment, under each Total Length shape, and
cut at every octet of the header. Its checksums are summed here, not by :mod:`pcapkit`.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-built parse and make cases of the declaration, no capture.
__tier__ = 'ALL'


def internet(data: bytes) -> int:
    """The Internet checksum of ``data`` (RFC 1071)."""
    data += bytes(len(data) % 2)
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


#: A UDP header and its data, which port 9 leaves raw.
UDP = struct.pack('!HHHH', 9, 9, 12, 0) + b'data'

#: Options of a header with IHL 8: two NOPs, a one-slot Record Route, an EOOL and padding.
OPTIONS = b'\x01\x01' + bytes((7, 7, 4)) + bytes(4) + b'\x00' + b'\xaa\xbb'


def ipv4(checksum: 'int | str' = 'good', *, options: bytes = b'', total: 'int | None' = None,
         flags: int = 0, payload: bytes = UDP) -> bytes:
    """An IPv4 datagram carrying ``payload``, its checksum ``checksum`` or right if ``'good'``."""
    size = 20 + len(options)
    head = struct.pack('!BBHHHBBH4s4s', 0x40 | size // 4, 0, size + len(payload) if total is None else total,
                       0x1234, flags, 64, 17, 0, bytes((192, 0, 2, 1)), bytes((198, 51, 100, 2))) + options
    value = internet(head) if checksum == 'good' else checksum
    return head[:10] + int(value).to_bytes(2, 'big') + head[12:] + payload


class DeclaredChecksumTests(unittest.TestCase):
    """The declaration is what ``read()`` and ``make()`` check."""

    def setUp(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.corekit.checksum.spec import INTERNET, Checksum, Offload
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ChecksumWarning

        self.Checksum, self.INTERNET, self.Offload = Checksum, INTERNET, Offload
        self.Status, self.ChecksumWarning, self.config, self.IPv4 = ChecksumStatus, ChecksumWarning, config, IPv4

    def outcome(self, octets: bytes, *, verify: bool = True) -> 'tuple[Any, list[str]]':
        """The ``checksum_status`` and checksum warnings a parse of ``octets`` gives."""
        with mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), \
                warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            status = self.IPv4(octets).info.get('checksum_status')
        return status, [str(item.message) for item in caught if issubclass(item.category, self.ChecksumWarning)]

    def made(self, compute: bool, **fields: 'Any') -> bytes:
        """The octets IPv4 builds from ``fields``."""
        from pcapkit.const.ipv4.option_number import OptionNumber

        if fields.pop('options', False):
            fields.update(options=[(OptionNumber.NOP, {}), (OptionNumber.NOP, {}), (OptionNumber.RR, {'counts': 1}),
                                   (OptionNumber.EOOL, {})], padding=b'\xaa\xbb')
        # NOTE: A Total Length of 0 warns as TSO's, which test_ipv4_total_length_anomaly_3361_unit pins.
        with mock.patch.object(self.config, 'CHECKSUM_COMPUTE', compute), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            return self.IPv4.from_fields(src='192.0.2.1', dst='198.51.100.2', ttl=64, id=0x1234,
                                         protocol=17, **fields).data

    def test_declares_its_checksum(self) -> None:
        spec = vars(self.IPv4).get('__checksum__')
        self.assertIsInstance(spec, self.Checksum)
        self.assertEqual((spec.field, spec.algorithm, spec.pseudo, spec.absent, spec.offload),
                         ('chksum', self.INTERNET, False, False, (self.Offload.ZERO,)))
        self.assertIs(spec.read, spec.make)

    def test_reads_each_checksum(self) -> None:
        for name, options in (('plain', b''), ('options', OPTIONS)):
            good = ipv4(options=options)
            wrong = internet(good[:10] + bytes(2) + good[12:20 + len(options)])
            cases = {
                'good': (good, self.Status.VALID, []),
                'bad': (ipv4(wrong ^ 0x0101, options=options), self.Status.INVALID,
                        [f'IPv4: checksum {wrong ^ 0x0101:#06x} is wrong; {wrong:#06x} expected']),
                'zero': (ipv4(0, options=options), self.Status.NOT_COMPUTED, []),
            }
            for case, (octets, status, messages) in cases.items():
                with self.subTest(name, case=case):
                    self.assertEqual(self.outcome(octets), (status, messages))
                    self.assertEqual(self.outcome(octets, verify=False), (None, []))

    def test_reads_the_header_in_each_shape(self) -> None:
        # NOTE: The header alone, so neither a fragment, its Total Length nor a payload octet moves it.
        shapes = {
            'payload led by 0xff': {'payload': b'\xff' + UDP[1:]},
            'first fragment': {'flags': 0x2000},
            'later fragment': {'flags': 1, 'payload': UDP[:8]},
            'TSO': {'total': 0},
            'short of its payload': {'total': 24},
            'past its payload': {'total': 60},
        }
        for name, shape in shapes.items():
            for options in (b'', OPTIONS):
                with self.subTest(name, options=bool(options)):
                    self.assertEqual(self.outcome(ipv4(options=options, **shape))[0], self.Status.VALID)
                    self.assertEqual(self.outcome(ipv4(0x1234, options=options, **shape))[0], self.Status.INVALID)

    def test_reads_a_cut_at_every_octet(self) -> None:
        # NOTE: Over the octets captured, the field zero-filled where the cut takes it.
        for options in (b'', OPTIONS):
            for checksum in ('good', 0x1234, 0):
                octets = ipv4(checksum, options=options)
                for size in range(1, 21 + len(options)):
                    cut = octets[:size]
                    field = (cut[10:12] + bytes(2))[:2]
                    if internet(cut) == 0:
                        expected = (self.Status.VALID, [])
                    elif field == bytes(2):
                        expected = (self.Status.NOT_COMPUTED, [])
                    else:
                        value = int.from_bytes(field, 'big')
                        right = internet(cut[:10] + bytes(2) + cut[12:])
                        message = f'IPv4: checksum {value:#06x} is wrong; {right:#06x} expected'
                        expected = (self.Status.INVALID, [message])
                    with self.subTest(options=bool(options), checksum=checksum, size=size):
                        self.assertEqual(self.outcome(cut), expected)

    def test_reads_no_checksum_of_another_version(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        octets = b'\x60' + ipv4()[1:]
        with mock.patch.object(self.config, 'CHECKSUM_VERIFY', True), warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            with self.assertRaisesRegex(ProtocolError, r'^\[IPv4\] invalid version: 6$'):
                self.IPv4(octets)
        self.assertEqual([str(item.message) for item in caught], [])

    def test_computes_a_checksum_left_out(self) -> None:
        shapes = {
            'plain': {},
            'payload led by 0xff': {'payload': b'\xff' + UDP[1:]},
            'fragment': {'mf': True},
            'TSO': {'total_length': 0},
            'past its payload': {'total_length': 60},
            'short of its payload': {'total_length': 4, 'payload': UDP[:4], 'trailer': UDP[4:]},
        }
        for name, shape in shapes.items():
            for options in (False, True):
                with self.subTest(name, options=options):
                    fields = {'payload': UDP, **shape}
                    if name == 'short of its payload':
                        fields['total_length'] += 28 if options else 20
                    octets = self.made(True, options=options, **fields)
                    size = (octets[0] & 0x0F) * 4
                    self.assertEqual(size > 20, options)
                    self.assertEqual(int.from_bytes(octets[10:12], 'big'),
                                     internet(octets[:10] + bytes(2) + octets[12:size]))
                    self.assertEqual(self.made(False, options=options, **fields)[10:12], bytes(2))
                    for compute in (True, False):
                        self.assertEqual(self.made(compute, options=options, checksum=b'\xbe\xef', **fields)[10:12],
                                         b'\xbe\xef')

    def test_rebuilds_as_parsed(self) -> None:
        for octets in (ipv4(), ipv4(0x1234), ipv4(0), ipv4(options=OPTIONS), ipv4(0x1234, options=OPTIONS)):
            for verify in (True, False):
                for compute in (True, False):
                    with self.subTest(octets=octets.hex(), verify=verify, compute=compute), \
                            mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), \
                            mock.patch.object(self.config, 'CHECKSUM_COMPUTE', compute), \
                            warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        self.assertEqual(self.IPv4.from_data(self.IPv4(octets).info).data, octets)


if __name__ == '__main__':
    unittest.main()
