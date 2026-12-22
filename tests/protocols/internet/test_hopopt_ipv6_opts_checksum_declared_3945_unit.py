# -*- coding: utf-8 -*-
"""HOPOPT and IPv6-Opts check the CALIPSO option's checksum through a declaration.

GitHub issue #3945 (item 4) moves the option's checksum onto a
:class:`~pcapkit.corekit.checksum.spec.Checksum` each module declares for the option,
with no change in behaviour: the CRC-16 of RFC 1662 Appendix C over the whole option,
the field zeroed (:rfc:`5570#section-5.1.7`). The RFC cases are in
``test_ipv6_calipso_crc16_2970_unit``; this module pins the declarations under each
flag, beside other options, behind IPv6, at the shortest and longest Cmpt Length, and
cut at every octet. Its checksums come from that module's :func:`binascii.crc_hqx`
reference, not from :mod:`pcapkit`.

"""
from __future__ import annotations

import importlib
import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests.corekit.test_checksum_crc_2970_unit import reference

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): hand-built parse and make cases of each declaration, no capture.
__tier__ = 'ALL'

#: Each protocol's module, class name, alias, and the IPv6 Next Header carrying it.
PROTOCOLS = (
    ('pcapkit.protocols.internet.hopopt.protocol', 'HOPOPT', 'HOPOPT', 0),
    ('pcapkit.protocols.internet.ipv6_opts.protocol', 'IPv6_Opts', 'IPv6-Opts', 60),
)

#: A Pad1 and a PadN before the option, and a Tunnel Encapsulation Limit after it.
BEFORE, AFTER = b'\x00\x01\x01\x00', b'\x04\x01\x05'


def option(words: int = 1, field: 'bytes | str' = 'good', pad: bytes = b'') -> bytes:
    """A CALIPSO option of ``words`` bitmap words, its Checksum ``field``, ``'good'`` or ``'bad'``."""
    bitmap = bytes((index * 37 + 11) & 0xFF for index in range(4 * words))
    body = struct.pack('!BBIBB', 0x07, 8 + len(bitmap) + len(pad), 0x01020304, words, 7)
    good = reference(body + bytes(2) + bitmap + pad).to_bytes(2, 'little')
    if field == 'good':
        field = good
    elif field == 'bad':
        field = bytes([good[0] ^ 0x5A, good[1] ^ 0xA5])
    return body + field + bitmap + pad


def header(area: bytes) -> bytes:
    """A header of No Next Header holding ``area``, padded with a PadN to 8 octets."""
    short = (-(len(area) + 2)) % 8
    if short == 1:
        area += b'\x00'
    elif short:
        area += bytes([0x01, short - 2]) + bytes(short - 2)
    return bytes([59, (len(area) + 2) // 8 - 1]) + area


def ipv6(ext: bytes, nxt: int) -> bytes:
    """An IPv6 packet carrying ``ext`` as Next Header ``nxt``."""
    return struct.pack('!IHBB', 0x60000000, len(ext), nxt, 64) + bytes(15) + b'\x01' + bytes(15) + b'\x02' + ext


class DeclaredChecksumTests(unittest.TestCase):
    """Each module's declaration is what its CALIPSO reader and maker check."""

    def setUp(self) -> None:
        from pcapkit.const.ipv6.option import Option
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.corekit.checksum.spec import Checksum
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ChecksumWarning

        self.Option, self.Status, self.Checksum, self.IPv6 = Option, ChecksumStatus, Checksum, IPv6
        self.config, self.ChecksumWarning = config, ChecksumWarning
        self.protocols = [(importlib.import_module(module), name, alias, nxt)
                          for module, name, alias, nxt in PROTOCOLS]

    def outcome(self, parse: 'Callable[[], Any]', name: str, *, verify: bool = True) -> 'tuple[Any, list[str]]':
        """Each CALIPSO option's ``checksum_status`` in the ``name`` layer ``parse()`` gives, and the checksum warnings."""
        with mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), \
                warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            try:
                layer = parse()
                if type(layer).__name__ != name:
                    layer = next(item for item in layer.extension_headers.values() if type(item).__name__ == name)
                status = tuple(item.get('checksum_status') for item in layer.info.options.getlist(self.Option.CALIPSO))
            except Exception as error:  # pylint: disable=broad-except
                status = f'raised {error!r}'
        return status, [str(item.message) for item in caught if issubclass(item.category, self.ChecksumWarning)]

    def made(self, klass: type, compute: bool, **fields: 'Any') -> bytes:
        """The octets of a header of ``klass`` holding a CALIPSO option of ``fields``, then another option."""
        options = [(self.Option.CALIPSO, fields), (self.Option.Tunnel_Encapsulation_Limit, {'limit': 5})]
        with mock.patch.object(self.config, 'CHECKSUM_COMPUTE', compute):
            try:
                return klass.from_fields(next=59, options=options).data
            except Exception as error:  # pylint: disable=broad-except
                return f'raised {error!r}'.encode()

    def test_each_declares_the_options_checksum(self) -> None:
        from pcapkit.corekit.checksum.crc import calipso_checksum

        for module, name, _, _ in self.protocols:
            with self.subTest(name):
                spec = module._CALIPSO_CHECKSUM  # pylint: disable=protected-access
                self.assertIsInstance(spec, self.Checksum)
                self.assertEqual((spec.field, spec.algorithm.compute, spec.pseudo, spec.absent, spec.offload,
                                  spec.make), ('checksum', calipso_checksum, False, False, (), None))
                # NOTE: The header itself carries no checksum.
                self.assertFalse(hasattr(getattr(module, name), '__checksum__'))

    def test_each_checksum_is_read(self) -> None:
        for module, name, alias, nxt in self.protocols:
            klass = getattr(module, name)
            for words in (0, 1, 61):
                good = option(words)[8:10]
                cases = {
                    'good': (option(words), self.Status.VALID, []),
                    'bad': (option(words, 'bad'), self.Status.INVALID,
                            [f'{alias}: CALIPSO checksum {option(words, "bad")[8:10].hex()} is wrong; '
                             f'{good.hex()} expected']),
                    'zero': (option(words, bytes(2)), self.Status.INVALID,
                             [f'{alias}: CALIPSO checksum 0000 is wrong; {good.hex()} expected']),
                }
                for kind, (opt, status, messages) in cases.items():
                    for around, data in (('alone', header(opt)), ('between', header(BEFORE + opt + AFTER))):
                        with self.subTest(name, words=words, kind=kind, around=around):
                            self.assertEqual(self.outcome(lambda d=data: klass(d), name), ((status,), messages))
                            self.assertEqual(self.outcome(lambda d=data: klass(d), name, verify=False),
                                             ((None,), []))
                            packet = ipv6(data, nxt)
                            self.assertEqual(self.outcome(lambda p=packet: self.IPv6(p), name),
                                             ((status,), messages))

    def test_each_option_is_read_over_itself(self) -> None:
        for module, name, alias, _ in self.protocols:
            data = header(option(1) + option(2, 'bad'))
            with self.subTest(name):
                self.assertEqual(self.outcome(lambda d=data: getattr(module, name)(d), name), (
                    (self.Status.VALID, self.Status.INVALID),
                    [f'{alias}: CALIPSO checksum {option(2, "bad")[8:10].hex()} is wrong; '
                     f'{option(2)[8:10].hex()} expected'],
                ))

    def test_a_cut_is_truncated_at_every_octet(self) -> None:
        for module, name, _, _ in self.protocols:
            klass = getattr(module, name)
            for words in (0, 1):
                for field in ('good', 'bad'):
                    data = header(BEFORE + option(words, field) + AFTER)
                    start = 2 + len(BEFORE)
                    # NOTE: Cut at its first octet, the option is not there at all.
                    self.assertEqual(self.outcome(lambda d=data[:start]: klass(d), name), ((), []))
                    for size in range(start + 1, start + 10 + 4 * words):
                        with self.subTest(name, words=words, field=field, size=size):
                            cut = data[:size]
                            self.assertEqual(self.outcome(lambda d=cut: klass(d), name),
                                             ((self.Status.TRUNCATED,), []))
                            self.assertEqual(self.outcome(lambda d=cut: klass(d), name, verify=False), ((None,), []))
                            with mock.patch.object(self.config, 'CHECKSUM_VERIFY', True):
                                self.assertEqual(klass.from_data(klass(cut).info).data, cut)

    def test_a_checksum_left_out_is_computed(self) -> None:
        for module, name, _, _ in self.protocols:
            klass = getattr(module, name)
            for words, pad in ((0, b''), (1, b'\x00\x00\x00\x00'), (61, b'')):
                fields = {'domain': 0x01020304, 'level': 7, 'pad': pad}
                if words:
                    fields['bitmap'] = option(words)[10:10 + 4 * words]
                good = option(words, pad=pad)[8:10]
                with self.subTest(name, words=words, pad=len(pad)):
                    made = self.made(klass, True, **fields)
                    self.assertIn(option(words, pad=pad), made)
                    self.assertEqual(made, self.made(klass, False, checksum=good, **fields))
                    self.assertIn(option(words, bytes(2), pad), self.made(klass, False, **fields))
                    for compute in (True, False):
                        self.assertIn(option(words, b'\xbe\xef', pad),
                                      self.made(klass, compute, checksum=b'\xbe\xef', **fields))

    def test_a_hdr_ext_len_given_holds_the_computed_option(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        fields = {'domain': 0x01020304, 'level': 7, 'bitmap': option(1)[10:14]}
        for module, name, alias, _ in self.protocols:
            klass = getattr(module, name)
            with self.subTest(name):
                self.assertEqual(klass.from_fields(next=59, len=1, options=[(self.Option.CALIPSO, fields)]).data,
                                 header(option(1)))
                with self.assertRaisesRegex(ProtocolError, rf'^{alias}: Hdr Ext Len 0 declares fewer octets '
                                                           r'than the options take \(14\)$'):
                    klass.from_fields(next=59, len=0, options=[(self.Option.CALIPSO, fields)])

    def test_a_rebuild_keeps_the_checksum_read(self) -> None:
        for module, name, _, _ in self.protocols:
            klass = getattr(module, name)
            for field in ('good', 'bad', bytes(2)):
                data = header(BEFORE + option(1, field) + AFTER)
                for verify in (True, False):
                    with self.subTest(name, field=field, verify=verify), \
                            mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        layer = klass(data)
                        self.assertEqual(klass.from_data(layer.info).data, data)


if __name__ == '__main__':
    unittest.main()
