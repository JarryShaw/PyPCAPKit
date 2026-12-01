# -*- coding: utf-8 -*-
"""GitHub issue #3229: ESP's high-order sequence number bits under ``PCAPKIT_MIMIC``.

=========================== ================================================================
Class                       Pins
=========================== ================================================================
``HighBitsTests``           ``SecurityAssociation.extend``: RFC 4303 Appendix A2.2 unset and
                            under ``dpkt``; under ``wireshark``, ``seqh`` moved by at most one
                            subspace against ``first`` with a ``0x8000`` window, as
                            ``dissect_esp`` in Wireshark's ``epan/dissectors/packet-ipsec.c``
                            moves ``sn_upper``
``FirstValidTests``         ``ESPContext.first_valid``: Wireshark's ``firstValidSN``, kept per
                            SPI under ``wireshark`` alone, a field of 0 taken for none
``CaptureTests``            parsed and built packets under HMAC-SHA2-256-128, the ICV
                            recomputed here by ``hmac``, across a subspace boundary each way
``CombinedModeTests``       AES-GCM: draft-mcgrew-gcm-test-01's packet with a Sequence Number
                            of 0, and a wrap, the packets sealed here by cryptography
=========================== ================================================================

The value is patched where the readers look it up, as ``config.MIMIC``.

"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import importlib.util
import os
import struct
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import close_extractor, reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): a process variable's switch at one site, pure Python; the site's
#: round trips without it run on every leg from ``test_esp_esn_2963_unit``.
__tier__ = 'LATEST'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)


def _cryptography_imports() -> bool:
    """Whether cryptography is installed and its compiled binding loads (#3201)."""
    if importlib.util.find_spec('cryptography') is None:
        return False
    try:
        import cryptography.hazmat.primitives.ciphers.aead  # pylint: disable=import-outside-toplevel,unused-import
    except ImportError:
        return False
    return True


HAS_CRYPTO = _cryptography_imports()

#: One subspace of sequence numbers, 2**32.
SUBSPACE = 1 << 32

#: The values that leave the site on RFC 4303 Appendix A2.2.
RFC_VALUES = (None, 'dpkt')

#: The values that keep no ``first``.
UNMARKED_VALUES = RFC_VALUES + ('scapy',)

#: The SPI every packet below carries.
SPI = 0x3229

#: HMAC-SHA2-256-128's key.
HMAC_KEY = bytes(range(32))

#: Inner IPv4/TCP datagram the packets protect.
INNER_TCP = bytes.fromhex('45000028000100004006f97ec0a80101c0a80102'
                          '0014005000000000000000005002200000000000')

#: Two outer destinations, for two SAs sharing an SPI.
DST_A, DST_B = bytes([192, 0, 2, 2]), bytes([192, 0, 2, 3])


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def null_hmac_packet(full: int, *, key: bytes = HMAC_KEY) -> bytes:
    """An ENCR_NULL ESP packet under HMAC-SHA2-256-128 and ESN, built from RFC 4303 alone.

    The ICV covers the SPI, the low-order sequence number, the body and trailer, then
    the high-order sequence number, as s3.3.2.1 step 4 orders them.

    """
    pad_len = -(len(INNER_TCP) + 2) % 4
    body = INNER_TCP + bytes(range(1, pad_len + 1)) + bytes([pad_len, 4])
    header = struct.pack('!II', SPI, full % SUBSPACE)
    high = struct.pack('!I', full // SUBSPACE)
    return header + body + hmac.new(key, header + body + high, hashlib.sha256).digest()[:16]


def ipv4(packet: bytes, dst: bytes = DST_A, ident: int = 0) -> bytes:
    """Carry an ESP packet in an IPv4 datagram to ``dst``, its header checksummed."""
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(packet), ident, 0, 64, 50, 0,
                         bytes([192, 0, 2, 1]), dst)
    words = sum(struct.unpack('!10H', header))
    words = (words & 0xFFFF) + (words >> 16)
    return header[:10] + struct.pack('!H', ~words & 0xFFFF) + header[12:] + packet


def association(**kwargs: 'Any') -> 'Any':
    """An ESN SA for :data:`SPI` under HMAC-SHA2-256-128."""
    from pcapkit.protocols.internet.esp.protocol import SecurityAssociation

    return SecurityAssociation(spi=SPI, integrity='HMAC_SHA2_256_128', integrity_key=HMAC_KEY,
                               esn=True, **kwargs)


def parse(packet: bytes, context: 'Any') -> 'Any':
    """Parse ``packet`` as ESP under ``context``, its warnings silenced."""
    from pcapkit.protocols.internet.esp.protocol import ESP

    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        return ESP(packet, len(packet), context=context)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class HighBitsTests(unittest.TestCase):
    """Which subspace :meth:`SecurityAssociation.extend` puts a packet in, by value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_unset_and_dpkt_infer_by_appendix_a2_2(self) -> None:
        """``seqh`` and ``first`` are not read: ``T`` decides, here by case A."""
        sa = association(seq=(9 << 32) | 1000, seqh=5)
        for value in RFC_VALUES:
            for seq, high in ((1000, 9), (1000 - 63, 9), (1000 - 64, 10), (0, 10)):
                with self.subTest(value=value, seq=seq), mimic(value):
                    self.assertEqual(sa.extend(seq, first=0x10000), (high << 32) | seq)

    def test_wireshark_takes_seqh_until_a_packet_authenticates(self) -> None:
        """``first`` of 0 moves nothing, whatever ``T`` and ``window`` are."""
        sa = association(seq=(9 << 32) | 1000, window=1, seqh=5)
        with mimic('wireshark'):
            for seq in (0, 1, 0x7FFF, 0x8000, 1000, 0xFFFFFFFF):
                with self.subTest(seq=seq):
                    self.assertEqual(sa.extend(seq), (5 << 32) | seq)

    def test_wireshark_moves_up_below_first_minus_the_window(self) -> None:
        """``first`` at least ``0x8000``: a field below ``first - 0x8000`` is the next subspace."""
        sa = association(seqh=5)
        with mimic('wireshark'):
            for first, seq, high in ((0x10000, 0, 6), (0x10000, 0x7FFF, 6), (0x10000, 0x8000, 5),
                                     (0x10000, 0x10000, 5), (0x10000, 0xFFFFFFFF, 5),
                                     (0x8000, 0, 5), (0xFFFFFFFF, 0xFFFF7FFE, 6),
                                     (0xFFFFFFFF, 0xFFFF7FFF, 5)):
                with self.subTest(first=first, seq=seq):
                    self.assertEqual(sa.extend(seq, first=first), (high << 32) | seq)

    def test_wireshark_moves_down_from_first_minus_the_window(self) -> None:
        """``first`` below ``0x8000``: at or above ``first - 0x8000`` mod 2**32 is the previous one."""
        sa = association(seqh=5)
        with mimic('wireshark'):
            for first, seq, high in ((0x10, 0xFFFF8010, 4), (0x10, 0xFFFFFFFF, 4),
                                     (0x10, 0xFFFF800F, 5), (0x10, 0, 5), (0x10, 0x10, 5),
                                     (0x7FFF, 0xFFFFFFFF, 4), (0x7FFF, 0xFFFFFFFE, 5),
                                     (1, 0xFFFF8001, 4), (1, 0xFFFF8000, 5)):
                with self.subTest(first=first, seq=seq):
                    self.assertEqual(sa.extend(seq, first=first), (high << 32) | seq)

    def test_wireshark_moves_modulo_two_to_the_32(self) -> None:
        """``sn_upper`` is a ``uint32_t``, so a move wraps at either end."""
        with mimic('wireshark'):
            self.assertEqual(association(seqh=0xFFFFFFFF).extend(0, first=0x10000), 0)
            self.assertEqual(association(seqh=0).extend(0xFFFFFFFF, first=1), 0xFFFFFFFFFFFFFFFF)

    def test_without_esn_the_field_is_the_number(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import SecurityAssociation

        with mimic('wireshark'):
            self.assertEqual(SecurityAssociation(spi=SPI).extend(7, first=0x10000), 7)

    def test_defaults_and_refusals(self) -> None:
        """``seqh`` defaults to Wireshark's 0, and is 32 bits under ESN, 0 without."""
        from pcapkit.protocols.internet.esp.protocol import SecurityAssociation
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertEqual(SecurityAssociation(spi=SPI).seqh, 0)
        self.assertEqual(association(seqh=0xFFFFFFFF).seqh, 0xFFFFFFFF)
        cases = (
            (lambda: association(seqh=SUBSPACE),
             f'ESP: invalid high-order sequence number: {SUBSPACE} does not fit in 32 bits'),
            (lambda: association(seqh=-1),
             'ESP: invalid high-order sequence number: -1 does not fit in 32 bits'),
            (lambda: SecurityAssociation(spi=SPI, seqh=1),
             'ESP: invalid high-order sequence number: 1 needs Extended Sequence Numbers'),
            (lambda: association().extend(0, first=SUBSPACE),
             f'ESP: invalid first valid sequence number: {SUBSPACE} does not fit in 32 bits'),
            (lambda: association().extend(0, first=-1),
             'ESP: invalid first valid sequence number: -1 does not fit in 32 bits'),
        )
        for index, (call, message) in enumerate(cases):
            with self.subTest(index=index):
                with self.assertRaises(ProtocolError) as ctx:
                    call()
                self.assertEqual(str(ctx.exception), message)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class FirstValidTests(unittest.TestCase):
    """:meth:`ESPContext.first_valid`, which :meth:`ESPContext.mark_valid` keeps."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_unset_dpkt_and_scapy_keep_nothing(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import ESPContext

        for value in UNMARKED_VALUES:
            with self.subTest(value=value), mimic(value):
                context = ESPContext()
                context.mark_valid(SPI, 9)
                self.assertEqual(context.first_valid(SPI), 0)

    def test_wireshark_keeps_the_first_per_spi(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import ESPContext

        context = ESPContext()
        with mimic('wireshark'):
            context.mark_valid(SPI, 9)
            context.mark_valid(SPI, 10)
            context.mark_valid(SPI + 1, 3)
        self.assertEqual((context.first_valid(SPI), context.first_valid(SPI + 1)), (9, 3))
        self.assertEqual(context.first_valid(SPI + 2), 0)

    def test_a_field_of_zero_is_none(self) -> None:
        """``!status->firstValidSN``: a first valid field of 0 is replaced by the next."""
        from pcapkit.protocols.internet.esp.protocol import ESPContext

        context = ESPContext()
        with mimic('wireshark'):
            context.mark_valid(SPI, 0)
            self.assertEqual(context.first_valid(SPI), 0)
            context.mark_valid(SPI, 4)
        self.assertEqual(context.first_valid(SPI), 4)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class CaptureTests(unittest.TestCase):
    """Packets parsed and built under ``wireshark``, through the ICV they verify by."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def context(self, *associations: 'Any') -> 'tuple[Any, Any]':
        from pcapkit.corekit.context import ContextRegistry
        from pcapkit.protocols.internet.esp.protocol import ESPContext

        context = ESPContext(*associations)
        return context, ContextRegistry.make(context)

    def check(self, fulls: 'tuple[int, ...]', **kwargs: 'Any') -> 'Any':
        """Parse a packet for each full number under one SA, each decoding under it."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        context, registry = self.context(association(**kwargs))
        with mimic('wireshark'):
            for full in fulls:
                with self.subTest(full=f'{full:016x}'):
                    info = parse(null_hmac_packet(full), registry).info
                    self.assertIs(info.status, ESPStatus.DECRYPTED)
                    self.assertEqual((info.seq, info.esn, info.plaintext),
                                     (full % SUBSPACE, full, INNER_TCP))
        return context

    def test_a_wrap_after_the_first_valid_packet(self) -> None:
        """``first`` high in subspace 3: a low field is subspace 4, a late high one stays 3."""
        fulls = ((3 << 32) | 0xFFFFFFF0, (3 << 32) | 0xFFFFFFFF, 4 << 32, (4 << 32) | 5,
                 (3 << 32) | 0xFFFFFFF8)
        context = self.check(fulls, seqh=3)
        self.assertEqual(context.first_valid(SPI), 0xFFFFFFF0)

    def test_a_late_packet_from_before_the_first_valid_one(self) -> None:
        """``first`` low in subspace 3: a field near 2**32 is subspace 2."""
        context = self.check(((3 << 32) | 5, (2 << 32) | 0xFFFFFFFA, (3 << 32) | 0x10), seqh=3)
        self.assertEqual(context.first_valid(SPI), 5)

    def test_unset_infers_other_bits_from_the_same_sa(self) -> None:
        """T of 0 is case B, so a field near 2**32 is subspace 2**32 - 1, not ``seqh``."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        full = (3 << 32) | 0xFFFFFFF0
        sa = association(seqh=3)
        context, registry = self.context(sa)
        info = parse(null_hmac_packet(full), registry).info
        self.assertIs(info.status, ESPStatus.AUTH_FAILED)
        self.assertEqual(info.esn, 0xFFFFFFFFFFFFFFF0)
        self.assertEqual((sa.seq, context.first_valid(SPI)), (0, 0))

    def test_an_unauthentic_packet_marks_nothing(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        context, registry = self.context(association(seqh=3))
        with mimic('wireshark'):
            info = parse(null_hmac_packet((3 << 32) | 9, key=bytes(32)), registry).info
            self.assertIs(info.status, ESPStatus.AUTH_FAILED)
            self.assertEqual(context.first_valid(SPI), 0)
            self.assertIs(parse(null_hmac_packet((3 << 32) | 10), registry).info.status,
                          ESPStatus.DECRYPTED)
        self.assertEqual(context.first_valid(SPI), 10)

    def test_first_is_kept_per_spi_whichever_sa_matched(self) -> None:
        """``esp_sequence_analysis_hash`` is keyed by SPI alone, so two SAs share ``first``."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        first, late = (3 << 32) | 0xFFFFFFF0, (4 << 32) | 2
        to_a = association(seqh=3, destination='192.0.2.2')
        to_b = association(seqh=3, destination='192.0.2.3')
        with mimic('wireshark'), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            _, shared = self.context(to_a, to_b)
            for full, dst in ((first, DST_A), (late, DST_B)):
                datagram = ipv4(null_hmac_packet(full), dst)
                esp = IPv4(datagram, len(datagram), context=shared).info.esp
                with self.subTest(full=f'{full:016x}'):
                    self.assertIs(esp.status, ESPStatus.DECRYPTED)
                    self.assertEqual(esp.esn, full)
            # B's packet alone is processed under ``seqh``
            _, alone = self.context(association(seqh=3, destination='192.0.2.3'))
            datagram = ipv4(null_hmac_packet(late), DST_B)
            esp = IPv4(datagram, len(datagram), context=alone).info.esp
            self.assertIs(esp.status, ESPStatus.AUTH_FAILED)
            self.assertEqual(esp.esn, (3 << 32) | 2)

    def test_round_trip(self) -> None:
        """make -> parse -> rebuild under ``wireshark``, byte for byte; a construction marks too."""
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus

        full = (7 << 32) | 9
        packet = null_hmac_packet(full)
        context, registry = self.context(association(seqh=7))
        with mimic('wireshark'):
            built = ESP.from_fields(spi=SPI, seq=9, esn=full, next=TransType.IPv4, encrypt=True,
                                    payload=INNER_TCP, context=registry)
            self.assertEqual(bytes(built), packet)
            self.assertIs(built.info.status, ESPStatus.DECRYPTED)
            self.assertEqual(context.first_valid(SPI), 9)

            parsed = parse(packet, registry)
            self.assertEqual(parsed.info, built.info)
            rebuilt = ESP.from_data(parsed.info, context=registry)
            self.assertEqual(bytes(rebuilt), packet)
            self.assertEqual(rebuilt.info, parsed.info)
            self.assertEqual(bytes(ESP.from_data(parsed.info)), packet)

            # a fresh context processes it under ``seqh``, as a capture's first packet
            fresh, registry = self.context(association(seqh=7))
            self.assertEqual(parse(packet, registry).info, parsed.info)
            self.assertEqual(fresh.first_valid(SPI), 9)

    def test_an_extraction(self) -> None:
        """Every frame of one extraction decodes, through the wrap and back for a late one."""
        import pcapkit
        from pcapkit.protocols.internet.esp.protocol import ESPContext, ESPStatus

        fulls = ((5 << 32) | 0xFFFFFFFE, (5 << 32) | 0xFFFFFFFF, 6 << 32, (5 << 32) | 0xFFFFFFFD,
                 (6 << 32) | 1)
        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-esn-mimic-')
        self.addCleanup(tmpdir.cleanup)
        path = os.path.join(tmpdir.name, 'esn.pcap')
        with open(path, 'wb') as file:
            # little endian, v2.4, LINKTYPE_ETHERNET
            file.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
            for index, full in enumerate(fulls):
                frame = bytes.fromhex('001122334455 66778899aabb 0800') + \
                    ipv4(null_hmac_packet(full), ident=index)
                file.write(struct.pack('<IIII', index, 0, len(frame), len(frame)) + frame)

        context = ESPContext(association(seqh=5))
        with mimic('wireshark'):
            extraction = pcapkit.extract(fin=path, context=context)
        try:
            self.assertEqual(len(extraction.frame), len(fulls))
            for frame, full in zip(extraction.frame, fulls):
                with self.subTest(full=f'{full:016x}'):
                    esp = frame.info.ethernet.ipv4.esp
                    self.assertIs(esp.status, ESPStatus.DECRYPTED)
                    self.assertEqual((esp.seq, esp.esn), (full % SUBSPACE, full))
        finally:
            close_extractor(extraction)
        self.assertEqual(context.first_valid(SPI), 0xFFFFFFFE)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
class CombinedModeTests(unittest.TestCase):
    """AES-GCM's associated data carries the same high-order bits, and its tag marks ``first``."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def context(self, sa: 'Any') -> 'tuple[Any, Any]':
        from pcapkit.corekit.context import ContextRegistry
        from pcapkit.protocols.internet.esp.protocol import ESPContext

        context = ESPContext(sa)
        return context, ContextRegistry.make(context)

    def test_mcgrew_packet_with_a_zero_field(self) -> None:
        """draft-mcgrew-gcm-test-01 s4's first ESN packet, ``seqh`` its high-order bits."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus, SecurityAssociation

        keymat = bytes.fromhex('4c80cdefbb5d10da906ac73c3613a634' '2e443b68')
        packet = bytes.fromhex(
            '00004321000000004956ed7e3b244cfefecf537e729d5b07dc30df528dd22b768d1b98736696a6fd34'
            '8509fa13ceac34cfa2436f14a3f3cf65925bf1f4a13c5d15b21e1884f5ff6247aeabb786b93bce61bc'
            '17d768fd9732459018148f6cbe722fd04796562dfdb4')
        sa = SecurityAssociation(spi=0x4321, encryption='AES_GCM_16', encryption_key=keymat,
                                 esn=True, seqh=0x87654321)
        context, registry = self.context(sa)
        with mimic('wireshark'):
            info = parse(packet, registry).info
        self.assertIs(info.status, ESPStatus.DECRYPTED)
        self.assertEqual(info.esn, 0x8765432100000000)
        self.assertEqual(context.first_valid(0x4321), 0)

    def test_a_wrap(self) -> None:
        """The tag of each packet verifies only under the subspace Wireshark gives it."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        from pcapkit.protocols.internet.esp.protocol import ESPStatus, SecurityAssociation

        key, salt, iv = bytes(range(16)), bytes(range(0xa0, 0xa4)), bytes(range(8))
        trailer = INNER_TCP + bytes([1, 2, 2, 4])
        sa = SecurityAssociation(spi=SPI, encryption='AES_GCM_16', encryption_key=key + salt,
                                 esn=True, seqh=0x10)
        context, registry = self.context(sa)
        with mimic('wireshark'):
            for full in ((0x10 << 32) | 0xFFFFFF00, (0x11 << 32) | 1, (0x10 << 32) | 0xFFFFFFF0):
                header = struct.pack('!II', SPI, full % SUBSPACE)
                aad = header[:4] + struct.pack('!I', full // SUBSPACE) + header[4:]
                packet = header + iv + AESGCM(key).encrypt(salt + iv, trailer, aad)
                with self.subTest(full=f'{full:016x}'):
                    info = parse(packet, registry).info
                    self.assertIs(info.status, ESPStatus.DECRYPTED)
                    self.assertEqual((info.esn, info.plaintext), (full, INNER_TCP))
        self.assertEqual(context.first_valid(SPI), 0xFFFFFF00)


if __name__ == '__main__':
    unittest.main()
