# -*- coding: utf-8 -*-
"""GitHub issue #3265: ESP's high-order sequence number bits under ``PCAPKIT_MIMIC=scapy``.

=========================== ================================================================
Class                       Pins
=========================== ================================================================
``HighBitsTests``           ``SecurityAssociation.extend`` under ``scapy``: ``seqh`` as is,
                            whatever ``T``, ``window`` and ``first``, as
                            ``SecurityAssociation._decrypt_esp`` in Scapy's
                            ``scapy/layers/ipsec.py`` takes ``esn or self.esn``
``CaptureTests``            parsed and built packets under HMAC-SHA2-256-128, the ICV
                            recomputed here by ``hmac``: every packet under ``seqh``, a
                            construction without ``esn`` under it too, an ``esn`` given kept
``CombinedModeTests``       AES-GCM: RFC 4106 s5's associated data carries ``seqh``, the
                            packets sealed here by cryptography
``ScapyTests``              Scapy's own ``SecurityAssociation`` with ``esn_en`` set: pcapkit
                            opens and builds its packets byte for byte, and it opens pcapkit's
=========================== ================================================================

The value is patched where the readers look it up, as ``config.MIMIC``.

"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import importlib.util
import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): a process variable's switch at one site; the site's round trips
#: without it run on every leg from ``test_esp_esn_2963_unit``.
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
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: One subspace of sequence numbers, 2**32.
SUBSPACE = 1 << 32

#: The values that leave the site on RFC 4303 Appendix A2.2.
RFC_VALUES = (None, 'dpkt')

#: The other values of the switch, unset first.
OTHER_VALUES = RFC_VALUES + ('wireshark',)

#: The SPI every packet below carries.
SPI = 0x3265

#: HMAC-SHA2-256-128's key.
HMAC_KEY = bytes(range(32))

#: AES-GCM-16's key and salt, and the explicit IV of every packet under it.
GCM_KEY, GCM_SALT, GCM_IV = bytes(range(16)), bytes(range(0xa0, 0xa4)), bytes(range(8))

#: Inner IPv4/TCP datagram the packets protect.
INNER_TCP = bytes.fromhex('45000028000100004006f97ec0a80101c0a80102'
                          '0014005000000000000000005002200000000000')

#: The plaintext: the datagram, RFC 4303 s2.4's padding to 4 octets, Pad Length 2 and
#: Next Header 4.
TRAILER = INNER_TCP + bytes([1, 2, 2, 4])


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
    header = struct.pack('!II', SPI, full % SUBSPACE)
    high = struct.pack('!I', full // SUBSPACE)
    return header + TRAILER + hmac.new(key, header + TRAILER + high, hashlib.sha256).digest()[:16]


def gcm_packet(full: int) -> bytes:
    """An AES-GCM-16 ESP packet under ESN, its high-order bits in the associated data.

    The nonce is the salt and the explicit IV, and the associated data the SPI, the
    high-order and then the low-order sequence number [RFC 4106 s4, s5].

    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    header = struct.pack('!II', SPI, full % SUBSPACE)
    aad = header[:4] + struct.pack('!I', full // SUBSPACE) + header[4:]
    return header + GCM_IV + AESGCM(GCM_KEY).encrypt(GCM_SALT + GCM_IV, TRAILER, aad)


def association(**kwargs: 'Any') -> 'Any':
    """An ESN SA for :data:`SPI` under HMAC-SHA2-256-128."""
    from pcapkit.protocols.internet.esp.protocol import SecurityAssociation

    return SecurityAssociation(spi=SPI, integrity='HMAC_SHA2_256_128', integrity_key=HMAC_KEY,
                               esn=True, **kwargs)


def gcm_association(**kwargs: 'Any') -> 'Any':
    """An ESN SA for :data:`SPI` under AES-GCM-16."""
    from pcapkit.protocols.internet.esp.protocol import SecurityAssociation

    return SecurityAssociation(spi=SPI, encryption='AES_GCM_16',
                               encryption_key=GCM_KEY + GCM_SALT, esn=True, **kwargs)


def registry(sa: 'Any') -> 'Any':
    """A context registry holding ``sa`` alone."""
    from pcapkit.corekit.context import ContextRegistry
    from pcapkit.protocols.internet.esp.protocol import ESPContext

    return ContextRegistry.make(ESPContext(sa))


def parse(packet: bytes, context: 'Any') -> 'Any':
    """Parse ``packet`` as ESP under ``context``, its warnings silenced."""
    from pcapkit.protocols.internet.esp.protocol import ESP

    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        return ESP(packet, len(packet), context=context)


def build(seq: int, context: 'Any', **kwargs: 'Any') -> 'Any':
    """Protect :data:`INNER_TCP` at ``seq`` under ``context``."""
    from pcapkit.const.reg.transtype import TransType
    from pcapkit.protocols.internet.esp.protocol import ESP

    return ESP.from_fields(spi=SPI, seq=seq, next=TransType.IPv4, encrypt=True,
                           payload=INNER_TCP, context=context, **kwargs)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class HighBitsTests(unittest.TestCase):
    """Which subspace :meth:`SecurityAssociation.extend` puts a packet in under ``scapy``."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_seqh_whatever_t_window_and_first(self) -> None:
        """RFC 4303 Appendix A2.2 would put a field below ``T``'s window in subspace 10."""
        sa = association(seq=(9 << 32) | 1000, window=1, seqh=5)
        with mimic('scapy'):
            for seq in (0, 1000 - 64, 999, 1000, 0xFFFFFFFF):
                for first in (0, 0x10, 0x10000):
                    with self.subTest(seq=seq, first=first):
                        self.assertEqual(sa.extend(seq, first=first), (5 << 32) | seq)

    def test_a_zero_seqh_is_taken_too(self) -> None:
        """Scapy's ``esn`` defaults to 0, and 0 is used, never inferred from ``T``."""
        sa = association(seq=(9 << 32) | 1000)
        with mimic('scapy'):
            self.assertEqual(sa.extend(1000), 1000)
            self.assertEqual(association(seqh=0xFFFFFFFF).extend(0xFFFFFFFF), (1 << 64) - 1)

    def test_an_authentic_packet_moves_nothing(self) -> None:
        """``T`` still advances, but Scapy keeps no state for the high-order bits to follow."""
        sa = association(seqh=5)
        with mimic('scapy'):
            sa.advance((5 << 32) | 0xFFFFFFFF)
            self.assertEqual(sa.seq, (5 << 32) | 0xFFFFFFFF)
            self.assertEqual(sa.extend(1), (5 << 32) | 1)

    def test_without_esn_the_field_is_the_number(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import SecurityAssociation
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic('scapy'):
            self.assertEqual(SecurityAssociation(spi=SPI).extend(7), 7)
            with self.assertRaises(ProtocolError) as ctx:
                association(seqh=5).extend(SUBSPACE)
        self.assertEqual(str(ctx.exception),
                         f'ESP: invalid sequence number: {SUBSPACE} does not fit in 32 bits')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class CaptureTests(unittest.TestCase):
    """Packets parsed and built under ``scapy``, through the ICV they verify by."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_every_packet_is_processed_under_seqh(self) -> None:
        """A field near either end of the subspace, in any order, and never the next subspace."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        sa = association(seqh=3)
        context = registry(sa)
        with mimic('scapy'):
            for low in (0xFFFFFFF0, 5, 0xFFFFFFFF, 0, 0x80000000):
                full = (3 << 32) | low
                with self.subTest(full=f'{full:016x}'):
                    info = parse(null_hmac_packet(full), context).info
                    self.assertIs(info.status, ESPStatus.DECRYPTED)
                    self.assertEqual((info.seq, info.esn, info.plaintext),
                                     (low, full, INNER_TCP))
            # RFC 4303 Appendix A2.2 would now put a low field in subspace 4
            self.assertEqual(sa.seq, (3 << 32) | 0xFFFFFFFF)
            info = parse(null_hmac_packet((4 << 32) | 1), context).info
            self.assertIs(info.status, ESPStatus.AUTH_FAILED)
            self.assertEqual(info.esn, (3 << 32) | 1)

    def test_unset_infers_other_bits_from_the_same_sa(self) -> None:
        """``T`` of 0 is case B, so the field 5 is subspace 0, not ``seqh``."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        for value in RFC_VALUES:
            with self.subTest(value=value), mimic(value):
                info = parse(null_hmac_packet((3 << 32) | 5), registry(association(seqh=3))).info
                self.assertIs(info.status, ESPStatus.AUTH_FAILED)
                self.assertEqual(info.esn, 5)

    def test_a_construction_without_esn_takes_seqh(self) -> None:
        """Protected and verbatim alike, as Scapy's ``_encrypt_esp`` takes ``esn or self.esn``."""
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus

        full = (7 << 32) | 9
        packet = null_hmac_packet(full)
        context = registry(association(seqh=7))
        with mimic('scapy'):
            built = build(9, context)
            verbatim = ESP.from_fields(spi=SPI, seq=9, payload=packet[8:], context=context)
        for name, made in (('built', built), ('verbatim', verbatim)):
            with self.subTest(name=name):
                self.assertEqual(bytes(made), packet)
                self.assertIs(made.info.status, ESPStatus.DECRYPTED)
                self.assertEqual((made.info.esn, made.info.plaintext), (full, INNER_TCP))

    def test_other_values_build_without_esn_as_before(self) -> None:
        """Unset, ``dpkt`` and ``wireshark`` still take ``seq`` itself, under a high word of 0."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        for value in OTHER_VALUES:
            with self.subTest(value=value), mimic(value):
                built = build(9, registry(association(seqh=7)))
                self.assertEqual(bytes(built), null_hmac_packet(9))
                self.assertIs(built.info.status, ESPStatus.DECRYPTED)
                self.assertEqual(built.info.esn, 9)

    def test_an_esn_given_is_kept(self) -> None:
        """``esn`` is the full number, so a high word of 0 in it is no omission."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        context = registry(association(seqh=7))
        with mimic('scapy'):
            for full in ((2 << 32) | 9, 9):
                with self.subTest(full=f'{full:016x}'):
                    built = build(9, context, esn=full)
                    self.assertEqual(bytes(built), null_hmac_packet(full))
                    self.assertIs(built.info.status, ESPStatus.DECRYPTED)
                    self.assertEqual(built.info.esn, full)

    def test_round_trip(self) -> None:
        """make -> parse -> rebuild under ``scapy``, byte for byte."""
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus

        packet = null_hmac_packet((7 << 32) | 9)
        context = registry(association(seqh=7))
        with mimic('scapy'):
            built = build(9, context)
            self.assertEqual(bytes(built), packet)

            parsed = parse(packet, context)
            self.assertIs(parsed.info.status, ESPStatus.DECRYPTED)
            self.assertEqual(parsed.info, built.info)
            rebuilt = ESP.from_data(parsed.info, context=context)
            self.assertEqual(bytes(rebuilt), packet)
            self.assertEqual(rebuilt.info, parsed.info)
            self.assertEqual(bytes(ESP.from_data(parsed.info)), packet)
            self.assertEqual(parse(packet, registry(association(seqh=7))).info, parsed.info)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
class CombinedModeTests(unittest.TestCase):
    """AES-GCM's associated data carries ``seqh`` under ``scapy``, on read and on build."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_each_tag_verifies_under_seqh(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        context = registry(gcm_association(seqh=0x10))
        with mimic('scapy'):
            for low in (0xFFFFFF00, 1, 0xFFFFFFF0):
                full = (0x10 << 32) | low
                with self.subTest(full=f'{full:016x}'):
                    info = parse(gcm_packet(full), context).info
                    self.assertIs(info.status, ESPStatus.DECRYPTED)
                    self.assertEqual((info.esn, info.plaintext), (full, INNER_TCP))
            info = parse(gcm_packet((0x11 << 32) | 1), context).info
            self.assertIs(info.status, ESPStatus.AUTH_FAILED)

    def test_a_construction_without_esn_seals_under_seqh(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import ESP

        full = (0x10 << 32) | 9
        context = registry(gcm_association(seqh=0x10))
        with mimic('scapy'):
            built = build(9, context, iv=GCM_IV)
            self.assertEqual(bytes(built), gcm_packet(full))
            self.assertEqual(built.info.esn, full)
            self.assertEqual(bytes(ESP.from_data(parse(gcm_packet(full), context).info)),
                             gcm_packet(full))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class ScapyTests(unittest.TestCase):
    """Scapy's tunnel-mode ``SecurityAssociation`` and pcapkit under ``scapy`` agree."""

    #: The high-order bits, as Scapy's ``esn``, and the Sequence Number field.
    SEQH, SEQ = 0x3265, 9

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def suites(self) -> 'Iterator[tuple[str, Any, Any, dict[str, Any]]]':
        """Each suite's name, Scapy's SA, pcapkit's SA and the arguments a build takes."""
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            from scapy.layers.inet import IP
            from scapy.layers.ipsec import ESP as ScapyESP
            from scapy.layers.ipsec import SecurityAssociation as ScapySA

        common = {'tunnel_header': IP(src='192.0.2.1', dst='192.0.2.2'), 'seq_num': self.SEQ,
                  'esn_en': True, 'esn': self.SEQH}
        yield ('HMAC-SHA2-256-128',
               ScapySA(ScapyESP, spi=SPI, auth_algo='SHA2-256-128', auth_key=HMAC_KEY, **common),
               association(seqh=self.SEQH), {})
        yield ('AES-GCM-16',
               ScapySA(ScapyESP, spi=SPI, crypt_algo='AES-GCM', crypt_key=GCM_KEY + GCM_SALT,
                       **common),
               gcm_association(seqh=self.SEQH), {'iv': GCM_IV})

    def test_pcapkit_opens_and_builds_scapys_packets(self) -> None:
        """Unset, ``T`` of 0 infers a high word of 0, which Scapy's packets do not verify by."""
        from scapy.layers.inet import IP
        from scapy.layers.ipsec import ESP as ScapyESP

        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        for name, theirs, ours, kwargs in self.suites():
            packet = bytes(theirs.encrypt(IP(INNER_TCP), **kwargs)[ScapyESP])
            # before ``scapy`` authenticates a packet, which moves ``T`` to it
            with self.subTest(name=name, value=None), mimic(None):
                self.assertIs(parse(packet, registry(ours)).info.status, ESPStatus.AUTH_FAILED)
            with self.subTest(name=name), mimic('scapy'):
                info = parse(packet, registry(ours)).info
                self.assertIs(info.status, ESPStatus.DECRYPTED)
                self.assertEqual((info.esn, info.plaintext),
                                 ((self.SEQH << 32) | self.SEQ, INNER_TCP))
                self.assertEqual(bytes(build(self.SEQ, registry(ours), **kwargs)), packet)

    def test_scapy_opens_pcapkits_construction(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            from scapy.layers.inet import IP
            from scapy.layers.ipsec import ESP as ScapyESP

        for name, theirs, ours, kwargs in self.suites():
            with self.subTest(name=name):
                with mimic('scapy'):
                    built = bytes(build(self.SEQ, registry(ours), **kwargs))
                inner = theirs.decrypt(IP(src='192.0.2.1', dst='192.0.2.2') / ScapyESP(built))
                self.assertEqual(bytes(inner), INNER_TCP)


if __name__ == '__main__':
    unittest.main()
