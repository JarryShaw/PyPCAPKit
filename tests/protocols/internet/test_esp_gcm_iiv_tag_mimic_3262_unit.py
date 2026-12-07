# -*- coding: utf-8 -*-
"""GitHub issue #3262: ESP's ``ENCR_AES_GCM_16_IIV`` tag under ``PCAPKIT_MIMIC``.

=========================== ================================================================
Class                       Pins
=========================== ================================================================
``UncheckedTagTests``       a read: unset and under ``dpkt`` and ``scapy``, the tag verified
                            over RFC 4106 s5's associated data (RFC 8750 s4); under
                            ``wireshark``, no associated data and no tag check, as
                            ``dissect_esp`` in Wireshark's ``epan/dissectors/packet-ipsec.c``
                            (release-4.6 to release-5.0) leaves the suite's ``icv_type``
                            unchecked, so the packet authenticates nothing and its padding is
                            held to ``strict``; every other AEAD suite checked under every value
``BuildTests``              a construction under every value still writing the tag RFC 4106
                            s5 and s6 define, and round trips byte for byte
=========================== ================================================================

Each packet is sealed here by cryptography's ``AESGCM``, independently of pcapkit, under
the nonce the value builds (#3253). The value is patched where the readers look it up, as
``config.MIMIC``.

"""
from __future__ import annotations

import contextlib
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

#: One subspace of sequence numbers, 2**32.
SUBSPACE = 1 << 32

#: Every value of the switch, unset first.
VALUES = (None, 'dpkt', 'scapy', 'wireshark')

#: The suite the issue is about.
NAME = 'ENCR_AES_GCM_16_IIV'

#: The SPI every packet below carries.
SPI = 0x3262

#: AES-128's key and RFC 4106 s4's salt.
KEY, SALT = bytes(range(16)), bytes(range(0xb0, 0xb4))

#: A full sequence number whose high-order 32 bits are not zero, and its field.
FULL = (0x4106 << 32) | 0x10000
LOW = FULL % SUBSPACE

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


def nonce(full: int, value: 'Optional[str]') -> bytes:
    """The salt and the implicit IV ``value`` builds: RFC 8750 s4's, or Wireshark's (#3253)."""
    iv = bytes(4) + (full % SUBSPACE).to_bytes(4, 'big') if value == 'wireshark' \
        else full.to_bytes(8, 'big')
    return SALT + iv


def aad(full: int, *, esn: bool) -> bytes:
    """RFC 4106 s5's associated data: the SPI, then the high word under ESN, then the field."""
    high = struct.pack('!I', full // SUBSPACE) if esn else b''
    return struct.pack('!I', SPI) + high + struct.pack('!I', full % SUBSPACE)


def sealed(full: int, value: 'Optional[str]', *, esn: bool = True,
           plaintext: bytes = TRAILER, associated: 'Optional[bytes]' = None) -> bytes:
    """An ESP packet at ``full``, sealed under the nonce ``value`` builds."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    data = aad(full, esn=esn) if associated is None else associated
    header = struct.pack('!II', SPI, full % SUBSPACE)
    return header + AESGCM(KEY).encrypt(nonce(full, value), plaintext, data)


def association(*, esn: bool = True, seq: int = FULL - 1, seqh: int = FULL // SUBSPACE,
                key: bytes = KEY, **kwargs: 'Any') -> 'Any':
    """An SA placing a packet at ``FULL``, by ``seq`` unset and by ``seqh`` as Wireshark does."""
    from pcapkit.protocols.internet.esp.protocol import SecurityAssociation

    if not esn:
        return SecurityAssociation(spi=SPI, encryption=NAME, encryption_key=key + SALT, **kwargs)
    return SecurityAssociation(spi=SPI, encryption=NAME, encryption_key=key + SALT, esn=True,
                               seq=seq, seqh=seqh, **kwargs)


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


def forgeries(full: int, value: 'Optional[str]', *, esn: bool) -> 'dict[str, bytes]':
    """Packets whose tag fails RFC 4106 s5: zeroed, and over no associated data."""
    packet = sealed(full, value, esn=esn)
    return {
        'zeroed tag': packet[:-16] + bytes(16),
        'no associated data': sealed(full, value, esn=esn, associated=b''),
    }


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
class UncheckedTagTests(unittest.TestCase):
    """Whether a read checks the suite's tag, by value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_failing_tag_opens_under_wireshark_alone(self) -> None:
        """``dissect_esp`` feeds no associated data and compares no tag; the RFC does both."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        for esn, full in ((False, LOW), (True, FULL)):
            for value in VALUES:
                for forgery, packet in forgeries(full, value, esn=esn).items():
                    with self.subTest(esn=esn, value=value, forgery=forgery), mimic(value):
                        info = parse(packet, registry(association(esn=esn))).info
                        if value == 'wireshark':
                            self.assertIs(info.status, ESPStatus.DECRYPTED)
                            self.assertEqual(info.plaintext, INNER_TCP)
                            self.assertEqual(info.icv, packet[-16:])
                        else:
                            self.assertIs(info.status, ESPStatus.AUTH_FAILED)
                            self.assertIsNone(info.plaintext)

    def test_the_sa_method_reads_no_tag(self) -> None:
        """``decrypt`` itself, which ``read`` calls: ``InvalidTag`` unless ``wireshark``."""
        from cryptography.exceptions import InvalidTag

        for value in VALUES:
            packet = forgeries(FULL, value, esn=True)['zeroed tag']
            body, icv = packet[8:-16], packet[-16:]
            with self.subTest(value=value), mimic(value):
                sa = association()
                if value == 'wireshark':
                    self.assertEqual(sa.decrypt(SPI, FULL, body, icv), TRAILER)
                else:
                    with self.assertRaises(InvalidTag):
                        sa.decrypt(SPI, FULL, body, icv)

    def test_only_this_suite_goes_unchecked(self) -> None:
        """Each other AEAD suite is checked under every value, as ``dissect_esp`` checks its own."""
        from pcapkit.const.esp.cipher import Cipher
        from pcapkit.const.esp.integrity import Integrity
        from pcapkit.protocols.internet.esp.protocol import (CIPHER_SUITES, ESPStatus,
                                                             SecurityAssociation)

        for cipher, suite in CIPHER_SUITES.items():
            integrity = Integrity.AUTH_HMAC_SHA2_256_128 if cipher is Cipher.ENCR_AES_CTR \
                else Integrity.NONE
            separate = integrity is not Integrity.NONE
            keymat = bytes(suite.key_sizes[0] + suite.salt_length)
            # an explicit IV, then two blocks of ciphertext and a zero tag
            packet = struct.pack('!II', SPI, 1) + bytes(range(suite.iv_length + 32)) \
                + bytes(suite.icv_length)
            for value in VALUES:
                unchecked = value == 'wireshark' and cipher is Cipher.ENCR_AES_GCM_16_IIV
                with self.subTest(cipher=cipher.name, value=value), mimic(value):
                    sa = SecurityAssociation(spi=SPI, encryption=cipher, encryption_key=keymat,
                                             integrity=integrity,
                                             integrity_key=bytes(32 if separate else 0))
                    self.assertIs(sa.authenticated,
                                  (suite.is_aead and not unchecked) or separate)
                    if suite.is_aead and not unchecked:
                        info = parse(packet, registry(sa)).info
                        self.assertIs(info.status, ESPStatus.AUTH_FAILED)

    def test_an_unchecked_packet_authenticates_nothing(self) -> None:
        """No ``advance`` and no ``mark_valid``: ``dissect_esp`` sets no ``firstValidSN`` here."""
        from pcapkit.corekit.context import ContextRegistry
        from pcapkit.protocols.internet.esp.protocol import ESPContext, ESPStatus

        for value in VALUES:
            with self.subTest(value=value), mimic(value):
                sa = association()
                context = ESPContext(sa)
                info = parse(sealed(FULL, value), ContextRegistry.make(context)).info
                self.assertIs(info.status, ESPStatus.DECRYPTED)
                # ``first_valid`` keeps a field under ``wireshark`` alone, and none here
                expected = FULL - 1 if value == 'wireshark' else FULL
                self.assertEqual((sa.seq, context.first_valid(SPI)), (expected, 0))

        # #3229: ``sn_upper`` moves only against a packet that authenticated, so a field in
        # the next subspace, below ``firstValidSN - 0x8000``, stays in ``seqh``'s
        late = (FULL // SUBSPACE + 1) * SUBSPACE + 0x100
        with mimic('wireshark'):
            context = registry(association())
            for full in (FULL, late):
                info = parse(sealed(full, 'wireshark'), context).info
                with self.subTest(full=f'{full:016x}'):
                    self.assertIs(info.status, ESPStatus.DECRYPTED)
                    self.assertEqual(info.esn, (FULL // SUBSPACE) * SUBSPACE + full % SUBSPACE)
                    self.assertEqual(info.plaintext, INNER_TCP)

    def test_a_wrong_key_falls_to_the_trailer(self) -> None:
        """Unchecked, the trailer is the only wrong-key signal, as for an unauthenticated SA."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        wrong = bytes(range(1, 17))
        for value in VALUES:
            with self.subTest(value=value), mimic(value):
                info = parse(sealed(FULL, value), registry(association(key=wrong))).info
                if value == 'wireshark':
                    self.assertIs(info.status, ESPStatus.DECRYPT_FAILED)
                    self.assertIn('the encryption key is most likely wrong', info.error)
                else:
                    self.assertIs(info.status, ESPStatus.AUTH_FAILED)

    def test_the_padding_is_held_to_strict(self) -> None:
        """Zero padding refuses under ``strict`` once nothing authenticates the packet."""
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus
        from pcapkit.utilities.warnings import ProtocolWarning

        packets = {value: sealed(FULL, value, plaintext=INNER_TCP + bytes([0, 0, 2, 4]))
                   for value in VALUES}
        for value in VALUES:
            for strict in (True, False):
                with self.subTest(value=value, strict=strict), mimic(value):
                    context = registry(association(strict=strict))
                    if value == 'wireshark' and strict:
                        info = parse(packets[value], context).info
                        self.assertIs(info.status, ESPStatus.DECRYPT_FAILED)
                        self.assertIn('invalid padding', info.error)
                        continue
                    with self.assertWarnsRegex(ProtocolWarning, 'invalid padding'):
                        info = ESP(packets[value], len(packets[value]), context=context).info
                    self.assertIs(info.status, ESPStatus.DECRYPTED)
                    self.assertEqual(info.padding, bytes(2))
                    self.assertEqual(info.plaintext, INNER_TCP)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
class BuildTests(unittest.TestCase):
    """A construction writes the tag under every value, and round trips."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_construction_writes_the_tag(self) -> None:
        """make: the tag RFC 4106 s5 and s6 define, over the nonce the value builds."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus

        for esn, full in ((False, LOW), (True, FULL)):
            for value in VALUES:
                with self.subTest(esn=esn, value=value), mimic(value):
                    built = ESP.from_fields(spi=SPI, seq=full % SUBSPACE,
                                            esn=full if esn else None, next=TransType.IPv4,
                                            encrypt=True, payload=INNER_TCP,
                                            context=registry(association(esn=esn)))
                    packet = bytes(built)
                    self.assertEqual(packet, sealed(full, value, esn=esn))
                    self.assertEqual(AESGCM(KEY).decrypt(nonce(full, value), packet[8:],
                                                         aad(full, esn=esn)), TRAILER)
                    self.assertIs(built.info.status, ESPStatus.DECRYPTED)
                    self.assertEqual(built.info.plaintext, INNER_TCP)

    def test_round_trip_under_wireshark(self) -> None:
        """parse -> rebuild, byte for byte, a packet whose tag fails and one whose tag holds."""
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus

        packets = dict(forgeries(FULL, 'wireshark', esn=True),
                       sealed=sealed(FULL, 'wireshark'))
        for kind, packet in packets.items():
            with self.subTest(kind=kind), mimic('wireshark'):
                context = registry(association())
                parsed = parse(packet, context)
                self.assertIs(parsed.info.status, ESPStatus.DECRYPTED)
                rebuilt = ESP.from_data(parsed.info, context=context)
                self.assertEqual(bytes(rebuilt), packet)
                self.assertEqual(rebuilt.info, parsed.info)
                self.assertEqual(bytes(ESP.from_data(parsed.info)), packet)


if __name__ == '__main__':
    unittest.main()
