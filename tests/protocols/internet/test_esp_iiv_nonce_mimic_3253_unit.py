# -*- coding: utf-8 -*-
"""GitHub issue #3253: ESP's implicit IV nonce under ``PCAPKIT_MIMIC``.

=========================== ================================================================
Class                       Pins
=========================== ================================================================
``NonceTests``              the nonce of ``ENCR_AES_GCM_16_IIV`` and
                            ``ENCR_CHACHA20_POLY1305_IIV`` under ESN: RFC 8750 s4 Figure 2's
                            full 64 bits unset and under ``dpkt`` and ``scapy``; under
                            ``wireshark``, the salt, four zero octets and the Sequence
                            Number field, as ``dissect_esp`` in Wireshark's
                            ``epan/dissectors/packet-ipsec.c`` (release-4.6 to release-5.0)
                            builds it; ``ENCR_AES_CCM_8_IIV`` on Figure 2 under every value
=========================== ================================================================

RFC 8750 publishes no vector, so each packet is sealed here by cryptography's
primitives from the RFC's or Wireshark's nonce layout and RFC 4106 s5's or RFC 7634
s2.1's associated data, independently of pcapkit. The value is patched where the reader
looks it up, as ``config.MIMIC``.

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
    from typing import Any, Callable, Iterator, Optional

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

#: The SPI every packet below carries.
SPI = 0x3253

#: A full sequence number whose high-order 32 bits are not zero.
FULL = (0x8750 << 32) | 0x1000

#: The suites ``dissect_esp`` builds an implicit IV nonce for.
WIRESHARK_SUITES = ('ENCR_AES_GCM_16_IIV', 'ENCR_CHACHA20_POLY1305_IIV')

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


def suite(name: str) -> 'tuple[bytes, bytes, Callable[[bytes], Any]]':
    """The key, the salt and the cryptography primitive of an implicit IV suite."""
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, ChaCha20Poly1305

    return {
        'ENCR_AES_CCM_8_IIV': (bytes(range(16)), bytes(range(0xa0, 0xa3)),
                               lambda key: AESCCM(key, tag_length=8)),
        'ENCR_AES_GCM_16_IIV': (bytes(range(16)), bytes(range(0xa0, 0xa4)), AESGCM),
        'ENCR_CHACHA20_POLY1305_IIV': (bytes(range(32)), bytes(range(0xa0, 0xa4)),
                                       ChaCha20Poly1305),
    }[name]


def sealed(name: str, full: int, iv: bytes, *, esn: bool = True) -> bytes:
    """An ESP packet under ``name`` whose nonce is its salt and ``iv``.

    The associated data is the SPI and the sequence number, its high-order 32 bits
    between them under ESN [RFC 4106 s5, RFC 4309 s5, RFC 7634 s2.1].

    """
    key, salt, primitive = suite(name)
    header = struct.pack('!II', SPI, full % SUBSPACE)
    high = struct.pack('!I', full // SUBSPACE) if esn else b''
    return header + primitive(key).encrypt(salt + iv, TRAILER, header[:4] + high + header[4:])


def rfc8750(name: str, full: int, *, esn: bool = True) -> bytes:
    """Sealed under RFC 8750 s4: the IV is the 64-bit number, Figure 1 zero-extending it."""
    return sealed(name, full, full.to_bytes(8, 'big'), esn=esn)


def wireshark(name: str, full: int, *, esn: bool = True) -> bytes:
    """Sealed as ``dissect_esp`` decrypts it: four zero octets, then the field alone."""
    return sealed(name, full, bytes(4) + (full % SUBSPACE).to_bytes(4, 'big'), esn=esn)


def association(name: str, full: int = FULL, *, esn: bool = True) -> 'Any':
    """An SA under ``name`` that places a packet at ``full`` both ways.

    ``T`` is the number before it, so RFC 4303 Appendix A2.2 infers its high-order
    bits by case A, and ``seqh`` holds them, which ``wireshark`` reads (#3229).

    """
    from pcapkit.protocols.internet.esp.protocol import SecurityAssociation

    key, salt, _ = suite(name)
    if not esn:
        return SecurityAssociation(spi=SPI, encryption=name, encryption_key=key + salt)
    return SecurityAssociation(spi=SPI, encryption=name, encryption_key=key + salt, esn=True,
                               seq=full - 1, seqh=full // SUBSPACE)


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


def build(name: str, full: int = FULL, *, esn: bool = True) -> 'Any':
    """Build the packet at ``full`` under a fresh SA for ``name``."""
    from pcapkit.const.reg.transtype import TransType
    from pcapkit.protocols.internet.esp.protocol import ESP

    return ESP.from_fields(spi=SPI, seq=full % SUBSPACE, esn=full if esn else None,
                           next=TransType.IPv4, encrypt=True, payload=INNER_TCP,
                           context=registry(association(name, full, esn=esn)))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
class NonceTests(unittest.TestCase):
    """Which nonce an implicit IV suite seals and opens a packet under, by value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_each_value_opens_its_engines_packet(self) -> None:
        """Unset, ``dpkt`` and ``scapy`` open Figure 2's packet; ``wireshark`` opens its own."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        for name in WIRESHARK_SUITES:
            packets = {'rfc8750': rfc8750(name, FULL), 'wireshark': wireshark(name, FULL)}
            # under ESN with a non-zero high word, the two nonces seal apart
            self.assertEqual(packets['rfc8750'][:8], packets['wireshark'][:8])
            self.assertNotEqual(packets['rfc8750'][8:], packets['wireshark'][8:])
            for value in VALUES:
                opens = 'wireshark' if value == 'wireshark' else 'rfc8750'
                for layout, packet in packets.items():
                    with self.subTest(name=name, value=value, layout=layout), mimic(value):
                        info = parse(packet, registry(association(name))).info
                        self.assertEqual(info.esn, FULL)
                        if layout == opens:
                            self.assertIs(info.status, ESPStatus.DECRYPTED)
                            self.assertEqual(info.plaintext, INNER_TCP)
                        elif value == 'wireshark' and name == 'ENCR_AES_GCM_16_IIV':
                            # #3262: no tag is checked, so the trailer refuses the keystream
                            self.assertIs(info.status, ESPStatus.DECRYPT_FAILED)
                        else:
                            self.assertIs(info.status, ESPStatus.AUTH_FAILED)

    def test_each_value_builds_its_engines_packet(self) -> None:
        """``wireshark`` moves only a non-zero high word, and never AES-CCM's (it has none)."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        low = FULL % SUBSPACE
        cases = [(name, full, esn) for name in WIRESHARK_SUITES + ('ENCR_AES_CCM_8_IIV',)
                 for full, esn in ((FULL, True), (low, True), (low, False))]
        for name, full, esn in cases:
            for value in VALUES:
                moved = value == 'wireshark' and name in WIRESHARK_SUITES
                expected = (wireshark if moved else rfc8750)(name, full, esn=esn)
                with self.subTest(name=name, full=f'{full:016x}', esn=esn, value=value), \
                        mimic(value):
                    built = build(name, full, esn=esn)
                    self.assertEqual(bytes(built), expected)
                    self.assertIs(built.info.status, ESPStatus.DECRYPTED)
                    self.assertEqual(built.info.plaintext, INNER_TCP)
        # the nonces agree but for the high word
        for name in WIRESHARK_SUITES:
            with self.subTest(name=name, agree=True):
                self.assertEqual(rfc8750(name, low), wireshark(name, low))
                self.assertEqual(rfc8750(name, low, esn=False), wireshark(name, low, esn=False))

    def test_round_trip_under_wireshark(self) -> None:
        """make -> parse -> rebuild, byte for byte, the packet ``dissect_esp`` would open."""
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus

        for name in WIRESHARK_SUITES:
            packet = wireshark(name, FULL)
            with self.subTest(name=name), mimic('wireshark'):
                built = build(name)
                self.assertEqual(bytes(built), packet)

                context = registry(association(name))
                parsed = parse(packet, context)
                self.assertIs(parsed.info.status, ESPStatus.DECRYPTED)
                self.assertEqual(parsed.info, built.info)
                rebuilt = ESP.from_data(parsed.info, context=context)
                self.assertEqual(bytes(rebuilt), packet)
                self.assertEqual(rebuilt.info, parsed.info)
                self.assertEqual(bytes(ESP.from_data(parsed.info)), packet)

    def test_the_sa_methods_take_the_same_nonce(self) -> None:
        """``encrypt`` and ``decrypt`` themselves, which ``make`` and ``read`` call."""
        for name in WIRESHARK_SUITES:
            for value in VALUES:
                packet = (wireshark if value == 'wireshark' else rfc8750)(name, FULL)
                body, icv = packet[8:-16], packet[-16:]
                with self.subTest(name=name, value=value), mimic(value):
                    sa = association(name)
                    self.assertEqual(sa.encrypt(SPI, FULL, TRAILER), (body, icv))
                    self.assertEqual(sa.decrypt(SPI, FULL, body, icv), TRAILER)


if __name__ == '__main__':
    unittest.main()
