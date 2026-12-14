# -*- coding: utf-8 -*-
"""GitHub issue #3670: an ``icv_length`` override longer than what the algorithm gives.

RFC 4302 s2.6 and RFC 4303 s2.8 leave the ICV's length to the algorithm, so an
override past the algorithm's output cannot match any packet: AH and a separate ESP
integrity algorithm computed an ICV shorter than the one they read, and an AES-GCM
tag past 16 octets made ``ESP.make`` raise :exc:`ValueError`.

======================= ===================================================================
Class                   Pins
======================= ===================================================================
``MacLengthTests``      ``IntegritySuite.mac_length``: each MAC's untruncated output
``AHTests``             ``AHAssociation`` takes up to the MAC's output, and no more
``ESPTests``            ``SecurityAssociation`` likewise, and up to an AEAD suite's own
                        ICV; an SA computing no ICV takes any length
======================= ===================================================================

Each accepted override at the cap is checked against an HMAC computed with
:mod:`hmac`, independently of pcapkit.

"""
from __future__ import annotations

import hmac
import importlib.util
import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)


def _cryptography_imports() -> bool:
    """Whether cryptography is installed and its compiled binding loads (#3201)."""
    if importlib.util.find_spec('cryptography') is None:
        return False
    try:
        import cryptography.hazmat.primitives.cmac  # pylint: disable=import-outside-toplevel,unused-import
    except ImportError:
        return False
    return True


HAS_CRYPTO = _cryptography_imports()

#: Each integrity transform's untruncated MAC, in octets: an HMAC's hash output
#: (RFC 2104 s2, RFC 4868 s2.1), and AES-XCBC-MAC's and AES-CMAC's 128-bit block
#: (RFC 3566 s4.3, RFC 4493 s2.4).
MAC_LENGTHS = {
    'AUTH_HMAC_SHA1_96': 20,
    'AUTH_AES_XCBC_96': 16,
    'AUTH_AES_CMAC_96': 16,
    'AUTH_HMAC_SHA2_256_128': 32,
    'AUTH_HMAC_SHA2_384_192': 48,
    'AUTH_HMAC_SHA2_512_256': 64,
}

#: The HMACs among them, and the :mod:`hashlib` hash each runs.
HMACS = {
    'AUTH_HMAC_SHA1_96': 'sha1',
    'AUTH_HMAC_SHA2_256_128': 'sha256',
    'AUTH_HMAC_SHA2_384_192': 'sha384',
    'AUTH_HMAC_SHA2_512_256': 'sha512',
}


def suite(name: str) -> 'Any':
    """The integrity suite of the transform ``name``."""
    from pcapkit.corekit.ipsec import IntegritySuite

    return IntegritySuite.get(name, alias='AH')


def key(name: str) -> bytes:
    """A key of the length the transform ``name`` specifies."""
    return bytes(range(suite(name).key_size))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class MacLengthTests(unittest.TestCase):
    """``IntegritySuite.mac_length`` is the untruncated output of each MAC."""

    def test_each_transform(self) -> None:
        for name, length in MAC_LENGTHS.items():
            with self.subTest(name=name):
                self.assertEqual(suite(name).mac_length, length)
        self.assertEqual(suite('NONE').mac_length, 0)

    def test_no_shorter_than_the_icv(self) -> None:
        from pcapkit.corekit.ipsec import INTEGRITY_SUITES

        for integrity, entry in INTEGRITY_SUITES.items():
            with self.subTest(integrity=integrity):
                self.assertGreaterEqual(entry.mac_length, entry.icv_length)

    def test_compute_gives_no_more(self) -> None:
        for name in MAC_LENGTHS:
            if name not in HMACS and not HAS_CRYPTO:
                continue
            with self.subTest(name=name):
                icv = suite(name).compute(b'pcapkit-3670', key=key(name), length=128, alias='AH')
                self.assertEqual(len(icv), MAC_LENGTHS[name])
                if name in HMACS:
                    self.assertEqual(icv, hmac.new(key(name), b'pcapkit-3670', HMACS[name]).digest())


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class AHTests(unittest.TestCase):
    """``AHAssociation`` takes an override up to the MAC's output."""

    def association(self, name: str, length: int) -> 'Any':
        from pcapkit.protocols.internet.ah.protocol import AHAssociation

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            return AHAssociation(0x3670, integrity=name, integrity_key=key(name), icv_length=length)

    def test_up_to_the_mac(self) -> None:
        for name, length in MAC_LENGTHS.items():
            with self.subTest(name=name):
                self.assertEqual(self.association(name, length).icv_length, length)

    def test_the_whole_mac_verifies(self) -> None:
        for name, digest in HMACS.items():
            with self.subTest(name=name):
                sa = self.association(name, MAC_LENGTHS[name])
                expected = hmac.new(key(name), b'covered octets', digest).digest()
                self.assertEqual(sa.compute_icv(b'covered octets', 7), expected)

    def test_past_the_mac(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, length in MAC_LENGTHS.items():
            with self.subTest(name=name):
                with self.assertRaises(ProtocolError) as ctx:
                    self.association(name, length + 1)
                self.assertEqual(str(ctx.exception),
                                 f'AH: invalid ICV length: {length + 1} octets is longer than the '
                                 f'{length}-octet MAC of {name} (RFC 4302 s2.6)')

    def test_the_issue(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError) as ctx:
            self.association('AUTH_HMAC_SHA2_256_128', 40)
        self.assertEqual(str(ctx.exception), 'AH: invalid ICV length: 40 octets is longer than the '
                                             '32-octet MAC of AUTH_HMAC_SHA2_256_128 (RFC 4302 s2.6)')

    def test_not_positive(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError) as ctx:
            self.association('AUTH_HMAC_SHA2_256_128', 0)
        self.assertEqual(str(ctx.exception), 'AH: invalid ICV length: 0')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ESPTests(unittest.TestCase):
    """``SecurityAssociation`` takes an override up to what its algorithm gives."""

    def association(self, **kwargs: 'Any') -> 'Any':
        from pcapkit.protocols.internet.esp.protocol import SecurityAssociation

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            return SecurityAssociation(0x3670, **kwargs)

    def integrity(self, name: str, length: int) -> 'Any':
        return self.association(integrity=name, integrity_key=key(name), icv_length=length)

    def aead(self, cipher: 'Any', length: int) -> 'Any':
        from pcapkit.protocols.internet.esp.protocol import CIPHER_SUITES

        entry = CIPHER_SUITES[cipher]
        return self.association(encryption=cipher, encryption_key=bytes(entry.key_sizes[-1] + entry.salt_length),
                                icv_length=length)

    def test_up_to_the_mac(self) -> None:
        for name, length in MAC_LENGTHS.items():
            with self.subTest(name=name):
                self.assertEqual(self.integrity(name, length).icv_length, length)

    def test_past_the_mac(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, length in MAC_LENGTHS.items():
            with self.subTest(name=name):
                with self.assertRaises(ProtocolError) as ctx:
                    self.integrity(name, length + 1)
                self.assertEqual(str(ctx.exception),
                                 f'ESP: invalid ICV length: {length + 1} octets is longer than the '
                                 f'{length}-octet MAC of {name} (RFC 4303 s2.8)')

    def test_the_issue(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError) as ctx:
            self.integrity('AUTH_HMAC_SHA2_256_128', 40)
        self.assertEqual(str(ctx.exception), 'ESP: invalid ICV length: 40 octets is longer than the '
                                             '32-octet MAC of AUTH_HMAC_SHA2_256_128 (RFC 4303 s2.8)')

    def test_the_whole_mac_round_trips(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.corekit.context import ContextRegistry
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPContext, ESPStatus

        for name, digest in HMACS.items():
            length = MAC_LENGTHS[name]
            with self.subTest(name=name):
                registry = ContextRegistry.make(ESPContext(self.integrity(name, length)))
                wire = bytes(ESP.from_fields(spi=0x3670, seq=1, next=TransType.UDP, encrypt=True,
                                             payload=b'pcapkit-3670', context=registry))
                # RFC 4303 s2.8: the ICV covers everything transmitted bar itself
                self.assertEqual(wire[-length:], hmac.new(key(name), wire[:-length], digest).digest())

                info = ESP(wire, len(wire), context=registry).info
                self.assertIs(info.status, ESPStatus.DECRYPTED)
                self.assertEqual((info.plaintext, len(info.icv)), (b'pcapkit-3670', length))

    def test_up_to_an_aead_suites_icv(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import CIPHER_SUITES

        for cipher, entry in CIPHER_SUITES.items():
            if entry.is_aead:
                with self.subTest(cipher=cipher):
                    self.assertEqual(self.aead(cipher, entry.icv_length).icv_length, entry.icv_length)

    def test_past_an_aead_suites_icv(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import CIPHER_SUITES
        from pcapkit.utilities.exceptions import ProtocolError

        for cipher, entry in CIPHER_SUITES.items():
            if not entry.is_aead:
                continue
            with self.subTest(cipher=cipher):
                with self.assertRaises(ProtocolError) as ctx:
                    self.aead(cipher, entry.icv_length + 1)
                self.assertEqual(str(ctx.exception),
                                 f'ESP: invalid ICV length: {entry.icv_length + 1} octets is longer than '
                                 f'the {entry.icv_length}-octet ICV of {cipher.name} (RFC 4303 s2.8)')

    def test_gcm_past_its_tag(self) -> None:
        from pcapkit.const.esp.cipher import Cipher
        from pcapkit.utilities.exceptions import ProtocolError

        # ENCR_AES_GCM_8's tag truncates GCM's, but a longer ICV is another transform's
        # (RFC 4106 s8.3), and one past GCM's 16 octets once made ``make`` raise ValueError
        for length in (12, 16, 17):
            with self.subTest(length=length), self.assertRaises(ProtocolError):
                self.aead(Cipher.ENCR_AES_GCM_8, length)

    def test_no_icv_computed(self) -> None:
        from pcapkit.const.esp.cipher import Cipher

        # nothing verifies the ICV, so the override only says where the payload ends
        self.assertEqual(self.association(icv_length=99).icv_length, 99)
        self.assertEqual(self.association(encryption=Cipher.ENCR_AES_CBC, encryption_key=bytes(16),
                                          icv_length=99).icv_length, 99)

    def test_negative(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError) as ctx:
            self.integrity('AUTH_HMAC_SHA2_256_128', -1)
        self.assertEqual(str(ctx.exception), 'ESP: invalid ICV length: -1')


if __name__ == '__main__':
    unittest.main()
