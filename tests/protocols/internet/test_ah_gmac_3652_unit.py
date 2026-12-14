# -*- coding: utf-8 -*-
"""GitHub issue #3652: AH verifies the ``AUTH_AES_*_GMAC`` integrity transforms (RFC 4543 s4).

======================= ===================================================================
Class                   Pins
======================= ===================================================================
``SuiteTests``          the suites, by RFC 4543 s3.1, s3.4 and s5.4, and their GMAC against
                        NIST CAVP GCM with an empty plaintext, which RFC 4543 s6 names (as
                        Errata ID 1921 corrects its reference to SP 800-38D)
``AssociationTests``    the KEYMAT split of RFC 4543 s5.4, and ESP's refusal (s5.3)
``VerifyTests``         Figure 5's ICV field over IPv4 and IPv6, padded under IPv6 by Errata
                        ID 3643, the IV kept in the AAD (s7), and each failure
======================= ===================================================================

No published vector frames AES-GMAC as AH does, so each packet's tag is computed here with
cryptography's ``AESGCM`` over the receiver's view the test writes out by hand from RFC 4302
s3.3.3 and RFC 4543 s4, independently of pcapkit, and the GMAC itself is pinned by CAVP.

"""
from __future__ import annotations

import importlib.util
import ipaddress
import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): as #2965's AH tests, since cryptography's releases vary by interpreter.
__tier__ = 'ALL'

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

SPI = 0x3652
#: An AES-128 key, the salt RFC 4543 s5.4 appends to it, and the IV of Figure 5.
KEY = bytes(range(16))
SALT = bytes.fromhex('deadbeef')
IV = bytes.fromhex('0001020304050607')
#: What follows the Authentication Header, under Next Header 59.
BODY = b'pcapkit-3652'
NO_NEXT = 59

SRC4 = ipaddress.IPv4Address('192.0.2.1').packed
DST4 = ipaddress.IPv4Address('198.51.100.2').packed
SRC6 = ipaddress.IPv6Address('2001:db8::1').packed
DST6 = ipaddress.IPv6Address('2001:db8::2').packed

#: NIST CAVP GCM (SP 800-38D), gcmEncryptExtIV128, gcmEncryptExtIV192 and gcmEncryptExtIV256
#: ``[IVlen = 96] [PTlen = 0] [AADlen = 720] [Taglen = 128]`` count 0 -- (key, IV, AAD, tag).
CAVP = (
    ('20b5b6b854e187b058a84d57bc1538b6', '94c1935afc061cbf254b936f',
     'ca418e71dbf810038174eaa3719b3fcb80531c7110ad9192d105eeaafa15b819ac005668752b344ed1b22faf77048baf'
     '03dbddb3b47d6b00e95c4f005e0cc9b7627ccafd3f21b3312aa8d91d3fa0893fe5bff7d44ca46f23afe0',
     'b37286ebaf4a54e0ffc2a1deafc9f6db'),
    ('c25d347ffb5b7ba079be2279a0a7f220f19c74bb9c5a15b6', 'b35f142182fea65c642368ed',
     '1967a0bd80cf2c9c58e441e12cba788f9c072177e1ce02f30d58ae981ab37eac452c0d9f1c5f3485d7b16ae09366821d'
     '23d44479d52ccc4acd8fa6f5b9013845c629f69c612c9cbbcdca3bdf43855fa7c71bff458a7d4c019ad9',
     'f5a0d64924aeab15a636c7ce4db52243'),
    ('03ccb7dbc7b8425465c2c3fc39ed0593929ffd02a45ff583bd89b79c6f646fe9', 'fd119985533bd5520b301d12',
     '98e68c10bf4b5ae62d434928fc6405147c6301417303ef3a703dcfd2c0c339a4d0a89bd29fe61fecf1066ab06d7a5c31'
     'a48ffbfed22f749b17e9bd0dc1c6f8fbd6fd4587184db964d5456132106d782338c3f117ec05229b0899',
     'cf54e7141349b66f248154427810c87a'),
)


def checksum(data: bytes) -> int:
    """The Internet checksum of ``data``."""
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4(body: bytes, *, tos: int = 0, frag: int = 0, ttl: int = 64, total: 'int | None' = None,
         check: bool = True) -> bytes:
    """An IPv4 datagram carrying ``body`` as protocol 51."""
    total = 20 + len(body) if total is None else total
    header = struct.pack('!BBHHHBBH4s4s', 0x45, tos, total, SPI, frag, ttl, 51, 0, SRC4, DST4)
    if check:
        header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
    return header + body


def view4(total: int) -> bytes:
    """An IPv4 header as RFC 4302 s3.3.3.1.1 has the receiver see it."""
    return ipv4(b'', total=total, ttl=0, check=False)


def ipv6(body: bytes, *, tc: int = 0, flow: int = 0, hlim: int = 64, plen: 'int | None' = None) -> bytes:
    """An IPv6 packet carrying ``body`` as Next Header 51."""
    plen = len(body) if plen is None else plen
    return struct.pack('!IHBB', (6 << 28) | (tc << 20) | flow, plen, 51, hlim) + SRC6 + DST6 + body


def view6(plen: int) -> bytes:
    """An IPv6 header as RFC 4302 s3.3.3.1.2 has the receiver see it."""
    return ipv6(b'', plen=plen, hlim=0)


def ah(field: bytes, *, seq: int = 7) -> bytes:
    """An Authentication Header whose ICV field is ``field``."""
    return struct.pack('!BBHII', NO_NEXT, (12 + len(field)) // 4 - 2, 0, SPI, seq) + field


def gmac(key: bytes, nonce: bytes, aad: bytes) -> bytes:
    """AES-GMAC, GCM over an empty plaintext (RFC 4543 s2), by cryptography."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(key).encrypt(nonce, b'', aad)


def seal(view: bytes, tail: bytes, *, key: bytes = KEY, salt: bytes = SALT, iv: bytes = IV,
         pad: bytes = b'', high: bytes = b'', zero_iv: bool = False, seq: int = 7) -> bytes:
    """The Authentication Header whose tag covers ``view``, the header with the tag zeroed and
    the IV and ``pad`` kept (RFC 4543 s4 and s7), ``tail``, then ``high`` (RFC 4302 s3.3.3);
    ``zero_iv`` zeroes the IV too, as a reader zeroing the whole ICV field would."""
    zeroed = ah((bytes(8) if zero_iv else iv) + bytes(16) + pad, seq=seq)
    return ah(iv + gmac(key, salt + iv, view + zeroed + tail + high) + pad, seq=seq)


def association(**kwargs: 'Any') -> 'Any':
    from pcapkit.protocols.internet.ah.protocol import AHAssociation

    kwargs.setdefault('integrity', 'AES_128_GMAC')
    kwargs.setdefault('integrity_key', KEY + SALT)
    return AHAssociation(SPI, **kwargs)


def parse(klass: 'Any', packet: bytes, *associations: 'Any') -> 'tuple[Any, Any, list[str]]':
    """Parse ``packet`` under the SAs, giving the layer, its AH data model, and what AH warned."""
    from pcapkit.protocols.internet.ah.protocol import AHContext

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        ip = klass(packet, context=AHContext(*associations))
    info = ip.payload.info if klass.__name__ == 'IPv4' else ip.extension_headers.getlist(51)[0].info
    return ip, info, [str(item.message) for item in caught if str(item.message).startswith('AH: ')]


def flip(packet: bytes, offset: int) -> bytes:
    return packet[:offset] + bytes([packet[offset] ^ 0x01]) + packet[offset + 1:]


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class SuiteTests(unittest.TestCase):
    """The ``AUTH_AES_*_GMAC`` integrity suites."""

    def test_the_suites_follow_rfc_4543(self) -> None:
        from pcapkit.const.esp.integrity import Integrity
        from pcapkit.corekit.ipsec import INTEGRITY_SUITES, IntegritySuite

        for bits in (128, 192, 256):
            with self.subTest(bits=bits):
                suite = IntegritySuite.get(f'AES-{bits}-GMAC', alias='AH')
                self.assertIs(suite, INTEGRITY_SUITES[Integrity[f'AUTH_AES_{bits}_GMAC']])
                # s3.4: an untruncated 16-octet tag; s3.1: an 8-octet IV; s5.4: a 4-octet salt
                self.assertEqual((suite.mac, suite.digest, suite.icv_length, suite.key_size,
                                  suite.iv_length, suite.salt_length, suite.requires_cryptography),
                                 ('gmac', None, 16, bits // 8, 8, 4, True))
        for integrity, suite in INTEGRITY_SUITES.items():
            if suite.mac != 'gmac':
                with self.subTest(integrity=integrity.name):
                    self.assertEqual((suite.iv_length, suite.salt_length), (0, 0))

    @unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
    def test_cavp_known_answers(self) -> None:
        from pcapkit.corekit.ipsec import IntegritySuite

        for key, nonce, aad, tag in CAVP:
            key_, nonce_, aad_ = bytes.fromhex(key), bytes.fromhex(nonce), bytes.fromhex(aad)
            with self.subTest(bits=len(key_) * 8):
                suite = IntegritySuite.get(f'AES_{len(key_) * 8}_GMAC', alias='X')
                self.assertEqual(suite.compute(aad_, key=key_, length=16, alias='X', salt=nonce_[:4],
                                               iv=nonce_[4:]), bytes.fromhex(tag))
                self.assertNotEqual(suite.compute(flip(aad_, 0), key=key_, length=16, alias='X',
                                                  salt=nonce_[:4], iv=nonce_[4:]), bytes.fromhex(tag))

    def test_the_salt_and_iv_lengths(self) -> None:
        from pcapkit.corekit.ipsec import IntegritySuite
        from pcapkit.utilities.exceptions import ProtocolError

        suite, sha1 = IntegritySuite.get('AES_128_GMAC', alias='X'), IntegritySuite.get('HMAC_SHA1_96', alias='X')
        cases = (
            (suite, {'salt': SALT[:3], 'iv': IV}, 'X: invalid salt: AUTH_AES_128_GMAC needs 4 octets, got 3'),
            (suite, {'salt': SALT, 'iv': IV + b'\x00'}, 'X: invalid IV: AUTH_AES_128_GMAC needs 8 octets, got 9'),
            (suite, {}, 'X: invalid salt: AUTH_AES_128_GMAC needs 4 octets, got 0'),
            (sha1, {'iv': IV}, 'X: invalid IV: AUTH_HMAC_SHA1_96 needs 0 octets, got 8'),
        )
        for which, kwargs, error in cases:
            with self.subTest(error=error), self.assertRaises(ProtocolError) as ctx:
                which.compute(b'm', key=KEY, length=16, alias='X', **kwargs)
            self.assertEqual(str(ctx.exception), error)

    def test_the_key_length(self) -> None:
        from pcapkit.corekit.ipsec import IntegritySuite
        from pcapkit.utilities.exceptions import ProtocolError

        suite = IntegritySuite.get('AES_192_GMAC', alias='X')
        self.assertIsNone(suite.check_key(bytes(24), alias='X'))
        with self.assertRaises(ProtocolError) as ctx:
            suite.check_key(bytes(16), alias='X')
        self.assertEqual(str(ctx.exception), 'X: invalid integrity key: AUTH_AES_192_GMAC needs a 24-octet key, '
                                             'got 16 octets')

    def test_without_cryptography(self) -> None:
        from pcapkit.corekit import ipsec
        from pcapkit.utilities.exceptions import ProtocolError

        suite = ipsec.IntegritySuite.get('AES_128_GMAC', alias='X')
        with mock.patch.object(ipsec, '_CMAC', None), self.assertRaises(ProtocolError) as ctx:
            suite.compute(b'm', key=KEY, length=16, alias='X', salt=SALT, iv=IV)
        self.assertEqual(str(ctx.exception), "X: unavailable integrity algorithm: 'AUTH_AES_128_GMAC' needs the "
                                             'optional "cryptography" dependency, which is not installed')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class AssociationTests(unittest.TestCase):
    """``AHAssociation`` keyed for AES-GMAC."""

    def setUp(self) -> None:
        # NOTE: An SA whose algorithm needs a missing cryptography warns as it is built.
        catcher = warnings.catch_warnings()
        catcher.__enter__()
        self.addCleanup(catcher.__exit__, None, None, None)
        warnings.simplefilter('ignore')

    def test_the_keymat_split(self) -> None:
        """RFC 4543 s5.4: the KEYMAT is the AES key, then four octets of salt."""
        for bits in (128, 192, 256):
            keymat = bytes(range(bits // 8 + 4))
            with self.subTest(bits=bits):
                sa = association(integrity=f'AES_{bits}_GMAC', integrity_key=keymat)
                self.assertEqual((sa.integrity_key, sa.salt), (keymat[:-4], keymat[-4:]))
                apart = association(integrity=f'AES_{bits}_GMAC', integrity_key=keymat[:-4], salt=keymat[-4:])
                self.assertEqual((apart.integrity_key, apart.salt), (keymat[:-4], keymat[-4:]))
        hmac_sa = association(integrity='HMAC_SHA2_256_128', integrity_key=bytes(32))
        self.assertEqual((hmac_sa.integrity_key, hmac_sa.salt), (bytes(32), b''))
        self.assertEqual(repr(association()), '<AHAssociation spi=0x00003652 integrity=AUTH_AES_128_GMAC icv=16>')

    def test_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        cases = (
            ({'salt': SALT[:3]}, 'AH: invalid salt: AUTH_AES_128_GMAC needs 4 octets, got 3'),
            ({'integrity_key': KEY}, 'AH: invalid integrity key: AUTH_AES_128_GMAC needs a 16-octet key, '
                                     'got 12 octets'),
            ({'integrity_key': SALT}, 'AH: invalid salt: AUTH_AES_128_GMAC needs 4 octets, got 0'),
            ({'integrity': 'HMAC_SHA2_256_128', 'integrity_key': bytes(32), 'salt': SALT},
             'AH: invalid salt: AUTH_HMAC_SHA2_256_128 needs 0 octets, got 4'),
        )
        for kwargs, error in cases:
            with self.subTest(kwargs=kwargs), self.assertRaises(ProtocolError) as ctx:
                association(**kwargs)
            self.assertEqual(str(ctx.exception), error)

    def test_the_tag_is_never_truncated(self) -> None:
        """RFC 4543 s3.4: the tag MUST NOT be truncated, so the ICV is 16 octets."""
        from pcapkit.utilities.exceptions import ProtocolError

        for bits in (128, 192, 256):
            name, keymat = f'AUTH_AES_{bits}_GMAC', bytes(bits // 8 + 4)
            with self.subTest(name=name, icv_length=16):
                sa = association(integrity=name, integrity_key=keymat, icv_length=16)
                # the whole tag is the ICV, so #3670's bound, the MAC's output, is the same 16
                self.assertEqual((sa.icv_length, sa.integrity_suite.icv_length, sa.integrity_suite.mac_length),
                                 (16, 16, 16))
            for length in (8, 12, 20):
                with self.subTest(name=name, icv_length=length):
                    with self.assertRaises(ProtocolError) as ctx:
                        association(integrity=name, integrity_key=keymat, icv_length=length)
                    self.assertEqual(str(ctx.exception), f'AH: invalid ICV length: {name} needs 16 octets, '
                                                         f'untruncated (RFC 4543 s3.4), got {length}')
        # a truncating override stays the other algorithms' to take
        self.assertEqual(association(integrity='HMAC_SHA2_256_128', integrity_key=bytes(32),
                                     icv_length=12).icv_length, 12)

    @unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
    def test_compute_icv(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        plain, esn = association(), association(esn=True, seq=(1 << 32) | 5)
        self.assertEqual(plain.compute_icv(b'message', 9, iv=IV), gmac(KEY, SALT + IV, b'message'))
        # RFC 4302 s3.3.3.2.2: the high-order bits follow the message
        self.assertEqual(esn.compute_icv(b'message', (1 << 32) | 9, iv=IV),
                         gmac(KEY, SALT + IV, b'message' + bytes([0, 0, 0, 1])))
        with self.assertRaises(ProtocolError) as ctx:
            plain.compute_icv(b'message', 9)
        self.assertEqual(str(ctx.exception), 'AH: invalid IV: AUTH_AES_128_GMAC needs 8 octets, got 0')

    def test_esp_refuses_them(self) -> None:
        """RFC 4543 s5.3: the transforms are AH's; ESP's GMAC is ENCR_NULL_AUTH_AES_GMAC."""
        from pcapkit.protocols.internet.esp.protocol import SecurityAssociation
        from pcapkit.utilities.exceptions import ProtocolError

        for bits in (128, 192, 256):
            name = f'AUTH_AES_{bits}_GMAC'
            with self.subTest(name=name), self.assertRaises(ProtocolError) as ctx:
                SecurityAssociation(spi=SPI, integrity=name, integrity_key=bytes(bits // 8 + 4))
            self.assertEqual(str(ctx.exception), f"ESP: invalid integrity algorithm: '{name}' is for AH alone "
                                                 f"(RFC 4543 s5.3); ESP's AES-GMAC is ENCR_NULL_AUTH_AES_GMAC")


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
class VerifyTests(unittest.TestCase):
    """Figure 5's ICV field, verified over the enclosing IP layer."""

    def sealed4(self, **kwargs: 'Any') -> bytes:
        total = 20 + 36 + len(BODY)
        return ipv4(seal(view4(total), BODY, **kwargs) + BODY, tos=0xB8, ttl=17, frag=0x4000)

    def test_each_key_length_over_ipv4(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AH, AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for bits in (128, 192, 256):
            key = bytes(range(bits // 8))
            with self.subTest(bits=bits):
                packet = self.sealed4(key=key)
                _, info, warned = parse(IPv4, packet,
                                        association(integrity=f'AES_{bits}_GMAC', integrity_key=key + SALT))
                self.assertEqual((info.status, info.error, warned), (AHStatus.VERIFIED, None, []))
                # Figure 5: the IV, then the tag, with no padding under IPv4
                self.assertEqual((info.length, info.icv[:8]), (36, IV))
                self.assertEqual(bytes(AH.from_data(info)), packet[20:])

    def test_padded_under_ipv6(self) -> None:
        """Errata ID 3643: four octets of padding bring the header to a multiple of 64 bits."""
        from pcapkit.protocols.internet.ah.protocol import AH, AHStatus
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        pad = bytes(4)
        sealed = seal(view6(40 + len(BODY)), BODY, pad=pad)
        packet = ipv6(sealed + BODY, tc=0x2E, flow=0x12345, hlim=9)
        _, info, warned = parse(IPv6, packet, association())
        self.assertEqual((info.status, warned), (AHStatus.VERIFIED, []))
        self.assertEqual((info.length, info.icv[24:]), (40, pad))
        # make pads a 24-octet field so under IPv6, and the rebuild keeps what was captured
        built = AH.from_fields(next=NO_NEXT, spi=SPI, seq=7, icv=sealed[12:36], extension=True)
        self.assertEqual(bytes(built), sealed)
        self.assertEqual(bytes(AH.from_data(info)), sealed)

    def test_the_iv_stays_in_the_aad(self) -> None:
        """s7: the IV is authenticated in place, only the tag zeroed."""
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        error = 'AH: integrity check value does not verify for SPI 0x00003652 sequence 7'
        for packet in (self.sealed4(zero_iv=True), flip(self.sealed4(), 32)):
            with self.subTest(packet=packet.hex()):
                _, info, warned = parse(IPv4, packet, association())
                self.assertEqual((info.status, info.error, warned), (AHStatus.AUTH_FAILED, error, [error]))

    def test_what_fails(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        packet = self.sealed4()
        cases = (
            ('tag', flip(packet, 40), association()),
            ('body', flip(packet, len(packet) - 1), association()),
            ('key', packet, association(integrity_key=bytes(16) + SALT)),
            ('salt', packet, association(salt=bytes(4), integrity_key=KEY)),
        )
        for name, data, sa in cases:
            with self.subTest(name=name):
                _, info, _ = parse(IPv4, data, sa)
                self.assertIs(info.status, AHStatus.AUTH_FAILED)

    def test_extended_sequence_numbers(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        sa = association(esn=True, seq=(2 << 32) | 100)
        _, info, _ = parse(IPv4, self.sealed4(seq=120, high=bytes([0, 0, 0, 2])), sa)
        self.assertEqual((info.status, info.esn), (AHStatus.VERIFIED, (2 << 32) | 120))
        self.assertEqual(sa.seq, (2 << 32) | 120)

    def test_truncated(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        error = ('AH: ICV too short: 20 octets, shorter than the 8-octet IV and 16-octet ICV the security '
                 'association declares')
        _, info, warned = parse(IPv4, ipv4(ah(IV + bytes(12)) + BODY), association())
        self.assertEqual((info.status, info.error, warned), (AHStatus.TRUNCATED, error, [error]))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class UnavailableTests(unittest.TestCase):
    """Without cryptography, an AES-GMAC ICV is unsupported, as AES-CMAC-96's is."""

    def test_unsupported(self) -> None:
        from pcapkit.corekit import ipsec
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        reason = ("AH: unavailable integrity algorithm: 'AUTH_AES_256_GMAC' needs the optional "
                  '"cryptography" dependency, which is not installed (pip install pypcapkit[crypto])')
        with mock.patch.object(ipsec, '_CMAC', None):
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                sa = association(integrity='AES_256_GMAC', integrity_key=bytes(36))
            _, info, warned = parse(IPv4, ipv4(ah(IV + bytes(16)) + BODY), sa)
        self.assertEqual((info.status, info.error, warned), (AHStatus.UNSUPPORTED, reason, [reason]))


if __name__ == '__main__':
    unittest.main()
