# -*- coding: utf-8 -*-
"""GitHub issues #3009 and #3550: ESP's GOST MGM, Camellia and AES-XCBC transforms.

=========================== ================================================================
Class                       Pins
=========================== ================================================================
``SuiteTableTests``         each new suite's parameters, as RFC 9227 s4, RFC 5529 s4.1 and
                            RFC 3566 s4.1 set them, and the SAs refused
``WithoutDependencyTests``  without gostcrypto, or cryptography, the payload stays opaque
``MGMKnownAnswerTests``     RFC 9058 Appendix A, RFC 7836's KDF example, and every RFC 9227
                            Appendix A packet: its leaf key, parsed, and rebuilt byte for byte
``CamelliaKnownAnswerTests`` RFC 5528 s4.1's Camellia-CTR and s4.2's Camellia-CCM vectors,
                            CCM against cryptography's AES-CCM, and ESP round trips
``XCBCKnownAnswerTests``    RFC 3566 s4.6, and the ICV on the wire of ESP and AH
=========================== ================================================================

No published vector frames Camellia-CCM as ESP does, so RFC 5528's packets run
through the CCM step itself, and RFC 4309 s4 and s5's framing is checked on an
ESP packet. AES-XCBC-MAC-96 on the wire is recomputed by the RFC 3566 s4 steps
written out here, one block at a time, independently of pcapkit.

"""
from __future__ import annotations

import importlib.util
import struct
import sys
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): cryptography's releases vary by interpreter, as does
#: Camellia's import path, and gostcrypto is pure Python on every one.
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
HAS_GOSTCRYPTO = importlib.util.find_spec('gostcrypto') is not None
# GraalPy's copy.deepcopy of a bytearray returns its escaped text, and gostcrypto
# deep-copies Streebog's state for every digest, so ESP refuses the RFC 9227
# suites there (#3009) and the tests that derive or apply their keys cannot run.
ON_GRAALPY = sys.implementation.name == 'graalpy'
STREEBOG_ON_GRAALPY = "GraalPy's copy.deepcopy of a bytearray breaks gostcrypto's HMAC-Streebog"


def hx(value: str) -> bytes:
    """Decode a whitespace-formatted hex string, as the RFCs print them."""
    return bytes.fromhex(''.join(value.split()))


def xor(left: bytes, right: bytes) -> bytes:
    """XOR two equal-length octet strings."""
    return bytes(a ^ b for a, b in zip(left, right))


#: RFC 7836 Appendix B, example 9 -- (K_in, label, seed, KDF_GOSTR3411_2012_256).
KDF_VECTOR = ('00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f',
              '26bdb878', 'af214341 45656378',
              'a1aa5f7d e402d7b3 d323f299 1c8d4534 01313701 0a83754f d0af6d7c d4922ed9')

#: RFC 9058 Appendix A -- (cipher, K, ICN, A, P, C, T), A.1.1 to A.2.2. The ICN is
#: printed as ``0^1 || ICN``, a whole block whose first bit is zero.
MGM_VECTORS = (
    ('kuznyechik', '8899aabb ccddeeff 00112233 44556677 fedcba98 76543210 01234567 89abcdef',
     '11223344 55667700 ffeeddcc bbaa9988',
     '02020202 02020202 01010101 01010101 04040404 04040404 03030303 03030303 ea050505 05050505 05',
     '11223344 55667700 ffeeddcc bbaa9988 00112233 44556677 8899aabb cceeff0a 11223344 55667788'
     '99aabbcc eeff0a00 22334455 66778899 aabbccee ff0a0011 aabbcc',
     'a9757b81 47956e90 55b8a33d e89f42fc 8075d221 2bf9fd5b d3f7069a adc16b39 497ab159 15a6ba85'
     '936b5d0e a9f6851c c60c14d4 d3f883d0 ab944206 95c76deb 2c7552',
     'cf5d656f 40c34f5c 46e8bb0e 29fcdb4c'),
    ('kuznyechik', '99aabbcc ddeeff00 11223344 556677fe dcba9876 54321001 23456789 abcdef88',
     '11223344 55667700 ffeeddcc bbaa9988', '01010101 01010101 01010101 01010101', '', '',
     '7901e9ea 2085cd24 7ed24969 5f9f8a85'),
    ('magma', 'ffeeddcc bbaa9988 77665544 33221100 f0f1f2f3 f4f5f6f7 f8f9fafb fcfdfeff',
     '12def06b 3c130a59',
     '01010101 01010101 02020202 02020202 03030303 03030303 04040404 04040404 05050505 05050505 ea',
     'ffeeddcc bbaa9988 11223344 55667700 8899aabb cceeff0a 00112233 44556677 99aabbcc eeff0a00'
     '11223344 55667788 aabbccee ff0a0011 22334455 66778899 aabbcc',
     'c795066c 5f9ea03b 85113342 459185ae 1f2e00d6 bf2b785d 940470b8 bb9c8e7d 9a5dd373 1f7ddc70'
     'ec27cb0a ce6fa576 70f65c64 6abb75d5 47aa37c3 bcb5c34e 03bb9c',
     'a7928069 aa10fd10'),
    ('magma', '99aabbcc ddeeff00 11223344 556677fe dcba9876 54321001 23456789 abcdef88',
     '00776655 44332211', '', '22334455 667700ff', '6a95e142 6b259d4e', '334ee270 450bec9e'),
)

#: RFC 9227 Appendix A -- (transform, transform key, K_msg, IPv4 packet), examples 1 to 8.
#: Each packet tunnels an ICMP echo, padded by ``01 02`` with Next Header 4.
RFC9227 = (
    ('ENCR_KUZNYECHIK_MGM_KTREE',
     'b6180c14 5c512dbd 69d9cea9 2cac1b5c e1bcfa73 792d61af 0b440d84 b522cc38 7b67e6f2 44f97f06'
     '78952e45',
     '2ff1c90e de786e06 1e17b374 d782af7b d880bd52 7c66a2ba dc3e569a ab271da4',
     '45000070 004d0000 ff32914f 0a6f0ac5 0a6f0a1d 5146536b 00000001 00000000 00000000 189d1288'
     'b718f9ea be554b23 9bee6596 c6d4eafd 316496ef 901cac31 6005aa07 6297b224 bf6d2be3 5fd6f67e'
     '7b9deb31 85ffe917 9ca9bf0b dbafc23e ae4da56f 50b070a1 5a2bd973 8689f8ed'),
    ('ENCR_KUZNYECHIK_MGM_KTREE',
     'b6180c14 5c512dbd 69d9cea9 2cac1b5c e1bcfa73 792d61af 0b440d84 b522cc38 7b67e6f2 44f97f06'
     '78952e45',
     '9abac657 78180e6f 2af61fb8 d5716236 66c2f513 0d54e211 6c7d530e 6e7d48bc',
     '45000070 005c0000 ff329140 0a6f0ac5 0a6f0a1d 5146536b 00000010 00000100 01000000 780a2c62'
     '6232157b fe017632 f32db4d0 a4fa612f 66c2bf79 d5e2149b ac1dfc4b 154b6903 4dc21def 20906d59'
     '6281127c ff7256ab f00ba122 bb5e6c71 a4d49a4d c22f8740 838e3dfa ce91ccb8'),
    ('ENCR_MAGMA_MGM_KTREE',
     '5b50bf33 78870238 f3ca740f d124ba6c 2283ef58 9be6f46a 894aa35d 5f06b203 cf366312',
     '256521e2 70b74a16 4dfc26e6 bf0cca76 5e9d4102 7d4b7b19 762b1cc9 01dcde7f',
     '4500006c 00620000 ff32913e 0a6f0ac5 0a6f0a1d c8c2b28d 00000001 00000000 00000000 fa084033'
     '2c4f3fc9 644d8c2c 4a917e0c d86f8e61 04038764 6bb9dfbd 91503f4a f5d24269 49d35a22 9e1e0efc'
     '99acee9e 3243e23b a4d11e84 5c91a719 1552cce8 5f4afa8b 02940f5c'),
    ('ENCR_MAGMA_MGM_KTREE',
     '5b50bf33 78870238 f3ca740f d124ba6c 2283ef58 9be6f46a 894aa35d 5f06b203 cf366312',
     '20e046d4 09839b23 f066a50a 7a065b4a 39244f0e 29ef1e6f 2e5d2e13 55f5da08',
     '4500006c 00710000 ff32912f 0a6f0ac5 0a6f0a1d c8c2b28d 00000010 00000100 01000000 7a714841'
     'a534b758 936a8eab 269140a8 25a7f35d b9e4371f e76c999c 9b88db72 1dc759f6 56b5b3ea b6b14d6b'
     'd77a071d 4b9378bd 08976c33 ed9a0191 bffea1dd dd5d509a fdb80998'),
    ('ENCR_KUZNYECHIK_MGM_MAC_KTREE',
     '98bd34ce 3be19a34 65e487c0 064883f4 88cc2392 63dc3204 919b643f e757b2be 6c51cbac 93c45bea'
     '9962791d',
     '98f10301 810a041c dadde1bd 85a08f21 8bacb57e 0035e222 c831e3e4 f0a20c8f',
     '45000070 00010000 ff32919b 0a6f0ac5 0a6f0a1d 3dac926a 00000001 00000000 00000000 4500003c'
     '0cf10000 7f010511 0a6f0ac5 0a6f0a1d 0800485c 02000300 61626364 65666768 696a6b6c 6d6e6f70'
     '71727374 75767761 62636465 66676869 01020204 cac58ce5 e88b4bf3 2d6cf04d'),
    ('ENCR_KUZNYECHIK_MGM_MAC_KTREE',
     '98bd34ce 3be19a34 65e487c0 064883f4 88cc2392 63dc3204 919b643f e757b2be 6c51cbac 93c45bea'
     '9962791d',
     '02c54187 7cc623f3 f135919a 7513b6f8 a8a18cb2 6399862f 50814f52 91016784',
     '45000070 00060000 ff329196 0a6f0ac5 0a6f0a1d 3dac926a 00000006 00000000 01000000 4500003c'
     '0cfb0000 7f010507 0a6f0ac5 0a6f0a1d 0800435c 02000800 61626364 65666768 696a6b6c 6d6e6f70'
     '71727374 75767761 62636465 66676869 01020204 babc67ec 72a8c31a 89b40e91'),
    ('ENCR_MAGMA_MGM_MAC_KTREE',
     'd065b530 fa20b824 c7570c1d 862ae339 2c1c076d fada6975 744a07a8 857dbd30 88798f29',
     '4c614599 a0a067f1 9487240a e100e1b7 eaf23eda f87e3873 50861c68 3ba40446',
     '4500006c 00130000 ff32918d 0a6f0ac5 0a6f0a1d 3e40699c 00000001 00000000 00000000 4500003c'
     '0e080000 7f0103fa 0a6f0ac5 0a6f0a1d 0800365c 02001500 61626364 65666768 696a6b6c 6d6e6f70'
     '71727374 75767761 62636465 66676869 01020204 4dd4258a 253595df'),
    ('ENCR_MAGMA_MGM_MAC_KTREE',
     'd065b530 fa20b824 c7570c1d 862ae339 2c1c076d fada6975 744a07a8 857dbd30 88798f29',
     'b4f3f90d c487fab8 c4afd0eb 4549f2f0 e43632b6 7919372e 1e9609ea f0b8e228',
     '4500006c 00180000 ff329188 0a6f0ac5 0a6f0a1d 3e40699c 00000006 00000000 01000000 4500003c'
     '0e130000 7f0103ef 0a6f0ac5 0a6f0a1d 0800315c 02001a00 61626364 65666768 696a6b6c 6d6e6f70'
     '71727374 75767761 62636465 66676869 01020204 8484a923 30a0b196'),
)

#: RFC 9227 Appendix A's plaintexts of examples 1 to 4, each the inner packet and the
#: trailer ``01 02 02 04``; a MAC-only example carries its own in clear.
RFC9227_PLAINTEXTS = (
    '4500003c 23350000 7f01eecc 0a6f0ac5 0a6f0a1d 0800f35b 02005800 61626364 65666768 696a6b6c'
    '6d6e6f70 71727374 75767761 62636465 66676869 01020204',
    '4500003c 23480000 7f01eeb9 0a6f0ac5 0a6f0a1d 0800e45b 02006700 61626364 65666768 696a6b6c'
    '6d6e6f70 71727374 75767761 62636465 66676869 01020204',
    '4500003c 242d0000 7f01edd4 0a6f0ac5 0a6f0a1d 0800de5b 02006d00 61626364 65666768 696a6b6c'
    '6d6e6f70 71727374 75767761 62636465 66676869 01020204',
    '4500003c 24400000 7f01edc1 0a6f0ac5 0a6f0a1d 0800cf5b 02007c00 61626364 65666768 696a6b6c'
    '6d6e6f70 71727374 75767761 62636465 66676869 01020204',
)

#: An inner IPv4 packet for the round trips: RFC 9227 example 1's ICMP echo.
INNER = hx(RFC9227_PLAINTEXTS[0])[:-4]

#: RFC 5528 s4.1 -- (Camellia key, nonce, IV, plaintext, ciphertext), TV #1 to #9.
CTR_VECTORS = (
    ('ae6852f8 121067cc 4bf7a576 5577f39e', '00000030', '00000000 00000000',
     '53696e67 6c652062 6c6f636b 206d7367', 'd09dc29a 8214619a 20877c76 db1f0b3f'),
    ('7e240678 17fae0d7 43d6ce1f 32539163', '006cb6db', 'c0543b59 da48d90b',
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f',
     'dbf3c78d c08396d4 da7c9077 65bbcb44 2b8e8e0f 31f0dca7 2c7417e3 5360e048'),
    ('7691be03 5e5020a8 ac6e6185 29f9a0dc', '00e0017b', '27777f3f 4a1786f0',
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f 20212223',
     'b19d1fcd cb75eb88 2f849ce2 4d85cf73 9ce64b2b 5c9d73f1 4f2d5d9d ce9889cd df508696'),
    ('16af5b14 5fc9f579 c175f93e 3bfb0eed 863d06cc fdb78515', '00000048', '36733c14 7d6d93cb',
     '53696e67 6c652062 6c6f636b 206d7367', '2379399e 8a8d2b2b 16702fc7 8b9e9696'),
    ('7c5cb240 1b3dc33c 19e73408 19e0f69c 678c3db8 e6f6a91a', '0096b03b', '020c6ead c2cb500d',
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f',
     '7def34f7 a5d0e415 674b7ffc ae67c75d d018b86f f23051e0 56392a99 f35a4ced'),
    ('02bf391e e8ecb159 b959617b 0965279b f59b60a7 86d3e0fe', '0007bdfd', '5cbd6027 8dcc0912',
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f 20212223',
     '5710e556 e1487a20 b5ac0e73 f19e4e78 76f37fdc 91b1ef4d 4dade8e6 66a64d0e d557ab57'),
    ('776beff2 851db06f 4c8a0542 c8696f6c 6a81af1e ec96b4d3 7fc1d689 e6c1c104', '00000060',
     'db5672c9 7aa8f0b2', '53696e67 6c652062 6c6f636b 206d7367',
     '3401f9c8 247effce bd699471 4c1bbb11'),
    ('f6d66d6b d52d59bb 07963658 79eff886 c66dd51a 5b6a9974 4b50590c 87a23884', '00faac24',
     'c1585ef1 5a43d875',
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f',
     'd6c30392 246f7808 a83c2b22 a8839e45 e51cd48a 1cdf406e bc9cc2d3 ab834108'),
    ('ff7a617c e69148e4 f1726e2f 43581de2 aa62d9f8 05532edf f1eed687 fb54153d', '001cc5b7',
     '51a51d70 a1c11148',
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f 20212223',
     'a4da23fc e6a5ffaa 6d64ae9a 0652a42c d161a34b 65f9679f 75c01f10 1f71276f 15ef0d8d'),
)

#: RFC 5528 s4.2's two Camellia keys, of Packet Vectors #1 to #12 and #13 to #24.
CCM_KEYS = ('c0c1c2c3 c4c5c6c7 c8c9cacb cccdcecf', 'd75c2778 078ca93d 971f96fd e720f4cd')

#: RFC 5528 s4.2 -- (key, nonce, cleartext header octets, M, input, encrypted output after
#: the header), Packet Vectors #1 to #24.
CCM_VECTORS = (
    (0, '00000003 020100a0 a1a2a3a4 a5', 8, 8,
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e',
     'ba737185 e7193104 92f38a5f 1251da55 fafbc949 848a0dfc aece746b 3db9ad'),
    (0, '00000004 030201a0 a1a2a3a4 a5', 8, 8,
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f',
     '5d2564bf 8eafe1d9 9526ec01 6d1bf042 4cfbd2cd 62848f33 60b2295d f24283e8'),
    (0, '00000005 040302a0 a1a2a3a4 a5', 8, 8,
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f 20',
     '81f663d6 c7787817 f9203608 b982ad15 dc2bbd87 d756f792 04f551d6 682f23aa 46'),
    (0, '00000006 050403a0 a1a2a3a4 a5', 12, 8,
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e',
     'caef1e82 7211b08f 7bd90f08 c77288c0 70a4a08b 3a933a63 e497a0'),
    (0, '00000007 060504a0 a1a2a3a4 a5', 12, 8,
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f',
     '2ad3bad9 4fc52e92 be438e82 7c1023b9 6a8a7725 8fa17ba7 f331db09'),
    (0, '00000008 070605a0 a1a2a3a4 a5', 12, 8,
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f 20',
     'fea5480b a53fa8d3 c34422aa ce4de67f fa3bb73b abab36a1 ee4fe0fe 28'),
    (0, '00000009 080706a0 a1a2a3a4 a5', 8, 10,
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e',
     '54532026 e54c119a 8d36d9ec 6e1ed974 16c8708c 4b5c2cac afa3bccf 7a4ebf95 73'),
    (0, '0000000a 090807a0 a1a2a3a4 a5', 8, 10,
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f',
     '8ad19b00 1a87d148 f4d92bef 34525ccc e3a63c65 12a6f575 7388e491 3ef14701 f441'),
    (0, '0000000b 0a0908a0 a1a2a3a4 a5', 8, 10,
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f 20',
     '5db08d62 407e6e31 d60f9ca2 c6047421 9ac0be50 c0d4a577 8794d6e2 30cd25c9 febf87'),
    (0, '0000000c 0b0a09a0 a1a2a3a4 a5', 12, 10,
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e',
     'db118cce c1b8761c 877cd896 3a67d6f3 bbbc5cd0 9299eb11 f312f232 37'),
    (0, '0000000d 0c0b0aa0 a1a2a3a4 a5', 12, 10,
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f',
     '7cc83d8d c4910352 5b483dc5 ca7ea9ab 812b7056 079daffa da16cccf 2c4e'),
    (0, '0000000e 0d0c0ba0 a1a2a3a4 a5', 12, 10,
     '00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f 20',
     '2cd35b88 20d23e7a a351b0e9 2fc79367 238b2cc7 48cbb94c 2947793d 64af75'),
    (1, '00a97011 0e1927b1 60b6a31c 1c', 8, 8,
     '6b7f4645 07fae496 c6b5f3e6 ca2311ae f7472b20 3e735ea5 61adb17d 56c5a3',
     'a435d727 348ddd22 907f7eb8 f5fdbb4d 939da652 4db4f645 58c02d25 b127ee'),
    (1, '0083cd8c e0cb42b1 60b6a31c 1c', 8, 8,
     '986605b4 3df15de7 01f6ce67 64c57448 3bb02e6b bf1e0abd 26a22572 b4d80ee7',
     '8ae05250 8fbeca93 2e346f05 e0dc0dfb cf939eaf fa3e587c 867d6e1c 48703806'),
    (1, '005f5495 0b18f2b1 60b6a31c 1c', 8, 8,
     '48f2e7e1 a7671a51 cdf1d840 6fc2e901 49538970 05fbfb8b a57276f9 2404608e 08',
     '08b67ee2 1c8bf26e 473e4085 99e9c083 6d6af0bb 18df5546 6ca80878 a790476d e5'),
    (1, '00ec6008 63319ab1 60b6a31c 1c', 12, 8,
     'de97df3b 8cbd6d8e 5030da4c b005dcfa 0b591814 26a96168 5a993d8c 43185b',
     '63b78b49 67b19edb b733cd11 14f64eb2 26089368 c354828d 950cc5'),
    (1, '0060cff1 a31ea1b1 60b6a31c 1c', 12, 8,
     'a5ee93e4 57df0546 6e782dcf 2e202112 98105f12 9d5ed95b 93f72d30 b2faccd7',
     '0bc6bbe2 a8b909f4 629ee6dc 148da444 10e18af4 31473832 76f66a9f'),
    (1, '000f85cd 995c97b1 60b6a31c 1c', 12, 8,
     '24aa1bf9 a5cd8761 82a25074 2645941e 75632d34 91af0fc0 c9876c3b e4aa7468 c9',
     '222ad632 fa31d6af 970c345f 7e77ca3b d0dc25b3 40a1a3d3 1f8d4b44 b7'),
    (1, '00c29b2c aac4cdb1 60b6a31c 1c', 8, 10,
     '691946b9 ca07be87 070135a6 437c9db1 20cd61d8 f6c39c3e a125fd95 a0d23d',
     '05b8e1b9 c49cfd56 cf130aa6 251dc2ec c06ccc50 8fe697a0 066d57c8 4bec1827 68'),
    (1, '002c6b75 95ee62b1 60b6a31c 1c', 8, 10,
     'd0c54ecb 84627dc4 c8c0880e 6c636e20 093dd659 4217d2e1 8877db26 4e71a5cc',
     '54ceb968 dee23611 575ec003 dfaa1cd4 8849bdf5 ae2edb6b 7fa775b1 50ed4383 c5a9'),
    (1, '00c53cd4 c2aa24b1 60b6a31c 1c', 8, 10,
     'e285e0e4 808cda3d f75daa07 10c4e642 97794dc2 b7d2a207 57b1aa4e 448002ff ab',
     'b1404546 bf667210 ca28e309 b39bd6ca 7e9fc828 5fe698d4 3cd20a02 e0bdcaed 2010d3'),
    (1, '00bee926 7fbadcb1 60b6a31c 1c', 12, 10,
     '6caef994 1141570d 7c813405 c238822f ac5f98ff 929405b0 ad127a4e 41854e',
     '94c8959c 11569a29 7831a721 005857ab 61b87a2d ea0936b6 eb5f625f 5d'),
    (1, '00dfa8b1 245007b1 60b6a31c 1c', 12, 10,
     '36a52cf1 6b19a203 7ab7011e 4dbf3e77 4ad245e5 d5891f9d 1c32a0ae 022c85d7',
     '5869e3aa d2447c74 e0fc05f9 a4ea7457 7f4de8ca 89247642 96ad0411 9ce7'),
    (1, '003b8fd8 d3a937b1 60b6a31c 1c', 12, 10,
     'a4d499f7 8419728c 19178b0c 9dc9edae 2ff5df86 36e8c6de 0eed55f7 867e3333 7d',
     '4b198156 393b0f77 96086aaf b454f8c3 f034cca9 66945f1f cea7e11b ee6a2f'),
)

#: RFC 3566 s4.6 -- (message, AES-XCBC-MAC), test cases #1 to #7, all under one key.
XCBC_KEY = bytes(range(16))
XCBC_VECTORS = (
    (b'', '75f0251d528ac01c4573dfd584d79f29'),
    (bytes(range(3)), '5b376580ae2f19afe7219ceef172756f'),
    (bytes(range(16)), 'd2a246fa349b68a79998a4394ff7a263'),
    (bytes(range(20)), '47f51b4564966215b8985c63055ed308'),
    (bytes(range(32)), 'f54f0ec8d2b9f3d36807734bd5283fd4'),
    (bytes(range(34)), 'becbb3bccdb518a30677d5481fb6b4d8'),
    (bytes(1000), 'f0dafee895db30253761103b5d84528f'),
)

#: The new encryption transforms, with keying material of the length each takes.
NEW_CIPHERS = (
    ('ENCR_CAMELLIA_CTR', 20), ('ENCR_CAMELLIA_CCM_8', 19), ('ENCR_CAMELLIA_CCM_12', 27),
    ('ENCR_CAMELLIA_CCM_16', 35), ('ENCR_KUZNYECHIK_MGM_KTREE', 44), ('ENCR_MAGMA_MGM_KTREE', 36),
    ('ENCR_KUZNYECHIK_MGM_MAC_KTREE', 44), ('ENCR_MAGMA_MGM_MAC_KTREE', 36),
)


def xcbc(key: bytes, message: bytes) -> bytes:
    """AES-XCBC-MAC, by RFC 3566 s4's steps one block at a time, on cryptography's AES."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    def aes(block_key: bytes, block: bytes) -> bytes:
        return Cipher(algorithms.AES(block_key), modes.ECB()).encryptor().update(block)

    k1, k2, k3 = (aes(key, bytes([value]) * 16) for value in (1, 2, 3))
    blocks = [message[offset:offset + 16] for offset in range(0, len(message), 16)] or [b'']
    e = bytes(16)
    for block in blocks[:-1]:
        e = aes(k1, xor(block, e))
    last = blocks[-1]
    last = xor(last, k2) if len(last) == 16 else xor(last + b'\x80' + bytes(15 - len(last)), k3)
    return aes(k1, xor(last, e))


def context(*associations: 'Any') -> 'Any':
    from pcapkit.corekit.context import ContextRegistry
    from pcapkit.protocols.internet.esp.protocol import ESPContext

    return ContextRegistry.make(ESPContext(*associations))


def association(name: str, keymat: bytes, **kwargs: 'Any') -> 'Any':
    """An SA for ``name``, Camellia-CTR's under HMAC-SHA2-256-128 as RFC 5529 s3.2 needs."""
    from pcapkit.protocols.internet.esp.protocol import SecurityAssociation

    if name == 'ENCR_CAMELLIA_CTR':
        kwargs.setdefault('integrity', 'HMAC_SHA2_256_128')
        kwargs.setdefault('integrity_key', bytes(range(32)))
    return SecurityAssociation(spi=0x3009, encryption=name, encryption_key=keymat, **kwargs)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class SuiteTableTests(unittest.TestCase):
    """What the suite tables hold for the new transforms."""

    def test_new_cipher_suites(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import CIPHER_SUITES, Cipher, CipherSuite

        expected = {
            # cipher: (is_aead, iv_length, icv_length, key_sizes, salt_length, gostcrypto)
            Cipher.ENCR_CAMELLIA_CTR: (False, 8, 0, (16, 24, 32), 4, False),       # RFC 5529 s3.2, s4.1
            Cipher.ENCR_CAMELLIA_CCM_8: (True, 8, 8, (16, 24, 32), 3, False),      # RFC 5529 s3.2, s4.1
            Cipher.ENCR_CAMELLIA_CCM_12: (True, 8, 12, (16, 24, 32), 3, False),
            Cipher.ENCR_CAMELLIA_CCM_16: (True, 8, 16, (16, 24, 32), 3, False),
            Cipher.ENCR_KUZNYECHIK_MGM_KTREE: (True, 8, 12, (32,), 12, True),      # RFC 9227 s4.2, s4.4, s4.5
            Cipher.ENCR_MAGMA_MGM_KTREE: (True, 8, 8, (32,), 4, True),
            Cipher.ENCR_KUZNYECHIK_MGM_MAC_KTREE: (True, 8, 12, (32,), 12, True),
            Cipher.ENCR_MAGMA_MGM_MAC_KTREE: (True, 8, 8, (32,), 4, True),
        }
        for cipher, (is_aead, iv_length, icv_length, key_sizes, salt_length, gost) in expected.items():
            with self.subTest(cipher=cipher.name):
                suite = CIPHER_SUITES[cipher]
                self.assertIs(CipherSuite.get(cipher.value), suite)
                self.assertIs(suite.is_aead, is_aead)
                self.assertEqual(suite.iv_length, iv_length)
                self.assertFalse(suite.implicit_iv)
                # RFC 9227 s4.6 and RFC 5529 s3.2: no padding but ESP's own 4-octet alignment
                self.assertEqual(suite.block_size, 1)
                self.assertEqual(suite.icv_length, icv_length)
                self.assertEqual(suite.key_sizes, key_sizes)
                self.assertEqual(suite.salt_length, salt_length)
                self.assertIs(suite.requires_gostcrypto, gost)
                self.assertIs(suite.requires_cryptography, not gost)
        for suite in CIPHER_SUITES.values():
            if suite.cipher not in expected:
                self.assertFalse(suite.requires_gostcrypto, suite.cipher.name)

        for spelling, cipher in (('CAMELLIA-CTR', Cipher.ENCR_CAMELLIA_CTR),
                                 ('camellia_ccm_12', Cipher.ENCR_CAMELLIA_CCM_12),
                                 ('KUZNYECHIK_MGM_KTREE', Cipher.ENCR_KUZNYECHIK_MGM_KTREE),
                                 ('magma-mgm-mac-ktree', Cipher.ENCR_MAGMA_MGM_MAC_KTREE)):
            with self.subTest(spelling=spelling):
                self.assertIs(CipherSuite.get(spelling).cipher, cipher)

    def test_xcbc_integrity_suite(self) -> None:
        from pcapkit.corekit.ipsec import INTEGRITY_SUITES, IntegritySuite
        from pcapkit.protocols.internet.esp.protocol import Integrity

        suite = IntegritySuite.get('AES-XCBC-96', alias='ESP')
        self.assertIs(suite, INTEGRITY_SUITES[Integrity.AUTH_AES_XCBC_96])
        self.assertIs(IntegritySuite.get(5, alias='AH'), suite)
        # RFC 3566 s4.1, s4.2: a 128-bit key and a 96-bit ICV
        self.assertEqual((suite.mac, suite.digest, suite.icv_length, suite.key_size),
                         ('xcbc', None, 12, 16))
        self.assertTrue(suite.requires_cryptography)

    def test_salt_split(self) -> None:
        """RFC 5529 s4.1 and RFC 9227 s4.4: the salt is the end of the keying material."""
        keymat = bytes(range(64))
        for name, length in NEW_CIPHERS:
            with self.subTest(name=name), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                sa = association(name, keymat[:length])
                salt = sa.cipher_suite.salt_length
                self.assertEqual(sa.encryption_key, keymat[:length - salt])
                self.assertEqual(sa.salt, keymat[length - salt:length])

    def test_camellia_ctr_needs_an_integrity_algorithm(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import SecurityAssociation
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError) as ctx:
            SecurityAssociation(spi=1, encryption='CAMELLIA_CTR', encryption_key=bytes(20))
        self.assertEqual(str(ctx.exception),
                         "ESP: invalid integrity algorithm: ENCR_CAMELLIA_CTR must be used with an "
                         "integrity algorithm (RFC 5529 s3.2, RFC 3686 s3.3), not 'NONE'")

    def test_combined_modes_refuse_an_integrity_algorithm(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, length in NEW_CIPHERS[1:]:
            with self.subTest(name=name), self.assertRaises(ProtocolError) as ctx:
                association(name, bytes(length), integrity='HMAC_SHA1_96', integrity_key=bytes(20))
            self.assertIn('is a combined mode algorithm', str(ctx.exception))

    def test_mgm_takes_a_256_bit_key(self) -> None:
        """RFC 9227 s4.4: a 256-bit key and the salt, 12 octets for Kuznyechik and 4 for Magma."""
        from pcapkit.utilities.exceptions import ProtocolError

        for name, length in NEW_CIPHERS[4:]:
            with self.subTest(name=name), self.assertRaises(ProtocolError) as ctx:
                association(name, bytes(length - 1))
            self.assertEqual(str(ctx.exception), f'ESP: invalid key: {name} needs a key of 32 octets, got 31')

    def test_xcbc_takes_a_128_bit_key(self) -> None:
        """RFC 3566 s4.1: AES-XCBC-MAC-96 MUST NOT support any other key size."""
        from pcapkit.protocols.internet.ah.protocol import AHAssociation
        from pcapkit.protocols.internet.esp.protocol import SecurityAssociation
        from pcapkit.utilities.exceptions import ProtocolError

        for alias, build in (('ESP', SecurityAssociation), ('AH', AHAssociation)):
            for length in (15, 24, 32):
                with self.subTest(alias=alias, length=length), self.assertRaises(ProtocolError) as ctx:
                    build(1, integrity='AES_XCBC_96', integrity_key=bytes(length))
                self.assertEqual(str(ctx.exception),
                                 f'{alias}: invalid integrity key: AUTH_AES_XCBC_96 needs a '
                                 f'16-octet key, got {length} octets')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class WithoutDependencyTests(unittest.TestCase):
    """A missing optional dependency leaves the payload opaque, with a reason."""

    def opaque(self, sa: 'Any') -> 'Any':
        from pcapkit.protocols.internet.esp.protocol import ESP

        body = bytes(range(48))
        packet = struct.pack('!II', 0x3009, 1) + body
        info = ESP(packet, len(packet), context=context(sa)).info
        self.assertIsNone(info.plaintext)
        self.assertEqual(info.payload_data + info.icv, body)
        return info

    def test_mgm_without_gostcrypto(self) -> None:
        from pcapkit.protocols.internet.esp import protocol as esp_module
        from pcapkit.protocols.internet.esp.protocol import ESPStatus
        from pcapkit.utilities.exceptions import ProtocolError

        for name, length in NEW_CIPHERS[4:]:
            reason = (f"ESP: unavailable encryption algorithm: '{name}' needs the optional "
                      f'"gostcrypto" dependency, which is not installed')
            with self.subTest(name=name), \
                    mock.patch.object(esp_module, 'load_gostcrypto', return_value=None), \
                    mock.patch.object(esp_module, 'warn') as warned:
                sa = association(name, bytes(length))
                warned.assert_called_once()
                self.assertEqual(sa.unavailable(), f'{reason} (pip install pypcapkit[crypto])')
                info = self.opaque(sa)
                self.assertIs(info.status, ESPStatus.UNSUPPORTED)
                self.assertEqual(info.error, f'{reason} (pip install pypcapkit[crypto])')
                for call in (lambda: sa.decrypt(0x3009, 1, bytes(24), bytes(sa.icv_length)),
                             lambda: sa.encrypt(0x3009, 1, INNER)):
                    with self.assertRaises(ProtocolError) as ctx:
                        call()
                    self.assertEqual(str(ctx.exception), reason)

    def test_mgm_on_graalpy(self) -> None:
        """GraalPy leaves an RFC 9227 payload opaque, with a reason, as a missing gostcrypto does."""
        from pcapkit.protocols.internet.esp import protocol as esp_module
        from pcapkit.protocols.internet.esp.protocol import ESPStatus, SecurityAssociation
        from pcapkit.utilities.exceptions import ProtocolError

        # a stand-in for the loaded primitives, so this runs with or without gostcrypto
        with mock.patch.object(esp_module, '_streebog_miscomputes', return_value=True), \
                mock.patch.object(esp_module, 'load_gostcrypto', return_value=(None, None, None)):
            for name, length in NEW_CIPHERS[4:]:
                reason = (f"ESP: unavailable encryption algorithm: '{name}' needs HMAC-Streebog, "
                          f'which "gostcrypto" computes wrongly on GraalPy')
                with self.subTest(name=name), mock.patch.object(esp_module, 'warn') as warned:
                    sa = association(name, bytes(length))
                    warned.assert_called_once()
                    self.assertIn(reason, warned.call_args.args[0])
                    self.assertEqual(sa.unavailable(), reason)
                    info = self.opaque(sa)
                    self.assertIs(info.status, ESPStatus.UNSUPPORTED)
                    self.assertEqual(info.error, reason)
                    for call in (lambda: sa.decrypt(0x3009, 1, bytes(24), bytes(sa.icv_length)),
                                 lambda: sa.encrypt(0x3009, 1, INNER)):
                        with self.assertRaises(ProtocolError) as ctx:
                            call()
                        self.assertEqual(str(ctx.exception), reason)
            # only the suites on gostcrypto's HMAC-Streebog are refused
            self.assertIsNone(SecurityAssociation(spi=0x3009, encryption='NULL').unavailable())

    def test_the_graalpy_gate_tracks_the_fault(self) -> None:
        """The gate is set exactly where deepcopy mangles a bytearray, so a fixed GraalPy fails here."""
        import copy

        from pcapkit.protocols.internet.esp import protocol as esp_module

        value = bytearray(b'\x00\x01\xff')
        miscomputes = esp_module._streebog_miscomputes()  # pylint: disable=protected-access
        self.assertEqual(miscomputes, copy.deepcopy(value) != value)
        self.assertEqual(miscomputes, ON_GRAALPY)

    def test_camellia_and_xcbc_without_cryptography(self) -> None:
        from pcapkit.protocols.internet.esp import protocol as esp_module
        from pcapkit.protocols.internet.esp.protocol import ESPStatus, SecurityAssociation
        from pcapkit.utilities.exceptions import ProtocolError

        with mock.patch.object(esp_module, 'load_cryptography', return_value=None), \
                mock.patch.object(esp_module, 'warn'):
            for name, length in NEW_CIPHERS[:4]:
                with self.subTest(name=name):
                    sa = association(name, bytes(length))
                    self.assertEqual(sa.unavailable(),
                                     f"ESP: unavailable encryption algorithm: '{name}' needs the "
                                     f'optional "cryptography" dependency, which is not installed '
                                     f'(pip install pypcapkit[crypto])')
                    self.assertIs(self.opaque(sa).status, ESPStatus.UNSUPPORTED)

            sa = SecurityAssociation(spi=0x3009, integrity='AES_XCBC_96', integrity_key=XCBC_KEY)
            reason = ("ESP: unavailable integrity algorithm: 'AUTH_AES_XCBC_96' needs the optional "
                      '"cryptography" dependency, which is not installed')
            self.assertEqual(sa.unavailable(), f'{reason} (pip install pypcapkit[crypto])')
            self.assertIs(self.opaque(sa).status, ESPStatus.UNSUPPORTED)
            with self.assertRaises(ProtocolError) as ctx:
                sa.compute_icv(0x3009, 1, b'body')
            self.assertEqual(str(ctx.exception), reason)

    def test_xcbc_on_ah_without_cryptography(self) -> None:
        from pcapkit.corekit import ipsec
        from pcapkit.protocols.internet.ah.protocol import AHAssociation
        from pcapkit.utilities.exceptions import ProtocolError

        reason = ("AH: unavailable integrity algorithm: 'AUTH_AES_XCBC_96' needs the optional "
                  '"cryptography" dependency, which is not installed')
        with mock.patch.object(ipsec, '_CMAC', None), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            sa = AHAssociation(0x3009, integrity='AES_XCBC_96', integrity_key=XCBC_KEY)
            self.assertEqual(sa.unavailable(), f'{reason} (pip install pypcapkit[crypto])')
            with self.assertRaises(ProtocolError) as ctx:
                sa.compute_icv(b'message', 7)
        self.assertEqual(str(ctx.exception), reason)

    def test_loader_reports_a_missing_gostcrypto(self) -> None:
        from pcapkit.protocols.internet.esp import protocol as esp_module

        # a None entry makes the import raise ImportError, as an absent package does
        absent = {name: None for name in list(sys.modules) if name.startswith('gostcrypto.')}
        absent['gostcrypto'] = None
        with mock.patch.object(esp_module, '_GOST', NotImplemented), \
                mock.patch.dict(sys.modules, absent):
            self.assertIsNone(esp_module.load_gostcrypto())
            self.assertIsNone(esp_module._GOST)  # pylint: disable=protected-access
            # the outcome is cached, so it is not retried
            self.assertIsNone(esp_module.load_gostcrypto())


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_GOSTCRYPTO, 'gostcrypto not installed')
class MGMKnownAnswerTests(unittest.TestCase):
    """MGM, the key tree, and the RFC 9227 transforms against their published vectors."""

    def test_loader(self) -> None:
        from pcapkit.protocols.internet.esp import protocol as esp_module

        with mock.patch.object(esp_module, '_GOST', NotImplemented):
            loaded = esp_module.load_gostcrypto()
            self.assertIs(esp_module.load_gostcrypto(), loaded)
        kuznechik, magma, new = loaded
        self.assertEqual((kuznechik.__name__, magma.__name__),
                         ('GOST34122015Kuznechik', 'GOST34122015Magma'))
        self.assertTrue(new.__module__.startswith('gostcrypto.gosthmac'))

    @unittest.skipIf(ON_GRAALPY, STREEBOG_ON_GRAALPY)
    def test_kdf_rfc7836(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import _kdf, load_gostcrypto

        key, label, seed, expected = (hx(value) for value in KDF_VECTOR)
        self.assertEqual(_kdf(load_gostcrypto()[2], key, label, seed), expected)

    def test_mgm_rfc9058(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import _mgm, load_gostcrypto

        kuznechik, magma, _ = load_gostcrypto()
        for index, (name, *fields) in enumerate(MGM_VECTORS):
            key, icn, aad, plaintext, ciphertext, tag = (hx(value) for value in fields)
            block = (kuznechik if name == 'kuznyechik' else magma)(bytearray(key))

            def encrypt(data: bytes, block: 'Any' = block) -> bytes:
                size = len(icn)
                return b''.join(bytes(block.encrypt(bytearray(data[offset:offset + size])))
                                for offset in range(0, len(data), size))

            with self.subTest(vector=index):
                self.assertEqual(_mgm(encrypt, icn, aad, plaintext, len(tag), decrypt=False),
                                 (ciphertext, tag))
                self.assertEqual(_mgm(encrypt, icn, aad, ciphertext, len(tag), decrypt=True),
                                 (plaintext, tag))

    @unittest.skipIf(ON_GRAALPY, STREEBOG_ON_GRAALPY)
    def test_leaf_keys_rfc9227(self) -> None:
        """s4.1: each example's K_msg, from its IV's i1, i2 and i3."""
        from pcapkit.protocols.internet.esp.protocol import _leaf_key, load_gostcrypto

        new = load_gostcrypto()[2]
        for index, (_, key, leaf, packet) in enumerate(RFC9227):
            with self.subTest(example=index + 1):
                self.assertEqual(_leaf_key(new, hx(key)[:32], hx(packet)[28:33]), hx(leaf))

    @unittest.skipIf(ON_GRAALPY, STREEBOG_ON_GRAALPY)
    def test_packets_rfc9227(self) -> None:
        """Every Appendix A packet decodes, and ``make`` and ``from_data`` rebuild it byte for byte."""
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus, SecurityAssociation
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for index, (name, key, _, packet) in enumerate(RFC9227):
            packet = hx(packet)
            esp = packet[20:]
            spi, seq = struct.unpack('!II', esp[:8])
            sa = SecurityAssociation(spi, encryption=name, encryption_key=hx(key))
            inner = hx(RFC9227_PLAINTEXTS[index])[:-4] if index < 4 else esp[16:-sa.icv_length - 4]
            with self.subTest(example=index + 1):
                ip = IPv4(packet, len(packet), context=context(sa))
                self.assertEqual(str(ip.protochain), 'IPv4:ESP:IPv4:ICMP')
                info = ESP(esp, len(esp), context=context(sa)).info
                self.assertIs(info.status, ESPStatus.DECRYPTED)
                self.assertEqual((info.plaintext, info.padding, info.pad_len, info.next),
                                 (inner, b'\x01\x02', 2, TransType.IPv4))
                self.assertEqual(bytes(ESP.from_data(info)), esp)
                built = ESP.from_fields(spi=spi, seq=seq, encrypt=True, iv=esp[8:16],
                                        next=TransType.IPv4, payload=inner, context=context(sa))
                self.assertEqual(bytes(built), esp)

                # neither the transforms nor the tag ESP.read catches need cryptography
                with mock.patch('pcapkit.protocols.internet.esp.protocol.load_cryptography',
                                return_value=None):
                    self.assertIsNone(sa.unavailable())
                    self.assertIs(ESP(esp, len(esp), context=context(sa)).info.status,
                                  ESPStatus.DECRYPTED)
                    wrong = SecurityAssociation(spi, encryption=name, encryption_key=bytes(len(hx(key))))
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        failed = ESP(esp, len(esp), context=context(wrong)).info
                self.assertIs(failed.status, ESPStatus.AUTH_FAILED)
                self.assertIn('authentication tag does not verify', failed.error)

    @unittest.skipIf(ON_GRAALPY, STREEBOG_ON_GRAALPY)
    def test_a_changed_octet_fails_the_tag(self) -> None:
        """Each part the tag covers: the SPI and SN, the IV, and the payload in clear or not."""
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus, SecurityAssociation

        for index, (name, key, _, packet) in enumerate(RFC9227[::2]):
            esp = hx(packet)[20:]
            sa = SecurityAssociation(None, encryption=name, encryption_key=hx(key))
            for offset in (0, 7, 8, 12, 16, len(esp) - sa.icv_length - 1, len(esp) - 1):
                with self.subTest(example=2 * index + 1, offset=offset):
                    changed = bytearray(esp)
                    changed[offset] ^= 0x01
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        info = ESP(bytes(changed), len(changed), context=context(sa)).info
                    self.assertIs(info.status, ESPStatus.AUTH_FAILED)
                    self.assertIsNone(info.plaintext)

    @unittest.skipIf(ON_GRAALPY, STREEBOG_ON_GRAALPY)
    def test_esn_is_associated_data(self) -> None:
        """s4.7.1 Figures 5 and 7: the high-order 32 bits follow the SPI."""
        from pcapkit.protocols.internet.esp import protocol as esp_module

        seq = (0x3009 << 32) | 5
        iv = bytes(range(8))
        for name, length in NEW_CIPHERS[4:]:
            with self.subTest(name=name):
                sa = association(name, bytes(range(length)), esn=True)
                nonce, aad = sa._aead_inputs(0x3009, seq, iv)  # pylint: disable=protected-access
                self.assertEqual(nonce, bytes(1) + iv[5:] + sa.salt)
                self.assertEqual(aad, struct.pack('!III', 0x3009, 0x3009, 5))
                body, tag = sa.encrypt(0x3009, seq, INNER, iv)
                self.assertEqual(sa.decrypt(0x3009, seq, body, tag), INNER)
                with self.assertRaises(esp_module._TagMismatch):  # pylint: disable=protected-access
                    sa.decrypt(0x3009, seq ^ (1 << 32), body, tag)

    @unittest.skipIf(ON_GRAALPY, STREEBOG_ON_GRAALPY)
    def test_the_last_leaf_is_kept(self) -> None:
        """s4.8: a receiver may keep a leaf key, and derives a new one when i1, i2 or i3 changes."""
        from pcapkit.protocols.internet.esp import protocol as esp_module
        from pcapkit.protocols.internet.esp.protocol import SecurityAssociation

        name, key, _, first = RFC9227[0]
        second = RFC9227[1][3]
        sa = SecurityAssociation(None, encryption=name, encryption_key=hx(key))
        with mock.patch.object(esp_module, '_leaf_key', wraps=esp_module._leaf_key) as derived:  # pylint: disable=protected-access
            for packet, count in ((first, 1), (first, 1), (second, 2), (first, 3)):
                esp = hx(packet)[20:]
                sa.decrypt(*struct.unpack('!II', esp[:8]), esp[8:-12], esp[-12:])
                self.assertEqual(derived.call_count, count)

    @unittest.skipIf(ON_GRAALPY, STREEBOG_ON_GRAALPY)
    def test_round_trip(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus

        for name, length in NEW_CIPHERS[4:]:
            with self.subTest(name=name):
                sa = association(name, bytes(range(1, length + 1)))
                wire = bytes(ESP.from_fields(spi=0x3009, seq=3, next=TransType.IPv4, encrypt=True,
                                             payload=INNER, context=context(sa)))
                info = ESP(wire, len(wire), context=context(sa)).info
                self.assertIs(info.status, ESPStatus.DECRYPTED)
                self.assertEqual(info.plaintext, INNER)
                self.assertEqual(bytes(ESP.from_data(info)), wire)
                # RFC 9227 s4.6: ESP's 4-octet alignment, and no more
                self.assertEqual(info.pad_len, -(len(INNER) + 2) % 4)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
class CamelliaKnownAnswerTests(unittest.TestCase):
    """Camellia-CTR and Camellia-CCM against RFC 5528, and on the wire."""

    def ecb(self, key: bytes, camellia: bool = True) -> 'Any':
        from pcapkit.protocols.internet.esp.protocol import load_cryptography

        crypto_cipher, algorithms, modes, _, _, _, algorithm = load_cryptography()
        return crypto_cipher((algorithm if camellia else algorithms.AES)(key),
                             modes.ECB()).encryptor().update

    def test_ctr_rfc5528(self) -> None:
        """s4.1: RFC 3686's counter block, so each vector runs through the SA itself."""
        for index, (key, nonce, iv, plaintext, ciphertext) in enumerate(CTR_VECTORS):
            key, nonce, iv, plaintext, ciphertext = (hx(value) for value in (key, nonce, iv,
                                                                             plaintext, ciphertext))
            with self.subTest(vector=index + 1):
                sa = association('ENCR_CAMELLIA_CTR', key + nonce)
                self.assertEqual(sa.decrypt(0x3009, 1, iv + ciphertext, b''), plaintext)
                self.assertEqual(sa.encrypt(0x3009, 1, plaintext, iv), (iv + ciphertext, b''))

    def test_ccm_rfc5528(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import _ccm

        for index, (key, nonce, header, tag_length, data, output) in enumerate(CCM_VECTORS):
            encrypt = self.ecb(hx(CCM_KEYS[key]))
            nonce, data, output = hx(nonce), hx(data), hx(output)
            aad, plaintext = data[:header], data[header:]
            with self.subTest(vector=index + 1):
                ciphertext, tag = _ccm(encrypt, nonce, aad, plaintext, tag_length, decrypt=False)
                self.assertEqual(ciphertext + tag, output)
                self.assertEqual(_ccm(encrypt, nonce, aad, output[:-tag_length], tag_length,
                                      decrypt=True), (plaintext, tag))

    def test_ccm_matches_cryptography_at_the_esp_nonce(self) -> None:
        """At RFC 4309 s4's 11-octet nonce, CCM over AES-ECB is cryptography's AES-CCM."""
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM

        from pcapkit.protocols.internet.esp.protocol import _ccm

        key = bytes(range(16))
        for tag_length in (8, 12, 16):
            for size in (0, 1, 15, 16, 17, 100):
                for aad in (bytes(range(8)), bytes(range(12))):
                    with self.subTest(tag_length=tag_length, size=size, aad=len(aad)):
                        nonce, plaintext = bytes(range(11, 22)), bytes(range(size))
                        ciphertext, tag = _ccm(self.ecb(key, camellia=False), nonce, aad, plaintext,
                                               tag_length, decrypt=False)
                        self.assertEqual(ciphertext + tag,
                                         AESCCM(key, tag_length=tag_length).encrypt(nonce, plaintext, aad))

    def test_ccm_framing(self) -> None:
        """RFC 4309 s4 and s5, as RFC 5529 s3.2 applies them: salt and IV, then SPI and SN."""
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.esp.protocol import ESP, _ccm

        iv = bytes(range(0x40, 0x48))
        trailer = bytes(range(1, -(len(INNER) + 2) % 4 + 1)) + bytes([-(len(INNER) + 2) % 4, 4])
        for name, length in NEW_CIPHERS[1:4]:
            with self.subTest(name=name):
                keymat = bytes(range(1, length + 1))
                sa = association(name, keymat)
                wire = bytes(ESP.from_fields(spi=0x3009, seq=9, next=TransType.IPv4, encrypt=True,
                                             iv=iv, payload=INNER, context=context(sa)))
                ciphertext, tag = _ccm(self.ecb(keymat[:-3]), keymat[-3:] + iv,
                                       struct.pack('!II', 0x3009, 9), INNER + trailer,
                                       sa.icv_length, decrypt=False)
                self.assertEqual(wire, struct.pack('!II', 0x3009, 9) + iv + ciphertext + tag)

    def test_round_trip(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.esp.protocol import ESP, CipherSuite, ESPStatus

        for name, _ in NEW_CIPHERS[:4]:
            for key_size in (16, 24, 32):
                with self.subTest(name=name, key_size=key_size):
                    keymat = bytes(range(1, key_size + CipherSuite.get(name).salt_length + 1))
                    sa = association(name, keymat)
                    iv = bytes(range(0x40, 0x48))
                    wire = bytes(ESP.from_fields(spi=0x3009, seq=3, next=TransType.IPv4, encrypt=True,
                                                 iv=iv, payload=INNER, context=context(sa)))
                    esp = ESP(wire, len(wire), context=context(sa))
                    self.assertIs(esp.info.status, ESPStatus.DECRYPTED)
                    self.assertEqual(esp.info.plaintext, INNER)
                    self.assertEqual(str(esp.protochain), 'ESP:IPv4:ICMP')
                    self.assertEqual(bytes(ESP.from_data(esp.info)), wire)

                    # a wrong key fails the CCM tag pcapkit checks, or Camellia-CTR's ICV
                    wrong = association(name, bytes(len(keymat)), integrity_key=bytes(32)) \
                        if name == 'ENCR_CAMELLIA_CTR' else association(name, bytes(len(keymat)))
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        failed = ESP(wire, len(wire), context=context(wrong)).info
                    self.assertIs(failed.status, ESPStatus.AUTH_FAILED)
                    self.assertIsNone(failed.plaintext)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
class XCBCKnownAnswerTests(unittest.TestCase):
    """AES-XCBC-MAC-96 against RFC 3566, and as ESP and AH carry it."""

    def test_rfc3566(self) -> None:
        from pcapkit.corekit.ipsec import INTEGRITY_SUITES
        from pcapkit.protocols.internet.esp.protocol import Integrity

        suite = INTEGRITY_SUITES[Integrity.AUTH_AES_XCBC_96]
        for index, (message, mac) in enumerate(XCBC_VECTORS):
            with self.subTest(case=index + 1):
                self.assertEqual(xcbc(XCBC_KEY, message), hx(mac))
                self.assertEqual(suite.compute(message, key=XCBC_KEY, length=16, alias='ESP'), hx(mac))
                self.assertEqual(suite.compute(message, key=XCBC_KEY, length=12, alias='AH'),
                                 hx(mac)[:12])

    def test_esp_icv_on_the_wire(self) -> None:
        """RFC 4303 s2.8's coverage, recomputed here."""
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus, SecurityAssociation

        sa = SecurityAssociation(spi=0x3550, integrity='AES_XCBC_96', integrity_key=XCBC_KEY)
        wire = bytes(ESP.from_fields(spi=0x3550, seq=4, next=TransType.IPv4, encrypt=True,
                                     payload=INNER, context=context(sa)))
        self.assertEqual(wire[-12:], xcbc(XCBC_KEY, wire[:-12])[:12])
        info = ESP(wire, len(wire), context=context(sa)).info
        self.assertIs(info.status, ESPStatus.DECRYPTED)
        self.assertEqual(bytes(ESP.from_data(info)), wire)

        changed = wire[:-1] + bytes([wire[-1] ^ 1])
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            info = ESP(changed, len(changed), context=context(sa)).info
        self.assertIs(info.status, ESPStatus.AUTH_FAILED)
        self.assertIn('integrity check value does not verify', info.error)

    def test_ah_icv(self) -> None:
        """RFC 4302 s3.3.3's coverage, the IPv4 header's mutable fields zeroed."""
        from pcapkit.protocols.internet.ah.protocol import AHAssociation, AHContext, AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        def ipv4(body: bytes, ttl: int, check: bool = True) -> bytes:
            header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(body), 0x3550, 0, ttl, 51, 0,
                                 bytes([192, 0, 2, 1]), bytes([198, 51, 100, 2]))
            if check:
                total = sum(struct.unpack('!10H', header))
                total = (total & 0xFFFF) + (total >> 16)
                header = header[:10] + struct.pack('!H', ~total & 0xFFFF) + header[12:]
            return header + body

        def ah(icv: bytes) -> bytes:
            return struct.pack('!BBHII', 59, 4, 0, 0x3550, 7) + icv

        payload = b'pcapkit-3550'
        icv = xcbc(XCBC_KEY, ipv4(ah(bytes(12)) + payload, 0, check=False)[:20] + ah(bytes(12)) + payload)
        packet = ipv4(ah(icv[:12]) + payload, 64)
        for key, status in ((XCBC_KEY, AHStatus.VERIFIED), (bytes(16), AHStatus.AUTH_FAILED)):
            with self.subTest(status=status.name), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                sa = AHAssociation(0x3550, integrity='AES_XCBC_96', integrity_key=key)
                self.assertIs(IPv4(packet, context=AHContext(sa)).payload.info.status, status)


if __name__ == '__main__':
    unittest.main()
