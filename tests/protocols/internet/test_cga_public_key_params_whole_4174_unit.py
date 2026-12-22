# -*- coding: utf-8 -*-
"""#4174: ``spki_shaped`` refuses AlgorithmIdentifier parameters that do not hold whole encodings.

A constructed encoding's contents are whole encodings (ITU-T X.690 section 8.1), and RFC 3972
section 3 has the key DER, so parameters holding a stray octet, or a tag running past them, are not
shaped as a ``SubjectPublicKeyInfo``: both protocols warn of such a key on a parse and on a rebuild,
which builds it back byte for byte, and refuse it on a fresh construction. Tags are read in their
multi-octet form (section 8.1.2.4), so valid high-tag-number parameters are taken, and one of a
number below 31 or led by ``0x80`` is refused (sections 8.1.2.2 and 8.1.2.4.2). tshark 5.0.1 reads
rsaEncryption's parameters silently, so ICMPv6 does under ``wireshark``; the Mobility Header
reads them silently under ``wireshark`` and ``scapy``, which read the parameters as octets.

"""

from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests.protocols.internet.test_cga_public_key_ber_4153_unit import LEAD, KeyCases
from tests.protocols.internet.test_cga_public_key_spki_4156_unit import spki

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'


def tlv(tag: int, body: bytes) -> bytes:
    """An encoding of the one-octet ``tag`` and a short-form length."""
    return bytes([tag, len(body)]) + body


#: rsaEncryption's OBJECT IDENTIFIER, and an RSAPublicKey in a BIT STRING.
RSA = bytes.fromhex('06092a864886f70d010101')
BITS = tlv(0x03, b'\x00' + tlv(0x30, tlv(0x02, b'\x01' * 8) + tlv(0x02, b'\x01\x00\x01')))


def key(params: str) -> bytes:
    """An RSA ``SubjectPublicKeyInfo`` of the parameters ``params``, in hex."""
    return spki(tlv(0x30, RSA + bytes.fromhex(params)), BITS)


#: Parameters that hold no whole encodings, as #4174 reports them and deeper, or a tag DER bars.
BARRED = {
    'a stray octet after a non-minimal length': key('300502810105ff'),
    'a stray octet': key('3004020101ff'),
    'a tag running past them': key('3002ffff'),
    'a tag of no length octet': key('30029f1f'),
    'a length running past them': key('30020282'),
    'a stray octet a level down': key('30033001ff'),
    'the long form of tag 5': key('1f0500'),
    'the long form of a constructed tag 5': key('ff0500'),
    'a long-form tag led by 0x80': key('1f800100'),
    'the long form of tag 5 inside a SEQUENCE': key('30031f0500'),
    'the long form of a constructed tag 5 inside a SEQUENCE': key('3003ff0500'),
    'a long-form tag led by 0x80 inside a SEQUENCE': key('30041f800100'),
}
#: Parameters DER allows, high-tag-number forms among them.
TAKEN = {
    'NULL': key('0500'),
    '[31] inside a SEQUENCE': key('30039f1f00'),
    '[31]': key('9f1f00'),
    '[128]': key('9f81000105'),
    'a constructed [31] of nothing': key('bf1f00'),
    'a constructed [31] of an INTEGER': key('bf1f03020101'),
}


def warning(name: str, value: 'Optional[str]') -> 'Optional[str]':
    """The warning ``name`` reads a key of :data:`BARRED` with under Mimic Mode ``value``."""
    if value == 'wireshark' or name == 'MH' and value == 'scapy':
        return None
    return LEAD[name] + 'not a SubjectPublicKeyInfo'


class BarredParametersTests(KeyCases, unittest.TestCase):
    """Each key of :data:`BARRED`, warned of and refused as unset, and read silently where its engine does."""

    keys = tuple(BARRED.values())
    warning = staticmethod(warning)


class TakenParametersTests(KeyCases, unittest.TestCase):
    """Each key of :data:`TAKEN`, read and built silently everywhere."""

    keys = tuple(TAKEN.values())
    warning = staticmethod(lambda name, value: None)


class SpkiShapedTests(unittest.TestCase):
    """``spki_shaped`` answers each key rather than raising."""

    def test_barred(self) -> None:
        from pcapkit.corekit.schema.der import spki_shaped

        for name, octets in {'a non-minimal length': key('300402810105'), **BARRED}.items():
            with self.subTest(name):
                self.assertIs(spki_shaped(octets), False)
                self.assertIs(spki_shaped(octets, wireshark=True), True)

    def test_taken(self) -> None:
        from pcapkit.corekit.schema.der import spki_shaped

        for name, octets in TAKEN.items():
            with self.subTest(name):
                self.assertIs(spki_shaped(octets), True)
                self.assertIs(spki_shaped(octets, wireshark=True), True)


if __name__ == '__main__':
    unittest.main()
