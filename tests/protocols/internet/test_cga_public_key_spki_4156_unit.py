# -*- coding: utf-8 -*-
"""#4156: both readers check that a CGA Parameters public key is shaped as a ``SubjectPublicKeyInfo``.

RFC 3972 section 3 has the public key a DER ``SubjectPublicKeyInfo``, a SEQUENCE of an
``AlgorithmIdentifier`` SEQUENCE and a BIT STRING (RFC 5280 section 4.1). Both protocols check that
shape through ``pcapkit.corekit.schema.der``: a key of another warns on a parse and on a rebuild,
which builds it back byte for byte, and is refused on a fresh construction. ICMPv6 warns under every
Mimic Mode value, as tshark 5.0.1 flags the key and Scapy 2.8.0 reads no CGA option; the Mobility
Header reads it silently under ``wireshark`` and ``scapy``, which read the parameters as octets.

"""

from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests.protocols.internet.test_cga_public_key_ber_4153_unit import LEAD, KeyCases

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An RSA ``SubjectPublicKeyInfo`` of an empty key.
SPKI = bytes.fromhex('3014300d06092a864886f70d0101010500' '0303003000')
#: A SEQUENCE holding an OCTET STRING, no ``AlgorithmIdentifier`` nor BIT STRING.
OCTETS = bytes.fromhex('3004040201aa')


def spki(algorithm: bytes = bytes.fromhex('3003060100'), bits: bytes = bytes.fromhex('030100')) -> bytes:
    """A ``SubjectPublicKeyInfo`` of ``algorithm``, by default of the OBJECT IDENTIFIER 0.0, then ``bits``."""
    return bytes([0x30, len(algorithm) + len(bits)]) + algorithm + bits


#: Shapes tshark 5.0.1 flags in ICMPv6: an empty BIT STRING, unused bits past 7, and an
#: ``AlgorithmIdentifier`` of no encodings, of no OBJECT IDENTIFIER first, or past its parameters.
FLAGGED = (spki(bits=b'\x03\x00'), spki(bits=b'\x03\x03\x08\x30\x00'), spki(b'\x30\x02\xff\xff'),
           spki(b'\x30\x02\x05\x00'), spki(b'\x30\x07\x06\x01\x00\x05\x00\x05\x00'))
#: Shapes tshark 5.0.1 reads silently: an empty ``AlgorithmIdentifier``, and unused bits of no octet.
SILENT = (spki(b'\x30\x00'), spki(bits=b'\x03\x01\x07'))


def warning(name: str, value: 'Optional[str]') -> 'Optional[str]':
    """The warning ``name`` reads :data:`OCTETS` with under Mimic Mode ``value``."""
    if name == 'MH' and value in ('wireshark', 'scapy'):
        return None
    return LEAD[name] + 'not a SubjectPublicKeyInfo'


class ShapeTests(KeyCases, unittest.TestCase):
    """A key of another shape, in each protocol, under each Mimic Mode value."""

    keys = (OCTETS,) + FLAGGED
    warning = staticmethod(warning)


class SilentShapeTests(KeyCases, unittest.TestCase):
    """A shape tshark reads silently, so ICMPv6 does under ``wireshark``."""

    keys = SILENT
    warning = staticmethod(lambda name, value: None if value == 'wireshark' or name == 'MH' and value == 'scapy'
                           else LEAD[name] + 'not a SubjectPublicKeyInfo')


class WholeKeyTests(KeyCases, unittest.TestCase):
    """A ``SubjectPublicKeyInfo``, read and built silently everywhere."""

    keys = (SPKI,)
    warning = staticmethod(lambda name, value: None)


class SpkiShapedTests(unittest.TestCase):
    """``spki_shaped`` reads each length as ``der_size`` does, and answers ``False`` rather than raising."""

    def shaped(self, octets: bytes) -> bool:
        from pcapkit.corekit.schema.der import spki_shaped
        try:
            return spki_shaped(octets)
        except IndexError as error:
            self.fail(f'{octets.hex()}: {error!r}')

    def test_shaped(self) -> None:
        from pcapkit.corekit.schema.der import EMPTY_SPKI
        for name, octets in (('DER', SPKI), ('the stand-in', EMPTY_SPKI), ('long form', b'\x30\x81' + SPKI[1:]),
                             ('indefinite', b'\x30\x80' + SPKI[2:] + bytes(2)),
                             ('parameters', spki(b'\x30\x05\x06\x01\x00\x05\x00'))):
            with self.subTest(name):
                self.assertIs(self.shaped(octets), True)

    def test_not_shaped(self) -> None:
        for name, octets in (('empty', b''), ('one octet', b'\x30'), ('a SET', b'\x31' + SPKI[1:]),
                             ('declared past its octets', b'\x30\x16' + SPKI[2:]),
                             ('declared short of them', b'\x30\x0f' + SPKI[2:]),
                             ('a lone octet after the BIT STRING', b'\x30\x15' + SPKI[2:] + b'\x05'),
                             ('a third field', b'\x30\x16' + SPKI[2:] + b'\x05\x00'), ('an OCTET STRING', OCTETS),
                             *((each.hex(), each) for each in FLAGGED + SILENT)):
            with self.subTest(name):
                self.assertIs(self.shaped(octets), False)

    def test_what_tshark_reads_silently(self) -> None:
        from pcapkit.corekit.schema.der import spki_shaped
        for octets in SILENT + FLAGGED:
            with self.subTest(octets.hex()):
                self.assertIs(spki_shaped(octets, wireshark=True), octets in SILENT)


if __name__ == '__main__':
    unittest.main()
