# -*- coding: utf-8 -*-
"""#4163: ``spki_shaped`` refuses the OBJECT IDENTIFIER, BIT STRING and length encodings DER bars.

An OBJECT IDENTIFIER holds whole subidentifiers, one or more, none led by ``0x80`` (ITU-T X.690
sections 8.19.2 and 8.19.4), and each length inside the key is definite and of the fewest octets
(section 10.1), a primitive BIT STRING's too (section 8.1.3.2). A key breaking one is not shaped as
a ``SubjectPublicKeyInfo``, so both protocols warn of it on a parse and on a rebuild, which builds
it back byte for byte, and refuse it on a fresh construction, as for the shapes #4156 refuses.
tshark 5.0.1 reads each silently, so ICMPv6 does under ``wireshark``; the Mobility Header reads them
silently under ``wireshark`` and ``scapy``, which read the parameters as octets.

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

#: RSA's OBJECT IDENTIFIER, and DSA's, whose parameters are a SEQUENCE of three INTEGERs.
RSA, DSA = bytes.fromhex('06092a864886f70d010101'), bytes.fromhex('06072a8648ce380401')
#: Keys DER bars, each beside a control DER allows.
BARRED = {
    'empty OBJECT IDENTIFIER': (spki(b'\x30\x02\x06\x00'), spki(b'\x30\x03\x06\x01\x00')),
    '0x80 leading the first subidentifier': (spki(b'\x30\x04\x06\x02\x80\x01'), spki(b'\x30\x04\x06\x02\x81\x01')),
    '0x80 leading a later subidentifier': (spki(b'\x30\x05\x06\x03\x2a\x80\x01'),
                                           spki(b'\x30\x06\x06\x04\x2a\x81\x80\x01')),
    'indefinite BIT STRING': (spki(bits=b'\x03\x80\x00\x01\xff\x00\x00'), spki(bits=b'\x03\x03\x00\x01\xff')),
    'OBJECT IDENTIFIER cut short': (spki(b'\x30\x04\x06\x02\x2a\x81'), spki(b'\x30\x05\x06\x03\x2a\x81\x01')),
    'indefinite OBJECT IDENTIFIER': (spki(b'\x30\x06\x06\x80\x2a\x00\x00\x00'), spki(b'\x30\x04\x06\x02\x2a\x00')),
    'indefinite AlgorithmIdentifier': (spki(b'\x30\x80\x06\x01\x00\x00\x00'), spki()),
    'non-minimal AlgorithmIdentifier length': (spki(b'\x30\x81\x03\x06\x01\x00'), spki()),
    'non-minimal OBJECT IDENTIFIER length': (spki(b'\x30\x04\x06\x81\x01\x00'), spki()),
    'non-minimal BIT STRING length': (spki(bits=b'\x03\x82\x00\x01\x00'), spki()),
    'non-minimal parameters length': (spki(b'\x30\x0e' + RSA + b'\x05\x81\x00'), spki(b'\x30\x0d' + RSA + b'\x05\x00')),
    'non-minimal length inside the parameters': (
        spki(b'\x30\x15' + DSA + bytes.fromhex('300a02810101020101020101')),
        spki(b'\x30\x14' + DSA + bytes.fromhex('3009020101020101020101'))),
    'indefinite length inside the parameters': (
        spki(b'\x30\x16' + DSA + bytes.fromhex('30800201010201010201010000')),
        spki(b'\x30\x14' + DSA + bytes.fromhex('3009020101020101020101'))),
}


def warning(name: str, value: 'Optional[str]') -> 'Optional[str]':
    """The warning ``name`` reads a key of :data:`BARRED` with under Mimic Mode ``value``."""
    if value == 'wireshark' or name == 'MH' and value == 'scapy':
        return None
    return LEAD[name] + 'not a SubjectPublicKeyInfo'


class BarredShapeTests(KeyCases, unittest.TestCase):
    """Each barred key, warned of and refused as unset, and read silently where its engine does."""

    keys = tuple(barred for barred, _ in BARRED.values())
    warning = staticmethod(warning)


class ControlShapeTests(KeyCases, unittest.TestCase):
    """Each control, read and built silently everywhere."""

    keys = tuple(control for _, control in BARRED.values())
    warning = staticmethod(lambda name, value: None)


class SpkiShapedTests(unittest.TestCase):
    """``spki_shaped`` refuses each barred key, takes it under ``wireshark``, and takes each control."""

    def test_each_shape(self) -> None:
        from pcapkit.corekit.schema.der import spki_shaped

        for name, (barred, control) in BARRED.items():
            with self.subTest(name):
                self.assertIs(spki_shaped(barred), False)
                self.assertIs(spki_shaped(barred, wireshark=True), True)
                self.assertIs(spki_shaped(control), True)
                self.assertIs(spki_shaped(control, wireshark=True), True)

    def test_a_0x80_continuing_a_subidentifier_is_taken(self) -> None:
        from pcapkit.corekit.schema.der import spki_shaped

        # 0x80 after 0x81 continues the subidentifier 0x81 opens (X.690 section 8.19.2)
        for oid in (b'\x06\x03\x81\x80\x00', b'\x06\x04\x2a\x81\x80\x00'):
            with self.subTest(oid.hex()):
                self.assertIs(spki_shaped(spki(bytes([0x30, len(oid)]) + oid)), True)

    def test_parameters_holding_no_whole_encodings_are_answered(self) -> None:
        from pcapkit.corekit.schema.der import spki_shaped

        # a constructed encoding whose contents are no whole encodings holds no length to judge
        self.assertIsInstance(spki_shaped(spki(b'\x30\x07\x06\x01\x00\x30\x02\xff\xff')), bool)


if __name__ == '__main__':
    unittest.main()
