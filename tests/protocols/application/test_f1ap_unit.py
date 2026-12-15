# -*- coding: utf-8 -*-
"""Unit tests for :mod:`pcapkit.protocols.application.f1ap.protocol` (#3012).

F1AP's PDU (3GPP TS 38.473) has a fourth alternative, ``choice-extension``, a
single ``ProtocolIE-Field`` rather than a procedure, which the AP family's
:meth:`~pcapkit.protocols.application.ap.protocol.AP.read` and
:meth:`~pcapkit.protocols.application.ap.protocol.AP.make` do not cover.

.. |pycrate| replace:: ``pycrate``
.. _pycrate: https://github.com/pycrate-org/pycrate

"""

from __future__ import annotations

import importlib.util
import unittest

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)
HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None

#: A ``choice-extension`` of IE 0 whose value is the open type ``01 02``: ``11``
#: (CHOICE index 3, the CHOICE not extensible) and padding, ``0000`` (IE ID),
#: ``00`` (reject, padded), then the open type's length and octets. TS 38.473
#: defines no ``F1AP-PDU-ExtIEs`` yet, so the value stays octets.
CHOICE_EXTENSION = bytes.fromhex('c0000000020102')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class F1APTests(unittest.TestCase):

    def test_pdu_kinds(self) -> None:
        from pcapkit.protocols.application.f1ap.protocol import PDUKind

        self.assertEqual([(kind.name, kind.value) for kind in PDUKind],
                         [('INITIATING_MESSAGE', 'initiatingMessage'), ('SUCCESSFUL_OUTCOME', 'successfulOutcome'),
                          ('UNSUCCESSFUL_OUTCOME', 'unsuccessfulOutcome'), ('CHOICE_EXTENSION', 'choice-extension')])

    def test_a_choice_extension_needs_a_value(self) -> None:
        from pcapkit.protocols.application.f1ap.protocol import F1AP, PDUKind
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, "^F1AP: 'value' is required for a choice-extension"):
            object.__new__(F1AP).make(kind=PDUKind.CHOICE_EXTENSION)
        self.assertEqual(object.__new__(F1AP).make(kind=PDUKind.CHOICE_EXTENSION, data=CHOICE_EXTENSION).data,
                         CHOICE_EXTENSION)

    @unittest.skipUnless(HAS_PYCRATE, 'pycrate not installed')
    def test_choice_extension_round_trip(self) -> None:
        from pcapkit.const.f1ap.protocol_ie import ProtocolIE
        from pcapkit.protocols.application.ap.protocol import Criticality
        from pcapkit.protocols.application.f1ap.protocol import F1AP, PDUKind

        built = object.__new__(F1AP).make(kind='choice-extension', value={
            'id': 0, 'criticality': 'reject', 'value': ('_unk_004', b'\x01\x02')})
        self.assertEqual(built.data.hex(), CHOICE_EXTENSION.hex())

        protocol = F1AP(CHOICE_EXTENSION)
        info = protocol.info
        self.assertIs(info.kind, PDUKind.CHOICE_EXTENSION)
        self.assertIsNone(info.procedure)
        self.assertIsNone(info.message)
        self.assertIs(info.criticality, Criticality.reject)
        self.assertEqual(len(info.ies), 1)
        self.assertIs(info.ies[0].id, ProtocolIE(0))
        self.assertIs(info.ies[0].criticality, Criticality.reject)
        self.assertEqual((info.ies[0].type, info.ies[0].value), ('_unk_004', b'\x01\x02'))
        self.assertEqual(protocol.make(**F1AP._make_data(info)).data.hex(), CHOICE_EXTENSION.hex())


if __name__ == '__main__':
    unittest.main()
