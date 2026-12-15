# -*- coding: utf-8 -*-
"""Unit tests for :mod:`pcapkit.protocols.application.nbap.protocol` (#3012).

NBAP's PDU is the AP family's plus a DD mode in its procedure ID, a message
discriminator and a transaction ID (3GPP TS 25.433), and it has a fourth
alternative, ``outcome``. The fixtures are built inline and their octets are
derived bit by bit below from aligned PER (X.691 (02/2021)).

.. |pycrate| replace:: ``pycrate``
.. _pycrate: https://github.com/pycrate-org/pycrate

"""

from __future__ import annotations

import importlib.util
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)
HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None

#: ``succesfulOutcome`` of procedure 5 (cellSetup), DD mode ``fdd``, long
#: transaction ID 32767, ``CellSetupResponse`` with no IEs: ``0 01`` (CHOICE
#: index 1) and padding, procedure code ``05``, then ``0 01`` (DD mode, root),
#: ``00`` (reject), ``0`` (common), ``1`` (long) and a pad bit, ``7fff``, and the
#: open type of three octets.
LONG_TRANSACTION = bytes.fromhex('2005227fff03000000')
#: ``outcome`` of procedure 1, DD mode ``common``, ``dedicated``, short
#: transaction ID 5: ``0 11`` and padding, ``01``, then ``0 10``, ``00``, ``1``,
#: ``0`` (short) and the seven bits ``0000101``, padded; the open type is one
#: TS 25.433 does not define for it, so it stays octets.
OUTCOME = bytes.fromhex('6001441403000000')
#: ``initiatingMessage`` of procedure 1 whose DD mode is the first extension
#: addition: ``1`` (extended) then the normally small number ``0`` in seven bits.
EXTENDED_DDMODE = bytes.fromhex('000180000003000000')


def _nbap() -> 'Any':
    """An :class:`NBAP` instance with no packet bound to it."""
    from pcapkit.protocols.application.nbap.protocol import NBAP

    return object.__new__(NBAP)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class NBAPTests(unittest.TestCase):
    """The enumerations and the refusals, which need no pycrate."""

    def test_enumerations(self) -> None:
        from pcapkit.protocols.application.nbap.protocol import DDMode, MessageDiscriminator, PDUKind

        self.assertEqual([(kind.name, kind.value) for kind in PDUKind],
                         [('INITIATING_MESSAGE', 'initiatingMessage'), ('SUCCESSFUL_OUTCOME', 'succesfulOutcome'),
                          ('UNSUCCESSFUL_OUTCOME', 'unsuccesfulOutcome'), ('OUTCOME', 'outcome')])
        self.assertEqual([(mode.name, int(mode)) for mode in DDMode], [('tdd', 0), ('fdd', 1), ('common', 2)])
        self.assertEqual([(disc.name, int(disc)) for disc in MessageDiscriminator],
                         [('common', 0), ('dedicated', 1)])
        self.assertIs(DDMode.get('fdd'), DDMode.fdd)
        with self.assertRaises(ValueError):
            MessageDiscriminator(2)

    def test_make_refuses_what_its_fields_cannot_carry(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        base = {'procedure': 1, 'message': 'AuditRequiredIndication', 'value': {'protocolIEs': []}}
        for kwargs, message in (
            ({'transaction': 128}, 'invalid transaction ID: 128'),
            ({'transaction': 1 << 15, 'long_transaction': True}, 'invalid transaction ID: 32768'),
            ({'transaction': True}, 'invalid transaction ID: True'),
            ({'transaction': -1}, 'invalid transaction ID: -1'),
            ({'long_transaction': 2}, 'invalid transaction ID kind: 2'),
            ({'ddmode': -1}, 'invalid DD mode: -1'),
            ({'ddmode': 'tdd'}, "invalid DD mode: 'tdd'"),
            ({'ddmode': True}, 'invalid DD mode: True'),
            ({'discriminator': 2}, 'invalid message discriminator: 2'),
        ):
            with self.subTest(**kwargs):
                with self.assertRaisesRegex(ProtocolError, rf'^NBAP: {message}$'):
                    _nbap().make(**base, **kwargs)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_PYCRATE, 'pycrate not installed')
class NBAPDecodingTests(unittest.TestCase):
    """The fields NBAP adds, read and made through |pycrate|_."""

    def _round_trip(self, octets: bytes) -> 'Any':
        """Parse ``octets``, rebuild them from the parse, and return the parse."""
        from pcapkit.protocols.application.nbap.protocol import NBAP

        protocol = NBAP(octets)
        self.assertEqual(protocol.make(**NBAP._make_data(protocol.info)).data.hex(), octets.hex())
        return protocol.info

    def test_long_transaction_id(self) -> None:
        from pcapkit.const.nbap.procedure_code import ProcedureCode
        from pcapkit.protocols.application.ap.protocol import Criticality
        from pcapkit.protocols.application.nbap.protocol import DDMode, MessageDiscriminator, PDUKind

        built = _nbap().make(kind=PDUKind.SUCCESSFUL_OUTCOME, procedure=ProcedureCode.cellSetup, ddmode=DDMode.fdd,
                             transaction=0x7fff, long_transaction=True, message='CellSetupResponse',
                             value={'protocolIEs': []})
        self.assertEqual(built.data.hex(), LONG_TRANSACTION.hex())
        info = self._round_trip(LONG_TRANSACTION)
        self.assertIs(info.kind, PDUKind.SUCCESSFUL_OUTCOME)
        self.assertIs(info.procedure, ProcedureCode.cellSetup)
        self.assertIs(info.ddmode, DDMode.fdd)
        self.assertIs(info.criticality, Criticality.reject)
        self.assertIs(info.discriminator, MessageDiscriminator.common)
        self.assertEqual(info.transaction, 0x7fff)
        self.assertIs(info.long_transaction, True)
        self.assertEqual(info.message, 'CellSetupResponse')
        self.assertEqual(info.ies, ())

    def test_outcome_with_a_dedicated_short_transaction_id(self) -> None:
        from pcapkit.protocols.application.nbap.protocol import DDMode, MessageDiscriminator, PDUKind

        built = _nbap().make(kind=PDUKind.OUTCOME, procedure=1, ddmode=DDMode.common,
                             discriminator=MessageDiscriminator.dedicated, transaction=5, message='_unk_004',
                             value=b'\x00\x00\x00')
        self.assertEqual(built.data.hex(), OUTCOME.hex())
        info = self._round_trip(OUTCOME)
        self.assertIs(info.kind, PDUKind.OUTCOME)
        self.assertIs(info.ddmode, DDMode.common)
        self.assertIs(info.discriminator, MessageDiscriminator.dedicated)
        self.assertEqual(info.transaction, 5)
        self.assertIs(info.long_transaction, False)
        self.assertEqual(info.value, b'\x00\x00\x00')

    def test_an_extension_dd_mode_is_three_plus_its_index(self) -> None:
        """X.691 (02/2021) §11.6 bounds no extension index, so neither does ``make``."""
        info = self._round_trip(EXTENDED_DDMODE)
        self.assertEqual(info.ddmode, 3)
        self.assertIs(type(info.ddmode), int)
        built = _nbap().make(procedure=1, ddmode=3, message=info.message, value=info.value)
        self.assertEqual(built.data.hex(), EXTENDED_DDMODE.hex())

    def test_a_dd_mode_and_its_code_build_alike(self) -> None:
        from pcapkit.protocols.application.nbap.protocol import DDMode

        for mode in DDMode:
            with self.subTest(mode=mode.name):
                kwargs = {'procedure': 5, 'message': 'CellSetupRequestFDD', 'value': {'protocolIEs': []}}
                self.assertEqual(_nbap().make(ddmode=mode, **kwargs).data,
                                 _nbap().make(ddmode=int(mode), **kwargs).data)

    def test_make_data_reports_every_field_make_consumes(self) -> None:
        from pcapkit.protocols.application.nbap.protocol import NBAP

        info = NBAP(LONG_TRANSACTION).info
        self.assertEqual(set(NBAP._make_data(info)),
                         {'kind', 'procedure', 'ddmode', 'criticality', 'discriminator', 'transaction',
                          'long_transaction', 'message', 'value', 'data'})


if __name__ == '__main__':
    unittest.main()
