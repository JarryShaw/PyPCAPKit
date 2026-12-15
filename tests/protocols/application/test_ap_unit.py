# -*- coding: utf-8 -*-
"""Unit tests for :mod:`pcapkit.protocols.application.ap.protocol` and its members (#3012).

Every member's fixture is one initiating message carrying one IE, built inline
in aligned PER rather than read from a capture, as this is a unit-tier module.
Each is checked field by field against the member's own specification -- the
procedure code, the IE ID and the IE's value -- and rebuilt byte for byte.

The missing-dependency path is reached by caching a failed import for the
member's module, so it runs on a machine that has |pycrate|_ too.

.. |pycrate| replace:: ``pycrate``
.. _pycrate: https://github.com/pycrate-org/pycrate

"""

from __future__ import annotations

import importlib
import importlib.util
import io
import unittest
from typing import TYPE_CHECKING, NamedTuple
from unittest import mock

if TYPE_CHECKING:
    from typing import Any

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)
HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None


class Member(NamedTuple):
    """One member of the AP family, with its fixture."""

    #: Class name, which is also its ``__asn1__``.
    name: str
    #: Value of :attr:`~pcapkit.protocols.protocol.Protocol.name`.
    title: str
    #: Payload protocol identifiers :attr:`SCTP.__proto__` binds to it.
    ppids: 'tuple[int, ...]'
    #: Its index, as ``registry:member``, or :data:`None` where it has none.
    index: 'str | None'
    #: An initiating message with one IE, in aligned PER.
    fixture: bytes
    #: Name of the fixture's procedure in the member's ``ProcedureCode``.
    procedure: str
    #: Name of the fixture's message type.
    message: str
    #: Name of the fixture's IE in the member's ``ProtocolIE``, and its criticality.
    ie: str
    ie_criticality: str
    #: Name of the IE's type, and its value.
    ie_type: str
    ie_value: 'Any'


#: The procedure codes, IE IDs and message types are those of each specification's
#: ASN.1, as the member's ``procedure_code`` and ``protocol_ie`` modules record them.
MEMBERS = (
    Member('S1AP', 'S1 Application Protocol', (18,), 'sctp:s1_control',
           bytes.fromhex('00000009000001000000020007'), 'HandoverPreparation', 'HandoverRequired',
           'MME_UE_S1AP_ID', 'reject', 'MME-UE-S1AP-ID', 7),
    Member('RUA', 'RANAP User Adaption', (19,), 'sctp:iuhsctpassoc',
           bytes.fromhex('000100080000010007000100'), 'Connect', 'Connect',
           'CN_DomainIndicator', 'reject', 'CN-DomainIndicator', 'cs-domain'),
    Member('HNBAP', 'Home Node B Application Part', (20,), 'sctp:iuhsctpassoc',
           bytes.fromhex('00030008000001000c400100'), 'UERegister', 'UERegisterRequest',
           'Registration_Cause', 'ignore', 'Registration-Cause', 'emergency-call'),
    Member('NBAP', 'Node B Application Part', (25,), None,
           bytes.fromhex('0005200009000001007c00020007'), 'cellSetup', 'CellSetupRequestFDD',
           'Local_Cell_ID', 'reject', 'Local-Cell-ID', 7),
    Member('X2AP', 'X2 Application Protocol', (27,), 'sctp:x2_control',
           bytes.fromhex('00000009000001000a00020007'), 'handoverPreparation', 'HandoverRequest',
           'Old_eNB_UE_X2AP_ID', 'reject', 'UE-X2AP-ID', 7),
    Member('SABP', 'Service Area Broadcast Protocol', (31,), 'tcp:sabp_signal',
           bytes.fromhex('000000080000010001400100'), 'Write_Replace', 'Write-Replace',
           'Category', 'ignore', 'Category', 'high-priority'),
    Member('RNA', 'RNSAP User Adaption', (42,), 'sctp:rna',
           bytes.fromhex('0002000a00000100070003123456'), 'Connect', 'Connect',
           'Iurh_Signalling_Context_ID', 'reject', 'Iurh-Signalling-Context-ID', (0x123456, 24)),
    Member('M2AP', 'M2 Application Protocol', (43,), 'sctp:m2ap',
           bytes.fromhex('00000009000001000000020007'), 'sessionStart', 'SessionStartRequest',
           'MCE_MBMS_M2AP_ID', 'reject', 'MCE-MBMS-M2AP-ID', 7),
    Member('M3AP', 'M3 Application Protocol', (44,), 'sctp:m3ap',
           bytes.fromhex('00000009000001000000020007'), 'mBMSsessionStart', 'MBMSSessionStartRequest',
           'MME_MBMS_M3AP_ID', 'reject', 'MME-MBMS-M3AP-ID', 7),
    Member('XwAP', 'Xw Application Protocol', (58,), 'sctp:xw_control',
           bytes.fromhex('0002000a00000100080003000006'), 'wTStatusReportingInitiation', 'WTStatusRequest',
           'ENB_Measurement_ID', 'reject', 'Measurement-ID', 7),
    Member('NGAP', 'NG Application Protocol', (60,), 'sctp:ng_control',
           bytes.fromhex('000000080000010056400107'), 'AMFConfigurationUpdate', 'AMFConfigurationUpdate',
           'RelativeAMFCapacity', 'ignore', 'RelativeAMFCapacity', 7),
    Member('XnAP', 'Xn Application Protocol', (61,), 'sctp:xn_control',
           bytes.fromhex('00000009000001004900020007'), 'handoverPreparation', 'HandoverRequest',
           'sourceNG_RANnodeUEXnAPID', 'reject', 'NG-RANnodeUEXnAPID', 7),
    Member('F1AP', 'F1 Application Protocol', (62,), 'sctp:f1_control',
           bytes.fromhex('00000009000001004e00020007'), 'Reset', 'Reset',
           'TransactionID', 'reject', 'TransactionID', 7),
    Member('E1AP', 'E1 Application Protocol', (64,), 'sctp:e1_interface',
           bytes.fromhex('00000009000001003900020007'), 'reset', 'Reset',
           'TransactionID', 'reject', 'TransactionID', 7),
    Member('E2AP', 'E2 Application Protocol', (70, 71, 72), None,
           bytes.fromhex('00080009000001000500020007'), 'RICsubscription', 'RICsubscriptionRequest',
           'RANfunctionID', 'reject', 'RANfunctionID', 7),
)

#: Each member's message that the seven octets ``00 00 00 03 00 00 00`` encode: the
#: same octets name a different message in each member's own ASN.1.
EMPTY_PDU = bytes.fromhex('00000003000000')
EMPTY_MESSAGES = {
    'S1AP': 'HandoverRequired', 'X2AP': 'HandoverRequest', 'SABP': 'Write-Replace',
    'M2AP': 'SessionStartRequest', 'M3AP': 'MBMSSessionStartRequest', 'XwAP': 'XwSetupRequest',
    'NGAP': 'AMFConfigurationUpdate', 'XnAP': 'HandoverRequest', 'F1AP': 'Reset', 'E1AP': 'Reset',
}


def _class(name: str) -> 'Any':
    """The member class ``name``."""
    return getattr(importlib.import_module(f'pcapkit.protocols.application.{name.lower()}.protocol'), name)


def _enum(name: str, module: str) -> 'Any':
    """The member ``name``'s registry in :mod:`pcapkit.const`, ``procedure_code`` or ``protocol_ie``."""
    attr = 'ProcedureCode' if module == 'procedure_code' else 'ProtocolIE'
    return getattr(importlib.import_module(f'pcapkit.const.{name.lower()}.{module}'), attr)


def _make_kwargs(member: Member) -> 'dict[str, Any]':
    """Arguments of ``make`` that rebuild ``member``'s fixture from its field values."""
    kwargs = {
        'procedure': getattr(_enum(member.name, 'procedure_code'), member.procedure),
        'message': member.message,
        'value': {'protocolIEs': [{'id': int(getattr(_enum(member.name, 'protocol_ie'), member.ie)),
                                   'criticality': member.ie_criticality,
                                   'value': (member.ie_type, member.ie_value)}]},
    }  # type: dict[str, Any]
    if member.name == 'NBAP':
        from pcapkit.protocols.application.nbap.protocol import DDMode

        kwargs['ddmode'] = DDMode.fdd
    return kwargs


def _sctp_frame(payload: bytes, ppid: int) -> bytes:
    """An SCTP packet whose single DATA chunk carries ``payload`` under ``ppid``."""
    from pcapkit.const.sctp.chunk import Chunk
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    proto = SCTP.__new__(SCTP)
    return SCTP.make(
        proto, srcport=9899, dstport=9899, vtag=0x11223344,
        chunks=[(Chunk.Payload_Data, dict(I=True, U=True, B=True, E=True, tsn=1, stream_id=0,
                                          stream_seq=0, ppid=ppid, data=payload))],
    ).pack()


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class APFamilyTests(unittest.TestCase):
    """What every member shares, and what each narrows to itself. No pycrate needed."""

    def test_each_member_is_bound_to_its_payload_protocol_identifiers(self) -> None:
        """Each PPID dispatches to its member; PPIDs 66 to 69, over DTLS, stay with DTLS."""
        from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        targets = {ppid: (f'pcapkit.protocols.application.{member.name.lower()}.protocol', member.name)
                   for member in MEMBERS for ppid in member.ppids}
        targets.update({ppid: ('pcapkit.protocols.application.dtls.protocol', 'DTLS') for ppid in range(66, 70)})
        for ppid, target in targets.items():
            with self.subTest(ppid=ppid):
                entry = SCTP.__proto__[PayloadProtocolIdentifier(ppid)]
                # A ModuleDescriptor until the first dispatch resolves it.
                module = getattr(entry, 'module', None)
                if module is None:
                    self.assertEqual((entry.__module__, entry.__name__), target)
                else:
                    self.assertEqual((module, entry.name), target)

    def test_each_member_narrows_to_itself_on_the_shared_base(self) -> None:
        import pcapkit
        from pcapkit.protocols.application.ap.data import AP as DataAP
        from pcapkit.protocols.application.ap.protocol import AP
        from pcapkit.protocols.application.ap.schema import AP as SchemaAP
        from pcapkit.protocols.application.nbap.data import NBAP as DataNBAP
        from pcapkit.protocols.protocol import ProtocolBase

        self.assertEqual(AP.id(), tuple(member.name for member in MEMBERS))
        self.assertIs(ProtocolBase.get_protocol('AP'), AP)
        for member in MEMBERS:
            with self.subTest(member=member.name):
                cls = _class(member.name)
                protocol = object.__new__(cls)
                self.assertTrue(issubclass(cls, AP))
                self.assertEqual(cls.id(), (member.name,))
                self.assertEqual(protocol.name, member.title)
                self.assertEqual(protocol.layer, 'Application')
                self.assertEqual(cls.__asn1__, member.name)
                self.assertIs(cls.__schema__, SchemaAP)
                self.assertIs(cls.__data__, DataNBAP if member.name == 'NBAP' else DataAP)
                self.assertEqual(protocol.__length_hint__(), 5 if member.name == 'NBAP' else 4)
                self.assertIn(member.name.upper(), ProtocolBase.__registry__)
                self.assertIs(ProtocolBase.get_protocol(member.name), cls)
                self.assertIs(getattr(pcapkit, member.name), cls)
                self.assertIs(getattr(pcapkit.protocols.application, member.name), cls)

    def test_index_member_is_the_iana_service_or_none(self) -> None:
        """A member's index is its IANA service; NBAP and E2AP have none (#2627)."""
        from pcapkit.utilities.exceptions import IntError

        for member in MEMBERS:
            with self.subTest(member=member.name):
                cls = _class(member.name)
                if member.index is None:
                    with self.assertRaises(IntError):
                        cls.index_member()
                    continue
                registry, name = member.index.split(':')
                enum = getattr(importlib.import_module(f'pcapkit.const.reg.apptype.{registry}'), registry.upper())
                self.assertIs(cls.index_member(), getattr(enum, name))
                self.assertIs(type(cls.__index__()), int)

    def test_read_without_pycrate_raises_protocol_error(self) -> None:
        from pcapkit.protocols.application.ap import protocol as ap_module
        from pcapkit.utilities.exceptions import ProtocolError

        for member in MEMBERS:
            with self.subTest(member=member.name):
                with mock.patch.dict(ap_module._PYCRATE, {member.name: None}):
                    with self.assertRaisesRegex(ProtocolError, rf'^{member.name}: decoding needs the optional '
                                                               r'"pycrate" .*pypcapkit\[asn1\]'):
                        _class(member.name)(member.fixture)

    def test_make_without_pycrate_raises_but_raw_bytes_need_none(self) -> None:
        from pcapkit.protocols.application.ap import protocol as ap_module
        from pcapkit.utilities.exceptions import ProtocolError

        for member in MEMBERS:
            with self.subTest(member=member.name):
                protocol = object.__new__(_class(member.name))
                with mock.patch.dict(ap_module._PYCRATE, {member.name: None}):
                    with self.assertRaisesRegex(ProtocolError, rf'^{member.name}: encoding needs'):
                        protocol.make(procedure=0, message=member.message, value={'protocolIEs': []})
                    self.assertEqual(protocol.make(data=member.fixture).data, member.fixture)

    def test_make_requires_procedure_and_message(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for member in MEMBERS:
            for kwargs in ({}, {'procedure': 0}, {'message': member.message}):
                with self.subTest(member=member.name, **kwargs):
                    with self.assertRaisesRegex(ProtocolError, rf"^{member.name}: 'procedure' and 'message'"):
                        object.__new__(_class(member.name)).make(**kwargs)

    def test_sctp_payload_degrades_to_raw_without_pycrate(self) -> None:
        from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier
        from pcapkit.protocols.application.ap import protocol as ap_module
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for member in MEMBERS:
            for ppid in member.ppids:
                with self.subTest(member=member.name, ppid=ppid):
                    raw = _sctp_frame(member.fixture, ppid)
                    with mock.patch.dict(ap_module._PYCRATE, {member.name: None}):
                        packet = SCTP(io.BytesIO(raw), len(raw))
                    self.assertIsInstance(packet.payload, Raw)
                    self.assertEqual(bytes(packet.payload), member.fixture)
                    self.assertEqual(str(packet.protochain), f'SCTP:{PayloadProtocolIdentifier(ppid).name}')

    def test_a_tuple_of_no_listed_shape_keeps_its_own(self) -> None:
        from pcapkit.protocols.application.ap.data import BitString, Choice
        from pcapkit.protocols.application.ap.protocol import _convert, _revert

        value = (1, 2, ('id', {'bits': (5, 3)}))
        converted = _convert(value)
        self.assertIs(type(converted), tuple)
        self.assertEqual(converted[:2], (1, 2))
        self.assertIsInstance(converted[2], Choice)
        self.assertEqual(converted[2].value['bits'], BitString(value=5, length=3))
        self.assertEqual(_revert(converted), value)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_PYCRATE, 'pycrate not installed')
class APFamilyDecodingTests(unittest.TestCase):
    """Each member decodes and encodes through its own module of |pycrate|_."""

    def test_fixture_decodes_to_the_specification_field_values(self) -> None:
        from pcapkit.protocols.application.ap.protocol import Criticality

        for member in MEMBERS:
            with self.subTest(member=member.name):
                info = _class(member.name)(member.fixture).info
                self.assertEqual(info.kind, 'initiatingMessage')
                self.assertIs(info.procedure, getattr(_enum(member.name, 'procedure_code'), member.procedure))
                self.assertIs(info.criticality, Criticality.reject)
                self.assertEqual(info.message, member.message)
                self.assertEqual(len(info.ies), 1)
                ie = info.ies[0]
                self.assertIs(ie.id, getattr(_enum(member.name, 'protocol_ie'), member.ie))
                self.assertIs(ie.criticality, Criticality[member.ie_criticality])
                self.assertEqual(ie.type, member.ie_type)
                if isinstance(member.ie_value, tuple):
                    self.assertEqual((ie.value.value, ie.value.length), member.ie_value)
                else:
                    self.assertEqual(ie.value, member.ie_value)

    def test_parse_make_parse_is_byte_exact(self) -> None:
        for member in MEMBERS:
            with self.subTest(member=member.name):
                cls = _class(member.name)
                protocol = cls(member.fixture)
                self.assertEqual(protocol.length, len(member.fixture))
                self.assertEqual(protocol.make(**cls._make_data(protocol.info)).data.hex(), member.fixture.hex())
                built = object.__new__(cls).make(**_make_kwargs(member)).data
                self.assertEqual(built.hex(), member.fixture.hex())
                # An int code builds the same octets as its member.
                kwargs = _make_kwargs(member)
                kwargs['procedure'] = int(kwargs['procedure'])
                self.assertEqual(object.__new__(cls).make(**kwargs).data.hex(), member.fixture.hex())

    def test_each_member_reads_through_its_own_specification(self) -> None:
        for name, message in EMPTY_MESSAGES.items():
            with self.subTest(member=name):
                self.assertEqual(_class(name)(EMPTY_PDU).info.message, message)

    def test_octets_after_the_pdu_are_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for member in MEMBERS:
            with self.subTest(member=member.name):
                with self.assertRaisesRegex(ProtocolError,
                                            rf'^{member.name}: 1 octet\(s\) after the {member.name}-PDU$'):
                    _class(member.name)(member.fixture + b'\x00')

    def test_malformed_payloads_raise_protocol_error(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for member in MEMBERS:
            for label, payload in (('truncated', member.fixture[:-1]), ('invalid', b'\xff' * 8)):
                with self.subTest(member=member.name, case=label):
                    with self.assertRaisesRegex(ProtocolError, rf'^{member.name}: malformed {member.name}-PDU: '):
                        _class(member.name)(payload)

    def test_make_refuses_a_kind_the_pdu_lacks(self) -> None:
        """``outcome`` is NBAP's alternative alone, and ``choice-extension`` F1AP's."""
        from pcapkit.utilities.exceptions import ProtocolError

        for member in MEMBERS:
            kinds = [kind for kind, owner in (('outcome', 'NBAP'), ('choice-extension', 'F1AP'))
                     if owner != member.name]
            for kind in kinds:
                with self.subTest(member=member.name, kind=kind):
                    kwargs = _make_kwargs(member)
                    with self.assertRaisesRegex(ProtocolError, rf'^{member.name}: cannot encode'):
                        object.__new__(_class(member.name)).make(kind=kind, **kwargs)

    def test_end_to_end_through_sctp(self) -> None:
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for member in MEMBERS:
            for ppid in member.ppids:
                with self.subTest(member=member.name, ppid=ppid):
                    raw = _sctp_frame(member.fixture, ppid)
                    packet = SCTP(io.BytesIO(raw), len(raw))
                    self.assertIsInstance(packet.payload, _class(member.name))
                    self.assertEqual(packet.payload.info.message, member.message)
                    self.assertEqual(str(packet.protochain), f'SCTP:{member.name}')


if __name__ == '__main__':
    unittest.main()
