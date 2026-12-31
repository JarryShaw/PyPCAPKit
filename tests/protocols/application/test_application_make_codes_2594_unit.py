# -*- coding: utf-8 -*-
"""An application-layer enumeration field takes a member or a code, never a name.

GitHub issue #2594, ruled in review of #2593 (#2489): an enumeration field of
``make()`` takes the member or an :class:`int` code, resolved with the
enumeration's ``get`` by ``Protocol._make_index``, and a name is refused rather
than resolved against an enumeration inferred from the caller's frame. #2617: a
code the field cannot carry, and a :obj:`bool` for a field wider than one bit,
raise :exc:`~pcapkit.utilities.exceptions.ProtocolError` rather than being
masked or written as a different value.

Each row of :data:`FIELDS` is one field of one maker, reached as a caller reaches
it -- through ``make()``, and through its ``frame=``, ``body=`` or ``content=``
for a frame, body or extension maker -- with the enumeration it holds and the
width of its field. ``make()`` is called directly, so that a value its own
checks let through cannot pass as refused because the parse of the octets
refuses them.

The checks the ``*_make_codes_2594`` modules share run from
:class:`~tests.protocols._make_codes.MakeCodeChecks` over this module's own table (#3148).

"""
from __future__ import annotations

import importlib
import importlib.util
import unittest
from typing import TYPE_CHECKING, NamedTuple
from unittest import mock

from tests.protocols._make_codes import Case, MakeCodeChecks

if TYPE_CHECKING:
    from typing import Any, Callable

HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None

#: The one cipher kind of the SSLv2 hellos, which the draft requires at least
#: one of: ``SSL_CK_DES_192_EDE3_CBC_WITH_MD5``.
CIPHER_SPECS = b'\x07\x00\xc0'


def _load(path: str) -> 'Any':
    """The object ``path``, ``module:name``, names."""
    module, name = path.split(':')
    return getattr(importlib.import_module(module), name)


def _make(protocol: str, **kwargs: 'Any') -> bytes:
    """The octets ``make()`` of ``protocol``, ``module:class``, builds from ``kwargs``.

    Called on an instance that has parsed nothing, so that a value is refused by
    ``make()`` itself rather than by the parse of what it built.

    """
    return bytes(object.__new__(_load(protocol)).make(**kwargs))


def _member(path: str, name: str) -> 'Any':
    """The member ``name`` of the enumeration ``path``, ``module:class``."""
    return getattr(_load(path), name)


OSPFV1 = 'pcapkit.protocols.application.ospfv1.protocol:OSPFv1'
OSPFV2 = 'pcapkit.protocols.application.ospfv2.protocol:OSPFv2'
OSPFV3 = 'pcapkit.protocols.application.ospfv3.protocol:OSPFv3'
HTTPV1 = 'pcapkit.protocols.application.httpv1.protocol:HTTPv1'
HTTPV2 = 'pcapkit.protocols.application.httpv2.protocol:HTTPv2'
TLS = 'pcapkit.protocols.application.tls.protocol:TLS'
DTLS = 'pcapkit.protocols.application.dtls.protocol:DTLS'
SSLV2 = 'pcapkit.protocols.application.sslv2.protocol:SSLv2'
NGAP = 'pcapkit.protocols.application.ngap.protocol:NGAP'
NBAP = 'pcapkit.protocols.application.nbap.protocol:NBAP'

FRAME = 'pcapkit.const.http.frame:Frame'
SSLV2_TYPE = 'pcapkit.const.sslv2.handshake_type:HandshakeType'
PROCEDURE = 'pcapkit.const.ngap.procedure_code:ProcedureCode'
#: The module whose ``load_pycrate`` encodes a member of the AP family (#3012).
AP_ENCODER = 'pcapkit.protocols.application.ap.protocol'
CRITICALITY = 'pcapkit.protocols.application.ap.protocol:Criticality'

#: Each other member of the AP family, with a procedure and an initiating message of
#: it that encodes with no IEs (#3012).
AP_MEMBERS = (
    ('S1AP', 'HandoverPreparation', 'HandoverRequired'),
    ('RUA', 'Connect', 'Connect'),
    ('HNBAP', 'HNBRegister', 'HNBRegisterRequest'),
    ('X2AP', 'handoverPreparation', 'HandoverRequest'),
    ('SABP', 'Write_Replace', 'Write-Replace'),
    ('RNA', 'IurhSetup', 'IurhSetupRequest'),
    ('M2AP', 'sessionStart', 'SessionStartRequest'),
    ('M3AP', 'mBMSsessionStart', 'MBMSSessionStartRequest'),
    ('XwAP', 'xwSetup', 'XwSetupRequest'),
    ('XnAP', 'handoverPreparation', 'HandoverRequest'),
    ('F1AP', 'Reset', 'Reset'),
    ('E1AP', 'reset', 'Reset'),
    ('E2AP', 'RICsubscription', 'RICsubscriptionRequest'),
)


def _tls_extension(code: 'Any') -> bytes:
    """A TLS record carrying a ``ClientHello`` whose one extension is a ``(code, {})`` pair."""
    from pcapkit.const.tls.content_type import ContentType
    from pcapkit.const.tls.handshake_type import HandshakeType
    from pcapkit.protocols.application.ssl.data import ClientHello, Handshake

    hello = ClientHello(version=0x0303, random=bytes(32), session_id=b'', cookie=None,
                        cipher_suites=(0x1301,), compression_methods=(0,), extensions=((code, {}),))
    return _make(TLS, content_type=ContentType.handshake,
                 content=(Handshake(msg_type=HandshakeType.client_hello, length=0, body=hello),))


def _hello(name: str, **body: 'Any') -> bytes:
    """An SSLv2 record of the ``name`` hello, built from ``body``."""
    return _make(SSLV2, msg_type=_member(SSLV2_TYPE, name), body={'cipher_specs': CIPHER_SPECS, **body})


def _ngap(**kwargs: 'Any') -> bytes:
    """An ``NGSetupRequest`` with no IEs, built from ``kwargs``."""
    kwargs.setdefault('procedure', _member(PROCEDURE, 'NGSetup'))
    return _make(NGAP, message='NGSetupRequest', value={'protocolIEs': []}, **kwargs)


def _nbap(**kwargs: 'Any') -> bytes:
    """A ``CellSetupRequestFDD`` with no IEs, built from ``kwargs``."""
    kwargs.setdefault('procedure', _member('pcapkit.const.nbap.procedure_code:ProcedureCode', 'cellSetup'))
    return _make(NBAP, ddmode=1, message='CellSetupRequestFDD', value={'protocolIEs': []}, **kwargs)


def _ap(name: str, message: str) -> 'Callable[[Any], bytes]':
    """Builds ``message`` of the AP family's member ``name`` with no IEs, its procedure set to one argument."""
    protocol = f'pcapkit.protocols.application.{name.lower()}.protocol:{name}'
    return lambda value: _make(protocol, procedure=value, message=message, value={'protocolIEs': []})


class Field(NamedTuple):
    """One enumeration field of one maker."""

    #: The maker, by name.
    maker: str
    #: The field, as the maker names its argument.
    field: str
    #: The enumeration the field holds, as ``module:class``.
    enum: str
    #: Width of the field, in bits.
    bits: int
    #: Name of the member to build with.
    member: str
    #: Builds the packet's octets with the field set to its one argument.
    build: 'Callable[[Any], bytes]'
    #: Codes that fit the field and fall outside the enumeration's own range.
    refused: 'tuple[int, ...]' = ()
    #: Module whose ``load_pycrate`` encodes the packet, for a maker that
    #: must refuse a value before it reaches the encoder.
    encoder: 'str | None' = None


FIELDS = (
    Field('OSPFv1.make', 'type', 'pcapkit.const.ospfv1.packet:Packet', 8, 'Link_State_Request',
          lambda value: _make(OSPFV1, type=value)),
    Field('OSPFv1.make', 'auth_type', 'pcapkit.const.ospfv1.authentication:Authentication', 16,
          'Simple_password', lambda value: _make(OSPFV1, auth_type=value)),
    Field('OSPFv2.make', 'type', 'pcapkit.const.ospf.packet:Packet', 8, 'Link_State_Request',
          lambda value: _make(OSPFV2, type=value)),
    Field('OSPFv2.make', 'instance_id', 'pcapkit.const.ospf.instance_id:InstanceID', 8,
          'Base_IPv4_Multicast_Instance', lambda value: _make(OSPFV2, instance_id=value)),
    # NOTE: RFC 6549 section 2 leaves the AuType 8 bits, after the Instance ID (#4430).
    Field('OSPFv2.make', 'auth_type', 'pcapkit.const.ospf.authentication:Authentication', 8,
          'Simple_Password_Authentication', lambda value: _make(OSPFV2, auth_type=value)),
    Field('OSPFv3.make', 'type', 'pcapkit.const.ospf.packet:Packet', 8, 'Link_State_Request',
          lambda value: _make(OSPFV3, type=value)),
    Field('OSPFv3.make', 'instance_id', 'pcapkit.const.ospf.v3_instance_id:V3InstanceID', 8,
          'Base_IPv4_Unicast_AF', lambda value: _make(OSPFV3, instance_id=value)),
    # NOTE: 10 bits hold every three-digit status code; StatusCode's range stops at 999.
    Field('HTTPv1._make_start_line', 'status', 'pcapkit.const.http.status_code:StatusCode', 10,
          'CODE_404', lambda value: _make(HTTPV1, status=value), refused=(1000, 1023)),
    Field('HTTPv2.make', 'type', FRAME, 8, 'WINDOW_UPDATE',
          lambda value: _make(HTTPV2, type=value, sid=1)),
    Field('HTTPv2._make_http_rst_stream', 'error', 'pcapkit.const.http.error_code:ErrorCode', 32,
          'CANCEL',
          lambda value: _make(HTTPV2, type=_member(FRAME, 'RST_STREAM'), sid=1, frame={'error': value})),
    Field('HTTPv2._make_http_goaway', 'error', 'pcapkit.const.http.error_code:ErrorCode', 32,
          'PROTOCOL_ERROR',
          lambda value: _make(HTTPV2, type=_member(FRAME, 'GOAWAY'), frame={'error': value})),
    Field('HTTPv2._make_http_settings', 'settings (list)', 'pcapkit.const.http.setting:Setting', 16,
          'MAX_FRAME_SIZE',
          lambda value: _make(HTTPV2, type=_member(FRAME, 'SETTINGS'), frame={'settings': [(value, 16384)]})),
    Field('HTTPv2._make_http_settings', 'settings (dict)', 'pcapkit.const.http.setting:Setting', 16,
          'MAX_FRAME_SIZE',
          lambda value: _make(HTTPV2, type=_member(FRAME, 'SETTINGS'), frame={'settings': {value: 16384}})),
    Field('TLS.make', 'content_type', 'pcapkit.const.tls.content_type:ContentType', 8, 'alert',
          lambda value: _make(TLS, content_type=value, content=b'\x02\x28')),
    Field('SSL._make_tls_extensions', 'extensions', 'pcapkit.const.tls.extension_type:ExtensionType', 16,
          'server_name', _tls_extension),
    Field('DTLS.make', 'content_type', 'pcapkit.const.tls.content_type:ContentType', 8, 'alert',
          lambda value: _make(DTLS, content_type=value, content=b'\x02\x28')),
    Field('SSLv2.make', 'msg_type', SSLV2_TYPE, 8, 'CLIENT_FINISHED',
          lambda value: _make(SSLV2, msg_type=value, body=b'\x00' * 16)),
    Field('SSLv2._make_sslv2_client_hello', 'client_version', 'pcapkit.const.sslv2.version:Version', 16,
          'SSLv2', lambda value: _hello('CLIENT_HELLO', client_version=value)),
    Field('SSLv2._make_sslv2_server_hello', 'server_version', 'pcapkit.const.sslv2.version:Version', 16,
          'SSLv2', lambda value: _hello('SERVER_HELLO', server_version=value)),
    Field('NGAP.make', 'procedure', PROCEDURE, 8, 'NGSetup',
          lambda value: _ngap(procedure=value), encoder=AP_ENCODER),
    # NOTE: Criticality is an ENUMERATED of three, two bits in aligned PER.
    Field('NGAP.make', 'criticality', CRITICALITY, 2, 'reject',
          lambda value: _ngap(criticality=value), encoder=AP_ENCODER),
    Field('NBAP.make', 'procedure', 'pcapkit.const.nbap.procedure_code:ProcedureCode', 8, 'cellSetup',
          lambda value: _nbap(procedure=value), encoder=AP_ENCODER),
    Field('NBAP.make', 'criticality', CRITICALITY, 2, 'ignore',
          lambda value: _nbap(criticality=value), encoder=AP_ENCODER),
    # NOTE: MessageDiscriminator is an ENUMERATED of two, one bit in aligned PER.
    Field('NBAP.make', 'discriminator', 'pcapkit.protocols.application.nbap.protocol:MessageDiscriminator', 1,
          'dedicated', lambda value: _nbap(discriminator=value), encoder=AP_ENCODER),
    *(Field(f'{name}.make', 'procedure', f'pcapkit.const.{name.lower()}.procedure_code:ProcedureCode', 8,
            procedure, _ap(name, message), encoder=AP_ENCODER)
      for name, procedure, message in AP_MEMBERS),
)


class ApplicationMakeCodeTests(MakeCodeChecks, unittest.TestCase):
    """Each field refuses what it cannot carry, and builds a member and its code alike."""

    ONE_BIT = ('NBAP.make discriminator',)

    def cases(self) -> 'list[Case]':
        return [Case(f'{row.maker} {row.field}', row.bits, _member(row.enum, row.member), row.build,
                     refused=row.refused, row=row,
                     skip=None if row.encoder is None or HAS_PYCRATE else 'pycrate not installed')
                for row in FIELDS]

    def assertFieldRefuses(self, case: 'Case', value: 'Any') -> None:  # pylint: disable=invalid-name
        """``case``'s maker refuses ``value``, before any encoder runs."""
        if case.row.encoder is None:
            super().assertFieldRefuses(case, value)
            return
        # NOTE: the encoder's own failure is a ProtocolError too, so it must not be reached.
        module = importlib.import_module(case.row.encoder)
        with mock.patch.object(module, 'load_pycrate', side_effect=AssertionError('reached the encoder')):
            super().assertFieldRefuses(case, value)

    def test_rows_name_real_members(self) -> None:
        for row in FIELDS:
            with self.subTest(maker=row.maker, field=row.field):
                enum = _load(row.enum)
                member = getattr(enum, row.member)
                self.assertIsInstance(member, enum)
                self.assertLess(int(member), 1 << row.bits)


if __name__ == '__main__':
    unittest.main()
