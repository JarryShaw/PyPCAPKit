# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for the TLS extensions the SSL family shares

:class:`Extension` is the layout of an ``extension_data`` field
(:rfc:`9846#section-4.3`), registered under its
:class:`~pcapkit.const.tls.extension_type.ExtensionType`. A layout that
differs by handshake message holds it in :attr:`~ServerNameExtension.data`,
chosen by the message the extension is read in: the schema of that message's
structure, or the raw octets in one its RFC defines no structure for, as in a
TLS record for a DTLS-only type. With :envvar:`PCAPKIT_MIMIC` at ``wireshark``,
the message chooses as Wireshark's ``ssl_dissect_hnd_extension`` reads it, and at
``scapy``, in a TLS record, as Scapy's ``_ExtensionsField.m2i`` does
(:ref:`mimic-mode-ssl`).

"""

from typing import TYPE_CHECKING

from pcapkit.const.tls.extension_type import ExtensionType as Enum_ExtensionType
from pcapkit.const.tls.handshake_type import HandshakeType as Enum_HandshakeType
from pcapkit.const.tls.hpke_aead_id import HpkeAeadId as Enum_HpkeAeadId
from pcapkit.const.tls.hpke_kdf_id import HpkeKdfId as Enum_HpkeKdfId
from pcapkit.const.tls.hpke_kem_id import HpkeKemId as Enum_HpkeKemId
from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.misc import (ConditionalField, ForwardMatchField, SchemaField,
                                         SwitchField)
from pcapkit.corekit.fields.numbers import (EnumField, NumberField, UInt8Field, UInt16Field,
                                            UInt32Field)
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.corekit.schema.short_read import carry_cut
from pcapkit.protocols.application.ssl.const import (_ECH_CONFIG_VERSION, _ECH_CONFIRMATION_LENGTH,
                                                     _OCSP_REQUEST_TYPES, _SHA1_HASH_LENGTH,
                                                     _SHA1_HASH_TYPES, _TLMSP_ADDRESS_LENGTHS,
                                                     _TLMSP_ADDRESS_PROBE, _TLMSP_ADDRESS_TYPES,
                                                     _TLMSP_ALTERNATIVE, _TLMSP_FALSE, _TLMSP_FQDN,
                                                     _TLMSP_ID_LENGTH, _TLMSP_PORT_LENGTH,
                                                     _TLMSP_PORT_TYPES, _TLMSP_TRUE, _TLMSP_URI,
                                                     _TLS13_MESSAGES, _X509_NAME)
from pcapkit.protocols.application.ssl.mimic import (_SCAPY_MESSAGES, _WIRESHARK_MESSAGES,
                                                     MIMIC_RULES)
from pcapkit.protocols.schema import EnumSchema, Schema, schema_final
from pcapkit.utilities.conformance import Verdict, engine_verdict

__all__ = [
    'Extension', 'UnknownExtension', 'Empty', 'Opaque8', 'Opaque16', 'Opaque24',
    'ServerName', 'ServerNameList', 'ServerNameExtension',
    'MaxFragmentLength', 'MaxFragmentLengthExtension', 'ClientCertificateURLExtension', 'TrustedAuthority',
    'TrustedAuthorities', 'TrustedCAKeysExtension', 'TruncatedHMACExtension',
    'OCSPStatusRequest', 'WiresharkOCSPStatusRequest', 'ScapyOCSPStatusRequest', 'CertificateStatusRequest',
    'WiresharkCertificateStatusRequest', 'ScapyCertificateStatusRequest', 'CertificateStatus', 'OCSPResponseList',
    'WiresharkCertificateStatus', 'StatusRequestExtension',
    'UserMappingTypeList', 'UserMappingExtension', 'AuthzDataFormats', 'ClientAuthzExtension',
    'ServerAuthzExtension', 'CertificateTypeList', 'CertificateTypeSelection', 'ScapyCertificateTypeList',
    'CertTypeExtension',
    'NamedGroupList', 'SupportedGroupsExtension', 'ECPointFormatList', 'ECPointFormatsExtension',
    'SRPIdentity', 'SRPExtension',
    'SignatureSchemeList', 'SignatureAlgorithmsExtension',
    'UseSRTPData', 'UseSRTPExtension', 'HeartbeatMode', 'HeartbeatExtension',
    'ProtocolNameList', 'ALPNExtension',
    'CertificateStatusRequestItemV2', 'CertificateStatusRequestListV2', 'StatusRequestV2Extension',
    'SignedCertificateTimestampList', 'SignedCertificateTimestampExtension',
    'ClientCertificateTypeList', 'ClientCertificateTypeSelection', 'ClientCertificateTypeExtension',
    'ServerCertificateTypeList', 'ServerCertificateTypeSelection', 'ServerCertificateTypeExtension',
    'Padding', 'PaddingExtension',
    'EncryptThenMACExtension', 'ExtendedMainSecretExtension',
    'TokenBindingParameters', 'TokenBindingExtension', 'CachedObject', 'CachedInformationClient',
    'CachedInformationServer', 'CachedInfoExtension', 'TLSLTSExtension',
    'CertificateCompressionAlgorithms', 'CompressCertificateExtension',
    'RecordSizeLimit', 'RecordSizeLimitExtension',
    'PwdName', 'PwdProtectExtension', 'PwdClearExtension', 'PasswordSalt', 'PasswordSaltExtension',
    'PinningTicketClient', 'PinningTicketServer', 'TicketPinningExtension', 'TLSCertWithExternPSKExtension',
    'DelegatedCredential', 'DelegatedCredentialExtension',
    'SessionTicket', 'SessionTicketExtension',
    'TLMSPAddress', 'TLMSPContextAccess', 'TLMSPMboxAlternativeCipherSuite', 'TLMSPMiddleboxInfo',
    'TLMSPResumedMiddleboxInfo', 'TLMSPMiddleboxList', 'TLMSPContextDescription', 'TLMSPClient', 'TLMSPServer',
    'TLMSPExtension', 'TLMSPHandshakeID', 'TLMSPProxyingExtension', 'TLMSPDelegateToken', 'TLMSPDelegateExtension',
    'SupportedEKTCiphers', 'SelectedEKTCipher', 'SupportedEKTCiphersExtension',
    'PskIdentity', 'OfferedPsks', 'PreSharedKeyServerHello', 'PreSharedKeyExtension',
    'EarlyDataNewSessionTicket', 'EarlyDataExtension',
    'SupportedVersionsClientHello', 'SupportedVersionsServerHello', 'SupportedVersionsExtension',
    'Cookie', 'CookieExtension', 'PskKeyExchangeModes', 'PskKeyExchangeModesExtension',
    'CertificateAuthorities', 'CertificateAuthoritiesExtension', 'OIDFilter', 'OIDFilterExtension',
    'OIDFiltersExtension',
    'PostHandshakeAuthExtension', 'SignatureAlgorithmsCertExtension',
    'KeyShareEntry', 'KeyShareClientHello', 'KeyShareHelloRetryRequest', 'KeyShareServerHello', 'KeyShareExtension',
    'TransItemList', 'TransparencyInfoExtension',
    'ConnectionId', 'ConnectionIdExtension',
    'ExternalIdentityHash', 'ExternalIdHashExtension', 'ExternalSessionId', 'ExternalSessionIdExtension',
    'ClientTicketRequest', 'ServerTicketRequestHint', 'TicketRequestExtension', 'DnssecChainClient',
    'DnssecChainServer', 'DnssecChainExtension',
    'SupportedSeqNumEncAlgs', 'SelectedSeqNumEncAlg', 'SequenceNumberEncryptionAlgorithmsExtension',
    'RRCExtension', 'FlagExtensions', 'TLSFlagsExtension', 'ClientName', 'DaneClientIdExtension',
    'RequestedTrustAnchorList', 'AvailableTrustAnchorList', 'TrustAnchorsExtension',
    'OuterExtensions', 'ECHOuterExtensionsExtension',
    'HpkeSymmetricCipherSuite', 'ECHClientHello', 'ECHHelloRetryRequest', 'ECHConfigExtension', 'ECHConfigContents',
    'ECHConfig', 'ECHEncryptedExtensions', 'ECHExtension',
    'RenegotiationInfo', 'RenegotiationInfoExtension',
]

if TYPE_CHECKING:
    from typing import Any, ClassVar, Optional, Type

    from pcapkit.corekit.fields.field import FieldBase


def _item(schema: 'Type[Schema]') -> 'SchemaField':
    """An item of a vector of ``schema`` structures.

    Args:
        schema: Layout of the item.

    Returns:
        A field reading the item up to the end of its vector at most, so an item
        the vector ends inside records the cut rather than warns.

    """
    return SchemaField(schema=schema, packet=carry_cut({}))


def _wireshark(other: 'Optional[Type[Schema]]',
               **messages: 'Optional[Type[Schema]]') -> 'dict[int, Optional[Type[Schema]]]':
    """The structure of an ``extension_data`` in each of
    :data:`~pcapkit.protocols.application.ssl.mimic._WIRESHARK_MESSAGES`, as the ``case`` of
    ``ssl_dissect_hnd_extension`` for its type reads it.

    Args:
        other: Structure in the messages ``messages`` leaves out: the type's own
            where its ``case`` reads it in any message, or :class:`Empty` where
            it reads nothing, since ``ssl_end_vector`` then flags any octet left.
        **messages: Structures by
            :class:`~pcapkit.const.tls.handshake_type.HandshakeType` name;
            :data:`None` where Wireshark reads one this module has no schema for.

    Returns:
        The structures, by message code.

    """
    table = {int(message): other for message in _WIRESHARK_MESSAGES}  # type: dict[int, Optional[Type[Schema]]]
    table.update({int(getattr(Enum_HandshakeType, name)): value for name, value in messages.items()})
    return table


def _scapy(other: 'Optional[Type[Schema]]',
           **messages: 'Optional[Type[Schema]]') -> 'dict[int, Optional[Type[Schema]]]':
    """The structure of an ``extension_data`` in each of
    :data:`~pcapkit.protocols.application.ssl.mimic._SCAPY_MESSAGES`, as the class Scapy's
    ``_ExtensionsField.m2i`` picks for its type reads it.

    Args:
        other: Structure in the messages ``messages`` leaves out: that of the
            class ``_tls_ext_cls`` names for the type, or :data:`None` where it
            names none and Scapy reads ``TLS_Ext_Unknown``.
        **messages: Structures by
            :class:`~pcapkit.const.tls.handshake_type.HandshakeType` name, for a
            type ``m2i`` redirects by ``msgtype``.

    Returns:
        The structures, by message code.

    """
    table = {int(message): other for message in _SCAPY_MESSAGES}  # type: dict[int, Optional[Type[Schema]]]
    table.update({int(getattr(Enum_HandshakeType, name)): value for name, value in messages.items()})
    return table


class _Structures:
    """The structures of an ``extension_data`` by handshake message, and the
    :class:`~pcapkit.corekit.fields.misc.SwitchField` selector that reads them.

    Args:
        rfc: Structures by message code, where the extension's RFC defines one.
        dtls_only: Whether only a DTLS record carries one of ``rfc``, as for a
            type the IANA registry marks DTLS-only (:rfc:`9146#section-10.1`), or
            one its specification restricts to DTLS (:rfc:`5764#section-9`,
            draft-pismenny-tls-dtls-plaintext-sequence-number-02 section 5).
        tls_only: Whether only a TLS record carries one of ``rfc``, as for a
            type its specification defines over TCP alone (ETSI TS 103 523-2
            V1.2.1 clause 1).
        omittable: Codes of the messages a sender may omit ``rfc``'s structure in,
            sending no octets, as :rfc:`9162#section-6.5` lets a server.
        wireshark: Structures by message code with
            :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, from
            :func:`_wireshark`, in a TLS record, and in a DTLS one unless
            ``wireshark_dtls`` is given.
        wireshark_dtls: Structures in a DTLS record, from :func:`_wireshark`,
            where its ``case`` tells the record layers apart.
        scapy: Structures by message code with
            :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, from
            :func:`_scapy`, in a TLS record; a DTLS one keeps ``rfc``, as Scapy
            dissects no DTLS.
        scapy_empty: Whether, under ``scapy``, a body of no octets is
            :class:`Empty` in each message, as the ``MayEnd`` length of the type's
            Scapy class reads it.
        scapy_lengths: Structures by body length under ``scapy``, in each message
            ``scapy`` names one in, overriding it, as a Scapy dispatcher picks the
            class by the extension's length.
        tls13: Codes of the messages a TLS 1.3 or DTLS 1.3 handshake carries the
            type in (:rfc:`9846#section-4.3`), or :data:`None` for a type TLS 1.3
            does not define.

    """

    def layout(self, msg_type: 'Enum_HandshakeType | int', *, dtls: 'bool',
               length: 'Optional[int]' = None) -> 'Optional[Type[Schema]]':
        """The structure of the extension in ``msg_type``.

        Args:
            msg_type: Handshake message carrying the extension.
            dtls: Whether the record is DTLS's.
            length: Octets of the body, where known, by which ``scapy_lengths``
                may pick the structure.

        Returns:
            The structure, or :data:`None` where the octets are kept.

        """
        structure = engine_verdict(MIMIC_RULES.extension_structure, dtls)
        if structure == Verdict.CASE:
            table = self.wireshark if not dtls or self.wireshark_dtls is None else self.wireshark_dtls
            return table.get(int(msg_type))
        if structure == Verdict.CLASS:
            layout = self.scapy.get(int(msg_type))
            return layout if layout is None or length is None else self.scapy_lengths.get(length, layout)
        if self.dtls_only and not dtls or self.tls_only and dtls:
            return None
        return self.rfc.get(int(msg_type))

    def empty(self, *, dtls: 'bool') -> 'bool':
        """Whether a body of no octets is :class:`Empty` in any message :meth:`layout` names a structure in.

        Args:
            dtls: Whether the record is DTLS's.

        Returns:
            Whether :data:`~pcapkit.utilities.config.MIMIC` is ``'scapy'``, the
            record TLS's, and the type's Scapy class reads such a body as empty.

        """
        return self.scapy_empty and engine_verdict(MIMIC_RULES.extension_structure, dtls) == Verdict.CLASS

    def omitted(self, msg_type: 'Enum_HandshakeType | int', *, dtls: 'bool') -> 'bool':
        """Whether a body of no octets is :class:`Empty` in ``msg_type``, its structure omitted.

        Args:
            msg_type: Handshake message carrying the extension.
            dtls: Whether the record is DTLS's.

        Returns:
            Whether ``msg_type`` is among ``omittable`` and :meth:`layout` reads
            ``rfc``, rather than an engine's table.

        """
        if engine_verdict(MIMIC_RULES.extension_structure, dtls) in (Verdict.CASE, Verdict.CLASS):
            return False
        return int(msg_type) in self.omittable

    def __init__(self, rfc: 'dict[int, Type[Schema]]', *, dtls_only: 'bool', tls_only: 'bool',
                 omittable: 'frozenset[int]',
                 wireshark: 'dict[int, Optional[Type[Schema]]]',
                 wireshark_dtls: 'Optional[dict[int, Optional[Type[Schema]]]]',
                 scapy: 'dict[int, Optional[Type[Schema]]]', scapy_empty: 'bool',
                 scapy_lengths: 'dict[int, Type[Schema]]', tls13: 'Optional[frozenset[int]]') -> 'None':
        self.rfc = rfc
        self.dtls_only = dtls_only
        self.tls_only = tls_only
        self.omittable = omittable
        self.wireshark = wireshark
        self.wireshark_dtls = wireshark_dtls
        self.scapy = scapy
        self.scapy_empty = scapy_empty
        self.scapy_lengths = scapy_lengths
        self.tls13 = tls13

    def __call__(self, pkt: 'dict[str, Any]') -> 'FieldBase':
        """Select the field of an ``extension_data``.

        Args:
            pkt: Packet data, whose ``__msg_type__``, ``__dtls__`` and
                ``__length__`` keys :meth:`layout` reads.

        Returns:
            A field packing a value by its own type, or reading the structure
            :meth:`layout` names, :class:`Empty` for no octets where
            :meth:`empty` or :meth:`omitted` holds, or the raw octets where it
            names none.

        """
        value = pkt.get('data')
        if isinstance(value, Schema):
            return SchemaField(schema=type(value))
        if isinstance(value, bytes):
            return BytesField(length=len(value))
        dtls = bool(pkt.get('__dtls__'))
        msg_type = pkt.get('__msg_type__', -1)
        layout = self.layout(msg_type, dtls=dtls, length=pkt['__length__'])
        if layout is None:
            return BytesField(length=pkt['__length__'])
        if not pkt['__length__'] and (self.empty(dtls=dtls) or self.omitted(msg_type, dtls=dtls)):
            layout = Empty
        return SchemaField(length=pkt['__length__'], schema=layout, packet=carry_cut({}))


def _structure(*messages: 'Enum_HandshakeType | int', schema: 'Type[Schema]', dtls_only: 'bool' = False,
               tls_only: 'bool' = False, omittable: 'tuple[str, ...]' = (),
               wireshark: 'dict[int, Optional[Type[Schema]]]',
               wireshark_dtls: 'Optional[dict[int, Optional[Type[Schema]]]]' = None,
               scapy: 'dict[int, Optional[Type[Schema]]]', scapy_empty: 'bool' = False,
               scapy_lengths: 'Optional[dict[int, Type[Schema]]]' = None, tls13: 'Optional[str]' = None,
               **others: 'Type[Schema]') -> '_Structures':
    """Select the structure of an ``extension_data`` by its handshake message.

    Args:
        *messages: Messages carrying ``schema``.
        schema: Structure of the extension in ``messages``.
        dtls_only: Whether only a DTLS record carries a structure, as for a
            type the IANA registry marks DTLS-only (:rfc:`9146#section-10.1`), or
            one its RFC restricts to DTLS (:rfc:`5764#section-9`).
        tls_only: Whether only a TLS record carries a structure, as for a type
            its specification defines over TCP alone.
        omittable: Names of the messages a sender may omit the structure in, as
            :class:`~pcapkit.const.tls.handshake_type.HandshakeType` names.
        wireshark: Structures with :data:`~pcapkit.utilities.config.MIMIC` at
            ``'wireshark'``, from :func:`_wireshark`.
        wireshark_dtls: Those structures in a DTLS record, where they differ.
        scapy: Structures with :data:`~pcapkit.utilities.config.MIMIC` at
            ``'scapy'``, from :func:`_scapy`.
        scapy_empty: Whether, under ``scapy``, a body of no octets is empty.
        scapy_lengths: Structures under ``scapy`` by body length, overriding ``scapy``'s.
        tls13: The messages the ``TLS 1.3`` column of the IANA registry lists for the
            type, in the notation of :rfc:`9846#section-4.3`, as ``'CH, EE, CR'``;
            :data:`None` for one it marks ``-``, which TLS 1.2 alone carries
            (:rfc:`5246#section-7.4.1.4`).
        **others: Structures of the extension in other messages, by
            :class:`~pcapkit.const.tls.handshake_type.HandshakeType` name.

    Returns:
        The structures, an extension schema's ``__structure__`` and the selector
        of its ``data``, a ``ClientCertificateRequest`` holding a
        ``CertificateRequest``'s where ``others`` names none for it
        (:rfc:`9261#section-4`).

    """
    table = {int(message): schema for message in messages}
    table.update({int(getattr(Enum_HandshakeType, name)): value for name, value in others.items()})
    if int(Enum_HandshakeType.certificate_request) in table:
        table.setdefault(int(Enum_HandshakeType.client_certificate_request),
                         table[int(Enum_HandshakeType.certificate_request)])
    row = None if tls13 is None else frozenset(int(_TLS13_MESSAGES[name]) for name in tls13.split(', '))
    skip = frozenset(int(getattr(Enum_HandshakeType, name)) for name in omittable)
    return _Structures(table, dtls_only=dtls_only, tls_only=tls_only, omittable=skip, wireshark=wireshark,
                       wireshark_dtls=wireshark_dtls, scapy=scapy, scapy_empty=scapy_empty,
                       scapy_lengths={} if scapy_lengths is None else scapy_lengths, tls13=row)


class Extension(EnumSchema[Enum_ExtensionType]):
    """Header schema for the ``extension_data`` of a TLS extension."""

    __default__ = lambda: UnknownExtension

    if TYPE_CHECKING:
        #: Structures by handshake message, of a type with any.
        __structure__: 'ClassVar[_Structures]'


@schema_final
class UnknownExtension(Extension):
    """Header schema for an ``extension_data`` with no structure, kept raw."""

    #: The octets.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: 'bytes') -> 'None': ...


@schema_final
class Empty(Schema):
    """Header schema for ``struct {} Empty`` (:rfc:`9846#section-3.6`)."""


@schema_final
class Opaque8(Schema):
    """Header schema for an ``opaque <..2^8-1>`` vector item."""

    #: Length of :attr:`data`.
    length: 'int' = UInt8Field()
    #: The octets.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', data: 'bytes') -> 'None': ...


@schema_final
class Opaque16(Schema):
    """Header schema for an ``opaque <..2^16-1>`` vector item."""

    #: Length of :attr:`data`.
    length: 'int' = UInt16Field()
    #: The octets.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', data: 'bytes') -> 'None': ...


@schema_final
class Opaque24(Schema):
    """Header schema for an ``opaque <..2^24-1>`` vector item."""

    #: Length of :attr:`data`.
    length: 'int' = NumberField(length=3, signed=False)
    #: The octets.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', data: 'bytes') -> 'None': ...


@schema_final
class ServerName(Schema):
    """Header schema for a ``ServerName`` (:rfc:`6066#section-3`)."""

    #: ``NameType``.
    name_type: 'int' = UInt8Field()
    #: Length of :attr:`name`.
    length: 'int' = UInt16Field()
    #: ``HostName``.
    name: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, name_type: 'int', length: 'int', name: 'bytes') -> 'None': ...


@schema_final
class ServerNameList(Schema):
    """Header schema for a ``ServerNameList`` (:rfc:`6066#section-3`)."""

    #: Length of :attr:`server_name_list`.
    length: 'int' = UInt16Field()
    #: Server names.
    server_name_list: 'list[ServerName]' = ListField(length=lambda pkt: pkt['length'], item_type=_item(ServerName))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', server_name_list: 'list[ServerName]') -> 'None': ...


@schema_final
class ServerNameExtension(Extension, code=Enum_ExtensionType.server_name):
    """Header schema for ``server_name`` (:rfc:`6066#section-3`)."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.client_certificate_request, schema=ServerNameList,
        server_hello=Empty, encrypted_extensions=Empty, wireshark=_wireshark(Empty, client_hello=ServerNameList),
        scapy=_scapy(ServerNameList), scapy_empty=True, tls13='CH, EE, CR')
    #: A ``ServerNameList`` in a ``ClientHello`` or ``ClientCertificateRequest`` (:rfc:`9261#section-4`), empty
    #: in a ``ServerHello`` or ``EncryptedExtensions``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the list in a ``ClientHello`` and empty in each other message
    #: Wireshark reads extensions in, as its ``SSL_HND_HELLO_EXT_SERVER_NAME`` case does; at ``scapy``, the
    #: list in each message Scapy reads extensions in, empty for no octets, as ``TLS_Ext_ServerName`` does.
    data: 'ServerNameList | Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'ServerNameList | Empty | bytes') -> 'None': ...


@schema_final
class MaxFragmentLength(Schema):
    """Header schema for a ``MaxFragmentLength`` (:rfc:`6066#section-4`)."""

    #: ``MaxFragmentLength``.
    max_fragment_length: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, max_fragment_length: 'int') -> 'None': ...


@schema_final
class MaxFragmentLengthExtension(Extension, code=Enum_ExtensionType.max_fragment_length):
    """Header schema for ``max_fragment_length``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, Enum_HandshakeType.encrypted_extensions,
        schema=MaxFragmentLength, wireshark=_wireshark(MaxFragmentLength), scapy=_scapy(MaxFragmentLength),
        tls13='CH, EE')
    #: A ``MaxFragmentLength`` in a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``
    #: (:rfc:`9846#section-4.3`); with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in each message Wireshark reads
    #: extensions in, as its ``SSL_HND_HELLO_EXT_MAX_FRAGMENT_LENGTH`` case does; at ``scapy``, in each message
    #: Scapy reads extensions in, as ``TLS_Ext_MaxFragLen`` does.
    data: 'MaxFragmentLength | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'MaxFragmentLength | bytes') -> 'None': ...


@schema_final
class ClientCertificateURLExtension(Extension, code=Enum_ExtensionType.client_certificate_url):
    """Header schema for ``client_certificate_url`` (:rfc:`6066#section-5`)."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=Empty,
        wireshark=_wireshark(None), scapy=_scapy(Empty))
    #: Empty in a ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets,
    #: as ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, empty in each message Scapy reads
    #: extensions in, as ``TLS_Ext_ClientCertURL`` does.
    data: 'Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'Empty | bytes') -> 'None': ...


def _sha1_hash(pkt: 'dict[str, Any]') -> 'bool':
    """Whether a ``TrustedAuthority``'s identifier is a ``SHA1Hash``."""
    return pkt['identifier_type'] in _SHA1_HASH_TYPES


def _x509_name(pkt: 'dict[str, Any]') -> 'bool':
    """Whether a ``TrustedAuthority``'s identifier is a ``DistinguishedName``."""
    return pkt['identifier_type'] == _X509_NAME


@schema_final
class TrustedAuthority(Schema):
    """Header schema for a ``TrustedAuthority`` (:rfc:`6066#section-6`), with no identifier
    for ``pre_agreed``, nor for a type the RFC does not define, as Wireshark's
    ``ssl_dissect_hnd_hello_ext_trusted_ca_keys`` reads one."""

    #: ``IdentifierType``.
    identifier_type: 'int' = UInt8Field()
    #: ``SHA1Hash``, for ``key_sha1_hash`` and ``cert_sha1_hash``.
    sha1_hash: 'bytes' = ConditionalField(BytesField(length=_SHA1_HASH_LENGTH), _sha1_hash)
    #: Length of :attr:`distinguished_name`, for ``x509_name``.
    length: 'int' = ConditionalField(UInt16Field(), _x509_name)
    #: ``DistinguishedName``, for ``x509_name``.
    distinguished_name: 'bytes' = ConditionalField(BytesField(length=lambda pkt: pkt['length']), _x509_name)

    if TYPE_CHECKING:
        def __init__(self, identifier_type: 'int', sha1_hash: 'Optional[bytes]' = None,
                     length: 'Optional[int]' = None, distinguished_name: 'Optional[bytes]' = None) -> 'None': ...


@schema_final
class TrustedAuthorities(Schema):
    """Header schema for a ``TrustedAuthorities`` (:rfc:`6066#section-6`)."""

    #: Length of :attr:`trusted_authorities_list`.
    length: 'int' = UInt16Field()
    #: The trusted authorities.
    trusted_authorities_list: 'list[TrustedAuthority]' = ListField(length=lambda pkt: pkt['length'],
                                                                   item_type=_item(TrustedAuthority))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', trusted_authorities_list: 'list[TrustedAuthority]') -> 'None': ...


@schema_final
class TrustedCAKeysExtension(Extension, code=Enum_ExtensionType.trusted_ca_keys):
    """Header schema for ``trusted_ca_keys``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=TrustedAuthorities, server_hello=Empty,
        wireshark=_wireshark(TrustedAuthorities), scapy=_scapy(TrustedAuthorities), scapy_empty=True)
    #: A ``TrustedAuthorities`` in a ``ClientHello``, empty in a ``ServerHello``; with :envvar:`PCAPKIT_MIMIC`
    #: at ``wireshark``, the authorities in each message Wireshark reads extensions in, as its
    #: ``SSL_HND_HELLO_EXT_TRUSTED_CA_KEYS`` case does; at ``scapy``, in each message Scapy reads extensions
    #: in, empty for no octets, as ``TLS_Ext_TrustedCAInd`` frames them.
    data: 'TrustedAuthorities | Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'TrustedAuthorities | Empty | bytes') -> 'None': ...


@schema_final
class TruncatedHMACExtension(Extension, code=Enum_ExtensionType.truncated_hmac):
    """Header schema for ``truncated_hmac`` (:rfc:`6066#section-7`)."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=Empty,
        wireshark=_wireshark(None), scapy=_scapy(Empty))
    #: Empty in a ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets,
    #: as ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, empty in each message Scapy reads
    #: extensions in, as ``TLS_Ext_TruncatedHMAC`` does.
    data: 'Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'Empty | bytes') -> 'None': ...


@schema_final
class OCSPStatusRequest(Schema):
    """Header schema for an ``OCSPStatusRequest`` (:rfc:`6066#section-8`)."""

    #: Length of :attr:`responder_id_list`.
    responder_id_list_length: 'int' = UInt16Field()
    #: ``ResponderID`` values.
    responder_id_list: 'list[Opaque16]' = ListField(length=lambda pkt: pkt['responder_id_list_length'],
                                                    item_type=_item(Opaque16))
    #: Length of :attr:`request_extensions`.
    request_extensions_length: 'int' = UInt16Field()
    #: DER-encoded OCSP request ``Extensions``.
    request_extensions: 'bytes' = BytesField(length=lambda pkt: pkt['request_extensions_length'])

    if TYPE_CHECKING:
        def __init__(self, responder_id_list_length: 'int', responder_id_list: 'list[Opaque16]',
                     request_extensions_length: 'int', request_extensions: 'bytes') -> 'None': ...


@schema_final
class WiresharkOCSPStatusRequest(Schema):
    """Header schema for an ``OCSPStatusRequest`` (:rfc:`6066#section-8`) as Wireshark's
    ``ssl_dissect_hnd_hello_ext_status_request`` reads it: :attr:`responder_id_list` by its
    length alone, whatever its octets hold."""

    #: Length of :attr:`responder_id_list`.
    responder_id_list_length: 'int' = UInt16Field()
    #: The octets of the ``ResponderID`` values.
    responder_id_list: 'bytes' = BytesField(length=lambda pkt: pkt['responder_id_list_length'])
    #: Length of :attr:`request_extensions`.
    request_extensions_length: 'int' = UInt16Field()
    #: DER-encoded OCSP request ``Extensions``.
    request_extensions: 'bytes' = BytesField(length=lambda pkt: pkt['request_extensions_length'])

    if TYPE_CHECKING:
        def __init__(self, responder_id_list_length: 'int', responder_id_list: 'bytes',
                     request_extensions_length: 'int', request_extensions: 'bytes') -> 'None': ...


@schema_final
class ScapyOCSPStatusRequest(Schema):
    """Header schema for an ``OCSPStatusRequest`` (:rfc:`6066#section-8`) as Scapy's
    ``OCSPStatusRequest`` reads it: :attr:`responder_id_list` by its length alone, as its
    ``PacketListField`` of ``ResponderID`` does, and :attr:`request_extensions` to the end of
    the request whatever :attr:`request_extensions_length` says, as its ``PacketField`` does."""

    #: Length of :attr:`responder_id_list`.
    responder_id_list_length: 'int' = UInt16Field()
    #: The octets of the ``ResponderID`` values.
    responder_id_list: 'bytes' = BytesField(length=lambda pkt: pkt['responder_id_list_length'])
    #: Length of :attr:`request_extensions`, as declared.
    request_extensions_length: 'int' = UInt16Field()
    #: DER-encoded OCSP request ``Extensions``, the octets left in the request.
    request_extensions: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, responder_id_list_length: 'int', responder_id_list: 'bytes',
                     request_extensions_length: 'int', request_extensions: 'bytes') -> 'None': ...


@schema_final
class CertificateStatusRequest(Schema):
    """Header schema for a ``CertificateStatusRequest`` (:rfc:`6066#section-8`)."""

    #: ``CertificateStatusType``.
    status_type: 'int' = UInt8Field()
    #: The request, for ``ocsp``, the one type it is defined for.
    request: 'OCSPStatusRequest' = ConditionalField(
        SchemaField(length=lambda pkt: pkt['__length__'], schema=OCSPStatusRequest, packet=carry_cut({})),
        lambda pkt: pkt['status_type'] == 1,
    )

    if TYPE_CHECKING:
        def __init__(self, status_type: 'int', request: 'Optional[OCSPStatusRequest]') -> 'None': ...


@schema_final
class WiresharkCertificateStatusRequest(Schema):
    """Header schema for a ``CertificateStatusRequest`` as Wireshark's
    ``ssl_dissect_hnd_hello_ext_status_request`` reads it: ``ocsp_multi`` carries an
    ``OCSPStatusRequest`` too, as in a ``CertificateStatusRequestItemV2``
    (:rfc:`6961#section-2.2`) with no ``request_length``, each a
    :class:`WiresharkOCSPStatusRequest`."""

    #: ``CertificateStatusType``.
    status_type: 'int' = UInt8Field()
    #: The request, for ``ocsp`` and ``ocsp_multi``.
    request: 'WiresharkOCSPStatusRequest' = ConditionalField(
        SchemaField(length=lambda pkt: pkt['__length__'], schema=WiresharkOCSPStatusRequest,
                    packet=carry_cut({})),
        lambda pkt: pkt['status_type'] in (1, 2),
    )

    if TYPE_CHECKING:
        def __init__(self, status_type: 'int', request: 'Optional[WiresharkOCSPStatusRequest]') -> 'None': ...


@schema_final
class ScapyCertificateStatusRequest(Schema):
    """Header schema for a ``CertificateStatusRequest`` as Scapy's ``TLS_Ext_CSR`` reads it:
    ``ocsp``, the one type ``_StatusReqField.m2i`` has a class for, carries a
    :class:`ScapyOCSPStatusRequest`."""

    #: ``CertificateStatusType``.
    status_type: 'int' = UInt8Field()
    #: The request, for ``ocsp``.
    request: 'ScapyOCSPStatusRequest' = ConditionalField(
        SchemaField(length=lambda pkt: pkt['__length__'], schema=ScapyOCSPStatusRequest,
                    packet=carry_cut({})),
        lambda pkt: pkt['status_type'] == 1,
    )

    if TYPE_CHECKING:
        def __init__(self, status_type: 'int', request: 'Optional[ScapyOCSPStatusRequest]') -> 'None': ...


@schema_final
class CertificateStatus(Schema):
    """Header schema for a ``CertificateStatus`` (:rfc:`6066#section-8`), the body of a
    ``Certificate``'s ``status_request`` (:rfc:`9846#section-4.5.1.1`)."""

    #: ``CertificateStatusType``.
    status_type: 'int' = UInt8Field()
    #: Length of :attr:`response`, for ``ocsp``, the one type it is defined for.
    length: 'int' = ConditionalField(NumberField(length=3, signed=False), lambda pkt: pkt['status_type'] == 1)
    #: DER-encoded ``OCSPResponse``, for ``ocsp``.
    response: 'bytes' = ConditionalField(BytesField(length=lambda pkt: pkt['length']),
                                         lambda pkt: pkt['status_type'] == 1)

    if TYPE_CHECKING:
        def __init__(self, status_type: 'int', length: 'Optional[int]', response: 'Optional[bytes]') -> 'None': ...


@schema_final
class OCSPResponseList(Schema):
    """Header schema for an ``OCSPResponseList`` (:rfc:`6961#section-2.2`)."""

    #: Length of :attr:`ocsp_response_list`.
    length: 'int' = NumberField(length=3, signed=False)
    #: DER-encoded ``OCSPResponse`` values.
    ocsp_response_list: 'list[Opaque24]' = ListField(length=lambda pkt: pkt['length'], item_type=_item(Opaque24))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', ocsp_response_list: 'list[Opaque24]') -> 'None': ...


@schema_final
class WiresharkCertificateStatus(Schema):
    """Header schema for a ``CertificateStatus`` as :rfc:`6961#section-2.2` updates it, whose
    ``ocsp_multi`` carries an :class:`OCSPResponseList`, as Wireshark's
    ``tls_dissect_hnd_certificate_status`` reads it."""

    #: ``CertificateStatusType``.
    status_type: 'int' = UInt8Field()
    #: Length of :attr:`response`, for ``ocsp``.
    length: 'int' = ConditionalField(NumberField(length=3, signed=False), lambda pkt: pkt['status_type'] == 1)
    #: DER-encoded ``OCSPResponse``, for ``ocsp``.
    response: 'bytes' = ConditionalField(BytesField(length=lambda pkt: pkt['length']),
                                         lambda pkt: pkt['status_type'] == 1)
    #: The responses, for ``ocsp_multi``.
    response_list: 'OCSPResponseList' = ConditionalField(
        SchemaField(length=lambda pkt: pkt['__length__'], schema=OCSPResponseList, packet=carry_cut({})),
        lambda pkt: pkt['status_type'] == 2,
    )

    if TYPE_CHECKING:
        def __init__(self, status_type: 'int', length: 'Optional[int]' = None, response: 'Optional[bytes]' = None,
                     response_list: 'Optional[OCSPResponseList]' = None) -> 'None': ...


@schema_final
class StatusRequestExtension(Extension, code=Enum_ExtensionType.status_request):
    """Header schema for ``status_request``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=CertificateStatusRequest, server_hello=Empty,
        certificate_request=Empty, certificate=CertificateStatus,
        wireshark=_wireshark(Empty, client_hello=WiresharkCertificateStatusRequest,
                             certificate=WiresharkCertificateStatus),
        wireshark_dtls=_wireshark(Empty, client_hello=WiresharkCertificateStatusRequest),
        scapy=_scapy(ScapyCertificateStatusRequest), scapy_empty=True, tls13='CH, CR, CT')
    #: A ``CertificateStatusRequest`` in a ``ClientHello``, empty in a ``ServerHello`` or
    #: ``CertificateRequest``, a ``CertificateStatus`` in a ``Certificate``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, the request in a ``ClientHello``, the status in a TLS ``Certificate``, each taking
    #: ``ocsp_multi`` too, and empty in each other message Wireshark reads extensions in, as its
    #: ``SSL_HND_HELLO_EXT_STATUS_REQUEST`` case does: it reads the status under ``is_tls13``, which a
    #: DTLS 1.3 session fails. At ``scapy``, the request in each message Scapy reads extensions in, a
    #: ``Certificate`` too, empty for no octets, as ``TLS_Ext_CSR`` does.
    data: 'CertificateStatusRequest | WiresharkCertificateStatusRequest | ScapyCertificateStatusRequest | CertificateStatus | WiresharkCertificateStatus | Empty | bytes' = SwitchField(selector=__structure__)  # pylint: disable=line-too-long

    if TYPE_CHECKING:
        def __init__(self, data: 'CertificateStatusRequest | WiresharkCertificateStatusRequest | ScapyCertificateStatusRequest | CertificateStatus | WiresharkCertificateStatus | Empty | bytes') -> 'None': ...  # pylint: disable=line-too-long


@schema_final
class UserMappingTypeList(Schema):
    """Header schema for a ``UserMappingTypeList`` (:rfc:`4681#section-2`)."""

    #: Length of :attr:`user_mapping_types`.
    length: 'int' = UInt8Field()
    #: ``UserMappingType`` values.
    user_mapping_types: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt8Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', user_mapping_types: 'list[int]') -> 'None': ...


@schema_final
class UserMappingExtension(Extension, code=Enum_ExtensionType.user_mapping):
    """Header schema for ``user_mapping``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=UserMappingTypeList,
        wireshark=_wireshark(None), scapy=_scapy(UserMappingTypeList))
    #: A ``UserMappingTypeList`` in a ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, the
    #: list in each message Scapy reads extensions in, as ``TLS_Ext_UserMapping`` does.
    data: 'UserMappingTypeList | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'UserMappingTypeList | bytes') -> 'None': ...


@schema_final
class AuthzDataFormats(Schema):
    """Header schema for the ``authz_format_list`` of :rfc:`5878#section-2.3`."""

    #: Length of :attr:`authz_format_list`.
    length: 'int' = UInt8Field()
    #: ``AuthzDataFormat`` values.
    authz_format_list: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt8Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', authz_format_list: 'list[int]') -> 'None': ...


@schema_final
class ClientAuthzExtension(Extension, code=Enum_ExtensionType.client_authz):
    """Header schema for ``client_authz`` (:rfc:`5878#section-2.1`)."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=AuthzDataFormats,
        wireshark=_wireshark(None), scapy=_scapy(Empty))
    #: An ``authz_format_list`` in a ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``,
    #: empty in each message Scapy reads extensions in, as ``TLS_Ext_ClientAuthz`` reads no field.
    data: 'AuthzDataFormats | Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'AuthzDataFormats | Empty | bytes') -> 'None': ...


@schema_final
class ServerAuthzExtension(Extension, code=Enum_ExtensionType.server_authz):
    """Header schema for ``server_authz`` (:rfc:`5878#section-2.2`)."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=AuthzDataFormats,
        wireshark=_wireshark(None), scapy=_scapy(Empty))
    #: An ``authz_format_list`` in a ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``,
    #: empty in each message Scapy reads extensions in, as ``TLS_Ext_ServerAuthz`` reads no field.
    data: 'AuthzDataFormats | Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'AuthzDataFormats | Empty | bytes') -> 'None': ...


@schema_final
class CertificateTypeList(Schema):
    """Header schema for a client's ``CertificateTypeExtension`` (:rfc:`6091#section-3.1`)."""

    #: Length of :attr:`certificate_types`.
    length: 'int' = UInt8Field()
    #: ``CertificateType`` values.
    certificate_types: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt8Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', certificate_types: 'list[int]') -> 'None': ...


@schema_final
class CertificateTypeSelection(Schema):
    """Header schema for a server's ``CertificateTypeExtension`` (:rfc:`6091#section-3.1`)."""

    #: ``CertificateType`` selected.
    certificate_type: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, certificate_type: 'int') -> 'None': ...


@schema_final
class ScapyCertificateTypeList(Schema):
    """Header schema for a client's ``CertificateTypeExtension`` as Scapy's ``TLS_Ext_ClientCertType``
    reads it, its ``ctypeslen`` two octets where :rfc:`6091#section-3.1` gives one."""

    #: Length of :attr:`certificate_types`.
    length: 'int' = UInt16Field()
    #: ``CertificateType`` values.
    certificate_types: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt8Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', certificate_types: 'list[int]') -> 'None': ...


@schema_final
class CertTypeExtension(Extension, code=Enum_ExtensionType.cert_type):
    """Header schema for ``cert_type``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=CertificateTypeList, server_hello=CertificateTypeSelection,
        wireshark=_wireshark(Empty, client_hello=CertificateTypeList, server_hello=CertificateTypeSelection,
                             encrypted_extensions=CertificateTypeSelection, certificate=CertificateTypeSelection),
        scapy=_scapy(ScapyCertificateTypeList), scapy_lengths={1: CertificateTypeSelection})
    #: The types in a ``ClientHello``, the one selected in a ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, these, the selection in an ``EncryptedExtensions`` or ``Certificate`` too, and empty in each
    #: other message Wireshark reads extensions in, as ``ssl_dissect_hnd_hello_ext_cert_type`` does; at ``scapy``,
    #: in each message Scapy reads extensions in, the class ``_TLS_Ext_CertTypeDispatcher`` picks by the body's
    #: length: ``TLS_Ext_ServerCertType``'s selection for one octet, ``TLS_Ext_ClientCertType``'s list otherwise.
    data: 'CertificateTypeList | ScapyCertificateTypeList | CertificateTypeSelection | Empty | bytes' = SwitchField(selector=__structure__)  # pylint: disable=line-too-long

    if TYPE_CHECKING:
        def __init__(self, data: 'CertificateTypeList | ScapyCertificateTypeList | CertificateTypeSelection | Empty | bytes') -> 'None': ...  # pylint: disable=line-too-long


@schema_final
class NamedGroupList(Schema):
    """Header schema for a ``NamedGroupList`` (:rfc:`9846#section-4.3.7`)."""

    #: Length of :attr:`named_group_list`.
    length: 'int' = UInt16Field()
    #: ``NamedGroup`` values.
    named_group_list: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt16Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', named_group_list: 'list[int]') -> 'None': ...


@schema_final
class SupportedGroupsExtension(Extension, code=Enum_ExtensionType.supported_groups):
    """Header schema for ``supported_groups``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.encrypted_extensions, schema=NamedGroupList,
        wireshark=_wireshark(NamedGroupList), scapy=_scapy(NamedGroupList), tls13='CH, EE')
    #: A ``NamedGroupList`` in a ``ClientHello`` or ``EncryptedExtensions``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, in each message Wireshark reads extensions in, as its
    #: ``SSL_HND_HELLO_EXT_SUPPORTED_GROUPS`` case does; at ``scapy``, in each message Scapy reads extensions
    #: in, as ``TLS_Ext_SupportedGroups`` does.
    data: 'NamedGroupList | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'NamedGroupList | bytes') -> 'None': ...


@schema_final
class ECPointFormatList(Schema):
    """Header schema for an ``ECPointFormatList`` (:rfc:`8422#section-5.1.2`)."""

    #: Length of :attr:`ec_point_format_list`.
    length: 'int' = UInt8Field()
    #: ``ECPointFormat`` values.
    ec_point_format_list: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt8Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', ec_point_format_list: 'list[int]') -> 'None': ...


@schema_final
class ECPointFormatsExtension(Extension, code=Enum_ExtensionType.ec_point_formats):
    """Header schema for ``ec_point_formats``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=ECPointFormatList,
        wireshark=_wireshark(ECPointFormatList), scapy=_scapy(ECPointFormatList))
    #: An ``ECPointFormatList`` in a ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, in each message Wireshark reads extensions in, as its
    #: ``SSL_HND_HELLO_EXT_EC_POINT_FORMATS`` case does; at ``scapy``, in each message Scapy reads extensions
    #: in, as ``TLS_Ext_SupportedPointFormat`` does.
    data: 'ECPointFormatList | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'ECPointFormatList | bytes') -> 'None': ...


@schema_final
class SRPIdentity(Schema):
    """Header schema for the ``srp_I`` of :rfc:`5054#section-2.8.1`."""

    #: Length of :attr:`identity`.
    length: 'int' = UInt8Field()
    #: ``srp_I``, the user name.
    identity: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', identity: 'bytes') -> 'None': ...


@schema_final
class SRPExtension(Extension, code=Enum_ExtensionType.srp):
    """Header schema for ``srp``."""

    #: Structures by handshake message.
    __structure__ = _structure(Enum_HandshakeType.client_hello, schema=SRPIdentity, wireshark=_wireshark(SRPIdentity),
                               scapy=_scapy(None))
    #: The ``srp_I`` in a ``ClientHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in each message Wireshark
    #: reads extensions in, as its ``SSL_HND_HELLO_EXT_SRP`` case does; at ``scapy``, the octets in a TLS record, as
    #: Scapy has no class for the type.
    data: 'SRPIdentity | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'SRPIdentity | bytes') -> 'None': ...


@schema_final
class SignatureSchemeList(Schema):
    """Header schema for a ``SignatureSchemeList`` (:rfc:`9846#section-4.3.3`)."""

    #: Length of :attr:`supported_signature_algorithms`.
    length: 'int' = UInt16Field()
    #: ``SignatureScheme`` values.
    supported_signature_algorithms: 'list[int]' = ListField(length=lambda pkt: pkt['length'],
                                                            item_type=UInt16Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', supported_signature_algorithms: 'list[int]') -> 'None': ...


@schema_final
class SignatureAlgorithmsExtension(Extension, code=Enum_ExtensionType.signature_algorithms):
    """Header schema for ``signature_algorithms``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.certificate_request, schema=SignatureSchemeList,
        wireshark=_wireshark(SignatureSchemeList), scapy=_scapy(SignatureSchemeList), tls13='CH, CR')
    #: A ``SignatureSchemeList`` in a ``ClientHello`` or ``CertificateRequest``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, in each message Wireshark reads extensions in, as its
    #: ``SSL_HND_HELLO_EXT_SIGNATURE_ALGORITHMS`` case does; at ``scapy``, in each message Scapy reads
    #: extensions in, as ``TLS_Ext_SignatureAlgorithms`` does.
    data: 'SignatureSchemeList | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'SignatureSchemeList | bytes') -> 'None': ...


@schema_final
class UseSRTPData(Schema):
    """Header schema for a ``UseSRTPData`` (:rfc:`5764#section-4.1.1`)."""

    #: Length of :attr:`protection_profiles`.
    protection_profiles_length: 'int' = UInt16Field()
    #: ``SRTPProtectionProfile`` values, each its two octets as an integer.
    protection_profiles: 'list[int]' = ListField(length=lambda pkt: pkt['protection_profiles_length'],
                                                 item_type=UInt16Field())
    #: Length of :attr:`srtp_mki`.
    mki_length: 'int' = UInt8Field()
    #: ``srtp_mki``.
    srtp_mki: 'bytes' = BytesField(length=lambda pkt: pkt['mki_length'])

    if TYPE_CHECKING:
        def __init__(self, protection_profiles_length: 'int', protection_profiles: 'list[int]',
                     mki_length: 'int', srtp_mki: 'bytes') -> 'None': ...


@schema_final
class UseSRTPExtension(Extension, code=Enum_ExtensionType.use_srtp):
    """Header schema for ``use_srtp``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, Enum_HandshakeType.encrypted_extensions,
        schema=UseSRTPData, dtls_only=True, wireshark=_wireshark(Empty),
        wireshark_dtls=_wireshark(Empty, client_hello=UseSRTPData, server_hello=UseSRTPData), scapy=_scapy(None),
        tls13='CH, EE')
    #: A ``UseSRTPData`` in a DTLS ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``, as the type is DTLS's
    #: alone (:rfc:`5764#section-9`); with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in a DTLS ``ClientHello`` or
    #: ``ServerHello``, and empty in each other message Wireshark reads extensions in, a TLS one's too, as its
    #: ``SSL_HND_HELLO_EXT_USE_SRTP`` case does; at ``scapy``, the octets in a TLS record, as Scapy has no class for
    #: the type.
    data: 'UseSRTPData | Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'UseSRTPData | Empty | bytes') -> 'None': ...


@schema_final
class HeartbeatMode(Schema):
    """Header schema for a ``HeartbeatExtension`` (:rfc:`6520#section-2`)."""

    #: ``HeartbeatMode``.
    mode: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, mode: 'int') -> 'None': ...


@schema_final
class HeartbeatExtension(Extension, code=Enum_ExtensionType.heartbeat):
    """Header schema for ``heartbeat``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, Enum_HandshakeType.encrypted_extensions,
        schema=HeartbeatMode, wireshark=_wireshark(HeartbeatMode), scapy=_scapy(HeartbeatMode), tls13='CH, EE')
    #: A ``HeartbeatExtension`` in a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``
    #: (:rfc:`9846#section-4.3`); with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in each message Wireshark reads
    #: extensions in, as its ``SSL_HND_HELLO_EXT_HEARTBEAT`` case does; at ``scapy``, in each message Scapy reads
    #: extensions in, as ``TLS_Ext_Heartbeat`` does.
    data: 'HeartbeatMode | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'HeartbeatMode | bytes') -> 'None': ...


@schema_final
class ProtocolNameList(Schema):
    """Header schema for a ``ProtocolNameList`` (:rfc:`7301#section-3.1`)."""

    #: Length of :attr:`protocol_name_list`.
    length: 'int' = UInt16Field()
    #: ``ProtocolName`` values.
    protocol_name_list: 'list[Opaque8]' = ListField(length=lambda pkt: pkt['length'], item_type=_item(Opaque8))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', protocol_name_list: 'list[Opaque8]') -> 'None': ...


@schema_final
class ALPNExtension(Extension, code=Enum_ExtensionType.application_layer_protocol_negotiation):
    """Header schema for ``application_layer_protocol_negotiation``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, Enum_HandshakeType.encrypted_extensions,
        schema=ProtocolNameList, wireshark=_wireshark(ProtocolNameList), scapy=_scapy(ProtocolNameList), tls13='CH, EE')
    #: A ``ProtocolNameList`` in a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in each message Wireshark reads extensions in, as its
    #: ``SSL_HND_HELLO_EXT_ALPN`` case does; at ``scapy``, in each message Scapy reads extensions in, as
    #: ``TLS_Ext_ALPN`` does.
    data: 'ProtocolNameList | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'ProtocolNameList | bytes') -> 'None': ...


@schema_final
class CertificateStatusRequestItemV2(Schema):
    """Header schema for a ``CertificateStatusRequestItemV2`` (:rfc:`6961#section-2.2`) as
    Wireshark's ``ssl_dissect_hnd_hello_ext_status_request`` reads it with ``has_length``: for
    ``ocsp`` and ``ocsp_multi``, the fields of a :class:`WiresharkOCSPStatusRequest`, each vector
    read by its own length whatever :attr:`request_length` says, and nothing for another type."""

    #: ``CertificateStatusType``.
    status_type: 'int' = UInt8Field()
    #: Length of the request, as declared.
    request_length: 'int' = UInt16Field()
    #: Length of :attr:`responder_id_list`, for ``ocsp`` and ``ocsp_multi``.
    responder_id_list_length: 'int' = ConditionalField(
        UInt16Field(), lambda pkt: pkt['status_type'] in _OCSP_REQUEST_TYPES)
    #: The octets of the ``ResponderID`` values, for ``ocsp`` and ``ocsp_multi``.
    responder_id_list: 'bytes' = ConditionalField(
        BytesField(length=lambda pkt: pkt['responder_id_list_length']),
        lambda pkt: pkt['status_type'] in _OCSP_REQUEST_TYPES,
    )
    #: Length of :attr:`request_extensions`, for ``ocsp`` and ``ocsp_multi``.
    request_extensions_length: 'int' = ConditionalField(
        UInt16Field(), lambda pkt: pkt['status_type'] in _OCSP_REQUEST_TYPES)
    #: DER-encoded OCSP request ``Extensions``, for ``ocsp`` and ``ocsp_multi``.
    request_extensions: 'bytes' = ConditionalField(
        BytesField(length=lambda pkt: pkt['request_extensions_length']),
        lambda pkt: pkt['status_type'] in _OCSP_REQUEST_TYPES,
    )

    if TYPE_CHECKING:
        def __init__(self, status_type: 'int', request_length: 'int', responder_id_list_length: 'Optional[int]' = None,
                     responder_id_list: 'Optional[bytes]' = None,
                     request_extensions_length: 'Optional[int]' = None,
                     request_extensions: 'Optional[bytes]' = None) -> 'None': ...


@schema_final
class CertificateStatusRequestListV2(Schema):
    """Header schema for a ``CertificateStatusRequestListV2`` (:rfc:`6961#section-2.2`)."""

    #: Length of :attr:`certificate_status_req_list`.
    length: 'int' = UInt16Field()
    #: The request items.
    certificate_status_req_list: 'list[CertificateStatusRequestItemV2]' = ListField(
        length=lambda pkt: pkt['length'], item_type=_item(CertificateStatusRequestItemV2))

    if TYPE_CHECKING:
        def __init__(self, length: 'int',
                     certificate_status_req_list: 'list[CertificateStatusRequestItemV2]') -> 'None': ...


@schema_final
class StatusRequestV2Extension(Extension, code=Enum_ExtensionType.status_request_v2):
    """Header schema for ``status_request_v2``."""

    #: Structures by handshake message, none unset, as :rfc:`9846#section-4.5.1.1` deprecates it.
    __structure__ = _structure(
        schema=CertificateStatusRequestListV2,
        wireshark=_wireshark(Empty, client_hello=CertificateStatusRequestListV2), scapy=_scapy(None))
    #: The octets; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, a ``CertificateStatusRequestListV2`` in a
    #: ``ClientHello`` and empty in each other message Wireshark reads extensions in, as its
    #: ``SSL_HND_HELLO_EXT_STATUS_REQUEST_V2`` case does in either record layer.
    data: 'CertificateStatusRequestListV2 | Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'CertificateStatusRequestListV2 | Empty | bytes') -> 'None': ...


@schema_final
class SignedCertificateTimestampList(Schema):
    """Header schema for a ``SignedCertificateTimestampList`` (:rfc:`6962#section-3.3`)."""

    #: Length of :attr:`sct_list`.
    length: 'int' = UInt16Field()
    #: ``SerializedSCT`` values.
    sct_list: 'list[Opaque16]' = ListField(length=lambda pkt: pkt['length'], item_type=_item(Opaque16))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', sct_list: 'list[Opaque16]') -> 'None': ...


@schema_final
class SignedCertificateTimestampExtension(Extension, code=Enum_ExtensionType.signed_certificate_timestamp):
    """Header schema for ``signed_certificate_timestamp``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.certificate_request, schema=Empty,
        server_hello=SignedCertificateTimestampList, certificate=SignedCertificateTimestampList,
        wireshark=_wireshark(Empty, server_hello=SignedCertificateTimestampList,
                             encrypted_extensions=SignedCertificateTimestampList,
                             certificate=SignedCertificateTimestampList),
        scapy=_scapy(None), tls13='CH, CR, CT')
    #: Empty in a ``ClientHello`` or ``CertificateRequest``, a ``SignedCertificateTimestampList`` in a
    #: ``ServerHello`` or ``Certificate``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the list in a
    #: ``ServerHello``, ``EncryptedExtensions`` or ``Certificate`` and empty in each other message Wireshark
    #: reads extensions in, as its ``SSL_HND_HELLO_EXT_SIGNED_CERTIFICATE_TIMESTAMP`` case does; at ``scapy``,
    #: the octets in a TLS record, as Scapy has no class for the type.
    data: 'SignedCertificateTimestampList | Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'SignedCertificateTimestampList | Empty | bytes') -> 'None': ...


@schema_final
class ClientCertificateTypeList(Schema):
    """Header schema for a client's ``ClientCertTypeExtension`` (:rfc:`7250#section-3`)."""

    #: Length of :attr:`client_certificate_types`.
    length: 'int' = UInt8Field()
    #: ``CertificateType`` values.
    client_certificate_types: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt8Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', client_certificate_types: 'list[int]') -> 'None': ...


@schema_final
class ClientCertificateTypeSelection(Schema):
    """Header schema for a server's ``ClientCertTypeExtension`` (:rfc:`7250#section-3`)."""

    #: ``CertificateType`` selected.
    client_certificate_type: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, client_certificate_type: 'int') -> 'None': ...


@schema_final
class ClientCertificateTypeExtension(Extension, code=Enum_ExtensionType.client_certificate_type):
    """Header schema for ``client_certificate_type``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=ClientCertificateTypeList,
        server_hello=ClientCertificateTypeSelection, encrypted_extensions=ClientCertificateTypeSelection,
        wireshark=_wireshark(Empty, client_hello=ClientCertificateTypeList, server_hello=ClientCertificateTypeSelection,
                             encrypted_extensions=ClientCertificateTypeSelection,
                             certificate=ClientCertificateTypeSelection),
        scapy=_scapy(None), tls13='CH, EE')
    #: The types in a ``ClientHello``, the one selected in a ``ServerHello`` or ``EncryptedExtensions``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, these, the selection in a ``Certificate`` too, and empty in each
    #: other message Wireshark reads extensions in, as ``ssl_dissect_hnd_hello_ext_cert_type`` does; at
    #: ``scapy``, the octets in a TLS record, as Scapy has no class for the type.
    data: 'ClientCertificateTypeList | ClientCertificateTypeSelection | Empty | bytes' = SwitchField(
        selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'ClientCertificateTypeList | ClientCertificateTypeSelection | Empty | bytes') -> 'None': ...  # pylint: disable=line-too-long


@schema_final
class ServerCertificateTypeList(Schema):
    """Header schema for a client's ``ServerCertTypeExtension`` (:rfc:`7250#section-3`)."""

    #: Length of :attr:`server_certificate_types`.
    length: 'int' = UInt8Field()
    #: ``CertificateType`` values.
    server_certificate_types: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt8Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', server_certificate_types: 'list[int]') -> 'None': ...


@schema_final
class ServerCertificateTypeSelection(Schema):
    """Header schema for a server's ``ServerCertTypeExtension`` (:rfc:`7250#section-3`)."""

    #: ``CertificateType`` selected.
    server_certificate_type: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, server_certificate_type: 'int') -> 'None': ...


@schema_final
class ServerCertificateTypeExtension(Extension, code=Enum_ExtensionType.server_certificate_type):
    """Header schema for ``server_certificate_type``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=ServerCertificateTypeList,
        server_hello=ServerCertificateTypeSelection, encrypted_extensions=ServerCertificateTypeSelection,
        wireshark=_wireshark(Empty, client_hello=ServerCertificateTypeList, server_hello=ServerCertificateTypeSelection,
                             encrypted_extensions=ServerCertificateTypeSelection,
                             certificate=ServerCertificateTypeSelection),
        scapy=_scapy(None), tls13='CH, EE')
    #: The types in a ``ClientHello``, the one selected in a ``ServerHello`` or ``EncryptedExtensions``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, these, the selection in a ``Certificate`` too, and empty in each
    #: other message Wireshark reads extensions in, as ``ssl_dissect_hnd_hello_ext_cert_type`` does; at
    #: ``scapy``, the octets in a TLS record, as Scapy has no class for the type.
    data: 'ServerCertificateTypeList | ServerCertificateTypeSelection | Empty | bytes' = SwitchField(
        selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'ServerCertificateTypeList | ServerCertificateTypeSelection | Empty | bytes') -> 'None': ...  # pylint: disable=line-too-long


@schema_final
class Padding(Schema):
    """Header schema for the ``padding`` of :rfc:`7685#section-3`."""

    #: The padding octets, as captured.
    padding: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, padding: 'bytes') -> 'None': ...


@schema_final
class PaddingExtension(Extension, code=Enum_ExtensionType.padding):
    """Header schema for ``padding``."""

    #: Structures by handshake message.
    __structure__ = _structure(Enum_HandshakeType.client_hello, schema=Padding, wireshark=_wireshark(Padding),
                               scapy=_scapy(Padding), tls13='CH')
    #: The padding in a ``ClientHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in each message
    #: Wireshark reads extensions in, as its ``SSL_HND_HELLO_EXT_PADDING`` case does; at ``scapy``, in each
    #: message Scapy reads extensions in, as ``TLS_Ext_Padding`` does.
    data: 'Padding | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'Padding | bytes') -> 'None': ...


@schema_final
class EncryptThenMACExtension(Extension, code=Enum_ExtensionType.encrypt_then_mac):
    """Header schema for ``encrypt_then_mac`` (:rfc:`7366#section-2`)."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=Empty,
        wireshark=_wireshark(Empty), scapy=_scapy(Empty))
    #: Empty in a ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, empty in each
    #: message Wireshark reads extensions in, as its ``SSL_HND_HELLO_EXT_ENCRYPT_THEN_MAC`` case does; at ``scapy``,
    #: empty in each message Scapy reads extensions in, as ``TLS_Ext_EncryptThenMAC`` does.
    data: 'Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'Empty | bytes') -> 'None': ...


@schema_final
class ExtendedMainSecretExtension(Extension, code=Enum_ExtensionType.extended_main_secret):
    """Header schema for ``extended_main_secret`` (:rfc:`7627#section-5.1`)."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=Empty,
        wireshark=_wireshark(Empty), scapy=_scapy(Empty))
    #: Empty in a ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in each
    #: message Wireshark reads extensions in, as its ``SSL_HND_HELLO_EXT_EXTENDED_MASTER_SECRET`` case does;
    #: at ``scapy``, in each message Scapy reads extensions in, as ``TLS_Ext_ExtendedMasterSecret`` does.
    data: 'Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'Empty | bytes') -> 'None': ...


@schema_final
class TokenBindingParameters(Schema):
    """Header schema for a ``TokenBindingParameters`` (:rfc:`8472#section-2`), its
    ``TB_ProtocolVersion`` inline, since that has no length of its own."""

    #: ``major`` of the ``token_binding_version``.
    major: 'int' = UInt8Field()
    #: ``minor`` of the ``token_binding_version``.
    minor: 'int' = UInt8Field()
    #: Length of :attr:`key_parameters_list`.
    length: 'int' = UInt8Field()
    #: ``TokenBindingKeyParameters`` values.
    key_parameters_list: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt8Field())

    if TYPE_CHECKING:
        def __init__(self, major: 'int', minor: 'int', length: 'int', key_parameters_list: 'list[int]') -> 'None': ...


@schema_final
class TokenBindingExtension(Extension, code=Enum_ExtensionType.token_binding):
    """Header schema for ``token_binding``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=TokenBindingParameters,
        wireshark=_wireshark(Empty, client_hello=TokenBindingParameters, server_hello=TokenBindingParameters),
        scapy=_scapy(None))
    #: A ``TokenBindingParameters`` in a ``ClientHello`` or ``ServerHello`` (:rfc:`8472#section-3`); with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, these and empty in each other message Wireshark reads extensions in,
    #: as ``ssl_dissect_hnd_hello_ext_token_binding`` does; at ``scapy``, the octets in a TLS record, as Scapy has no
    #: class for the type.
    data: 'TokenBindingParameters | Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'TokenBindingParameters | Empty | bytes') -> 'None': ...


@schema_final
class CachedObject(Schema):
    """Header schema for a client's ``CachedObject`` (:rfc:`7924#section-3`)."""

    #: ``CachedInformationType``.
    type: 'int' = UInt8Field()
    #: Length of :attr:`hash_value`.
    length: 'int' = UInt8Field()
    #: Fingerprint of the cached message.
    hash_value: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', hash_value: 'bytes') -> 'None': ...


@schema_final
class CachedInformationClient(Schema):
    """Header schema for a client's ``CachedInformation`` (:rfc:`7924#section-3`)."""

    #: Length of :attr:`cached_info`.
    length: 'int' = UInt16Field()
    #: The cached objects.
    cached_info: 'list[CachedObject]' = ListField(length=lambda pkt: pkt['length'], item_type=_item(CachedObject))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', cached_info: 'list[CachedObject]') -> 'None': ...


@schema_final
class CachedInformationServer(Schema):
    """Header schema for a server's ``CachedInformation`` (:rfc:`7924#section-3`), each
    ``CachedObject`` its ``type`` alone."""

    #: Length of :attr:`cached_info`.
    length: 'int' = UInt16Field()
    #: ``CachedInformationType`` values.
    cached_info: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt8Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', cached_info: 'list[int]') -> 'None': ...


@schema_final
class CachedInfoExtension(Extension, code=Enum_ExtensionType.cached_info):
    """Header schema for ``cached_info``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=CachedInformationClient, server_hello=CachedInformationServer,
        encrypted_extensions=CachedInformationServer, wireshark=_wireshark(None), scapy=_scapy(None),
        tls13='CH, EE')
    #: The client's ``CachedInformation`` in a ``ClientHello``, the server's in a ``ServerHello`` or
    #: ``EncryptedExtensions`` (:rfc:`9846#section-4.3`); with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets,
    #: as ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, the octets in a TLS record, as Scapy
    #: has no class for the type.
    data: 'CachedInformationClient | CachedInformationServer | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'CachedInformationClient | CachedInformationServer | bytes') -> 'None': ...


@schema_final
class TLSLTSExtension(Extension, code=Enum_ExtensionType.tls_lts):
    """Header schema for ``tls_lts`` (draft-gutmann-tls-lts-18 section 2)."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=Empty,
        wireshark=_wireshark(None), scapy=_scapy(None))
    #: Empty in a ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as
    #: ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, the octets in a TLS record, as Scapy has
    #: no class for the type.
    data: 'Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'Empty | bytes') -> 'None': ...


@schema_final
class CertificateCompressionAlgorithms(Schema):
    """Header schema for a ``CertificateCompressionAlgorithms`` (:rfc:`8879#section-3`)."""

    #: Length of :attr:`algorithms`.
    length: 'int' = UInt8Field()
    #: ``CertificateCompressionAlgorithm`` values.
    algorithms: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt16Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', algorithms: 'list[int]') -> 'None': ...


@schema_final
class CompressCertificateExtension(Extension, code=Enum_ExtensionType.compress_certificate):
    """Header schema for ``compress_certificate``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.certificate_request,
        schema=CertificateCompressionAlgorithms,
        wireshark=_wireshark(Empty, client_hello=CertificateCompressionAlgorithms,
                             certificate_request=CertificateCompressionAlgorithms),
        scapy=_scapy(None), tls13='CH, CR')
    #: A ``CertificateCompressionAlgorithms`` in a ``ClientHello`` or ``CertificateRequest``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the list there too and empty in each other message
    #: Wireshark reads extensions in, as its ``SSL_HND_HELLO_EXT_COMPRESS_CERTIFICATE`` case does; at
    #: ``scapy``, the octets in a TLS record, as Scapy has no class for the type.
    data: 'CertificateCompressionAlgorithms | Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'CertificateCompressionAlgorithms | Empty | bytes') -> 'None': ...


@schema_final
class RecordSizeLimit(Schema):
    """Header schema for a ``RecordSizeLimit`` (:rfc:`8449#section-4`)."""

    #: Largest record, in octets.
    record_size_limit: 'int' = UInt16Field()

    if TYPE_CHECKING:
        def __init__(self, record_size_limit: 'int') -> 'None': ...


@schema_final
class RecordSizeLimitExtension(Extension, code=Enum_ExtensionType.record_size_limit):
    """Header schema for ``record_size_limit``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, Enum_HandshakeType.encrypted_extensions,
        schema=RecordSizeLimit, wireshark=_wireshark(RecordSizeLimit), scapy=_scapy(RecordSizeLimit), tls13='CH, EE')
    #: A ``RecordSizeLimit`` in a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in each message Wireshark reads extensions in, as its
    #: ``SSL_HND_HELLO_EXT_RECORD_SIZE_LIMIT`` case does; at ``scapy``, in each message Scapy reads extensions
    #: in, as ``TLS_Ext_RecordSizeLimit`` does.
    data: 'RecordSizeLimit | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'RecordSizeLimit | bytes') -> 'None': ...


@schema_final
class PwdName(Schema):
    """Header schema for a ``pwd_name`` (:rfc:`8492#section-4.4.3`)."""

    #: Length of :attr:`pwd_name`.
    length: 'int' = UInt8Field()
    #: The name of the password, protected for ``pwd_protect`` (:rfc:`8492#section-4.3.1`).
    pwd_name: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', pwd_name: 'bytes') -> 'None': ...


@schema_final
class PwdProtectExtension(Extension, code=Enum_ExtensionType.pwd_protect):
    """Header schema for ``pwd_protect``."""

    #: Structures by handshake message.
    __structure__ = _structure(Enum_HandshakeType.client_hello, schema=PwdName, wireshark=_wireshark(None),
                               scapy=_scapy(None), tls13='CH')
    #: A ``pwd_name`` in a ``ClientHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as
    #: ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, the octets in a TLS record, as Scapy has
    #: no class for the type.
    data: 'PwdName | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'PwdName | bytes') -> 'None': ...


@schema_final
class PwdClearExtension(Extension, code=Enum_ExtensionType.pwd_clear):
    """Header schema for ``pwd_clear``."""

    #: Structures by handshake message.
    __structure__ = _structure(Enum_HandshakeType.client_hello, schema=PwdName, wireshark=_wireshark(None),
                               scapy=_scapy(None), tls13='CH')
    #: A ``pwd_name`` in a ``ClientHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as
    #: ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, the octets in a TLS record, as Scapy has
    #: no class for the type.
    data: 'PwdName | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'PwdName | bytes') -> 'None': ...


@schema_final
class PasswordSalt(Schema):
    """Header schema for a ``password_salt`` (:rfc:`8492#section-4.5.2.4`)."""

    #: Length of :attr:`pwd_salt`.
    length: 'int' = UInt16Field()
    #: The salt of the password.
    pwd_salt: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', pwd_salt: 'bytes') -> 'None': ...


@schema_final
class PasswordSaltExtension(Extension, code=Enum_ExtensionType.password_salt):
    """Header schema for ``password_salt``."""

    #: Structures by handshake message.
    __structure__ = _structure(Enum_HandshakeType.hello_retry_request, schema=PasswordSalt,
                               wireshark=_wireshark(None), scapy=_scapy(None), tls13='CH, SH, HRR')
    #: A ``password_salt`` in a ``HelloRetryRequest``, the one message :rfc:`8492#section-4.5.2.4` gives it a
    #: structure in; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has
    #: no case for the type; at ``scapy``, the octets in a TLS record, as Scapy has no class for the type.
    data: 'PasswordSalt | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'PasswordSalt | bytes') -> 'None': ...


@schema_final
class PinningTicketClient(Schema):
    """Header schema for a client's ``PinningTicketExtension`` (:rfc:`8672#section-3`)."""

    #: Length of :attr:`ticket`.
    length: 'int' = UInt16Field()
    #: ``pinning_ticket`` values.
    ticket: 'list[Opaque16]' = ListField(length=lambda pkt: pkt['length'], item_type=_item(Opaque16))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', ticket: 'list[Opaque16]') -> 'None': ...


@schema_final
class PinningTicketServer(Schema):
    """Header schema for a server's ``PinningTicketExtension`` (:rfc:`8672#section-3`)."""

    #: Length of :attr:`proof`.
    proof_length: 'int' = UInt8Field()
    #: ``pinning_proof`` values.
    proof: 'list[Opaque8]' = ListField(length=lambda pkt: pkt['proof_length'], item_type=_item(Opaque8))
    #: Length of :attr:`ticket`.
    ticket_length: 'int' = UInt16Field()
    #: ``pinning_ticket`` values.
    ticket: 'list[Opaque16]' = ListField(length=lambda pkt: pkt['ticket_length'], item_type=_item(Opaque16))
    #: Seconds the server commits to accept the ticket for.
    lifetime: 'int' = UInt32Field()

    if TYPE_CHECKING:
        def __init__(self, proof_length: 'int', proof: 'list[Opaque8]', ticket_length: 'int',
                     ticket: 'list[Opaque16]', lifetime: 'int') -> 'None': ...


@schema_final
class TicketPinningExtension(Extension, code=Enum_ExtensionType.ticket_pinning):
    """Header schema for ``ticket_pinning``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=PinningTicketClient, encrypted_extensions=PinningTicketServer,
        wireshark=_wireshark(None), scapy=_scapy(None), tls13='CH, EE')
    #: The client's ``PinningTicketExtension`` in a ``ClientHello``, the server's in an ``EncryptedExtensions``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the
    #: type; at ``scapy``, the octets in a TLS record, as Scapy has no class for the type.
    data: 'PinningTicketClient | PinningTicketServer | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'PinningTicketClient | PinningTicketServer | bytes') -> 'None': ...


@schema_final
class TLSCertWithExternPSKExtension(Extension, code=Enum_ExtensionType.tls_cert_with_extern_psk):
    """Header schema for ``tls_cert_with_extern_psk`` (:rfc:`9973#section-5`)."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=Empty,
        wireshark=_wireshark(None), scapy=_scapy(None), tls13='CH, SH')
    #: Empty in a ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as
    #: ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, the octets in a TLS record, as Scapy has
    #: no class for the type.
    data: 'Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'Empty | bytes') -> 'None': ...


@schema_final
class DelegatedCredential(Schema):
    """Header schema for a ``DelegatedCredential`` (:rfc:`9345#section-4`), its ``Credential``
    inline, since that has no length of its own."""

    #: ``valid_time`` of the ``Credential``, in seconds from the certificate's ``notBefore``.
    valid_time: 'int' = UInt32Field()
    #: ``dc_cert_verify_algorithm`` of the ``Credential``, a ``SignatureScheme``.
    dc_cert_verify_algorithm: 'int' = UInt16Field()
    #: Length of :attr:`asn1_subject_public_key_info`.
    asn1_subject_public_key_info_length: 'int' = NumberField(length=3, signed=False)
    #: ``ASN1_subjectPublicKeyInfo`` of the ``Credential``.
    asn1_subject_public_key_info: 'bytes' = BytesField(length=lambda pkt: pkt['asn1_subject_public_key_info_length'])
    #: ``SignatureScheme`` of :attr:`signature`.
    algorithm: 'int' = UInt16Field()
    #: Length of :attr:`signature`.
    signature_length: 'int' = UInt16Field()
    #: The delegation signature.
    signature: 'bytes' = BytesField(length=lambda pkt: pkt['signature_length'])

    if TYPE_CHECKING:
        def __init__(self, valid_time: 'int', dc_cert_verify_algorithm: 'int',
                     asn1_subject_public_key_info_length: 'int', asn1_subject_public_key_info: 'bytes',
                     algorithm: 'int', signature_length: 'int', signature: 'bytes') -> 'None': ...


@schema_final
class DelegatedCredentialExtension(Extension, code=Enum_ExtensionType.delegated_credential):
    """Header schema for ``delegated_credential``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.certificate_request, schema=SignatureSchemeList,
        certificate=DelegatedCredential,
        wireshark=_wireshark(DelegatedCredential, client_hello=SignatureSchemeList,
                             certificate_request=SignatureSchemeList),
        scapy=_scapy(None), tls13='CH, CR, CT')
    #: A ``SignatureSchemeList`` in a ``ClientHello`` or ``CertificateRequest``, a ``DelegatedCredential`` in a
    #: ``Certificate`` (:rfc:`9345#section-4.1`); with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the list in a
    #: ``ClientHello`` or ``CertificateRequest`` and the credential in each other message Wireshark reads extensions
    #: in, as ``ssl_dissect_hnd_ext_delegated_credentials`` does; at ``scapy``, the octets in a TLS record, as Scapy
    #: has no class for the type.
    data: 'SignatureSchemeList | DelegatedCredential | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'SignatureSchemeList | DelegatedCredential | bytes') -> 'None': ...


@schema_final
class SessionTicket(Schema):
    """Header schema for a ``SessionTicket`` (:rfc:`5077#section-3.2`), with no length of its own."""

    #: The ticket.
    ticket: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, ticket: 'bytes') -> 'None': ...


@schema_final
class SessionTicketExtension(Extension, code=Enum_ExtensionType.session_ticket):
    """Header schema for ``session_ticket``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=SessionTicket,
        wireshark=_wireshark(SessionTicket), scapy=_scapy(SessionTicket))
    #: The ticket in a ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in
    #: each message Wireshark reads extensions in, as its ``SSL_HND_HELLO_EXT_SESSION_TICKET_TLS`` case does;
    #: at ``scapy``, in each message Scapy reads extensions in, as ``TLS_Ext_SessionTicket`` does.
    data: 'SessionTicket | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'SessionTicket | bytes') -> 'None': ...


def _tlmsp_uri(pkt: 'dict[str, Any]') -> 'bool':
    """Whether a TLMSP ``Address`` is a ``uri``."""
    return pkt['type'] == _TLMSP_URI


def _tlmsp_fqdn(pkt: 'dict[str, Any]') -> 'bool':
    """Whether a TLMSP ``Address`` is an ``fqdn``."""
    return pkt['type'] == _TLMSP_FQDN


def _tlmsp_primary(pkt: 'dict[str, Any]') -> 'bool':
    """Whether a TLMSP ``Address`` is of a type the specification defines, which has a ``primary``."""
    return pkt['type'] in _TLMSP_ADDRESS_TYPES


def _tlmsp_primary_length(pkt: 'dict[str, Any]') -> 'int':
    """The length of a TLMSP ``Address``'s ``primary``, by its type."""
    if pkt['type'] == _TLMSP_URI:
        return pkt['uri_length']
    if pkt['type'] == _TLMSP_FQDN:
        return pkt['fqdn_length']
    return _TLMSP_ADDRESS_LENGTHS[pkt['type']]


def _tlmsp_secondary(pkt: 'dict[str, Any]') -> 'bool':
    """Whether a TLMSP ``Address`` has a TCP port as its ``secondary``."""
    return pkt['type'] in _TLMSP_PORT_TYPES


@schema_final
class TLMSPAddress(Schema):
    """Header schema for a TLMSP ``Address`` over TCP (ETSI TS 103 523-2 V1.2.1 clause 4.3.5)."""

    #: Address type, ``uri`` (0), ``fqdn`` (1), ``ipv4_adr`` (2), ``ipv6_adr`` (3) or ``mac_adr`` (4).
    type: 'int' = UInt8Field()
    #: Length of :attr:`primary`, for ``uri``.
    uri_length: 'int' = ConditionalField(UInt16Field(), _tlmsp_uri)
    #: Length of :attr:`primary`, for ``fqdn``.
    fqdn_length: 'int' = ConditionalField(UInt8Field(), _tlmsp_fqdn)
    #: The address, for a type the specification defines.
    primary: 'bytes' = ConditionalField(BytesField(length=_tlmsp_primary_length), _tlmsp_primary)
    #: The TCP port, for ``fqdn``, ``ipv4_adr`` and ``ipv6_adr``.
    secondary: 'bytes' = ConditionalField(BytesField(length=_TLMSP_PORT_LENGTH), _tlmsp_secondary)

    if TYPE_CHECKING:
        def __init__(self, type: 'int', uri_length: 'Optional[int]' = None, fqdn_length: 'Optional[int]' = None,
                     primary: 'Optional[bytes]' = None, secondary: 'Optional[bytes]' = None) -> 'None': ...


def _tlmsp_address_size(probe: 'Any') -> 'int':
    """The octets of a TLMSP ``Address`` opening with ``probe``.

    Args:
        probe: Its first octets, forward-matched: its type and, for a ``uri``
            or ``fqdn``, the length of its ``primary``.

    Returns:
        Its length; negative, the rest of the data, where no probe was read,
        as in a construction.

    """
    if not isinstance(probe, bytes) or not probe:
        return -1
    kind = probe[0]
    size = 1 + _TLMSP_ADDRESS_LENGTHS.get(kind, 0) + (_TLMSP_PORT_LENGTH if kind in _TLMSP_PORT_TYPES else 0)
    if kind == _TLMSP_URI:
        return size + 2 + int.from_bytes(probe[1:3], 'big')
    if kind == _TLMSP_FQDN:
        return size + 1 + int.from_bytes(probe[1:2], 'big')
    return size


def _tlmsp_probe() -> 'ForwardMatchField':
    """A forward match of the octets :func:`_tlmsp_address_size` sizes a TLMSP ``Address`` by."""
    return ForwardMatchField(BytesField(length=_TLMSP_ADDRESS_PROBE))


def _tlmsp_address(probe: 'str') -> 'SchemaField':
    """A TLMSP ``Address`` field, which has no length of its own, sized by the forward match ``probe`` names."""
    return SchemaField(length=lambda pkt: _tlmsp_address_size(pkt.get(probe)), schema=TLMSPAddress,
                       packet=carry_cut({}))


@schema_final
class TLMSPContextAccess(Schema):
    """Header schema for a TLMSP ``ContextAccess`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5)."""

    #: ID of the context.
    context_id: 'int' = UInt8Field()
    #: Privilege level, ``none`` (0), ``read`` (1), ``delete`` (2) or ``write`` (3).
    authorization: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, context_id: 'int', authorization: 'int') -> 'None': ...


@schema_final
class TLMSPMboxAlternativeCipherSuite(Schema):
    """Header schema for a TLMSP ``MboxAlternativeCipherSuite`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5)."""

    #: Key exchange method, ``anon`` (0), ``psk`` (1) or ``gba`` (2).
    method_id: 'int' = UInt8Field()
    #: Length of :attr:`credential_hint`.
    credential_hint_length: 'int' = UInt16Field()
    #: Hint to the credential to use.
    credential_hint: 'bytes' = BytesField(length=lambda pkt: pkt['credential_hint_length'])
    #: Whether the middlebox authenticates itself with a certificate.
    use_certificate: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, method_id: 'int', credential_hint_length: 'int', credential_hint: 'bytes',
                     use_certificate: 'int') -> 'None': ...


def _tlmsp_alternative(pkt: 'dict[str, Any]') -> 'bool':
    """Whether a TLMSP ``MiddleboxInfo``'s ``cipher_suite_options`` is ``alternative``."""
    return pkt['cipher_suite_options'] == _TLMSP_ALTERNATIVE


@schema_final
class TLMSPMiddleboxInfo(Schema):
    """Header schema for a TLMSP ``MiddleboxInfo`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5) of a list
    whose ``is_client_resumption_req`` is false, its ``Middlebox`` inline."""

    #: ``entity_id`` of the ``Middlebox``.
    entity_id: 'int' = UInt8Field()
    #: The first octets of :attr:`address`, which size it.
    address_probe: 'bytes' = _tlmsp_probe()
    #: ``address`` of the ``Middlebox``.
    address: 'TLMSPAddress' = _tlmsp_address('address_probe')
    #: How the middlebox was added, ``static`` (0), ``dynamic`` (1) or ``forbidden`` (2).
    inserted: 'int' = UInt8Field()
    #: Whether the middlebox is transparent.
    transparency: 'int' = UInt8Field()
    #: Length of :attr:`ticket`.
    ticket_length: 'int' = UInt16Field()
    #: Session ticket, for resumption.
    ticket: 'bytes' = BytesField(length=lambda pkt: pkt['ticket_length'])
    #: Number of contexts for the middlebox.
    n_contexts: 'int' = UInt8Field()
    #: The contexts for the middlebox.
    contexts: 'list[TLMSPContextAccess]' = ListField(length=lambda pkt: 2 * pkt['n_contexts'],
                                                     item_type=_item(TLMSPContextAccess))
    #: Cipher suites, ``standard`` (0) or ``alternative`` (1).
    cipher_suite_options: 'int' = UInt8Field()
    #: The alternative cipher suite, for ``alternative``.
    alt_cs: 'TLMSPMboxAlternativeCipherSuite' = ConditionalField(_item(TLMSPMboxAlternativeCipherSuite),
                                                                 _tlmsp_alternative)

    if TYPE_CHECKING:
        def __init__(self, entity_id: 'int', address: 'TLMSPAddress', inserted: 'int', transparency: 'int',
                     ticket_length: 'int', ticket: 'bytes', n_contexts: 'int', contexts: 'list[TLMSPContextAccess]',
                     cipher_suite_options: 'int',
                     alt_cs: 'Optional[TLMSPMboxAlternativeCipherSuite]' = None,
                     address_probe: 'Optional[bytes]' = None) -> 'None': ...


@schema_final
class TLMSPResumedMiddleboxInfo(Schema):
    """Header schema for a TLMSP ``MiddleboxInfo`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5) of a list
    whose ``is_client_resumption_req`` is true, its ``Middlebox`` inline."""

    #: ``entity_id`` of the ``Middlebox``.
    entity_id: 'int' = UInt8Field()
    #: The first octets of :attr:`address`, which size it.
    address_probe: 'bytes' = _tlmsp_probe()
    #: ``address`` of the ``Middlebox``.
    address: 'TLMSPAddress' = _tlmsp_address('address_probe')
    #: How the middlebox was added, ``static`` (0), ``dynamic`` (1) or ``forbidden`` (2).
    inserted: 'int' = UInt8Field()
    #: Whether the middlebox is transparent.
    transparency: 'int' = UInt8Field()
    #: Length of :attr:`ticket`.
    ticket_length: 'int' = UInt16Field()
    #: Session ticket, for resumption.
    ticket: 'bytes' = BytesField(length=lambda pkt: pkt['ticket_length'])

    if TYPE_CHECKING:
        def __init__(self, entity_id: 'int', address: 'TLMSPAddress', inserted: 'int', transparency: 'int',
                     ticket_length: 'int', ticket: 'bytes', address_probe: 'Optional[bytes]' = None) -> 'None': ...


def _tlmsp_resumed(pkt: 'dict[str, Any]') -> 'bool':
    """Whether a TLMSP extension's ``is_client_resumption_req`` is true."""
    return pkt['is_client_resumption_req'] == _TLMSP_TRUE


def _tlmsp_fresh(pkt: 'dict[str, Any]') -> 'bool':
    """Whether a TLMSP extension's ``is_client_resumption_req`` is false."""
    return pkt['is_client_resumption_req'] == _TLMSP_FALSE


@schema_final
class TLMSPMiddleboxList(Schema):
    """Header schema for the octets of a TLMSP ``MiddleboxList`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5),
    whose items the ``is_client_resumption_req`` of the packet unpacking it decides."""

    #: The middleboxes, where ``is_client_resumption_req`` is false.
    middleboxes: 'list[TLMSPMiddleboxInfo]' = ConditionalField(
        ListField(length=lambda pkt: pkt['__length__'], item_type=_item(TLMSPMiddleboxInfo)), _tlmsp_fresh)
    #: The middleboxes, where it is true.
    resumed_middleboxes: 'list[TLMSPResumedMiddleboxInfo]' = ConditionalField(
        ListField(length=lambda pkt: pkt['__length__'], item_type=_item(TLMSPResumedMiddleboxInfo)), _tlmsp_resumed)

    if TYPE_CHECKING:
        def __init__(self, middleboxes: 'Optional[list[TLMSPMiddleboxInfo]]' = None,
                     resumed_middleboxes: 'Optional[list[TLMSPResumedMiddleboxInfo]]' = None) -> 'None': ...


@schema_final
class TLMSPContextDescription(Schema):
    """Header schema for a TLMSP ``ContextDescription`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5)."""

    #: ID of the context.
    context_id: 'int' = UInt8Field()
    #: Audit, ``unconfirmed`` (0), ``audit_info`` (1) or ``audit_trail`` (2).
    audit: 'int' = UInt8Field()
    #: Length of :attr:`purpose`.
    purpose_length: 'int' = UInt8Field()
    #: Purpose string, meaningful only to the application.
    purpose: 'bytes' = BytesField(length=lambda pkt: pkt['purpose_length'])

    if TYPE_CHECKING:
        def __init__(self, context_id: 'int', audit: 'int', purpose_length: 'int', purpose: 'bytes') -> 'None': ...


def _tlmsp_discovered(pkt: 'dict[str, Any]') -> 'bool':
    """Whether a client's TLMSP extension's ``discovery_ack`` is true."""
    return pkt['discovery_ack'] == _TLMSP_TRUE


@schema_final
class TLMSPClient(Schema):
    """Header schema for a client's ``TLMSP`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5), over TCP, its
    ``ml_d`` kept as its octets, as the ``is_client_resumption_req`` after it decides its items."""

    #: ``tlmsp_version``, its ``major`` and ``minor``.
    tlmsp_version: 'int' = UInt16Field()
    #: Length of :attr:`tlmsp_cipher_suites`.
    tlmsp_cipher_suites_length: 'int' = UInt16Field()
    #: TLMSP ``CipherSuite`` values.
    tlmsp_cipher_suites: 'list[int]' = ListField(length=lambda pkt: pkt['tlmsp_cipher_suites_length'],
                                                 item_type=UInt16Field())
    #: Whether the client accepts a server that does not authenticate.
    server_anon: 'int' = UInt8Field()
    #: ``HopID``.
    hbh_id: 'bytes' = BytesField(length=_TLMSP_ID_LENGTH)
    #: The entity forwarding the ``ClientHello``.
    previous_entity_id: 'int' = UInt8Field()
    #: Whether the hello follows a dynamic discovery of middleboxes.
    discovery_ack: 'int' = UInt8Field()
    #: ``HandshakeID``, where :attr:`discovery_ack` is true.
    hs_id: 'bytes' = ConditionalField(BytesField(length=_TLMSP_ID_LENGTH), _tlmsp_discovered)
    #: Length of :attr:`pre_discovery`, where :attr:`discovery_ack` is true.
    pre_discovery_length: 'int' = ConditionalField(UInt8Field(), _tlmsp_discovered)
    #: Hash of the messages before the hello, where :attr:`discovery_ack` is true.
    pre_discovery: 'bytes' = ConditionalField(BytesField(length=lambda pkt: pkt['pre_discovery_length']),
                                              _tlmsp_discovered)
    #: Length of :attr:`ml_d`, where :attr:`discovery_ack` is true.
    ml_d_length: 'int' = ConditionalField(UInt16Field(), _tlmsp_discovered)
    #: The middleboxes authorized, a ``MiddleboxList``, as its octets, where :attr:`discovery_ack` is true.
    ml_d: 'bytes' = ConditionalField(BytesField(length=lambda pkt: pkt['ml_d_length']), _tlmsp_discovered)
    #: The first octets of :attr:`client_address`, which size it.
    client_address_probe: 'bytes' = _tlmsp_probe()
    #: The client's ``Address``.
    client_address: 'TLMSPAddress' = _tlmsp_address('client_address_probe')
    #: The first octets of :attr:`server_address`, which size it.
    server_address_probe: 'bytes' = _tlmsp_probe()
    #: The server's ``Address``.
    server_address: 'TLMSPAddress' = _tlmsp_address('server_address_probe')
    #: Whether the client requests a resumption.
    is_client_resumption_req: 'int' = UInt8Field()
    #: ``HandshakeID`` of the session resumed, where :attr:`is_client_resumption_req` is true.
    resumption_hs_id: 'bytes' = ConditionalField(BytesField(length=_TLMSP_ID_LENGTH), _tlmsp_resumed)
    #: Length of :attr:`context_list`, where :attr:`is_client_resumption_req` is false.
    context_list_length: 'int' = ConditionalField(UInt16Field(), _tlmsp_fresh)
    #: ``ContextList``, where :attr:`is_client_resumption_req` is false.
    context_list: 'list[TLMSPContextDescription]' = ConditionalField(
        ListField(length=lambda pkt: pkt['context_list_length'], item_type=_item(TLMSPContextDescription)),
        _tlmsp_fresh)
    #: Length of :attr:`ml_i`.
    ml_i_length: 'int' = UInt16Field()
    #: The middleboxes known, a ``MiddleboxList``, where :attr:`is_client_resumption_req` is false.
    ml_i: 'list[TLMSPMiddleboxInfo]' = ConditionalField(
        ListField(length=lambda pkt: pkt['ml_i_length'], item_type=_item(TLMSPMiddleboxInfo)), _tlmsp_fresh)
    #: The middleboxes known, where :attr:`is_client_resumption_req` is true.
    resumed_ml_i: 'list[TLMSPResumedMiddleboxInfo]' = ConditionalField(
        ListField(length=lambda pkt: pkt['ml_i_length'], item_type=_item(TLMSPResumedMiddleboxInfo)), _tlmsp_resumed)

    if TYPE_CHECKING:
        def __init__(self, tlmsp_version: 'int', tlmsp_cipher_suites_length: 'int', tlmsp_cipher_suites: 'list[int]',
                     server_anon: 'int', hbh_id: 'bytes', previous_entity_id: 'int', discovery_ack: 'int',
                     client_address: 'TLMSPAddress', server_address: 'TLMSPAddress',
                     is_client_resumption_req: 'int', ml_i_length: 'int', hs_id: 'Optional[bytes]' = None,
                     pre_discovery_length: 'Optional[int]' = None, pre_discovery: 'Optional[bytes]' = None,
                     ml_d_length: 'Optional[int]' = None, ml_d: 'Optional[bytes]' = None,
                     resumption_hs_id: 'Optional[bytes]' = None, context_list_length: 'Optional[int]' = None,
                     context_list: 'Optional[list[TLMSPContextDescription]]' = None,
                     ml_i: 'Optional[list[TLMSPMiddleboxInfo]]' = None,
                     resumed_ml_i: 'Optional[list[TLMSPResumedMiddleboxInfo]]' = None,
                     client_address_probe: 'Optional[bytes]' = None,
                     server_address_probe: 'Optional[bytes]' = None) -> 'None': ...


@schema_final
class TLMSPServer(Schema):
    """Header schema for a server's ``TLMSP`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5), over TCP."""

    #: ``tlmsp_version``, its ``major`` and ``minor``.
    tlmsp_version: 'int' = UInt16Field()
    #: Length of :attr:`tlmsp_cipher_suites`.
    tlmsp_cipher_suites_length: 'int' = UInt16Field()
    #: TLMSP ``CipherSuite`` selected.
    tlmsp_cipher_suites: 'list[int]' = ListField(length=lambda pkt: pkt['tlmsp_cipher_suites_length'],
                                                 item_type=UInt16Field())
    #: Whether the server does not authenticate.
    server_anon: 'int' = UInt8Field()
    #: ``HopID``.
    hbh_id: 'bytes' = BytesField(length=_TLMSP_ID_LENGTH)
    #: ``HandshakeID`` the server assigns.
    hs_id: 'bytes' = BytesField(length=_TLMSP_ID_LENGTH)
    #: Length of :attr:`supported_sig_algs`.
    supported_sig_algs_length: 'int' = UInt16Field()
    #: ``SignatureAndHashAlgorithm`` values the server supports.
    supported_sig_algs: 'list[int]' = ListField(length=lambda pkt: pkt['supported_sig_algs_length'],
                                                item_type=UInt16Field())
    #: The first octets of :attr:`client_address`, which size it.
    client_address_probe: 'bytes' = _tlmsp_probe()
    #: The client's ``Address``.
    client_address: 'TLMSPAddress' = _tlmsp_address('client_address_probe')
    #: The first octets of :attr:`server_address`, which size it.
    server_address_probe: 'bytes' = _tlmsp_probe()
    #: The server's ``Address``.
    server_address: 'TLMSPAddress' = _tlmsp_address('server_address_probe')
    #: Whether the session resumes.
    is_client_resumption_req: 'int' = UInt8Field()
    #: ``HandshakeID`` of the session resumed, where :attr:`is_client_resumption_req` is true.
    resumption_hs_id: 'bytes' = ConditionalField(BytesField(length=_TLMSP_ID_LENGTH), _tlmsp_resumed)
    #: Length of :attr:`context_list`, where :attr:`is_client_resumption_req` is false.
    context_list_length: 'int' = ConditionalField(UInt16Field(), _tlmsp_fresh)
    #: ``ContextList``, where :attr:`is_client_resumption_req` is false.
    context_list: 'list[TLMSPContextDescription]' = ConditionalField(
        ListField(length=lambda pkt: pkt['context_list_length'], item_type=_item(TLMSPContextDescription)),
        _tlmsp_fresh)
    #: Length of :attr:`ml_i`.
    ml_i_length: 'int' = UInt16Field()
    #: The middleboxes, a ``MiddleboxList``, where :attr:`is_client_resumption_req` is false.
    ml_i: 'list[TLMSPMiddleboxInfo]' = ConditionalField(
        ListField(length=lambda pkt: pkt['ml_i_length'], item_type=_item(TLMSPMiddleboxInfo)), _tlmsp_fresh)
    #: The middleboxes, where :attr:`is_client_resumption_req` is true.
    resumed_ml_i: 'list[TLMSPResumedMiddleboxInfo]' = ConditionalField(
        ListField(length=lambda pkt: pkt['ml_i_length'], item_type=_item(TLMSPResumedMiddleboxInfo)), _tlmsp_resumed)

    if TYPE_CHECKING:
        def __init__(self, tlmsp_version: 'int', tlmsp_cipher_suites_length: 'int', tlmsp_cipher_suites: 'list[int]',
                     server_anon: 'int', hbh_id: 'bytes', hs_id: 'bytes', supported_sig_algs_length: 'int',
                     supported_sig_algs: 'list[int]', client_address: 'TLMSPAddress', server_address: 'TLMSPAddress',
                     is_client_resumption_req: 'int', ml_i_length: 'int', resumption_hs_id: 'Optional[bytes]' = None,
                     context_list_length: 'Optional[int]' = None,
                     context_list: 'Optional[list[TLMSPContextDescription]]' = None,
                     ml_i: 'Optional[list[TLMSPMiddleboxInfo]]' = None,
                     resumed_ml_i: 'Optional[list[TLMSPResumedMiddleboxInfo]]' = None,
                     client_address_probe: 'Optional[bytes]' = None,
                     server_address_probe: 'Optional[bytes]' = None) -> 'None': ...


@schema_final
class TLMSPExtension(Extension, code=Enum_ExtensionType.TLMSP):
    """Header schema for ``TLMSP``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=TLMSPClient, server_hello=TLMSPServer, tls_only=True,
        wireshark=_wireshark(None), scapy=_scapy(None))
    #: The client's ``TLMSP`` in a TLS ``ClientHello``, the server's in a TLS ``ServerHello``, as the specification
    #: defines it over TCP alone (ETSI TS 103 523-2 V1.2.1 clause 1); with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, the
    #: octets in a TLS record, as Scapy has no class for the type.
    data: 'TLMSPClient | TLMSPServer | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'TLMSPClient | TLMSPServer | bytes') -> 'None': ...


@schema_final
class TLMSPHandshakeID(Schema):
    """Header schema for a TLMSP ``HandshakeID`` (ETSI TS 103 523-2 V1.2.1 clause C.2.3.1)."""

    #: The handshake ID.
    hs_id: 'bytes' = BytesField(length=_TLMSP_ID_LENGTH)

    if TYPE_CHECKING:
        def __init__(self, hs_id: 'bytes') -> 'None': ...


@schema_final
class TLMSPProxyingExtension(Extension, code=Enum_ExtensionType.TLMSP_proxying):
    """Header schema for ``TLMSP_proxying``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=TLMSPHandshakeID, tls_only=True,
        wireshark=_wireshark(None), scapy=_scapy(None))
    #: A ``HandshakeID`` in a TLS ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, the
    #: octets in a TLS record, as Scapy has no class for the type.
    data: 'TLMSPHandshakeID | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'TLMSPHandshakeID | bytes') -> 'None': ...


@schema_final
class TLMSPDelegateToken(Schema):
    """Header schema for a TLMSP ``DelegateToken`` (ETSI TS 103 523-2 V1.2.1 clause C.2.3.1)."""

    #: ``HandshakeID``.
    hs_id: 'bytes' = BytesField(length=_TLMSP_ID_LENGTH)
    #: Length of :attr:`token_value`.
    token_length: 'int' = UInt8Field()
    #: The token.
    token_value: 'bytes' = BytesField(length=lambda pkt: pkt['token_length'])

    if TYPE_CHECKING:
        def __init__(self, hs_id: 'bytes', token_length: 'int', token_value: 'bytes') -> 'None': ...


@schema_final
class TLMSPDelegateExtension(Extension, code=Enum_ExtensionType.TLMSP_delegate):
    """Header schema for ``TLMSP_delegate``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=TLMSPDelegateToken, tls_only=True,
        wireshark=_wireshark(None), scapy=_scapy(None))
    #: A ``DelegateToken`` in a TLS ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, the
    #: octets in a TLS record, as Scapy has no class for the type.
    data: 'TLMSPDelegateToken | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'TLMSPDelegateToken | bytes') -> 'None': ...


@schema_final
class SupportedEKTCiphers(Schema):
    """Header schema for a client's ``EKTCipher`` (:rfc:`8870#section-5.2.1`)."""

    #: Length of :attr:`supported_ciphers`.
    length: 'int' = UInt8Field()
    #: ``EKTCipherType`` values.
    supported_ciphers: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt8Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', supported_ciphers: 'list[int]') -> 'None': ...


@schema_final
class SelectedEKTCipher(Schema):
    """Header schema for a server's ``EKTCipher`` (:rfc:`8870#section-5.2.1`)."""

    #: ``EKTCipherType`` selected.
    selected_cipher: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, selected_cipher: 'int') -> 'None': ...


@schema_final
class SupportedEKTCiphersExtension(Extension, code=Enum_ExtensionType.supported_ekt_ciphers):
    """Header schema for ``supported_ekt_ciphers``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=SupportedEKTCiphers, server_hello=SelectedEKTCipher,
        encrypted_extensions=SelectedEKTCipher, wireshark=_wireshark(None), scapy=_scapy(None), tls13='CH, EE')
    #: The ciphers in a ``ClientHello``, the one selected in a ``ServerHello`` or ``EncryptedExtensions``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the
    #: type; at ``scapy``, the octets in a TLS record, as Scapy has no class for the type.
    data: 'SupportedEKTCiphers | SelectedEKTCipher | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'SupportedEKTCiphers | SelectedEKTCipher | bytes') -> 'None': ...


@schema_final
class PskIdentity(Schema):
    """Header schema for a ``PskIdentity`` (:rfc:`9846#section-4.3.11`)."""

    #: Length of :attr:`identity`.
    length: 'int' = UInt16Field()
    #: The identity.
    identity: 'bytes' = BytesField(length=lambda pkt: pkt['length'])
    #: Obfuscated ticket age.
    obfuscated_ticket_age: 'int' = UInt32Field()

    if TYPE_CHECKING:
        def __init__(self, length: 'int', identity: 'bytes', obfuscated_ticket_age: 'int') -> 'None': ...


@schema_final
class OfferedPsks(Schema):
    """Header schema for an ``OfferedPsks`` (:rfc:`9846#section-4.3.11`)."""

    #: Length of :attr:`identities`.
    identities_length: 'int' = UInt16Field()
    #: The identities.
    identities: 'list[PskIdentity]' = ListField(length=lambda pkt: pkt['identities_length'],
                                                item_type=_item(PskIdentity))
    #: Length of :attr:`binders`.
    binders_length: 'int' = UInt16Field()
    #: ``PskBinderEntry`` values.
    binders: 'list[Opaque8]' = ListField(length=lambda pkt: pkt['binders_length'], item_type=_item(Opaque8))

    if TYPE_CHECKING:
        def __init__(self, identities_length: 'int', identities: 'list[PskIdentity]', binders_length: 'int',
                     binders: 'list[Opaque8]') -> 'None': ...


@schema_final
class PreSharedKeyServerHello(Schema):
    """Header schema for a ``ServerHello``'s ``pre_shared_key`` (:rfc:`9846#section-4.3.11`)."""

    #: Index of the identity selected.
    selected_identity: 'int' = UInt16Field()

    if TYPE_CHECKING:
        def __init__(self, selected_identity: 'int') -> 'None': ...


@schema_final
class PreSharedKeyExtension(Extension, code=Enum_ExtensionType.pre_shared_key):
    """Header schema for ``pre_shared_key``, a ``PreSharedKeyExtension``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=OfferedPsks, server_hello=PreSharedKeyServerHello,
        wireshark=_wireshark(Empty, client_hello=OfferedPsks, server_hello=PreSharedKeyServerHello),
        scapy=_scapy(None, client_hello=OfferedPsks, server_hello=PreSharedKeyServerHello,
                     hello_retry_request=PreSharedKeyServerHello), tls13='CH, SH')
    #: An ``OfferedPsks`` in a ``ClientHello``, the selection in a ``ServerHello``; with :envvar:`PCAPKIT_MIMIC`
    #: at ``wireshark``, these and empty in each other message Wireshark reads extensions in, as its
    #: ``SSL_HND_HELLO_EXT_PRE_SHARED_KEY`` case does; at ``scapy``, these, the selection in a
    #: ``HelloRetryRequest`` too, as ``_tls_ext_presharedkey_cls`` has them by ``msgtype``.
    data: 'OfferedPsks | PreSharedKeyServerHello | Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'OfferedPsks | PreSharedKeyServerHello | Empty | bytes') -> 'None': ...


@schema_final
class EarlyDataNewSessionTicket(Schema):
    """Header schema for a ``NewSessionTicket``'s ``early_data`` (:rfc:`9846#section-4.3.10`)."""

    #: Largest amount of 0-RTT data, in octets, the client may send under the ticket.
    max_early_data_size: 'int' = UInt32Field()

    if TYPE_CHECKING:
        def __init__(self, max_early_data_size: 'int') -> 'None': ...


@schema_final
class EarlyDataExtension(Extension, code=Enum_ExtensionType.early_data):
    """Header schema for ``early_data``, an ``EarlyDataIndication`` (:rfc:`9846#section-4.3.10`)."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.encrypted_extensions, schema=Empty,
        new_session_ticket=EarlyDataNewSessionTicket,
        wireshark=_wireshark(Empty, new_session_ticket=EarlyDataNewSessionTicket),
        scapy=_scapy(None, client_hello=Empty, encrypted_extensions=Empty,
                     new_session_ticket=EarlyDataNewSessionTicket), tls13='CH, EE, NST')
    #: Empty in a ``ClientHello`` or ``EncryptedExtensions``, the ``max_early_data_size`` in a
    #: ``NewSessionTicket``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the size in a ``NewSessionTicket``
    #: and empty in each other message Wireshark reads extensions in, as its ``SSL_HND_HELLO_EXT_EARLY_DATA``
    #: case does; at ``scapy``, as unset, as ``_tls_ext_early_data_cls`` has them by ``msgtype``.
    data: 'EarlyDataNewSessionTicket | Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'EarlyDataNewSessionTicket | Empty | bytes') -> 'None': ...


@schema_final
class SupportedVersionsClientHello(Schema):
    """Header schema for a ``ClientHello``'s ``supported_versions`` (:rfc:`9846#section-4.3.1`)."""

    #: Length of :attr:`versions`.
    length: 'int' = UInt8Field()
    #: ``ProtocolVersion`` values.
    versions: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt16Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', versions: 'list[int]') -> 'None': ...


@schema_final
class SupportedVersionsServerHello(Schema):
    """Header schema for a ``ServerHello``'s ``supported_versions`` (:rfc:`9846#section-4.3.1`)."""

    #: ``ProtocolVersion`` selected.
    selected_version: 'int' = UInt16Field()

    if TYPE_CHECKING:
        def __init__(self, selected_version: 'int') -> 'None': ...


@schema_final
class SupportedVersionsExtension(Extension, code=Enum_ExtensionType.supported_versions):
    """Header schema for ``supported_versions``, a ``SupportedVersions``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=SupportedVersionsClientHello,
        server_hello=SupportedVersionsServerHello, hello_retry_request=SupportedVersionsServerHello,
        wireshark=_wireshark(Empty, client_hello=SupportedVersionsClientHello,
                             server_hello=SupportedVersionsServerHello,
                             hello_retry_request=SupportedVersionsServerHello),
        scapy=_scapy(None, client_hello=SupportedVersionsClientHello, server_hello=SupportedVersionsServerHello,
                     hello_retry_request=SupportedVersionsServerHello), tls13='CH, SH, HRR')
    #: The versions in a ``ClientHello``, the selection in a ``ServerHello`` or ``HelloRetryRequest``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, these and empty in each other message Wireshark reads
    #: extensions in, as its ``SSL_HND_HELLO_EXT_SUPPORTED_VERSIONS`` case does; at ``scapy``, as unset, as
    #: ``_tls_ext_supported_version_cls`` has them by ``msgtype``.
    data: 'SupportedVersionsClientHello | SupportedVersionsServerHello | Empty | bytes' = SwitchField(
        selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'SupportedVersionsClientHello | SupportedVersionsServerHello | Empty | bytes') -> 'None': ...  # pylint: disable=line-too-long


@schema_final
class Cookie(Schema):
    """Header schema for a ``Cookie`` (:rfc:`9846#section-4.3.2`)."""

    #: Length of :attr:`cookie`.
    length: 'int' = UInt16Field()
    #: The cookie.
    cookie: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', cookie: 'bytes') -> 'None': ...


@schema_final
class CookieExtension(Extension, code=Enum_ExtensionType.cookie):
    """Header schema for ``cookie``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.hello_retry_request, schema=Cookie,
        wireshark=_wireshark(Cookie), scapy=_scapy(Cookie), tls13='CH, HRR')
    #: A ``Cookie`` in a ``ClientHello`` or ``HelloRetryRequest``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, in each message Wireshark reads extensions in, as its ``SSL_HND_HELLO_EXT_COOKIE`` case
    #: does; at ``scapy``, in each message Scapy reads extensions in, as ``TLS_Ext_Cookie`` does.
    data: 'Cookie | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'Cookie | bytes') -> 'None': ...


@schema_final
class PskKeyExchangeModes(Schema):
    """Header schema for a ``PskKeyExchangeModes`` (:rfc:`9846#section-4.3.9`)."""

    #: Length of :attr:`ke_modes`.
    length: 'int' = UInt8Field()
    #: ``PskKeyExchangeMode`` values.
    ke_modes: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt8Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', ke_modes: 'list[int]') -> 'None': ...


@schema_final
class PskKeyExchangeModesExtension(Extension, code=Enum_ExtensionType.psk_key_exchange_modes):
    """Header schema for ``psk_key_exchange_modes``."""

    #: Structures by handshake message.
    __structure__ = _structure(Enum_HandshakeType.client_hello, schema=PskKeyExchangeModes,
                               wireshark=_wireshark(PskKeyExchangeModes), scapy=_scapy(PskKeyExchangeModes), tls13='CH')
    #: A ``PskKeyExchangeModes`` in a ``ClientHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in each
    #: message Wireshark reads extensions in, as its ``SSL_HND_HELLO_EXT_PSK_KEY_EXCHANGE_MODES`` case does;
    #: at ``scapy``, in each message Scapy reads extensions in, as ``TLS_Ext_PSKKeyExchangeModes`` does.
    data: 'PskKeyExchangeModes | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'PskKeyExchangeModes | bytes') -> 'None': ...


@schema_final
class CertificateAuthorities(Schema):
    """Header schema for a ``CertificateAuthoritiesExtension`` (:rfc:`9846#section-4.3.4`)."""

    #: Length of :attr:`authorities`.
    length: 'int' = UInt16Field()
    #: ``DistinguishedName`` values, each DER-encoded.
    authorities: 'list[Opaque16]' = ListField(length=lambda pkt: pkt['length'], item_type=_item(Opaque16))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', authorities: 'list[Opaque16]') -> 'None': ...


@schema_final
class CertificateAuthoritiesExtension(Extension, code=Enum_ExtensionType.certificate_authorities):
    """Header schema for ``certificate_authorities``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.certificate_request, schema=CertificateAuthorities,
        wireshark=_wireshark(CertificateAuthorities), scapy=_scapy(None), tls13='CH, CR')
    #: A ``CertificateAuthoritiesExtension`` in a ``ClientHello`` or ``CertificateRequest``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in each message Wireshark reads extensions in, as its
    #: ``SSL_HND_HELLO_EXT_CERTIFICATE_AUTHORITIES`` case does; at ``scapy``, the octets in a TLS record, as Scapy
    #: has no class for the type.
    data: 'CertificateAuthorities | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'CertificateAuthorities | bytes') -> 'None': ...


@schema_final
class OIDFilter(Schema):
    """Header schema for an ``OIDFilter`` (:rfc:`9846#section-4.3.5`)."""

    #: Length of :attr:`certificate_extension_oid`.
    certificate_extension_oid_length: 'int' = UInt8Field()
    #: DER-encoded certificate extension OID.
    certificate_extension_oid: 'bytes' = BytesField(length=lambda pkt: pkt['certificate_extension_oid_length'])
    #: Length of :attr:`certificate_extension_values`.
    certificate_extension_values_length: 'int' = UInt16Field()
    #: DER-encoded values the extension is allowed.
    certificate_extension_values: 'bytes' = BytesField(
        length=lambda pkt: pkt['certificate_extension_values_length'])

    if TYPE_CHECKING:
        def __init__(self, certificate_extension_oid_length: 'int', certificate_extension_oid: 'bytes',
                     certificate_extension_values_length: 'int', certificate_extension_values: 'bytes') -> 'None': ...


@schema_final
class OIDFilterExtension(Schema):
    """Header schema for an ``OIDFilterExtension`` (:rfc:`9846#section-4.3.5`)."""

    #: Length of :attr:`filters`.
    length: 'int' = UInt16Field()
    #: The filters.
    filters: 'list[OIDFilter]' = ListField(length=lambda pkt: pkt['length'], item_type=_item(OIDFilter))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', filters: 'list[OIDFilter]') -> 'None': ...


@schema_final
class OIDFiltersExtension(Extension, code=Enum_ExtensionType.oid_filters):
    """Header schema for ``oid_filters``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.certificate_request, schema=OIDFilterExtension, wireshark=_wireshark(OIDFilterExtension),
        scapy=_scapy(None), tls13='CR')
    #: An ``OIDFilterExtension`` in a ``CertificateRequest``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in
    #: each message Wireshark reads extensions in, as its ``SSL_HND_HELLO_EXT_OID_FILTERS`` case does; at
    #: ``scapy``, the octets in a TLS record, as Scapy has no class for the type.
    data: 'OIDFilterExtension | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'OIDFilterExtension | bytes') -> 'None': ...


@schema_final
class PostHandshakeAuthExtension(Extension, code=Enum_ExtensionType.post_handshake_auth):
    """Header schema for ``post_handshake_auth`` (:rfc:`9846#section-4.3.6`)."""

    #: Structures by handshake message.
    __structure__ = _structure(Enum_HandshakeType.client_hello, schema=Empty, wireshark=_wireshark(Empty),
                               scapy=_scapy(Empty), tls13='CH')
    #: Empty in a ``ClientHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in each message Wireshark
    #: reads extensions in, as its ``SSL_HND_HELLO_EXT_POST_HANDSHAKE_AUTH`` case does; at ``scapy``, in each
    #: message Scapy reads extensions in, as ``TLS_Ext_PostHandshakeAuth`` does.
    data: 'Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'Empty | bytes') -> 'None': ...


@schema_final
class SignatureAlgorithmsCertExtension(Extension, code=Enum_ExtensionType.signature_algorithms_cert):
    """Header schema for ``signature_algorithms_cert``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.certificate_request, schema=SignatureSchemeList,
        wireshark=_wireshark(SignatureSchemeList), scapy=_scapy(SignatureSchemeList), tls13='CH, CR')
    #: A ``SignatureSchemeList`` in a ``ClientHello`` or ``CertificateRequest`` (:rfc:`9846#section-4.3.3`); with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in each message Wireshark reads extensions in, as its
    #: ``SSL_HND_HELLO_EXT_SIGNATURE_ALGORITHMS_CERT`` case does; at ``scapy``, in each message Scapy reads
    #: extensions in, as ``TLS_Ext_SignatureAlgorithmsCert`` does.
    data: 'SignatureSchemeList | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'SignatureSchemeList | bytes') -> 'None': ...


@schema_final
class KeyShareEntry(Schema):
    """Header schema for a ``KeyShareEntry`` (:rfc:`9846#section-4.3.8`)."""

    #: ``NamedGroup``.
    group: 'int' = UInt16Field()
    #: Length of :attr:`key_exchange`.
    length: 'int' = UInt16Field()
    #: Key exchange information.
    key_exchange: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, group: 'int', length: 'int', key_exchange: 'bytes') -> 'None': ...


@schema_final
class KeyShareClientHello(Schema):
    """Header schema for a ``KeyShareClientHello`` (:rfc:`9846#section-4.3.8`)."""

    #: Length of :attr:`client_shares`.
    length: 'int' = UInt16Field()
    #: Key shares offered.
    client_shares: 'list[KeyShareEntry]' = ListField(length=lambda pkt: pkt['length'],
                                                     item_type=_item(KeyShareEntry))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', client_shares: 'list[KeyShareEntry]') -> 'None': ...


@schema_final
class KeyShareHelloRetryRequest(Schema):
    """Header schema for a ``KeyShareHelloRetryRequest`` (:rfc:`9846#section-4.3.8`)."""

    #: ``NamedGroup`` selected.
    selected_group: 'int' = UInt16Field()

    if TYPE_CHECKING:
        def __init__(self, selected_group: 'int') -> 'None': ...


@schema_final
class KeyShareServerHello(Schema):
    """Header schema for a ``KeyShareServerHello`` (:rfc:`9846#section-4.3.8`)."""

    #: Key share selected.
    server_share: 'KeyShareEntry' = SchemaField(length=lambda pkt: pkt['__length__'], schema=KeyShareEntry,
                                                packet=carry_cut({}))

    if TYPE_CHECKING:
        def __init__(self, server_share: 'KeyShareEntry') -> 'None': ...


@schema_final
class KeyShareExtension(Extension, code=Enum_ExtensionType.key_share):
    """Header schema for ``key_share``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=KeyShareClientHello,
        hello_retry_request=KeyShareHelloRetryRequest, server_hello=KeyShareServerHello,
        wireshark=_wireshark(Empty, client_hello=KeyShareClientHello, hello_retry_request=KeyShareHelloRetryRequest,
                             server_hello=KeyShareServerHello),
        scapy=_scapy(None, client_hello=KeyShareClientHello, hello_retry_request=KeyShareHelloRetryRequest,
                     server_hello=KeyShareServerHello), tls13='CH, SH, HRR')
    #: The structure of a ``ClientHello``, ``HelloRetryRequest`` or ``ServerHello``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, these and empty in each other message Wireshark reads
    #: extensions in, as its ``SSL_HND_HELLO_EXT_KEY_SHARE`` case does; at ``scapy``, as unset, as
    #: ``_tls_ext_keyshare_cls`` and ``_tls_ext_keyshare_hrr_cls`` have them by ``msgtype``.
    data: 'KeyShareClientHello | KeyShareHelloRetryRequest | KeyShareServerHello | Empty | bytes' = SwitchField(
        selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'KeyShareClientHello | KeyShareHelloRetryRequest | KeyShareServerHello | Empty | bytes') -> 'None': ...  # pylint: disable=line-too-long


@schema_final
class TransItemList(Schema):
    """Header schema for a ``TransItemList`` (:rfc:`9162#section-6.3`)."""

    #: Length of :attr:`trans_item_list`.
    length: 'int' = UInt16Field()
    #: ``SerializedTransItem`` values.
    trans_item_list: 'list[Opaque16]' = ListField(length=lambda pkt: pkt['length'], item_type=_item(Opaque16))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', trans_item_list: 'list[Opaque16]') -> 'None': ...


@schema_final
class TransparencyInfoExtension(Extension, code=Enum_ExtensionType.transparency_info):
    """Header schema for ``transparency_info``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.server_hello, Enum_HandshakeType.certificate, Enum_HandshakeType.certificate_request,
        schema=TransItemList, client_hello=Empty, omittable=('server_hello', 'certificate', 'certificate_request'),
        wireshark=_wireshark(None), scapy=_scapy(None), tls13='CH, CR, CT')
    #: Empty in a ``ClientHello``; a ``TransItemList`` in a ``ServerHello``, ``Certificate`` or
    #: ``CertificateRequest``, or empty there for a server omitting it (:rfc:`9162#section-6.5`); with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the
    #: type; at ``scapy``, the octets in a TLS record, as Scapy has no class for the type.
    data: 'TransItemList | Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'TransItemList | Empty | bytes') -> 'None': ...


@schema_final
class ConnectionId(Schema):
    """Header schema for a ``ConnectionId`` (:rfc:`9146#section-3`)."""

    #: Length of :attr:`cid`.
    length: 'int' = UInt8Field()
    #: The connection ID.
    cid: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', cid: 'bytes') -> 'None': ...


@schema_final
class ConnectionIdExtension(Extension, code=Enum_ExtensionType.connection_id):
    """Header schema for ``connection_id``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=ConnectionId, dtls_only=True,
        wireshark=_wireshark(None, client_hello=ConnectionId, server_hello=ConnectionId), scapy=_scapy(None),
        tls13='CH, SH')
    #: A ``ConnectionId`` in a DTLS ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, in a TLS one too, as its ``SSL_HND_HELLO_EXT_CONNECTION_ID`` case does. That case reads the
    #: length octet before it looks at the message, past the end of an empty body, so the octets stay raw in
    #: the others. At ``scapy``, as unset, as Scapy has no class for the type.
    data: 'ConnectionId | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'ConnectionId | bytes') -> 'None': ...


@schema_final
class ExternalIdentityHash(Schema):
    """Header schema for an ``ExternalIdentityHash`` (:rfc:`8844#section-3.2`)."""

    #: Length of :attr:`binding_hash`.
    length: 'int' = UInt8Field()
    #: SHA-256 hash of the identity assertion, or none.
    binding_hash: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', binding_hash: 'bytes') -> 'None': ...


@schema_final
class ExternalIdHashExtension(Extension, code=Enum_ExtensionType.external_id_hash):
    """Header schema for ``external_id_hash``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, Enum_HandshakeType.encrypted_extensions,
        schema=ExternalIdentityHash, wireshark=_wireshark(None), scapy=_scapy(None), tls13='CH, EE')
    #: An ``ExternalIdentityHash`` in a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the
    #: type; at ``scapy``, the octets in a TLS record, as Scapy has no class for the type.
    data: 'ExternalIdentityHash | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'ExternalIdentityHash | bytes') -> 'None': ...


@schema_final
class ExternalSessionId(Schema):
    """Header schema for an ``ExternalSessionId`` (:rfc:`8844#section-4.3`)."""

    #: Length of :attr:`session_id`.
    length: 'int' = UInt8Field()
    #: The ``tls-id`` of the session description.
    session_id: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', session_id: 'bytes') -> 'None': ...


@schema_final
class ExternalSessionIdExtension(Extension, code=Enum_ExtensionType.external_session_id):
    """Header schema for ``external_session_id``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, Enum_HandshakeType.encrypted_extensions,
        schema=ExternalSessionId, wireshark=_wireshark(None), scapy=_scapy(None), tls13='CH, EE')
    #: An ``ExternalSessionId`` in a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the
    #: type; at ``scapy``, the octets in a TLS record, as Scapy has no class for the type.
    data: 'ExternalSessionId | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'ExternalSessionId | bytes') -> 'None': ...


@schema_final
class ClientTicketRequest(Schema):
    """Header schema for a ``ClientTicketRequest`` (:rfc:`9149#section-3`)."""

    #: Tickets the client wants for a new connection.
    new_session_count: 'int' = UInt8Field()
    #: Tickets the client wants for a resumed connection.
    resumption_count: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, new_session_count: 'int', resumption_count: 'int') -> 'None': ...


@schema_final
class ServerTicketRequestHint(Schema):
    """Header schema for a ``ServerTicketRequestHint`` (:rfc:`9149#section-3`)."""

    #: Tickets the server expects to send.
    expected_count: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, expected_count: 'int') -> 'None': ...


@schema_final
class TicketRequestExtension(Extension, code=Enum_ExtensionType.ticket_request):
    """Header schema for ``ticket_request``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=ClientTicketRequest, encrypted_extensions=ServerTicketRequestHint,
        wireshark=_wireshark(None), scapy=_scapy(None), tls13='CH, EE')
    #: A ``ClientTicketRequest`` in a ``ClientHello``, a ``ServerTicketRequestHint`` in an ``EncryptedExtensions``;
    #: with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for
    #: the type; at ``scapy``, the octets in a TLS record, as Scapy has no class for the type.
    data: 'ClientTicketRequest | ServerTicketRequestHint | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'ClientTicketRequest | ServerTicketRequestHint | bytes') -> 'None': ...


@schema_final
class DnssecChainClient(Schema):
    """Header schema for a client's ``DnssecChainExtension`` (:rfc:`9102#section-2.3`)."""

    #: ``PortNumber`` the client connects to.
    port_number: 'int' = UInt16Field()

    if TYPE_CHECKING:
        def __init__(self, port_number: 'int') -> 'None': ...


def _dnssec_prefixed(pkt: 'dict[str, Any]') -> 'bool':
    """Whether a server's ``DnssecChainExtension`` gives its ``AuthenticationChain`` the two-octet
    length of :rfc:`9102#section-2.3`: in a parse, where the two octets after its
    ``ExtSupportLifetime`` give the length of the rest; in a construction, where it is given one."""
    if 'length' in pkt:
        return pkt['length'] is not None
    probe = pkt.get('length_probe')
    return isinstance(probe, bytes) and len(probe) == 2 and int.from_bytes(probe, 'big') == pkt['__length__'] - 2


@schema_final
class DnssecChainServer(Schema):
    """Header schema for a server's ``DnssecChainExtension`` (:rfc:`9102#section-2.3`), its
    ``AuthenticationChain`` led by the two-octet length that section gives it where that length
    spans the rest of the body, and bare otherwise, as the vector of :rfc:`9102#appendix-A.1` is."""

    #: ``ExtSupportLifetime``, in hours.
    ext_support_lifetime: 'int' = UInt16Field()
    #: The two octets after :attr:`ext_support_lifetime`, which tell whether :attr:`length` is there.
    length_probe: 'bytes' = ForwardMatchField(BytesField(length=2))
    #: Length of :attr:`authentication_chain`, where it has one.
    length: 'int' = ConditionalField(UInt16Field(), _dnssec_prefixed)
    #: ``AuthenticationChain``, the DNSSEC records.
    authentication_chain: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, ext_support_lifetime: 'int', length: 'Optional[int]', authentication_chain: 'bytes',
                     length_probe: 'Optional[bytes]' = None) -> 'None': ...


@schema_final
class DnssecChainExtension(Extension, code=Enum_ExtensionType.dnssec_chain):
    """Header schema for ``dnssec_chain``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=DnssecChainClient, server_hello=DnssecChainServer,
        certificate=DnssecChainServer, wireshark=_wireshark(None), scapy=_scapy(None), tls13='CH, CT')
    #: The client's ``DnssecChainExtension`` in a ``ClientHello``, the server's in a ``ServerHello`` or
    #: ``Certificate`` (:rfc:`9102#section-3.1`); with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as
    #: ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, the octets in a TLS record, as Scapy has
    #: no class for the type.
    data: 'DnssecChainClient | DnssecChainServer | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'DnssecChainClient | DnssecChainServer | bytes') -> 'None': ...


@schema_final
class SupportedSeqNumEncAlgs(Schema):
    """Header schema for a client's ``SupportedSequenceNumberEncryptionAlgorithms``
    (draft-pismenny-tls-dtls-plaintext-sequence-number-02 section 3), each ``SeqNumEncAlgs`` of
    3 octets, as its maximum is 65536 (:rfc:`9846#section-3.5`)."""

    #: Length of :attr:`supported_algs`.
    length: 'int' = UInt8Field()
    #: ``SeqNumEncAlgs`` values.
    supported_algs: 'list[int]' = ListField(length=lambda pkt: pkt['length'],
                                            item_type=NumberField(length=3, signed=False))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', supported_algs: 'list[int]') -> 'None': ...


@schema_final
class SelectedSeqNumEncAlg(Schema):
    """Header schema for a server's ``SupportedSequenceNumberEncryptionAlgorithms``
    (draft-pismenny-tls-dtls-plaintext-sequence-number-02 section 3)."""

    #: ``SeqNumEncAlgs`` selected.
    selected_alg: 'int' = NumberField(length=3, signed=False)

    if TYPE_CHECKING:
        def __init__(self, selected_alg: 'int') -> 'None': ...


@schema_final
class SequenceNumberEncryptionAlgorithmsExtension(Extension,
                                                  code=Enum_ExtensionType.sequence_number_encryption_algorithms):
    """Header schema for ``sequence_number_encryption_algorithms``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=SupportedSeqNumEncAlgs, server_hello=SelectedSeqNumEncAlg,
        hello_retry_request=SelectedSeqNumEncAlg, dtls_only=True, wireshark=_wireshark(None), scapy=_scapy(None),
        tls13='CH, HRR, SH')
    #: The algorithms in a DTLS ``ClientHello``, the one selected in a ``ServerHello`` or a
    #: ``HelloRetryRequest``, whose ``msg_type`` is a ``ServerHello``'s; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, as
    #: unset, as Scapy has no class for the type.
    data: 'SupportedSeqNumEncAlgs | SelectedSeqNumEncAlg | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'SupportedSeqNumEncAlgs | SelectedSeqNumEncAlg | bytes') -> 'None': ...


@schema_final
class RRCExtension(Extension, code=Enum_ExtensionType.rrc):
    """Header schema for ``rrc`` (:rfc:`9853#section-3`)."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=Empty, dtls_only=True,
        wireshark=_wireshark(None), scapy=_scapy(None), tls13='CH, SH')
    #: Empty in a DTLS ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets,
    #: as ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, the octets in a TLS record, as Scapy
    #: has no class for the type.
    data: 'Empty | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'Empty | bytes') -> 'None': ...


@schema_final
class FlagExtensions(Schema):
    """Header schema for a ``FlagExtensions`` (draft-ietf-tls-tlsflags-18 section 2)."""

    #: Length of :attr:`flags`.
    length: 'int' = UInt8Field()
    #: The flags, 8 in each octet, the first the least significant bit of the first octet.
    flags: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', flags: 'bytes') -> 'None': ...


@schema_final
class TLSFlagsExtension(Extension, code=Enum_ExtensionType.tls_flags):
    """Header schema for ``tls_flags``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, Enum_HandshakeType.hello_retry_request,
        Enum_HandshakeType.encrypted_extensions, Enum_HandshakeType.certificate_request,
        Enum_HandshakeType.certificate, Enum_HandshakeType.new_session_ticket, schema=FlagExtensions,
        wireshark=_wireshark(None), scapy=_scapy(None), tls13='CH, SH, HRR, EE, CR, CT, NST')
    #: A ``FlagExtensions`` in each message carrying extensions (draft-ietf-tls-tlsflags-18 section 4); with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the
    #: type; at ``scapy``, the octets in a TLS record, as Scapy has no class for the type.
    data: 'FlagExtensions | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'FlagExtensions | bytes') -> 'None': ...


@schema_final
class ClientName(Schema):
    """Header schema for a ``ClientName`` (draft-ietf-dance-client-auth-18 section 7)."""

    #: Length of :attr:`client_name`.
    length: 'int' = UInt8Field()
    #: Owner name of the client's TLSA record, without the trailing dot.
    client_name: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', client_name: 'bytes') -> 'None': ...


@schema_final
class DaneClientIdExtension(Extension, code=Enum_ExtensionType.dane_clientid):
    """Header schema for ``dane_clientid``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.certificate_request, Enum_HandshakeType.certificate, schema=ClientName,
        wireshark=_wireshark(None), scapy=_scapy(None), tls13='CR, CT')
    #: A ``ClientName`` in a ``CertificateRequest`` or ``Certificate``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the type; at ``scapy``, the
    #: octets in a TLS record, as Scapy has no class for the type.
    data: 'ClientName | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'ClientName | bytes') -> 'None': ...


@schema_final
class RequestedTrustAnchorList(Schema):
    """Header schema for a ``RequestedTrustAnchorList`` (draft-ietf-tls-trust-anchor-ids-08 section 5.1)."""

    #: Length of :attr:`trust_anchors`.
    length: 'int' = UInt16Field()
    #: ``TrustAnchorID`` values.
    trust_anchors: 'list[Opaque8]' = ListField(length=lambda pkt: pkt['length'], item_type=_item(Opaque8))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', trust_anchors: 'list[Opaque8]') -> 'None': ...


@schema_final
class AvailableTrustAnchorList(Schema):
    """Header schema for an ``AvailableTrustAnchorList`` (draft-ietf-tls-trust-anchor-ids-08 section 5.1)."""

    #: Length of :attr:`trust_anchors`.
    length: 'int' = UInt16Field()
    #: ``TrustAnchorID`` values, most preferred first.
    trust_anchors: 'list[Opaque8]' = ListField(length=lambda pkt: pkt['length'], item_type=_item(Opaque8))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', trust_anchors: 'list[Opaque8]') -> 'None': ...


@schema_final
class TrustAnchorsExtension(Extension,
                            code=Enum_ExtensionType.trust_anchors_TEMPORARY_registered_2026_11_18_expires_2027_11_18):
    """Header schema for ``trust_anchors``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.certificate_request, schema=RequestedTrustAnchorList,
        encrypted_extensions=AvailableTrustAnchorList, certificate=Empty, wireshark=_wireshark(None),
        scapy=_scapy(None), tls13='CH, EE, CR, CT')
    #: A ``RequestedTrustAnchorList`` in a ``ClientHello`` or ``CertificateRequest``, an
    #: ``AvailableTrustAnchorList`` in an ``EncryptedExtensions``, empty in a ``Certificate``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, the octets, as ``ssl_dissect_hnd_extension`` has no case for the
    #: type; at ``scapy``, the octets in a TLS record, as Scapy has no class for the type.
    data: 'RequestedTrustAnchorList | AvailableTrustAnchorList | Empty | bytes' = SwitchField(
        selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'RequestedTrustAnchorList | AvailableTrustAnchorList | Empty | bytes') -> 'None': ...  # pylint: disable=line-too-long


@schema_final
class OuterExtensions(Schema):
    """Header schema for an ``OuterExtensions`` (:rfc:`9849#section-5.1`)."""

    #: Length of :attr:`outer_extensions`.
    length: 'int' = UInt8Field()
    #: ``ExtensionType`` values copied from the ``ClientHelloOuter``.
    outer_extensions: 'list[int]' = ListField(length=lambda pkt: pkt['length'], item_type=UInt16Field())

    if TYPE_CHECKING:
        def __init__(self, length: 'int', outer_extensions: 'list[int]') -> 'None': ...


@schema_final
class ECHOuterExtensionsExtension(Extension, code=Enum_ExtensionType.ech_outer_extensions):
    """Header schema for ``ech_outer_extensions``."""

    #: Structures by handshake message.
    __structure__ = _structure(Enum_HandshakeType.client_hello, schema=OuterExtensions,
                               wireshark=_wireshark(OuterExtensions), scapy=_scapy(None), tls13='CH')
    #: An ``OuterExtensions`` in a ``ClientHello``, as an ``EncodedClientHelloInner`` carries it; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, in each message Wireshark reads extensions in, as its
    #: ``SSL_HND_HELLO_EXT_ECH_OUTER_EXTENSIONS`` case does; at ``scapy``, the octets in a TLS record, as Scapy has
    #: no class for the type.
    data: 'OuterExtensions | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'OuterExtensions | bytes') -> 'None': ...


@schema_final
class HpkeSymmetricCipherSuite(Schema):
    """Header schema for an ``HpkeSymmetricCipherSuite`` (:rfc:`9849#section-4`)."""

    #: ``HpkeKdfId``.
    kdf_id: 'Enum_HpkeKdfId' = EnumField(length=2, namespace=Enum_HpkeKdfId)
    #: ``HpkeAeadId``.
    aead_id: 'Enum_HpkeAeadId' = EnumField(length=2, namespace=Enum_HpkeAeadId)

    if TYPE_CHECKING:
        def __init__(self, kdf_id: 'Enum_HpkeKdfId | int', aead_id: 'Enum_HpkeAeadId | int') -> 'None': ...


def _ech_outer(pkt: 'dict[str, Any]') -> 'bool':
    """Whether an ``ECHClientHello`` is of the ``outer`` type, 0."""
    return pkt['type'] == 0


@schema_final
class ECHClientHello(Schema):
    """Header schema for an ``ECHClientHello`` (:rfc:`9849#section-5`)."""

    #: Client hello type, ``ECHClientHelloType``, ``outer`` (0) or ``inner`` (1).
    type: 'int' = UInt8Field()
    #: Cipher suite, for ``outer``.
    cipher_suite: 'HpkeSymmetricCipherSuite' = ConditionalField(
        SchemaField(length=4, schema=HpkeSymmetricCipherSuite, packet=carry_cut({})), _ech_outer)
    #: ``config_id``, for ``outer``.
    config_id: 'int' = ConditionalField(UInt8Field(), _ech_outer)
    #: Length of :attr:`enc`, for ``outer``.
    enc_length: 'int' = ConditionalField(UInt16Field(), _ech_outer)
    #: Encapsulated key, for ``outer``.
    enc: 'bytes' = ConditionalField(BytesField(length=lambda pkt: pkt['enc_length']), _ech_outer)
    #: Length of :attr:`payload`, for ``outer``.
    payload_length: 'int' = ConditionalField(UInt16Field(), _ech_outer)
    #: Encrypted payload, for ``outer``.
    payload: 'bytes' = ConditionalField(BytesField(length=lambda pkt: pkt['payload_length']), _ech_outer)

    if TYPE_CHECKING:
        def __init__(self, type: 'int', cipher_suite: 'Optional[HpkeSymmetricCipherSuite]' = None,
                     config_id: 'Optional[int]' = None, enc_length: 'Optional[int]' = None,
                     enc: 'Optional[bytes]' = None, payload_length: 'Optional[int]' = None,
                     payload: 'Optional[bytes]' = None) -> 'None': ...


@schema_final
class ECHHelloRetryRequest(Schema):
    """Header schema for an ``ECHHelloRetryRequest`` (:rfc:`9849#section-5`)."""

    #: Acceptance confirmation.
    confirmation: 'bytes' = BytesField(length=_ECH_CONFIRMATION_LENGTH)

    if TYPE_CHECKING:
        def __init__(self, confirmation: 'bytes') -> 'None': ...


@schema_final
class ECHConfigExtension(Schema):
    """Header schema for an ``ECHConfigExtension`` (:rfc:`9849#section-4`)."""

    #: ``ECHConfigExtensionType``.
    type: 'int' = UInt16Field()
    #: Length of :attr:`data`.
    length: 'int' = UInt16Field()
    #: Extension data.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', data: 'bytes') -> 'None': ...


@schema_final
class ECHConfigContents(Schema):
    """Header schema for an ``ECHConfigContents`` (:rfc:`9849#section-4`), its
    ``HpkeKeyConfig`` inline, since that has no length of its own."""

    #: ``config_id`` of the ``HpkeKeyConfig``.
    config_id: 'int' = UInt8Field()
    #: ``HpkeKemId`` of the ``HpkeKeyConfig``.
    kem_id: 'Enum_HpkeKemId' = EnumField(length=2, namespace=Enum_HpkeKemId)
    #: Length of :attr:`public_key`.
    public_key_length: 'int' = UInt16Field()
    #: ``HpkePublicKey`` of the ``HpkeKeyConfig``.
    public_key: 'bytes' = BytesField(length=lambda pkt: pkt['public_key_length'])
    #: Length of :attr:`cipher_suites`.
    cipher_suites_length: 'int' = UInt16Field()
    #: Cipher suites of the ``HpkeKeyConfig``.
    cipher_suites: 'list[HpkeSymmetricCipherSuite]' = ListField(length=lambda pkt: pkt['cipher_suites_length'],
                                                                item_type=_item(HpkeSymmetricCipherSuite))
    #: Longest name the client may pad its inner name to.
    maximum_name_length: 'int' = UInt8Field()
    #: Length of :attr:`public_name`.
    public_name_length: 'int' = UInt8Field()
    #: Public name.
    public_name: 'bytes' = BytesField(length=lambda pkt: pkt['public_name_length'])
    #: Length of :attr:`extensions`.
    extensions_length: 'int' = UInt16Field()
    #: Configuration extensions.
    extensions: 'list[ECHConfigExtension]' = ListField(length=lambda pkt: pkt['extensions_length'],
                                                       item_type=_item(ECHConfigExtension))

    if TYPE_CHECKING:
        def __init__(self, config_id: 'int', kem_id: 'Enum_HpkeKemId | int', public_key_length: 'int',
                     public_key: 'bytes', cipher_suites_length: 'int', cipher_suites: 'list[HpkeSymmetricCipherSuite]',
                     maximum_name_length: 'int', public_name_length: 'int', public_name: 'bytes',
                     extensions_length: 'int', extensions: 'list[ECHConfigExtension]') -> 'None': ...


def _ech_config_contents(pkt: 'dict[str, Any]') -> 'FieldBase':
    """Select an ``ECHConfig``'s ``contents``: the structure of version ``0xFE0D``, or the octets.

    Args:
        pkt: Packet data.

    Returns:
        A field of :class:`ECHConfigContents` for version ``0xFE0D``, unless it
        packs octets given as they are, and of the octets otherwise.

    """
    if pkt['version'] == _ECH_CONFIG_VERSION and not isinstance(pkt.get('contents'), bytes):
        return SchemaField(length=pkt['length'], schema=ECHConfigContents, packet=carry_cut({}))
    return BytesField(length=pkt['length'])


@schema_final
class ECHConfig(Schema):
    """Header schema for an ``ECHConfig`` (:rfc:`9849#section-4`)."""

    #: Version.
    version: 'int' = UInt16Field()
    #: Length of :attr:`contents`.
    length: 'int' = UInt16Field()
    #: The contents of version ``0xFE0D``; the raw octets of any other.
    contents: 'ECHConfigContents | bytes' = SwitchField(selector=lambda pkt: _ech_config_contents(pkt))

    if TYPE_CHECKING:
        def __init__(self, version: 'int', length: 'int', contents: 'ECHConfigContents | bytes') -> 'None': ...


@schema_final
class ECHEncryptedExtensions(Schema):
    """Header schema for an ``ECHEncryptedExtensions`` (:rfc:`9849#section-5`)."""

    #: Length of :attr:`retry_configs`.
    length: 'int' = UInt16Field()
    #: Retry configurations, an ``ECHConfigList``.
    retry_configs: 'list[ECHConfig]' = ListField(length=lambda pkt: pkt['length'], item_type=_item(ECHConfig))

    if TYPE_CHECKING:
        def __init__(self, length: 'int', retry_configs: 'list[ECHConfig]') -> 'None': ...


@schema_final
class ECHExtension(Extension, code=Enum_ExtensionType.encrypted_client_hello):
    """Header schema for ``encrypted_client_hello``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, schema=ECHClientHello,
        hello_retry_request=ECHHelloRetryRequest, encrypted_extensions=ECHEncryptedExtensions,
        wireshark=_wireshark(Empty, client_hello=ECHClientHello, hello_retry_request=ECHHelloRetryRequest,
                             encrypted_extensions=ECHEncryptedExtensions),
        scapy=_scapy(None), tls13='CH, HRR, EE')
    #: An ``ECHClientHello``, ``ECHHelloRetryRequest`` or ``ECHEncryptedExtensions``; with
    #: :envvar:`PCAPKIT_MIMIC` at ``wireshark``, these and empty in each other message Wireshark reads
    #: extensions in, as its ``SSL_HND_HELLO_EXT_ENCRYPTED_CLIENT_HELLO`` case does; at ``scapy``, the octets
    #: in a TLS record, as Scapy has no class for the type.
    data: 'ECHClientHello | ECHHelloRetryRequest | ECHEncryptedExtensions | Empty | bytes' = SwitchField(
        selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'ECHClientHello | ECHHelloRetryRequest | ECHEncryptedExtensions | Empty | bytes') -> 'None': ...  # pylint: disable=line-too-long


@schema_final
class RenegotiationInfo(Schema):
    """Header schema for a ``RenegotiationInfo`` (:rfc:`5746#section-3.2`)."""

    #: Length of :attr:`renegotiated_connection`.
    length: 'int' = UInt8Field()
    #: ``verify_data`` of the previous handshake.
    renegotiated_connection: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', renegotiated_connection: 'bytes') -> 'None': ...


@schema_final
class RenegotiationInfoExtension(Extension, code=Enum_ExtensionType.renegotiation_info):
    """Header schema for ``renegotiation_info``."""

    #: Structures by handshake message.
    __structure__ = _structure(
        Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, schema=RenegotiationInfo,
        wireshark=_wireshark(RenegotiationInfo), scapy=_scapy(RenegotiationInfo))
    #: A ``RenegotiationInfo`` in a ``ClientHello`` or ``ServerHello``; with :envvar:`PCAPKIT_MIMIC` at
    #: ``wireshark``, in each message Wireshark reads extensions in, as its
    #: ``SSL_HND_HELLO_EXT_RENEGOTIATION_INFO`` case does; at ``scapy``, in each message Scapy reads
    #: extensions in, as ``TLS_Ext_RenegotiationInfo`` does.
    data: 'RenegotiationInfo | bytes' = SwitchField(selector=__structure__)

    if TYPE_CHECKING:
        def __init__(self, data: 'RenegotiationInfo | bytes') -> 'None': ...
