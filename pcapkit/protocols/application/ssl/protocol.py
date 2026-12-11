# -*- coding: utf-8 -*-
"""SSL - Secure Sockets Layer
================================

.. module:: pcapkit.protocols.application.ssl.protocol

:mod:`pcapkit.protocols.application.ssl.protocol` holds
:class:`~pcapkit.protocols.application.ssl.protocol.SSL`, the base class of the
Secure Sockets Layer family [*]_:
:class:`~pcapkit.protocols.application.sslv2.protocol.SSLv2`, Transport Layer
Security (:class:`~pcapkit.protocols.application.tls.protocol.TLS`, which also
covers SSLv3 through :class:`~pcapkit.protocols.application.sslv3.protocol.SSLv3`)
and Datagram TLS (:class:`~pcapkit.protocols.application.dtls.protocol.DTLS`).

The TLS record header (:rfc:`9846#section-5.1`) is a
:class:`~pcapkit.const.tls.content_type.ContentType`, a legacy record version
and a length. The DTLS ``DTLSPlaintext`` header (:rfc:`9147#section-4`) has
the same fields plus an epoch and a 48-bit sequence number *between* the
version and the length, and DTLS adds a fragment header to each handshake
message. Each record header is declared in its subclass's own schema
(:class:`~pcapkit.protocols.application.tls.schema.TLS` and
:class:`~pcapkit.protocols.application.dtls.schema.DTLS`), and
:class:`~pcapkit.protocols.application.dtls.protocol.DTLS` reads the epoch and sequence
number. This base class carries the logic the two share -- content-type
dispatch, handshake-message decoding and the extension registry -- parameterised
by a ``dtls`` flag where the DTLS handshake fragment header has to be read or
written.

.. [*] https://en.wikipedia.org/wiki/Transport_Layer_Security

.. versionadded:: 1.6.0

.. versionremoved:: 1.7.0

   ``pcapkit.protocols.application.ssl.protocol.TLS13_VERSION`` and
   ``pcapkit.protocols.application.ssl.protocol.DTLS13_VERSION``, now
   :data:`pcapkit.protocols.application.ssl.const.TLS13_VERSION` and
   :data:`pcapkit.protocols.application.ssl.const.DTLS13_VERSION` (:issue:`2896`).

"""
import collections
import functools
import types
from typing import TYPE_CHECKING, Generic, cast

from pcapkit.const.tls.certificate_compression_algorithm import \
    CertificateCompressionAlgorithm as Enum_CertificateCompressionAlgorithm
from pcapkit.const.tls.certificate_status_type import \
    CertificateStatusType as Enum_CertificateStatusType
from pcapkit.const.tls.content_type import ContentType as Enum_ContentType
from pcapkit.const.tls.ec_point_format import ECPointFormat as Enum_ECPointFormat
from pcapkit.const.tls.extension_type import ExtensionType as Enum_ExtensionType
from pcapkit.const.tls.handshake_type import HandshakeType as Enum_HandshakeType
from pcapkit.const.tls.hpke_aead_id import HpkeAeadId as Enum_HpkeAeadId
from pcapkit.const.tls.hpke_kdf_id import HpkeKdfId as Enum_HpkeKdfId
from pcapkit.const.tls.hpke_kem_id import HpkeKemId as Enum_HpkeKemId
from pcapkit.const.tls.psk_key_exchange_mode import PskKeyExchangeMode as Enum_PskKeyExchangeMode
from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.misc import ConditionalField, SchemaField
from pcapkit.corekit.fields.numbers import NumberField
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.corekit.protochain import ProtoChain
from pcapkit.corekit.schema.declared_length import check_declared, keep_declared, replay_declared
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.ssl.const import (_DTLS10_COOKIE_MAX_LENGTH, _DTLS_VERSION_MAJOR,
                                                     _DTLSV1_0_VERSION, _ECH_CONFIG_VERSION,
                                                     _ECH_CONFIRMATION_LENGTH, _ECH_INNER,
                                                     _ECH_OUTER, _GREASE_VERSIONS, _HOST_NAME,
                                                     _HRR_RANDOM, _OCSP_REQUEST_TYPES,
                                                     _RECORD_MAX_LENGTH, _RECORD_SIZE_LIMIT_MIN,
                                                     _SCAPY_BY_MESSAGE, _SCAPY_CURVE_NAMES,
                                                     _SCAPY_CURVES, _SESSION_ID_MAX_LENGTH,
                                                     _TLS13_MESSAGES, _TLS13_RECORD_MAX_LENGTH,
                                                     _TLS_VERSION_MAJOR, _WIRE_CONTENT_TYPES,
                                                     _WIRESHARK, _WIRESHARK_EMPTY_READ,
                                                     _WIRESHARK_UNBOUNDED)
from pcapkit.protocols.application.ssl.data import Alert as Data_Alert
from pcapkit.protocols.application.ssl.data import \
    CertificateCompressionAlgorithms as Data_CertificateCompressionAlgorithms
from pcapkit.protocols.application.ssl.data import CertificateStatus as Data_CertificateStatus
from pcapkit.protocols.application.ssl.data import \
    CertificateStatusRequest as Data_CertificateStatusRequest
from pcapkit.protocols.application.ssl.data import \
    CertificateStatusRequestItemV2 as Data_CertificateStatusRequestItemV2
from pcapkit.protocols.application.ssl.data import \
    CertificateStatusRequestListV2 as Data_CertificateStatusRequestListV2
from pcapkit.protocols.application.ssl.data import ChangeCipherSpec as Data_ChangeCipherSpec
from pcapkit.protocols.application.ssl.data import ClientHello as Data_ClientHello
from pcapkit.protocols.application.ssl.data import ConnectionId as Data_ConnectionId
from pcapkit.protocols.application.ssl.data import Cookie as Data_Cookie
from pcapkit.protocols.application.ssl.data import \
    EarlyDataNewSessionTicket as Data_EarlyDataNewSessionTicket
from pcapkit.protocols.application.ssl.data import ECHClientHelloInner as Data_ECHClientHelloInner
from pcapkit.protocols.application.ssl.data import ECHClientHelloOuter as Data_ECHClientHelloOuter
from pcapkit.protocols.application.ssl.data import ECHConfig as Data_ECHConfig
from pcapkit.protocols.application.ssl.data import ECHConfigContents as Data_ECHConfigContents
from pcapkit.protocols.application.ssl.data import ECHConfigExtension as Data_ECHConfigExtension
from pcapkit.protocols.application.ssl.data import \
    ECHEncryptedExtensions as Data_ECHEncryptedExtensions
from pcapkit.protocols.application.ssl.data import ECHHelloRetryRequest as Data_ECHHelloRetryRequest
from pcapkit.protocols.application.ssl.data import ECPointFormatList as Data_ECPointFormatList
from pcapkit.protocols.application.ssl.data import Empty as Data_Empty
from pcapkit.protocols.application.ssl.data import EncryptedExtensions as Data_EncryptedExtensions
from pcapkit.protocols.application.ssl.data import Extension as Data_Extension
from pcapkit.protocols.application.ssl.data import Handshake as Data_Handshake
from pcapkit.protocols.application.ssl.data import HpkeKeyConfig as Data_HpkeKeyConfig
from pcapkit.protocols.application.ssl.data import \
    HpkeSymmetricCipherSuite as Data_HpkeSymmetricCipherSuite
from pcapkit.protocols.application.ssl.data import KeyShareClientHello as Data_KeyShareClientHello
from pcapkit.protocols.application.ssl.data import KeyShareEntry as Data_KeyShareEntry
from pcapkit.protocols.application.ssl.data import \
    KeyShareHelloRetryRequest as Data_KeyShareHelloRetryRequest
from pcapkit.protocols.application.ssl.data import KeyShareServerHello as Data_KeyShareServerHello
from pcapkit.protocols.application.ssl.data import NamedGroupList as Data_NamedGroupList
from pcapkit.protocols.application.ssl.data import OCSPResponseList as Data_OCSPResponseList
from pcapkit.protocols.application.ssl.data import OCSPStatusRequest as Data_OCSPStatusRequest
from pcapkit.protocols.application.ssl.data import OfferedPsks as Data_OfferedPsks
from pcapkit.protocols.application.ssl.data import Padding as Data_Padding
from pcapkit.protocols.application.ssl.data import \
    PreSharedKeyServerHello as Data_PreSharedKeyServerHello
from pcapkit.protocols.application.ssl.data import ProtocolNameList as Data_ProtocolNameList
from pcapkit.protocols.application.ssl.data import PskIdentity as Data_PskIdentity
from pcapkit.protocols.application.ssl.data import PskKeyExchangeModes as Data_PskKeyExchangeModes
from pcapkit.protocols.application.ssl.data import RecordSizeLimit as Data_RecordSizeLimit
from pcapkit.protocols.application.ssl.data import RenegotiationInfo as Data_RenegotiationInfo
from pcapkit.protocols.application.ssl.data import ServerHello as Data_ServerHello
from pcapkit.protocols.application.ssl.data import ServerName as Data_ServerName
from pcapkit.protocols.application.ssl.data import ServerNameList as Data_ServerNameList
from pcapkit.protocols.application.ssl.data import ServerShareTail as Data_ServerShareTail
from pcapkit.protocols.application.ssl.data import SessionTicket as Data_SessionTicket
from pcapkit.protocols.application.ssl.data import SignatureSchemeList as Data_SignatureSchemeList
from pcapkit.protocols.application.ssl.data import \
    SignedCertificateTimestampList as Data_SignedCertificateTimestampList
from pcapkit.protocols.application.ssl.data import \
    SupportedVersionsClientHello as Data_SupportedVersionsClientHello
from pcapkit.protocols.application.ssl.data import \
    SupportedVersionsServerHello as Data_SupportedVersionsServerHello
from pcapkit.protocols.application.ssl.schema import ALPNExtension as Schema_ALPNExtension
from pcapkit.protocols.application.ssl.schema import \
    CertificateCompressionAlgorithms as Schema_CertificateCompressionAlgorithms
from pcapkit.protocols.application.ssl.schema import CertificateStatus as Schema_CertificateStatus
from pcapkit.protocols.application.ssl.schema import \
    CertificateStatusRequest as Schema_CertificateStatusRequest
from pcapkit.protocols.application.ssl.schema import \
    CertificateStatusRequestItemV2 as Schema_CertificateStatusRequestItemV2
from pcapkit.protocols.application.ssl.schema import \
    CertificateStatusRequestListV2 as Schema_CertificateStatusRequestListV2
from pcapkit.protocols.application.ssl.schema import \
    CompressCertificateExtension as Schema_CompressCertificateExtension
from pcapkit.protocols.application.ssl.schema import ConnectionId as Schema_ConnectionId
from pcapkit.protocols.application.ssl.schema import \
    ConnectionIdExtension as Schema_ConnectionIdExtension
from pcapkit.protocols.application.ssl.schema import Cookie as Schema_Cookie
from pcapkit.protocols.application.ssl.schema import CookieExtension as Schema_CookieExtension
from pcapkit.protocols.application.ssl.schema import EarlyDataExtension as Schema_EarlyDataExtension
from pcapkit.protocols.application.ssl.schema import \
    EarlyDataNewSessionTicket as Schema_EarlyDataNewSessionTicket
from pcapkit.protocols.application.ssl.schema import ECHClientHello as Schema_ECHClientHello
from pcapkit.protocols.application.ssl.schema import ECHConfig as Schema_ECHConfig
from pcapkit.protocols.application.ssl.schema import ECHConfigContents as Schema_ECHConfigContents
from pcapkit.protocols.application.ssl.schema import ECHConfigExtension as Schema_ECHConfigExtension
from pcapkit.protocols.application.ssl.schema import \
    ECHEncryptedExtensions as Schema_ECHEncryptedExtensions
from pcapkit.protocols.application.ssl.schema import ECHExtension as Schema_ECHExtension
from pcapkit.protocols.application.ssl.schema import \
    ECHHelloRetryRequest as Schema_ECHHelloRetryRequest
from pcapkit.protocols.application.ssl.schema import ECPointFormatList as Schema_ECPointFormatList
from pcapkit.protocols.application.ssl.schema import \
    ECPointFormatsExtension as Schema_ECPointFormatsExtension
from pcapkit.protocols.application.ssl.schema import Empty as Schema_Empty
from pcapkit.protocols.application.ssl.schema import \
    ExtendedMainSecretExtension as Schema_ExtendedMainSecretExtension
from pcapkit.protocols.application.ssl.schema import Extension as Schema_Extension
from pcapkit.protocols.application.ssl.schema import \
    HpkeSymmetricCipherSuite as Schema_HpkeSymmetricCipherSuite
from pcapkit.protocols.application.ssl.schema import \
    KeyShareClientHello as Schema_KeyShareClientHello
from pcapkit.protocols.application.ssl.schema import KeyShareEntry as Schema_KeyShareEntry
from pcapkit.protocols.application.ssl.schema import KeyShareExtension as Schema_KeyShareExtension
from pcapkit.protocols.application.ssl.schema import \
    KeyShareHelloRetryRequest as Schema_KeyShareHelloRetryRequest
from pcapkit.protocols.application.ssl.schema import \
    KeyShareServerHello as Schema_KeyShareServerHello
from pcapkit.protocols.application.ssl.schema import NamedGroupList as Schema_NamedGroupList
from pcapkit.protocols.application.ssl.schema import OCSPResponseList as Schema_OCSPResponseList
from pcapkit.protocols.application.ssl.schema import OCSPStatusRequest as Schema_OCSPStatusRequest
from pcapkit.protocols.application.ssl.schema import OfferedPsks as Schema_OfferedPsks
from pcapkit.protocols.application.ssl.schema import Opaque8 as Schema_Opaque8
from pcapkit.protocols.application.ssl.schema import Opaque16 as Schema_Opaque16
from pcapkit.protocols.application.ssl.schema import Opaque24 as Schema_Opaque24
from pcapkit.protocols.application.ssl.schema import Padding as Schema_Padding
from pcapkit.protocols.application.ssl.schema import PaddingExtension as Schema_PaddingExtension
from pcapkit.protocols.application.ssl.schema import \
    PostHandshakeAuthExtension as Schema_PostHandshakeAuthExtension
from pcapkit.protocols.application.ssl.schema import \
    PreSharedKeyExtension as Schema_PreSharedKeyExtension
from pcapkit.protocols.application.ssl.schema import \
    PreSharedKeyServerHello as Schema_PreSharedKeyServerHello
from pcapkit.protocols.application.ssl.schema import ProtocolNameList as Schema_ProtocolNameList
from pcapkit.protocols.application.ssl.schema import PskIdentity as Schema_PskIdentity
from pcapkit.protocols.application.ssl.schema import \
    PskKeyExchangeModes as Schema_PskKeyExchangeModes
from pcapkit.protocols.application.ssl.schema import \
    PskKeyExchangeModesExtension as Schema_PskKeyExchangeModesExtension
from pcapkit.protocols.application.ssl.schema import RecordSizeLimit as Schema_RecordSizeLimit
from pcapkit.protocols.application.ssl.schema import \
    RecordSizeLimitExtension as Schema_RecordSizeLimitExtension
from pcapkit.protocols.application.ssl.schema import RenegotiationInfo as Schema_RenegotiationInfo
from pcapkit.protocols.application.ssl.schema import \
    RenegotiationInfoExtension as Schema_RenegotiationInfoExtension
from pcapkit.protocols.application.ssl.schema import \
    ScapyCertificateStatusRequest as Schema_ScapyCertificateStatusRequest
from pcapkit.protocols.application.ssl.schema import \
    ScapyOCSPStatusRequest as Schema_ScapyOCSPStatusRequest
from pcapkit.protocols.application.ssl.schema import ServerName as Schema_ServerName
from pcapkit.protocols.application.ssl.schema import \
    ServerNameExtension as Schema_ServerNameExtension
from pcapkit.protocols.application.ssl.schema import ServerNameList as Schema_ServerNameList
from pcapkit.protocols.application.ssl.schema import SessionTicket as Schema_SessionTicket
from pcapkit.protocols.application.ssl.schema import \
    SessionTicketExtension as Schema_SessionTicketExtension
from pcapkit.protocols.application.ssl.schema import \
    SignatureAlgorithmsExtension as Schema_SignatureAlgorithmsExtension
from pcapkit.protocols.application.ssl.schema import \
    SignatureSchemeList as Schema_SignatureSchemeList
from pcapkit.protocols.application.ssl.schema import \
    SignedCertificateTimestampExtension as Schema_SignedCertificateTimestampExtension
from pcapkit.protocols.application.ssl.schema import \
    SignedCertificateTimestampList as Schema_SignedCertificateTimestampList
from pcapkit.protocols.application.ssl.schema import \
    StatusRequestExtension as Schema_StatusRequestExtension
from pcapkit.protocols.application.ssl.schema import \
    StatusRequestV2Extension as Schema_StatusRequestV2Extension
from pcapkit.protocols.application.ssl.schema import \
    SupportedGroupsExtension as Schema_SupportedGroupsExtension
from pcapkit.protocols.application.ssl.schema import \
    SupportedVersionsClientHello as Schema_SupportedVersionsClientHello
from pcapkit.protocols.application.ssl.schema import \
    SupportedVersionsExtension as Schema_SupportedVersionsExtension
from pcapkit.protocols.application.ssl.schema import \
    SupportedVersionsServerHello as Schema_SupportedVersionsServerHello
from pcapkit.protocols.application.ssl.schema import UnknownExtension as Schema_UnknownExtension
from pcapkit.protocols.application.ssl.schema import \
    WiresharkCertificateStatus as Schema_WiresharkCertificateStatus
from pcapkit.protocols.application.ssl.schema import \
    WiresharkCertificateStatusRequest as Schema_WiresharkCertificateStatusRequest
from pcapkit.protocols.application.ssl.schema import \
    WiresharkOCSPStatusRequest as Schema_WiresharkOCSPStatusRequest
from pcapkit.protocols.misc.no_payload.protocol import NoPayload
from pcapkit.protocols.protocol import _PT, _ST
from pcapkit.protocols.schema import Schema
from pcapkit.utilities import config
from pcapkit.utilities.conformance import anomalous, nonconforming
from pcapkit.utilities.contextvars import constructing
from pcapkit.utilities.exceptions import CaughtByCaller, FieldValueError, ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, Callable, DefaultDict, Iterable, Iterator, Optional, Type, Union

    from mypy_extensions import DefaultArg, KwArg, NamedArg
    from typing_extensions import Literal

    from pcapkit.protocols.application.ssl.data import ExtensionData as Data_ExtensionData
    from pcapkit.protocols.protocol import _ET

    #: Parser of an ``extension_data`` field registered as a callable.
    ExtensionParser = Callable[[Enum_ExtensionType, Schema_Extension, NamedArg(Enum_HandshakeType, 'msg_type')],
                               Union[Data_ExtensionData, bytes]]
    #: Constructor of an ``extension_data`` field registered as a callable.
    ExtensionConstructor = Callable[[Enum_ExtensionType, DefaultArg(Optional[Data_ExtensionData]),
                                     NamedArg(Enum_HandshakeType, 'msg_type'), KwArg(Any)], Schema_Extension]

__all__ = ['SSL']


def _negotiated_versions(message: 'Any') -> 'tuple[int, ...]':
    """The versions a ``supported_versions`` extension on ``message`` lists.

    Args:
        message: A decoded handshake message's body -- typically
            :class:`~pcapkit.protocols.application.ssl.data.ClientHello` or
            :class:`~pcapkit.protocols.application.ssl.data.ServerHello`.
            Any other type (raw :obj:`bytes`, or a message with no
            ``extensions`` attribute) yields nothing.

    Returns:
        Every version the extension lists, in order: zero or more for a
        ``ClientHello`` (a list), exactly one for a ``ServerHello`` (a bare
        selection), or nothing at all when ``message`` carries no
        ``supported_versions`` extension, or one left undecoded. A
        ``ClientHello`` list of odd length is left undecoded, so it yields
        nothing, not even the whole pairs before its stray octet.

    """
    return _listed_versions(getattr(message, 'extensions', None) or ())


def _listed_versions(extensions: 'Iterable[Data_Extension]') -> 'tuple[int, ...]':
    """The versions the ``supported_versions`` extension among ``extensions`` lists.

    Args:
        extensions: A decoded extension list.

    Returns:
        As :func:`_negotiated_versions` has them.

    """
    for extension in extensions:
        if extension.type != Enum_ExtensionType.supported_versions:
            continue
        data = extension.data
        if isinstance(data, Data_SupportedVersionsClientHello):
            return tuple(data.versions)
        if isinstance(data, Data_SupportedVersionsServerHello):
            return (data.selected_version,)
        return ()
    return ()


def _offers_only(message: 'Any', version: 'Optional[int]') -> 'bool':
    """Whether the ``supported_versions`` extension on ``message`` lists ``version`` and no other.

    Args:
        message: A decoded handshake message's body, as for ``_negotiated_versions``.
        version: The ``supported_versions`` value.

    Returns:
        :data:`True` if every version the extension lists, passing over the GREASE
        values, which are no version numbers (:rfc:`8701#section-2`), is ``version``.

    """
    return {item for item in _negotiated_versions(message) if item not in _GREASE_VERSIONS} == {version}


def _read_whole(schema: 'Schema', size: 'int') -> 'bool':
    """Whether ``schema`` was read from exactly ``size`` octets, and each structure in it from
    exactly its own span.

    Args:
        schema: An unpacked schema.
        size: Octets it was unpacked from.

    Returns:
        :data:`False` if the data ends inside any of its fields, or octets of
        any span are left unread, as a TLS vector holds exactly its contents.

    """
    if '__short_read__' in schema.__dict__ or '__remainder__' in schema.__dict__:
        return False
    if sum(map(len, schema.__buffer__.values())) != size:
        return False
    for name in schema.__fields__:
        value = schema.__dict__.get(schema.__map__.get(name, name))
        if isinstance(value, Schema):
            if not _read_whole(value, len(schema.__buffer__[name])):
                return False
        elif isinstance(value, list):
            items = [item for item in value if isinstance(item, Schema)]
            if any(not _read_whole(item, sum(map(len, item.__buffer__.values()))) for item in items):
                return False
    return True


def _items_length(proto: 'SSL', items: 'Iterable[Schema]') -> 'int':
    """Octets ``items`` make, each checked by :meth:`SSL._make_ext_values` first.

    Args:
        proto: Protocol making the items, whose alias the error message names.
        items: Schemas of a vector's items.

    Returns:
        The vector's length.

    Raises:
        StructError: If a value in an item does not fit in its field.

    """
    total = 0
    for item in items:
        proto._make_ext_values(item)  # pylint: disable=protected-access
        total += len(item)
    return total


def _make_opaque(schema: 'Type[Schema_Opaque8] | Type[Schema_Opaque16] | Type[Schema_Opaque24]',
                 octets: 'bytes') -> 'Any':
    """An ``opaque`` vector item of ``octets``.

    Args:
        schema: :class:`~pcapkit.protocols.application.ssl.schema.Opaque8`,
            :class:`~pcapkit.protocols.application.ssl.schema.Opaque16` or
            :class:`~pcapkit.protocols.application.ssl.schema.Opaque24`.
        octets: The item's octets.

    Returns:
        The item's schema.

    """
    return schema(length=len(octets), data=octets)


def _read_responder_ids(octets: 'bytes') -> 'tuple[bytes, ...] | bytes':
    """The ``ResponderID`` values of a ``responder_id_list`` read as its octets (:rfc:`6066#section-8`).

    Args:
        octets: The list's octets.

    Returns:
        The values, where ``octets`` are ``ResponderID`` vectors end to end, each
        a 2-octet length and that many octets, or ``octets`` otherwise.

    """
    ids = []  # type: list[bytes]
    pos = 0
    while pos < len(octets):
        start = pos + 2
        end = start + int.from_bytes(octets[pos:start], 'big')
        if start > len(octets) or end > len(octets):
            return octets
        ids.append(octets[start:end])
        pos = end
    return tuple(ids)


def _read_ocsp_status_request(request: 'Schema_OCSPStatusRequest | Schema_WiresharkOCSPStatusRequest | Schema_ScapyOCSPStatusRequest | Schema_CertificateStatusRequestItemV2') -> 'Data_OCSPStatusRequest':  # pylint: disable=line-too-long
    """Read one ``OCSPStatusRequest`` (:rfc:`6066#section-8`).

    A ``responder_id_list`` read as its octets, as Wireshark and Scapy read it,
    decodes as the ``ResponderID`` values they hold, and stays as the octets where
    they are not ``ResponderID`` items (:func:`_read_responder_ids`). Where the
    ``request_extensions_length`` Scapy reads disagrees with the octets after it,
    the request keeps its octets as ``__declared__``
    (:func:`~pcapkit.corekit.schema.declared_length.keep_declared`).

    Args:
        request: Parsed request schema, or an item of ``ocsp`` or ``ocsp_multi``
            carrying its fields.

    Returns:
        The request.

    """
    responders = request.responder_id_list
    if isinstance(responders, bytes):
        ids = _read_responder_ids(responders)
    else:
        ids = tuple(item.data for item in responders)
    data = Data_OCSPStatusRequest(responder_id_list=ids, request_extensions=request.request_extensions)
    if (isinstance(request, Schema_ScapyOCSPStatusRequest)
            and request.request_extensions_length != len(request.request_extensions)):
        keep_declared(data, b''.join(request.__buffer__.values()))
    return data


def _responder_octets(request: 'Data_OCSPStatusRequest') -> 'bool':
    """Whether ``request``'s ``responder_id_list`` is octets that only Wireshark's and Scapy's structures hold.

    Empty octets are the empty list, which every structure holds, as
    :func:`_read_responder_ids` reads them.

    Args:
        request: The request.

    Returns:
        Whether the list is octets, and not empty.

    """
    responders = request.responder_id_list
    return isinstance(responders, bytes) and bool(responders)


def _make_ocsp_status_request(proto: 'SSL', request: 'Data_OCSPStatusRequest', *, octets: 'bool') -> 'dict[str, Any]':
    """Make the fields of one ``OCSPStatusRequest`` -- the inverse of :func:`_read_ocsp_status_request`.

    Args:
        proto: Protocol making the request.
        request: The request, which takes ``octets`` where :func:`_responder_octets` holds of it.
        octets: Whether the schema holds the ``responder_id_list`` as its octets, as
            :class:`~pcapkit.protocols.application.ssl.schema.WiresharkOCSPStatusRequest`
            and :class:`~pcapkit.protocols.application.ssl.schema.ScapyOCSPStatusRequest`
            do, rather than as items.

    Returns:
        The fields of its schema, as keyword arguments.

    Raises:
        StructError: If a value does not fit in its field.

    """
    responders = request.responder_id_list
    if _responder_octets(request):
        ids = cast('bytes', responders)  # type: bytes | list[Schema_Opaque16]
        length = len(responders)
    else:
        items = [_make_opaque(Schema_Opaque16, item) for item in (() if isinstance(responders, bytes) else responders)]
        length = _items_length(proto, items)
        ids = b''.join(map(bytes, items)) if octets else items
    extensions = request.request_extensions
    return {'responder_id_list_length': length, 'responder_id_list': ids,
            'request_extensions_length': len(extensions), 'request_extensions': extensions}


def _read_key_share_entry(entry: 'Schema_KeyShareEntry') -> 'Data_KeyShareEntry':
    """Read one ``KeyShareEntry`` (:rfc:`9846#section-4.3.8`).

    Args:
        entry: Parsed entry schema.

    Returns:
        The entry.

    """
    return Data_KeyShareEntry(group=entry.group, key_exchange=entry.key_exchange)


def _make_key_share_entry(entry: 'Data_KeyShareEntry') -> 'Schema_KeyShareEntry':
    """Make one ``KeyShareEntry`` -- the inverse of :func:`_read_key_share_entry`."""
    return Schema_KeyShareEntry(group=entry.group, length=len(entry.key_exchange), key_exchange=entry.key_exchange)


def _make_codes(proto: 'SSL', values: 'Iterable[Any]', namespace: 'Type[_ET]', *, size: 'int',
                name: 'str') -> 'list[int]':
    """Resolve ``values``, members of ``namespace`` or :class:`int` codes, as
    ``size``-octet codes, each by :meth:`~pcapkit.protocols.protocol.Protocol._make_index`.

    Args:
        proto: Protocol making the list, whose alias the error message names.
        values: Members or codes.
        namespace: Enumeration the list holds.
        size: Octets in each code.
        name: Name of a code, for the error message.

    Returns:
        The codes, in order.

    Raises:
        ProtocolError: If a value is not an :class:`int`, or does not fit in
            ``size`` octets.

    """
    return [int(cast('int', proto._make_index(value, namespace, bits=size * 8, name=name)))  # pylint: disable=protected-access
            for value in values]


def _read_empty(schema: 'Any') -> 'Data_Empty | bytes':
    """Read an ``extension_data`` that has to be empty where its structure is defined.

    Args:
        schema: Parsed ``extension_data`` schema, whose ``data`` holds
            :class:`~pcapkit.protocols.application.ssl.schema.Empty` or the octets.

    Returns:
        An :class:`~pcapkit.protocols.application.ssl.data.Empty`, or the
        octets in a message the structure does not cover.

    """
    body = schema.data
    if isinstance(body, bytes):
        return body
    return Data_Empty()


def _layout(proto: 'SSL', schema: 'Type[Schema_Extension]', msg_type: 'Enum_HandshakeType') -> 'Optional[Type[Schema]]':
    """The structure ``schema`` reads in ``msg_type``, which a constructor builds from keyword arguments.

    Args:
        proto: Protocol making the extension, whose :attr:`SSL._dtls` the structure may depend on.
        schema: Schema of the ``extension_data``, whose ``__structure__`` names the structures.
        msg_type: Handshake message carrying the extension.

    Returns:
        The structure, or :data:`None` where the octets are kept.

    """
    return schema.__structure__.layout(msg_type, dtls=proto._dtls)  # pylint: disable=protected-access


def _takes_structure(proto: 'SSL', schema: 'Type[Schema]', msg_type: 'Enum_HandshakeType') -> 'bool':
    """Whether a ``status_request`` that only an engine's structure holds builds as
    ``schema`` in ``msg_type``: one of ``ocsp_multi``, as Wireshark's holds, one
    with a ``responder_id_list`` of octets, as Wireshark's and Scapy's hold, or one
    whose ``request_extensions_length`` disagrees with its octets, as Scapy's holds.

    It does where ``schema`` is the structure ``msg_type`` reads, as with
    :data:`~pcapkit.utilities.config.MIMIC` at that engine, and in a rebuild of
    parsed data, which is never refused (:issue:`3234`).

    Args:
        proto: Protocol making the extension.
        schema: :class:`~pcapkit.protocols.application.ssl.schema.WiresharkCertificateStatusRequest`,
            :class:`~pcapkit.protocols.application.ssl.schema.WiresharkCertificateStatus`
            or :class:`~pcapkit.protocols.application.ssl.schema.ScapyCertificateStatusRequest`.
        msg_type: Handshake message carrying the extension.

    Returns:
        Whether it builds.

    """
    return constructing.get() == 'data' or _layout(proto, Schema_StatusRequestExtension, msg_type) is schema


def _make_empty(proto: 'SSL', ext_type: 'Enum_ExtensionType', data: 'Optional[Data_ExtensionData]') -> 'Schema_Empty':
    """Make an ``extension_data`` that has to be empty -- the inverse of :func:`_read_empty`.

    Args:
        proto: Protocol making the extension, whose alias the error message names.
        ext_type: Extension type.
        data: Decoded ``extension_data``.

    Returns:
        An empty structure.

    Raises:
        ProtocolError: If ``data`` is neither :data:`None` nor an
            :class:`~pcapkit.protocols.application.ssl.data.Empty`.

    """
    if data is not None and not isinstance(data, Data_Empty):
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] no constructor for '
                            f'{type(data).__name__}; pass the raw octets instead')
    return Schema_Empty()


def _defined_empty(ext_type: 'Enum_ExtensionType', msg_type: 'Enum_HandshakeType', *, dtls: 'bool') -> 'bool':
    """Whether the RFC of ``ext_type`` defines its ``extension_data`` empty in ``msg_type``.

    Args:
        ext_type: Extension type.
        msg_type: Handshake message carrying the extension.
        dtls: Whether the record is DTLS's.

    Returns:
        Whether the structure the type's schema names for ``msg_type`` with
        :data:`~pcapkit.utilities.config.MIMIC` unset is
        :class:`~pcapkit.protocols.application.ssl.schema.Empty`.

    """
    structures = getattr(Schema_Extension.registry.get(ext_type), '__structure__', None)
    if structures is None or (structures.dtls_only and not dtls):
        return False
    return structures.rfc.get(int(msg_type)) is Schema_Empty


def _read_hpke_cipher_suite(suite: 'Schema_HpkeSymmetricCipherSuite') -> 'Data_HpkeSymmetricCipherSuite':
    """Read one ``HpkeSymmetricCipherSuite`` (:rfc:`9849#section-4`).

    Args:
        suite: Parsed cipher suite schema.

    Returns:
        The cipher suite.

    """
    return Data_HpkeSymmetricCipherSuite(kdf_id=suite.kdf_id, aead_id=suite.aead_id)


def _make_hpke_cipher_suite(proto: 'SSL', suite: 'Data_HpkeSymmetricCipherSuite') -> 'Schema_HpkeSymmetricCipherSuite':  # pylint: disable=line-too-long
    """Make one ``HpkeSymmetricCipherSuite`` -- the inverse of :func:`_read_hpke_cipher_suite`.

    Each identifier is a member of its enumeration or an :class:`int` code.

    Raises:
        ProtocolError: If an identifier is not an :class:`int` that fits in
            two octets.

    """
    return Schema_HpkeSymmetricCipherSuite(
        kdf_id=proto._make_index(suite.kdf_id, Enum_HpkeKdfId, bits=16,  # pylint: disable=protected-access
                                 name='encrypted_client_hello.kdf_id'),
        aead_id=proto._make_index(suite.aead_id, Enum_HpkeAeadId, bits=16,  # pylint: disable=protected-access
                                  name='encrypted_client_hello.aead_id'),
    )


def _read_ech_config(config: 'Schema_ECHConfig') -> 'Data_ECHConfig':
    """Read one ``ECHConfig`` (:rfc:`9849#section-4`).

    Structure of ``ECHConfig``:

    .. code-block:: text

       opaque HpkePublicKey<1..2^16-1>;
       uint16 HpkeKemId;
       uint16 HpkeKdfId;
       uint16 HpkeAeadId;
       uint16 ECHConfigExtensionType;

       struct {
           HpkeKdfId kdf_id;
           HpkeAeadId aead_id;
       } HpkeSymmetricCipherSuite;

       struct {
           uint8 config_id;
           HpkeKemId kem_id;
           HpkePublicKey public_key;
           HpkeSymmetricCipherSuite cipher_suites<4..2^16-4>;
       } HpkeKeyConfig;

       struct {
           ECHConfigExtensionType type;
           opaque data<0..2^16-1>;
       } ECHConfigExtension;

       struct {
           HpkeKeyConfig key_config;
           uint8 maximum_name_length;
           opaque public_name<1..255>;
           ECHConfigExtension extensions<0..2^16-1>;
       } ECHConfigContents;

       struct {
           uint16 version;
           uint16 length;
           select (ECHConfig.version) {
             case 0xfe0d: ECHConfigContents contents;
           }
       } ECHConfig;

    Args:
        config: Parsed configuration schema.

    Returns:
        The configuration, its ``contents`` the raw octets for a version other
        than ``0xFE0D``.

    """
    contents = config.contents
    if isinstance(contents, bytes):
        return Data_ECHConfig(version=config.version, contents=contents)
    key_config = Data_HpkeKeyConfig(
        config_id=contents.config_id, kem_id=contents.kem_id, public_key=contents.public_key,
        cipher_suites=tuple(map(_read_hpke_cipher_suite, contents.cipher_suites)),
    )
    return Data_ECHConfig(version=config.version, contents=Data_ECHConfigContents(
        key_config=key_config, maximum_name_length=contents.maximum_name_length,
        public_name=contents.public_name,
        extensions=tuple(Data_ECHConfigExtension(type=ext.type, data=ext.data) for ext in contents.extensions),
    ))


def _make_ech_config(proto: 'SSL', config: 'Data_ECHConfig') -> 'Schema_ECHConfig':
    """Make one ``ECHConfig`` -- the inverse of :func:`_read_ech_config`.

    ``contents`` given as octets is written as it is, whatever the version. The
    HPKE identifiers are each a member of its enumeration or an :class:`int` code.

    Raises:
        ProtocolError: If an HPKE identifier is not an :class:`int` that fits
            in two octets.

    """
    contents = config.contents
    if isinstance(contents, bytes):
        return Schema_ECHConfig(version=config.version, length=len(contents), contents=contents)
    key = contents.key_config
    suites = [_make_hpke_cipher_suite(proto, suite) for suite in key.cipher_suites]
    extensions = [Schema_ECHConfigExtension(type=ext.type, length=len(ext.data), data=ext.data)
                  for ext in contents.extensions]
    body = Schema_ECHConfigContents(
        config_id=key.config_id,
        kem_id=proto._make_index(key.kem_id, Enum_HpkeKemId, bits=16,  # pylint: disable=protected-access
                                 name='encrypted_client_hello.kem_id'),
        public_key_length=len(key.public_key),
        public_key=key.public_key, cipher_suites_length=_items_length(proto, suites), cipher_suites=suites,
        maximum_name_length=contents.maximum_name_length, public_name_length=len(contents.public_name),
        public_name=contents.public_name, extensions_length=_items_length(proto, extensions),
        extensions=extensions,
    )
    return Schema_ECHConfig(version=config.version, length=_items_length(proto, (body,)), contents=body)


def _hello_type(random: 'bytes') -> 'Enum_HandshakeType':
    """The message a ``ServerHello`` with ``random`` is: a ``HelloRetryRequest``
    for :data:`~pcapkit.protocols.application.ssl.const._HRR_RANDOM`, a
    ``ServerHello`` otherwise."""
    if random == _HRR_RANDOM:
        return cast('Enum_HandshakeType', Enum_HandshakeType.hello_retry_request)
    return cast('Enum_HandshakeType', Enum_HandshakeType.server_hello)


def _tls_handshake_tiles(fragment: 'bytes') -> 'bool':
    """Whether ``fragment`` is tiled exactly by handshake-message headers.

    Once keys are derived a ``handshake`` record carries ciphertext, and its
    header does not say so. A cleartext fragment is a whole number of
    ``msg_type``/``length``-framed messages; ciphertext almost never is.

    Args:
        fragment: Record fragment, i.e. the candidate handshake messages.

    Returns:
        Whether the walk lands exactly on the end of ``fragment``.

    Notes:
        A heuristic: ciphertext that happens to tile is decoded, and a
        message split across records is not. Keeping a cleartext message
        opaque loses nothing; decoding ciphertext would fabricate messages.

    """
    pos = 0
    total = len(fragment)
    while pos < total:
        if total - pos < 4:
            return False
        pos += 4 + int.from_bytes(fragment[pos + 1:pos + 4], 'big')
    return pos == total


#: The extension type each ``extension_data`` data model :func:`_extension_rules`
#: checks is the shipped decoding of.
_RULED_TYPES = {
    Data_ServerNameList: Enum_ExtensionType.server_name,
    Data_CertificateStatusRequest: Enum_ExtensionType.status_request,
    Data_CertificateStatus: Enum_ExtensionType.status_request,
    Data_NamedGroupList: Enum_ExtensionType.supported_groups,
    Data_ECPointFormatList: Enum_ExtensionType.ec_point_formats,
    Data_SignatureSchemeList: Enum_ExtensionType.signature_algorithms,
    Data_ProtocolNameList: Enum_ExtensionType.application_layer_protocol_negotiation,
    Data_CertificateStatusRequestListV2: Enum_ExtensionType.status_request_v2,
    Data_SignedCertificateTimestampList: Enum_ExtensionType.signed_certificate_timestamp,
    Data_Padding: Enum_ExtensionType.padding,
    Data_CertificateCompressionAlgorithms: Enum_ExtensionType.compress_certificate,
    Data_RecordSizeLimit: Enum_ExtensionType.record_size_limit,
    Data_OfferedPsks: Enum_ExtensionType.pre_shared_key,
    Data_SupportedVersionsClientHello: Enum_ExtensionType.supported_versions,
    Data_Cookie: Enum_ExtensionType.cookie,
    Data_PskKeyExchangeModes: Enum_ExtensionType.psk_key_exchange_modes,
    Data_KeyShareClientHello: Enum_ExtensionType.key_share,
    Data_KeyShareServerHello: Enum_ExtensionType.key_share,
    Data_ECHClientHelloOuter: Enum_ExtensionType.encrypted_client_hello,
    Data_ECHEncryptedExtensions: Enum_ExtensionType.encrypted_client_hello,
}  # type: dict[Type[Any], Enum_ExtensionType | int]

#: The ``extension_data`` vectors whose RFC bound only an empty one breaks, as
#: ``(data model, field, flagged_by)``: :rfc:`9846#section-4.3.7`,
#: :rfc:`8422#section-5.1.2`, :rfc:`9846#section-4.3.3`, :rfc:`8879#section-3`,
#: :rfc:`9846#section-4.3.1`, :rfc:`9846#section-4.3.2` and :rfc:`9846#section-4.3.9`.
#: ``flagged_by`` is as :func:`_extension_rules` yields it.
_NONEMPTY = (
    (Data_NamedGroupList, 'named_group_list', _WIRESHARK),
    (Data_ECPointFormatList, 'ec_point_format_list', ()),
    (Data_SignatureSchemeList, 'supported_signature_algorithms', _WIRESHARK),
    (Data_CertificateCompressionAlgorithms, 'algorithms', _WIRESHARK),
    (Data_SupportedVersionsClientHello, 'versions', _WIRESHARK),
    (Data_Cookie, 'cookie', _WIRESHARK),
    (Data_PskKeyExchangeModes, 'ke_modes', _WIRESHARK),
)  # type: tuple[tuple[Type[Any], str, tuple[str, ...]], ...]


def _extension_rules(ext_type: 'Enum_ExtensionType', data: 'Any', *,
                     ends_hello: 'bool' = False) -> 'Iterator[tuple[str, tuple[str, ...], tuple[str, ...]]]':
    """The vector bounds and value rules a decoded ``extension_data`` breaks.

    Each is a bound its RFC gives a vector, or a value rule, that the decoder
    reads past, as :meth:`SSL._read_tls_extensions` reports them.

    Args:
        ext_type: Extension type.
        data: A decoded ``extension_data``. One that is not the shipped decoding
            of ``ext_type``, as :data:`_RULED_TYPES` has it, breaks none.
        ends_hello: Whether the extension ends a ``ClientHello``, past which
            Wireshark's JA4 fingerprint reads an empty first ``ProtocolName``.

    Yields:
        What is wrong, once per offending field; the engines of
        :meth:`SSL._mimic` that refuse it; and those that read it on but flag
        it, as Wireshark's dissector for the type does where it reads the
        vector through ``ssl_add_vector`` with the RFC's bound (:issue:`3316`).

    """
    if _RULED_TYPES.get(type(data)) != ext_type:
        return
    if isinstance(data, Data_ServerNameList):  # RFC 6066, section 3
        names = data.server_name_list
        if not names:
            yield 'invalid server_name_list: empty', (), _WIRESHARK
        if any(not name.name for name in names):
            yield 'invalid HostName: empty', (), _WIRESHARK
        if sum(name.name_type == _HOST_NAME for name in names) > 1:
            yield 'invalid server_name_list: more than one host_name', (), ()
    elif isinstance(data, Data_CertificateStatusRequest):  # RFC 6066, section 8
        responders = getattr(data.request, 'responder_id_list', ())
        # NOTE: a list kept as its octets holds no ResponderID to check (#3336).
        if not isinstance(responders, bytes) and any(not responder for responder in responders):
            yield 'invalid ResponderID: empty', (), ()
    elif isinstance(data, Data_CertificateStatus):  # RFC 6066, section 8; RFC 6961, section 2.2
        if isinstance(data.response, bytes) and not data.response:
            yield 'invalid OCSPResponse: empty', (), _WIRESHARK
        elif isinstance(data.response, Data_OCSPResponseList) and not data.response.ocsp_response_list:
            yield 'invalid ocsp_response_list: empty', (), _WIRESHARK
    elif isinstance(data, Data_ProtocolNameList):  # RFC 7301, section 3.1
        if any(not name for name in data.protocol_name_list):
            # NOTE: ssl_dissect_hnd_hello_ext_alpn reads the first name's first octet for JA4, so an
            # empty one ending a ClientHello is read past its end, which throws (#3316).
            alone = ends_hello and tuple(data.protocol_name_list) == (b'',)
            yield 'invalid ProtocolName: empty', _WIRESHARK if alone else (), _WIRESHARK
        if sum(1 + len(name) for name in data.protocol_name_list) < 2:
            yield 'invalid protocol_name_list: shorter than 2 octets', (), _WIRESHARK
    elif isinstance(data, Data_CertificateStatusRequestListV2):  # RFC 6961, section 2.2
        if not data.certificate_status_req_list:
            yield 'invalid certificate_status_req_list: empty', (), _WIRESHARK
    elif isinstance(data, Data_SignedCertificateTimestampList):  # RFC 6962, section 3.3
        if not data.sct_list:
            yield 'invalid sct_list: empty', (), _WIRESHARK
        if any(not sct for sct in data.sct_list):
            yield 'invalid SerializedSCT: empty', (), _WIRESHARK
    elif isinstance(data, Data_Padding):  # RFC 7685, section 3
        if data.padding.strip(b'\x00'):
            yield 'invalid padding: not all zeros', (), ()
    elif isinstance(data, Data_RecordSizeLimit):  # RFC 8449, section 4
        if data.record_size_limit < _RECORD_SIZE_LIMIT_MIN:
            yield f'invalid record_size_limit: {data.record_size_limit}, below {_RECORD_SIZE_LIMIT_MIN}', (), ()
    elif isinstance(data, Data_OfferedPsks):  # RFC 9846, section 4.3.11
        if sum(6 + len(item.identity) for item in data.identities) < 7:
            yield 'invalid identities: shorter than 7 octets', (), _WIRESHARK
        if any(not item.identity for item in data.identities):
            yield 'invalid identity: empty', (), _WIRESHARK
        if any(len(binder) < 32 for binder in data.binders):
            yield 'invalid PskBinderEntry: shorter than 32 octets', (), _WIRESHARK
        if sum(1 + len(binder) for binder in data.binders) < 33:
            yield 'invalid binders: shorter than 33 octets', (), _WIRESHARK
    elif isinstance(data, (Data_KeyShareClientHello, Data_KeyShareServerHello)):  # RFC 9846, section 4.3.8
        shares = data.client_shares if isinstance(data, Data_KeyShareClientHello) else (data.server_share,)
        empty = {int(share.group) for share in shares if not share.key_exchange}
        if empty:
            yield 'invalid key_exchange: empty', ('scapy',) if empty & _SCAPY_CURVES else (), _WIRESHARK
        declared = replay_declared(data) if isinstance(data, Data_KeyShareServerHello) else None
        if declared is not None:
            # NOTE: ssl_end_vector flags the octets after the entry with malformed_trailing_data,
            # and Scapy reads them on as the record's next message (#3443, #3474).
            size = len(declared) - 4 - len(shares[0].key_exchange)
            unit = 'octet' if size == 1 else 'octets'
            yield f'invalid extension_data: {size} {unit} after server_share', (), _WIRESHARK
    elif isinstance(data, Data_ECHClientHelloOuter):  # RFC 9849, section 5
        if not data.payload:
            yield 'invalid payload: empty', (), ()
    elif isinstance(data, Data_ECHEncryptedExtensions):  # RFC 9849, section 4
        if not data.retry_configs:
            yield 'invalid ECHConfigList: empty', (), _WIRESHARK
        contents = [item.contents for item in data.retry_configs if not isinstance(item.contents, bytes)]
        if any(not item.key_config.public_key for item in contents):
            yield 'invalid HpkePublicKey: empty', (), ()
        if any(not item.key_config.cipher_suites for item in contents):
            yield 'invalid cipher_suites: shorter than 4 octets', (), _WIRESHARK
        if any(not item.public_name for item in contents):
            yield 'invalid public_name: empty', (), ()
    else:
        for (klass, field, flagged_by) in _NONEMPTY:
            if isinstance(data, klass) and not getattr(data, field):
                yield f'invalid {field}: empty', (), flagged_by


#: The ``extension_data`` structures of a list of two-octet items, which an odd
#: number of octets holds no whole number of: ``SupportedVersions`` of a
#: ``ClientHello`` (:rfc:`9846#section-4.3.1`), ``NamedGroupList``
#: (:rfc:`9846#section-4.3.7`) and ``SignatureSchemeList`` (:rfc:`9846#section-4.3.3`).
_PAIRED = frozenset({Schema_SupportedVersionsClientHello, Schema_NamedGroupList, Schema_SignatureSchemeList})


def _leading_field(layout: 'Type[Schema]') -> 'Optional[tuple[str, int, Optional[str]]]':
    """The number field or fixed-length opaque an ``extension_data`` structure opens with,
    as ``ECHHelloRetryRequest``'s ``confirmation[8]`` (:rfc:`9849#section-5`, :issue:`3518`).

    Args:
        layout: The structure.

    Returns:
        The name of the field, or of the structure field holding it; its
        length; and, where it is the length of a vector, the vector's name.
        :data:`None` where the structure opens with neither.

    """
    fields = list(layout.__fields__.items())
    if not fields:
        return None
    name, field = fields[0]
    if isinstance(field, SchemaField):
        inner = _leading_field(field.schema)
        return None if inner is None else (name, inner[1], None)
    if isinstance(field, BytesField):
        fixed = field._length_callback is None  # pylint: disable=protected-access
        return (name, field.length, None) if fixed else None
    if not isinstance(field, NumberField):
        return None
    vector = fields[1][0] if len(fields) > 1 and (name == 'length' or name.endswith('_length')) else None
    return name, field.length, vector


def _fixed_width(layout: 'Type[Schema]') -> 'Optional[int]':
    """The width of an ``extension_data`` structure made only of fixed-width fields, as a
    ``ServerHello``'s ``supported_versions`` (:rfc:`9846#section-4.3.1`, :issue:`3526`).

    Args:
        layout: The structure.

    Returns:
        The sum of its fields' widths, or :data:`None` where one of them is
        not fixed, as a vector or a conditional field.

    """
    width = 0
    for field in layout.__fields__.values():
        opaque = isinstance(field, BytesField) and field._length_callback is None  # pylint: disable=protected-access
        if not (opaque or isinstance(field, NumberField)):
            return None
        width += field.length
    return width


def _vectors(layout: 'Type[Schema]') -> 'tuple[tuple[str, int, int, bool], ...]':
    """The vectors an ``extension_data`` structure's fixed fields lead to, in turn.

    Args:
        layout: The structure.

    Returns:
        Each vector's name; the octets of fixed fields between its length and
        the vector before it, or the structure's start; that length's width;
        and whether the vector ends the structure. They stop at a field of
        another kind, as a conditional one, and after a structure field.

    """
    fields = list(layout.__fields__.items())
    found = []  # type: list[tuple[str, int, int, bool]]
    gap = index = 0
    while index < len(fields):
        name, field = fields[index]
        if isinstance(field, SchemaField):
            inner = list(_vectors(field.schema))
            if inner:
                vector, at, width, ends = inner[0]
                inner[0] = vector, gap + at, width, ends
                vector, at, width, ends = inner[-1]
                inner[-1] = vector, at, width, ends and index == len(fields) - 1
            return tuple(found + inner)
        if not isinstance(field, NumberField):
            break
        if (name == 'length' or name.endswith('_length')) and index + 1 < len(fields):
            found.append((fields[index + 1][0], gap, field.length, index + 2 == len(fields)))
            gap, index = 0, index + 2
        else:
            gap, index = gap + field.length, index + 1
    return tuple(found)


def _ech_past(octets: 'bytes') -> 'bool':
    """Whether Wireshark's ``ssl_dissect_hnd_hello_ext_ech`` reads an ``ECHClientHello``
    past ``octets``, as it reads a ``type`` and an ``outer`` one's ``enc`` and
    ``payload`` unbounded by the body (:file:`epan/dissectors/packet-tls-utils.c`).

    Args:
        octets: The octets from the ``type`` on, to the end of the hello.

    Returns:
        Whether it reads past them, where they throw.

    """
    if not octets:
        return True
    if octets[0]:  # not an outer one
        return False
    if len(octets) < 8:
        return True
    end = 8 + int.from_bytes(octets[6:8], 'big')
    return end + 2 > len(octets) or end + 2 + int.from_bytes(octets[end:end + 2], 'big') > len(octets)


def _short_rules(ext_type: 'Enum_ExtensionType', msg_type: 'Enum_HandshakeType', data: 'bytes', *,
                 dtls: 'bool', after: 'bytes') -> 'Iterator[tuple[str, tuple[str, ...], tuple[str, ...]]]':
    """The rules an ``extension_data`` kept as its octets breaks by its length alone.

    Its structure is the one :data:`~pcapkit.utilities.config.MIMIC` reads it
    by. A body of under two octets is too short for a structure opening with a
    two-octet field, and one shorter than the fixed field its structure opens
    with is too short for it, as an empty ``status_request`` or
    ``encrypted_client_hello`` in a ``ClientHello`` (:rfc:`6066#section-8`,
    :rfc:`9849#section-5`) or a ``NewSessionTicket``'s ``early_data`` of under
    4 octets (:rfc:`9846#section-4.3.10`, :issue:`3509`). One longer than a
    structure of fixed-width fields alone holds octets after it, on which a
    receiver aborts the handshake with ``decode_error``
    (:rfc:`9846#section-4.3`, :rfc:`9846#section-6.2`), as after a
    ``ServerHello``'s ``selected_version`` or ``selected_identity``
    (:rfc:`9846#section-4.3.1`, :rfc:`9846#section-4.3.11`) or a
    ``record_size_limit`` (:rfc:`8449#section-4`, :issue:`3526`). So a
    ``HelloRetryRequest``'s ``encrypted_client_hello`` breaks one of the two
    unless it holds exactly the 8 octets of its ``confirmation``
    (:rfc:`9849#section-5`), as a client aborting the handshake on any other
    length has it (:rfc:`9849#section-6.1.4`, :issue:`3518`). A list of two-octet
    items with an odd number of octets holds no whole number of them. Each
    vector its fixed fields lead to (:func:`_vectors`) in turn has its length
    cut by the body, or that length runs past the body, or leaves octets after
    a vector ending the structure (:rfc:`9846#section-3.4`, :issue:`3490`), as
    ``OfferedPsks``'s ``binders`` after its ``identities``
    (:rfc:`9846#section-4.3.11`, :issue:`3509`).

    Args:
        ext_type: Extension type.
        msg_type: Handshake message carrying the extension.
        data: The ``extension_data`` octets.
        dtls: Whether the record is DTLS's.
        after: The octets of the extension list after the extension.

    Yields:
        What is wrong; the engines of :meth:`SSL._mimic` that refuse it; and
        those that read it on but flag it.

    """
    structures = getattr(Schema_Extension.registry.get(ext_type), '__structure__', None)
    layout = None if structures is None else structures.layout(msg_type, dtls=dtls)
    lead = None if layout is None else _leading_field(layout)
    if layout is None or lead is None:
        return
    name, size, vector = lead
    if len(data) < size and (vector is None or size == 2):
        # NOTE: ssl_add_vector flags a cut length; a field read past the extension list, which Wireshark
        # bounds, throws, as an ECHClientHello read past it does (#3447, #3509, #3518).
        wireshark = () if not data and ext_type in _WIRESHARK_EMPTY_READ else _WIRESHARK
        # NOTE: Scapy's class fails on a body that cuts a field, and its MayEnd length ends an empty one.
        refused_by = ('scapy',) if data else ()
        if vector is None:
            past = _ech_past(after) if layout is Schema_ECHClientHello else len(data) + len(after) < size
            unit = 'octet' if size == 1 else 'octets'
            yield f'invalid {name}: shorter than {size} {unit}', refused_by + (wireshark if past else ()), wireshark
        else:
            yield f'invalid {vector}: length cut', refused_by, wireshark
        return
    width = _fixed_width(layout)
    if width is not None and len(data) > width:
        # NOTE: ssl_end_vector flags the octets after a structure of fixed-width fields alone, and Scapy's
        # class reads them as its payload (#3518, #3526).
        left, last = len(data) - width, list(layout.__fields__)[-1]
        yield f'invalid extension_data: {left} {"octet" if left == 1 else "octets"} after {last}', (), _WIRESHARK
        return
    pos = 0
    for vector, gap, width, ends in _vectors(layout):
        offset = pos + gap
        # NOTE: Wireshark reads such a type's length and vector on past the body, throwing past its list;
        # ssl_add_vector and ssl_end_vector flag the others' (#3490).
        octets = data[offset:] + after
        past = ext_type in _WIRESHARK_UNBOUNDED and (not octets or 1 + octets[0] > len(octets))
        wireshark = _WIRESHARK if past else ()
        if len(data) < offset + width:
            yield f'invalid {vector}: length cut', wireshark, _WIRESHARK
            return
        length = int.from_bytes(data[offset:offset + width], 'big')
        left = len(data) - offset - width
        # NOTE: Scapy reads as many of the length's octets as the body holds, failing on half an item (#3490).
        scapy = ('scapy',) if layout in _PAIRED and min(length, left) % 2 else ()
        if length > left:
            unit = 'octet' if left == 1 else 'octets'
            yield f'invalid {vector}: length {length} runs past the {left} {unit} left', scapy + wireshark, _WIRESHARK
            return
        if length < left and ends:
            unit = 'octet' if left - length == 1 else 'octets'
            yield f'invalid extension_data: {left - length} {unit} after {vector}', scapy, _WIRESHARK
            return
        if scapy:
            yield f'invalid {vector}: an odd number of octets', scapy, _WIRESHARK
            return
        pos = offset + width + length


def _ech_cipher_suites_lengths(data: 'bytes') -> 'Iterator[int]':
    """The ``cipher_suites`` length of each version ``0xFE0D`` config in a raw ``ECHConfigList``.

    The list is walked as far as its framing holds (:rfc:`9849#section-4`), for
    a body :meth:`SSL._read_tls_extensions` kept raw.

    Args:
        data: An ``ECHEncryptedExtensions`` body.

    Yields:
        The length of each config's ``cipher_suites``, where its octets hold it.

    """
    end = min(len(data), 2 + int.from_bytes(data[:2], 'big'))
    pos = 2
    while pos + 4 <= end:
        version = int.from_bytes(data[pos:pos + 2], 'big')
        length = int.from_bytes(data[pos + 2:pos + 4], 'big')
        contents = data[pos + 4:min(end, pos + 4 + length)]
        pos += 4 + length
        # config_id, kem_id and the public key's length, then the key, then the suites' length
        key_end = 5 + int.from_bytes(contents[3:5], 'big')
        if version == _ECH_CONFIG_VERSION and len(contents) >= key_end + 2:
            yield int.from_bytes(contents[key_end:key_end + 2], 'big')


#: Cached |cryptography|_ modules, see :func:`_load_cryptography`. It is
#: :data:`NotImplemented` before the import is attempted and :data:`None` once
#: it has failed, so a missing dependency is not retried on every key.
_CRYPTO = NotImplemented  # type: Any


def _load_cryptography() -> 'Optional[types.SimpleNamespace]':
    """Load the optional |cryptography|_ modules Scapy imports a ``key_exchange`` with.

    Returns:
        The modules, by name, and ``unsupported`` the exception of a curve the
        backend lacks; or :data:`None` when |cryptography|_ is not installed.

    """
    global _CRYPTO  # pylint: disable=global-statement

    if _CRYPTO is NotImplemented:
        try:
            # pylint: disable=import-outside-toplevel
            from cryptography.exceptions import UnsupportedAlgorithm
            from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519
        except ImportError:
            _CRYPTO = None
        else:
            _CRYPTO = types.SimpleNamespace(ec=ec, x448=x448, x25519=x25519, unsupported=UnsupportedAlgorithm)
    return _CRYPTO


def _scapy_imports(group: 'int', key: 'bytes') -> 'bool':
    """Whether Scapy 2.8.0's ``_tls_named_groups_import`` imports ``key`` as a public key of ``group``.

    It imports a key of a curve :data:`~pcapkit.protocols.application.ssl.const._SCAPY_CURVE_NAMES`
    names through |cryptography|_, and of no other group a failure can come from
    (:file:`scapy/layers/tls/crypto/groups.py`). An X25519 or X448 key passes
    where the backend lacks the curve, as ``crypto_valid_advanced`` then skips
    its import. Every key passes where |cryptography|_ is missing, a
    conservative choice: Scapy then dissects no TLS record at all, failing on
    the ``HMAC`` it lacks (:file:`scapy/layers/tls/crypto/h_mac.py`), so there
    is no reading to follow.

    Args:
        group: ``NamedGroup`` of the key.
        key: Its ``key_exchange``.

    Returns:
        Whether the import passes, or is skipped.

    """
    name = _SCAPY_CURVE_NAMES.get(group)
    crypto = _load_cryptography()
    if name is None or crypto is None:
        return True
    try:
        if name == 'x25519':
            crypto.x25519.X25519PublicKey.from_public_bytes(key)
        elif name == 'x448':
            crypto.x448.X448PublicKey.from_public_bytes(key)
        else:
            curve = crypto.ec._CURVE_TYPES[name]  # pylint: disable=protected-access
            crypto.ec.EllipticCurvePublicKey.from_encoded_point(curve() if isinstance(curve, type) else curve, key)
    except crypto.unsupported:
        return name in ('x25519', 'x448')
    except Exception:  # pylint: disable=broad-except
        return False
    return True


def _scapy_unread(ext_type: 'Enum_ExtensionType', msg_type: 'Enum_HandshakeType', data: 'Any') -> 'Optional[str]':
    """What Scapy 2.8.0's class for a TLS hello's ``server_name``, ``key_share`` or
    ``pre_shared_key`` fails on, so that ``_TLSMsgListField.m2i`` keeps the hello
    as ``Raw`` (:file:`scapy/layers/tls/record.py`).

    ``Field.getfield`` reads a length or field past the body (:file:`scapy/fields.py`);
    ``TLS_Ext_KeyShare_SH`` reads no ``server_share`` from no octets;
    ``TLS_Ext_KeyShare_CH`` fails on the ``Raw`` item ``PacketListField.getfield``
    keeps the rest of ``client_shares`` as, from an entry of under 4 octets or one
    whose key :func:`_scapy_imports` refuses; and ``KeyShareEntry`` fails on such
    a key (:file:`scapy/layers/tls/extensions.py`,
    :file:`scapy/layers/tls/keyexchange_tls13.py`).

    Args:
        ext_type: Extension type.
        msg_type: Handshake message carrying the extension.
        data: The decoded ``extension_data``, or its octets.

    Returns:
        What is wrong, or :data:`None` where Scapy reads the body.

    """
    client = msg_type == Enum_HandshakeType.client_hello
    retry = msg_type == Enum_HandshakeType.hello_retry_request
    server = msg_type == Enum_HandshakeType.server_hello
    if isinstance(data, (Data_KeyShareClientHello, Data_KeyShareServerHello)):
        shares = data.client_shares if isinstance(data, Data_KeyShareClientHello) else (data.server_share,)
        # NOTE: an empty key of a curve is _extension_rules' to report.
        if any(share.key_exchange and not _scapy_imports(int(share.group), share.key_exchange) for share in shares):
            return 'invalid key_exchange: not a public key of its group'
        return None
    if not isinstance(data, bytes):
        return None
    size = len(data)
    if ext_type == Enum_ExtensionType.server_name:
        return 'invalid server_name_list: one octet' if size == 1 and (client or retry) else None
    if ext_type == Enum_ExtensionType.pre_shared_key:
        if client and size < 2:
            return 'invalid identities: length cut'
        if client and size - 2 - min(int.from_bytes(data[:2], 'big'), size - 2) < 2:
            return 'invalid binders: length cut'
        return 'invalid selected_identity: shorter than 2 octets' if (server or retry) and size < 2 else None
    if ext_type != Enum_ExtensionType.key_share:
        return None
    if retry:
        return 'invalid selected_group: shorter than 2 octets' if size < 2 else None
    if server and size < 4:
        return 'invalid server_share: shorter than 4 octets' if size else 'invalid server_share: empty'
    if server:
        key = data[4:4 + int.from_bytes(data[2:4], 'big')]
        return None if _scapy_imports(int.from_bytes(data[:2], 'big'), key) else \
            'invalid key_exchange: not a public key of its group'
    if not client:
        return None
    if size < 2:
        return 'invalid client_shares: length cut'
    rest = data[2:2 + int.from_bytes(data[:2], 'big')]
    while rest:
        if len(rest) < 4:
            return 'invalid KeyShareEntry: shorter than 4 octets'
        end = 4 + int.from_bytes(rest[2:4], 'big')
        if not _scapy_imports(int.from_bytes(rest[:2], 'big'), rest[4:end]):
            return 'invalid key_exchange: not a public key of its group'
        rest = rest[end:]
    return None


def _read_extension(proto: 'SSL', ext_type: 'Enum_ExtensionType', ext_data: 'bytes', *,
                    msg_type: 'Enum_HandshakeType') -> 'Data_ExtensionData | bytes':
    """Read an ``extension_data`` by the schema and the parser registered for its type.

    Args:
        proto: Protocol reading the extension.
        ext_type: Extension type.
        ext_data: ``extension_data`` octets.
        msg_type: Handshake message carrying the extension.

    Returns:
        The decoded ``extension_data``, or ``ext_data`` where its schema or parser
        rejects it (:meth:`SSL._read_tls_extensions`), but for a ``ServerHello``'s
        ``key_share`` read from its ``KeyShareEntry`` (:func:`_read_server_share`).

    """
    # pylint: disable=protected-access
    name = proto._lookup_registry(proto.__extension__, ext_type)
    if isinstance(name, str):
        meth = cast('ExtensionParser', getattr(proto, f'_read_ext_{name}', proto._read_ext_unknown))
    else:
        meth = name[0]
    try:
        # NOTE: a rejected body is kept raw below, so its ProtocolError is
        # quiet, whoever raised it, as EnumLookup.get's misses are (#1845).
        with CaughtByCaller(ProtocolError):
            schema = proto._read_ext_schema(ext_type, ext_data, msg_type=msg_type)
            return meth(ext_type, schema, msg_type=msg_type)
    except ProtocolError:
        share = _read_server_share(proto, ext_type, ext_data, msg_type=msg_type)
        return ext_data if share is None else share


def _read_server_share(proto: 'SSL', ext_type: 'Enum_ExtensionType', ext_data: 'bytes', *,
                       msg_type: 'Enum_HandshakeType') -> 'Optional[Data_KeyShareServerHello]':
    """A ``ServerHello``'s ``key_share`` holding octets after its ``KeyShareEntry``, read
    from the entry alone, as no ``KeyShareServerHello`` reads them (:rfc:`9846#section-4.3.8`,
    :issue:`3474`).

    The share keeps all of ``ext_data`` as ``__declared__``
    (:func:`~pcapkit.corekit.schema.declared_length.keep_declared`), which a rebuild
    writes, and :meth:`SSL._check_extension` reports the octets after the entry.

    Args:
        proto: Protocol reading the extension.
        ext_type: Extension type.
        ext_data: ``extension_data`` octets.
        msg_type: Handshake message carrying the extension.

    Returns:
        The share; or :data:`None` where ``ext_data`` is no ``ServerHello``'s
        ``key_share`` with octets after its entry, or the entry reads as no
        ``KeyShareServerHello``.

    """
    if ext_type != Enum_ExtensionType.key_share or msg_type != Enum_HandshakeType.server_hello or len(ext_data) < 4:
        return None
    end = 4 + int.from_bytes(ext_data[2:4], 'big')
    if end >= len(ext_data):
        return None
    share = _read_extension(proto, ext_type, ext_data[:end], msg_type=msg_type)
    return keep_declared(share, ext_data) if isinstance(share, Data_KeyShareServerHello) else None


def _reread_extension(proto: 'SSL', ext_type: 'Enum_ExtensionType', kind: 'Type[Data_ExtensionData]',
                      ext_data: 'bytes', *, msg_type: 'Enum_HandshakeType') -> 'Data_ExtensionData':
    """Read an ``extension_data`` as :func:`_read_extension` does, as the data model ``kind``.

    Args:
        proto: Protocol reading the extension.
        ext_type: Extension type.
        kind: The data model the octets are to read as.
        ext_data: ``extension_data`` octets.
        msg_type: Handshake message carrying the extension.

    Returns:
        The decoded ``extension_data``.

    Raises:
        ProtocolError: If it reads as other than ``kind``.

    .. versionadded:: 1.10.0

    """
    data = _read_extension(proto, ext_type, ext_data, msg_type=msg_type)
    if not isinstance(data, kind):
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] reads as no {kind.__name__}')
    return data


def _reread_status_request(proto: 'SSL', ext_type: 'Enum_ExtensionType', code: 'int', request: 'bytes', *,
                           msg_type: 'Enum_HandshakeType') -> 'Data_OCSPStatusRequest':
    """Read the octets of an ``OCSPStatusRequest`` as the ``status_request`` of ``code`` they close reads them.

    Args:
        proto: Protocol reading the extension.
        ext_type: Extension type.
        code: The ``status_type``.
        request: Octets of the request.
        msg_type: Handshake message carrying the extension.

    Returns:
        The request.

    .. versionadded:: 1.10.0

    """
    return cast('Data_CertificateStatusRequest', _reread_extension(
        proto, ext_type, Data_CertificateStatusRequest, bytes([code]) + request, msg_type=msg_type)).request


def _server_share_index(hello: 'Any') -> 'Optional[int]':
    """The index of the first ``key_share`` of ``hello``, where it is a TLS ``ServerHello``
    that is no ``HelloRetryRequest``, for :func:`_scapy_split` and :func:`_scapy_rejoin`."""
    if not isinstance(hello, Data_ServerHello) or _hello_type(hello.random) != Enum_HandshakeType.server_hello:
        return None
    return next((index for index, extension in enumerate(hello.extensions or ())
                 if int(extension.type) == Enum_ExtensionType.key_share), None)


def _with_extension(hello: 'Data_ServerHello', index: 'int', data: 'Data_ExtensionData | bytes') -> 'Data_ServerHello':
    """``hello`` with the ``extension_data`` of its extension at ``index`` replaced by ``data``."""
    extensions = cast('tuple[Data_Extension, ...]', hello.extensions)
    extension = Data_Extension(type=extensions[index].type, data=data)
    return Data_ServerHello(version=hello.version, random=hello.random, session_id=hello.session_id,
                            cipher_suite=hello.cipher_suite, compression_method=hello.compression_method,
                            extensions=(*extensions[:index], extension, *extensions[index + 1:]))


def _scapy_split(hello: 'Any') -> 'Optional[tuple[Data_ServerHello, bytes]]':
    """Scapy 2.8.0's reading of a TLS ``ServerHello`` whose first ``key_share`` holds octets
    after its ``KeyShareEntry``.

    ``TLS_Ext_KeyShare_SH`` reads its ``server_share`` from them all, and
    ``KeyShareEntry.extract_padding`` hands back those after the entry as padding,
    which ``_TLSMsgListField.getfield`` reads as the record's next message
    (:file:`scapy/layers/tls/keyexchange_tls13.py`, :file:`scapy/layers/tls/record.py`).
    The entry is read, and checked by :meth:`SSL._check_extension`, as under any
    value (:func:`_read_server_share`).

    Args:
        hello: A decoded handshake message body.

    Returns:
        The hello with that ``key_share`` of its entry alone, and the octets
        after the entry; or :data:`None` where Scapy reads no such octets.

    """
    index = _server_share_index(hello)
    share = None if index is None else hello.extensions[index].data
    declared = replay_declared(share)
    if not isinstance(share, Data_KeyShareServerHello) or declared is None:
        return None
    entry = Data_KeyShareServerHello(server_share=share.server_share)
    return _with_extension(hello, cast('int', index), entry), declared[4 + int.from_bytes(declared[2:4], 'big'):]


def _scapy_rejoin(proto: 'SSL', messages: 'Iterable[Any]') -> 'list[Any]':
    """Write each :class:`~pcapkit.protocols.application.ssl.data.ServerShareTail` right after
    a TLS ``ServerHello`` whose first ``key_share`` is a ``KeyShareServerHello`` back after
    that share's ``KeyShareEntry``, the inverse of :func:`_scapy_split`.

    Args:
        proto: Protocol making the messages.
        messages: TLS handshake messages, or already-encoded :obj:`bytes` per message.

    Returns:
        ``messages``, each such tail after a ``ServerHello`` whose first ``key_share`` is a
        ``KeyShareServerHello`` written into that ``key_share``. Any other item is kept.

    """
    joined = []  # type: list[Any]
    for message in messages:
        hello = getattr(joined[-1], 'body', None) if joined and isinstance(message, Data_ServerShareTail) else None
        index = _server_share_index(hello)
        if hello is None or index is None or not isinstance(hello.extensions[index].data, Data_KeyShareServerHello):
            joined.append(message)
            continue
        msg_type = cast('Enum_HandshakeType', Enum_HandshakeType.server_hello)
        entry = proto._make_tls_extensions(hello.extensions[index:index + 1],  # pylint: disable=protected-access
                                           msg_type=msg_type)[4:]
        joined[-1] = Data_Handshake(msg_type=joined[-1].msg_type, length=joined[-1].length,
                                    body=_with_extension(hello, index, entry + message.data))
    return joined


class SSL(Application[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """Umbrella base class for the SSL protocol family: the SSL versions, TLS and DTLS.

    - SSL 2.0 (:class:`~pcapkit.protocols.application.sslv2.protocol.SSLv2`) [draft-hickman-netscape-ssl-00]
    - Transport Layer Security, SSLv3 through TLS 1.3
      (:class:`~pcapkit.protocols.application.tls.protocol.TLS`) [:rfc:`6101`, :rfc:`5246`, :rfc:`9846`]
    - Datagram TLS, DTLS 1.0 through DTLS 1.3
      (:class:`~pcapkit.protocols.application.dtls.protocol.DTLS`) [:rfc:`4347`, :rfc:`6347`, :rfc:`9147`]

    These extensions decode, each only in the handshake messages its RFC
    defines it in, and ``connection_id`` only in a DTLS record
    (:rfc:`9146#section-10.2`), unless :data:`~pcapkit.utilities.config.MIMIC`
    is ``'wireshark'`` or ``'scapy'`` (below):

    .. list-table::
       :header-rows: 1

       * - Extension Type
         - Extension Parser
         - Extension Constructor
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.server_name`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_server_name`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_server_name`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.status_request`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_status_request`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_status_request`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.supported_groups`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_supported_groups`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_supported_groups`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.ec_point_formats`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_ec_point_formats`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_ec_point_formats`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.signature_algorithms`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_signature_algorithms`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_signature_algorithms`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.application_layer_protocol_negotiation`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_alpn`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_alpn`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.status_request_v2`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_status_request_v2`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_status_request_v2`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.signed_certificate_timestamp`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_signed_certificate_timestamp`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_signed_certificate_timestamp`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.padding`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_padding`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_padding`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.extended_main_secret`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_extended_main_secret`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_extended_main_secret`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.compress_certificate`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_compress_certificate`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_compress_certificate`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.record_size_limit`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_record_size_limit`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_record_size_limit`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.session_ticket`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_session_ticket`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_session_ticket`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.pre_shared_key`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_pre_shared_key`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_pre_shared_key`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.early_data`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_early_data`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_early_data`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.supported_versions`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_supported_versions`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_supported_versions`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.cookie`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_cookie`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_cookie`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.psk_key_exchange_modes`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_psk_key_exchange_modes`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_psk_key_exchange_modes`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.post_handshake_auth`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_post_handshake_auth`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_post_handshake_auth`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.key_share`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_key_share`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_key_share`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.connection_id`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_connection_id`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_connection_id`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.encrypted_client_hello`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_ech`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_ech`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.renegotiation_info`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_renegotiation_info`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_renegotiation_info`

    With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, each type
    decodes and builds, in either record layer, as its ``case`` in Wireshark's
    ``ssl_dissect_hnd_extension`` (:file:`epan/dissectors/packet-tls-utils.c`)
    reads it, in the messages that function reads extensions in: ``ClientHello``,
    ``ServerHello``, ``HelloRetryRequest``, ``NewSessionTicket``,
    ``EncryptedExtensions``, ``Certificate`` and ``CertificateRequest``
    (:ref:`mimic-mode-ssl`). Where its ``case`` reads nothing in a message, the
    extension is empty there, as ``ssl_end_vector`` flags any octet left, but
    for ``connection_id``, whose ``case`` reads past an empty body; a structure
    this module has no schema for keeps its octets. ``status_request_v2``
    decodes under this value alone, as :rfc:`9846#section-4.5.1.1` deprecates it.

    With :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, each type
    decodes and builds in a TLS record as the class Scapy's
    ``_ExtensionsField.m2i`` (:file:`scapy/layers/tls/extensions.py`) picks for
    it reads it, in the messages whose Scapy class reads an extension list: by
    type alone, but for ``key_share``, ``pre_shared_key``,
    ``supported_versions`` and ``early_data``, which it picks by ``msgtype``. A
    type it has no class for keeps its octets, and a DTLS record keeps the RFCs'
    messages, as Scapy dissects no DTLS (:ref:`mimic-mode-ssl`).

    Each schema's ``data`` in :mod:`pcapkit.protocols.application.ssl.schema`
    names its messages, and the parsers and constructors here document their
    RFCs'.

    GREASE values (:rfc:`8701`) are ``Reserved`` extension types with no
    decoder, so their bodies stay raw octets.

    A vector bound or value rule of an extension's RFC that its decoder reads
    past, such as an empty list, an empty ``ProtocolName`` or a
    ``record_size_limit`` below 64, warns on a parse and is refused on a
    construction (:meth:`_check_extension`, :ref:`rfc-conformance`).

    Each type's layout is the schema
    :class:`~pcapkit.protocols.application.ssl.schema.Extension` registers for
    it: a parser is handed the ``extension_data`` unpacked by that schema, and a
    constructor returns one.

    .. versionchanged:: 1.7.0

       Each extension decodes and builds through a schema of its own, in
       :mod:`pcapkit.protocols.application.ssl.schema` (:issue:`2833`).

    .. versionchanged:: 1.10.0

       With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``,
       ``connection_id`` decodes and builds in a TLS record (:issue:`3224`),
       each extension in the messages Wireshark reads it in
       (:issue:`3228`), and ``status_request`` of ``ocsp_multi`` as
       Wireshark reads it (:issue:`3274`), as does ``status_request_v2``
       (:issue:`3309`), each keeping a ``responder_id_list`` that is not
       ``ResponderID`` items as its octets (:issue:`3336`). With it at
       ``'scapy'``, each extension decodes in the messages Scapy reads it in
       (:issue:`3264`), a ``status_request``'s ``OCSPStatusRequest`` as
       ``TLS_Ext_CSR`` reads it (:issue:`3351`), and a hello's ``key_share`` or
       ``pre_shared_key`` that Scapy 2.8.0's class for it fails on, and a
       ``ClientHello``'s or ``HelloRetryRequest``'s ``server_name`` of one
       octet, are refused, as Scapy refuses them (:issue:`3408`,
       :issue:`3425`, :issue:`3442`), and the octets after a ``ServerHello``'s
       ``KeyShareEntry`` follow the hello in its record as a
       :class:`~pcapkit.protocols.application.ssl.data.ServerShareTail`
       (:issue:`3443`).
       An extension breaking a vector bound or value rule warns on a parse and
       is refused on a construction (:issue:`3272`), and so does one under
       ``'wireshark'`` that Wireshark reads on but flags (:issue:`3316`), and a
       body its RFC defines empty in the message carrying it that holds octets,
       in a ``ClientHello`` (:issue:`3357`) or another message
       (:issue:`3395`), and a body too short for the two-octet field its
       structure opens with, or an odd list of groups or signature schemes,
       which ``'scapy'`` refuses where Scapy does (:issue:`3447`). So does a
       ``ServerHello``'s ``key_share`` holding octets after its
       ``KeyShareEntry``, which reads from the entry, but in a TLS record
       under ``'dpkt'`` and ``'scapy'``, which read it on (:issue:`3474`).
       So does a body too short for the one-octet length its structure opens
       with, or whose leading vector's length disagrees with it
       (:issue:`3490`), and an empty ``status_request`` or
       ``encrypted_client_hello``, too short for the one-octet field its
       structure opens with, a ``NewSessionTicket``'s ``early_data`` of under
       4 octets, or a body whose later vector's length disagrees with it, as
       ``pre_shared_key``'s ``binders`` (:issue:`3509`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Extension type to method mapping, see :meth:`_read_tls_extensions` and
    #: :meth:`_make_tls_extensions`. A :obj:`str` value names the methods
    #: ``_read_ext_${name}`` and ``_make_ext_${name}``, falling back to
    #: :meth:`_read_ext_unknown` and :meth:`_make_ext_unknown` when the class
    #: has no such method, as an unregistered type does; any other value is a
    #: ``(parser, constructor)`` pair of callables. Each type's ``extension_data``
    #: layout is in the :class:`~pcapkit.protocols.application.ssl.schema.Extension`
    #: registry, so a parser is handed the ``extension_data`` unpacked by that
    #: schema and a constructor returns one.
    #:
    #: .. versionchanged:: 1.7.0
    #:
    #:    A parser takes, and a constructor returns, the ``extension_data`` schema
    #:    rather than its octets (:issue:`2833`).
    __extension__ = collections.defaultdict(
        lambda: 'unknown',
        {
            Enum_ExtensionType.server_name: 'server_name',                         # [RFC 6066]
            Enum_ExtensionType.status_request: 'status_request',                   # [RFC 6066]
            Enum_ExtensionType.supported_groups: 'supported_groups',               # [RFC 9846]
            Enum_ExtensionType.ec_point_formats: 'ec_point_formats',               # [RFC 8422]
            Enum_ExtensionType.signature_algorithms: 'signature_algorithms',       # [RFC 9846]
            Enum_ExtensionType.application_layer_protocol_negotiation: 'alpn',     # [RFC 7301]
            Enum_ExtensionType.status_request_v2: 'status_request_v2',             # [RFC 6961]
            Enum_ExtensionType.signed_certificate_timestamp: 'signed_certificate_timestamp',  # [RFC 6962]
            Enum_ExtensionType.padding: 'padding',                                 # [RFC 7685]
            Enum_ExtensionType.extended_main_secret: 'extended_main_secret',       # [RFC 7627]
            Enum_ExtensionType.compress_certificate: 'compress_certificate',       # [RFC 8879]
            Enum_ExtensionType.record_size_limit: 'record_size_limit',             # [RFC 8449]
            Enum_ExtensionType.session_ticket: 'session_ticket',                   # [RFC 5077]
            Enum_ExtensionType.pre_shared_key: 'pre_shared_key',                   # [RFC 9846]
            Enum_ExtensionType.early_data: 'early_data',                           # [RFC 9846]
            Enum_ExtensionType.supported_versions: 'supported_versions',           # [RFC 9846]
            Enum_ExtensionType.cookie: 'cookie',                                   # [RFC 9846]
            Enum_ExtensionType.psk_key_exchange_modes: 'psk_key_exchange_modes',   # [RFC 9846]
            Enum_ExtensionType.post_handshake_auth: 'post_handshake_auth',         # [RFC 9846]
            Enum_ExtensionType.key_share: 'key_share',                             # [RFC 9846]
            Enum_ExtensionType.connection_id: 'connection_id',                     # [RFC 9146]
            Enum_ExtensionType.encrypted_client_hello: 'ech',                      # [RFC 9849]
            Enum_ExtensionType.renegotiation_info: 'renegotiation_info',           # [RFC 5746]
        },
    )  # type: DefaultDict[Enum_ExtensionType | int, str | tuple[ExtensionParser, ExtensionConstructor]]

    #: Whether the records are DTLS's, which alone carry a DTLS-only extension
    #: (:rfc:`9146#section-10.2`); :class:`~pcapkit.protocols.application.dtls.protocol.DTLS`
    #: sets it.
    _dtls = False  # type: bool
    #: The ``supported_versions`` value of version 1.3 of the record layer, which
    #: bounds a ``ClientHello``'s extensions (:meth:`_read_tls_client_hello`);
    #: :class:`~pcapkit.protocols.application.tls.protocol.TLS` and
    #: :class:`~pcapkit.protocols.application.dtls.protocol.DTLS` set it.
    _version13 = None  # type: Optional[int]
    #: Whether :meth:`_tls_negotiates` is peeking at the record, whose parse after
    #: it reports what the record breaks (:meth:`_conform`).
    _peeking = False  # type: bool

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["SSLv2"], Literal["TLS"], Literal["DTLS"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol: the direct concrete members of the family.
            SSLv3 is not listed, as it is a subclass of
            :class:`~pcapkit.protocols.application.tls.protocol.TLS`.

        """
        return ('SSLv2', 'TLS', 'DTLS')

    @classmethod
    def register_extension(cls, code: 'Enum_ExtensionType',
                           meth: 'str | tuple[ExtensionParser, ExtensionConstructor]') -> 'None':
        """Register an extension parser.

        Args:
            code: TLS/DTLS extension type.
            meth: Name of the ``_read_ext_${name}`` and ``_make_ext_${name}``
                methods, or a ``(parser, constructor)`` pair of callables; see
                :attr:`__extension__`. The parser is handed the
                ``extension_data`` unpacked by the schema the
                :class:`~pcapkit.protocols.application.ssl.schema.Extension`
                registry holds for ``code``, and the constructor returns such a
                schema.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op. The entry
                ``code`` shipped with is accepted like any other, so an
                override can be undone (:issue:`1362`, :issue:`1363`).

        .. versionchanged:: 1.7.0

           The parser takes, and the constructor returns, the
           ``extension_data`` schema rather than its octets (:issue:`2833`).

        """
        incumbent = cls.__extension__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'TLS: [Extension {code}] extension already registered, overwriting', RegistryWarning)
        cls.__extension__[code] = meth

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _read_ext_unknown(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_Extension', *,  # pylint: disable=unused-argument
                          msg_type: 'Enum_HandshakeType') -> 'bytes':  # pylint: disable=unused-argument
        """Read an extension with no decoder registered: its raw octets.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The ``extension_data`` octets unchanged.

        """
        return bytes(schema)

    def _read_ext_server_name(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ServerNameExtension', *,  # pylint: disable=unused-argument
                              msg_type: 'Enum_HandshakeType') -> 'Data_ServerNameList | Data_Empty | bytes':  # pylint: disable=unused-argument
        """Read a ``server_name`` extension.

        Structure of ``ServerNameList`` [:rfc:`6066#section-3`]:

        .. code-block:: text

           struct {
               NameType name_type;
               select (name_type) {
                   case host_name: HostName;
               } name;
           } ServerName;

           enum {
               host_name(0), (255)
           } NameType;

           opaque HostName<1..2^16-1>;

           struct {
               ServerName server_name_list<1..2^16-1>
           } ServerNameList;

        A ``ServerHello`` or ``EncryptedExtensions`` carries the extension empty.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list for a ``ClientHello``, an empty structure for a
            ``ServerHello`` or ``EncryptedExtensions``, or the octets for a
            message the structure does not cover.

        Raises:
            ProtocolError: If a name is of a type other than ``host_name``,
                whose ``name`` has no defined structure.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if not isinstance(body, Schema_ServerNameList):
            return Data_Empty()
        names = []  # type: list[Data_ServerName]
        for item in body.server_name_list:
            if item.name_type != _HOST_NAME:
                raise ProtocolError(f'{self.alias}: invalid format: server_name.name_type {item.name_type} '
                                    'is not host_name')
            names.append(Data_ServerName(name_type=item.name_type, name=item.name))
        return Data_ServerNameList(server_name_list=tuple(names))

    def _read_ext_status_request(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_StatusRequestExtension', *,  # pylint: disable=unused-argument
                                 msg_type: 'Enum_HandshakeType') -> 'Data_CertificateStatusRequest | Data_CertificateStatus | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``status_request`` extension.

        Structure of ``CertificateStatusRequest`` [:rfc:`6066#section-8`]:

        .. code-block:: text

           struct {
               CertificateStatusType status_type;
               select (status_type) {
                   case ocsp: OCSPStatusRequest;
               } request;
           } CertificateStatusRequest;

           enum { ocsp(1), (255) } CertificateStatusType;

           struct {
               ResponderID responder_id_list<0..2^16-1>;
               Extensions  request_extensions;
           } OCSPStatusRequest;

           opaque ResponderID<1..2^16-1>;
           opaque Extensions<0..2^16-1>;

        A ``ServerHello`` or ``CertificateRequest`` carries the extension empty, and a
        ``Certificate`` a ``CertificateStatus`` [:rfc:`6066#section-8`, :rfc:`9846#section-4.5.1.1`]:

        .. code-block:: text

           struct {
               CertificateStatusType status_type;
               select (status_type) {
                   case ocsp: OCSPResponse;
               } response;
           } CertificateStatus;

           opaque OCSPResponse<1..2^24-1>;

        With :envvar:`PCAPKIT_MIMIC` at ``wireshark``, ``ocsp_multi`` reads too, as
        Wireshark's ``ssl_dissect_hnd_hello_ext_status_request`` and
        ``tls_dissect_hnd_certificate_status`` read it: an ``OCSPStatusRequest`` in a
        ``ClientHello``, and in a TLS ``Certificate`` an ``OCSPResponseList``
        [:rfc:`6961#section-2.2`]:

        .. code-block:: text

           struct {
               OCSPResponse ocsp_response_list<1..2^24-1>;
           } OCSPResponseList;

        Under that value, a ``ClientHello``'s ``responder_id_list`` is read by its
        length, as ``ssl_dissect_hnd_hello_ext_status_request`` skips it, and kept
        as its octets where they are not ``ResponderID`` items, with the
        ``request_extensions`` after it decoded.

        With it at ``'scapy'``, an ``ocsp`` request is read as Scapy's
        ``TLS_Ext_CSR`` reads it, in each message Scapy reads extensions in: the
        ``responder_id_list`` so too, and the ``request_extensions`` to the end of
        the request whatever its length says, a length that disagrees kept for the
        rebuild. A request too short for its list and that length stays raw, as
        ``_StatusReqField`` then reads it as ``Raw``.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded request for a ``ClientHello``, the decoded status for a
            ``Certificate``, an empty structure for a ``ServerHello`` or
            ``CertificateRequest``, or the octets for a message the structure does not cover.

        Raises:
            ProtocolError: If the status type is other than ``ocsp``, or than
                ``ocsp_multi`` where Wireshark reads it, whose ``request`` or
                ``response`` has no defined structure.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if not isinstance(body, (Schema_CertificateStatusRequest, Schema_WiresharkCertificateStatusRequest,
                                 Schema_ScapyCertificateStatusRequest, Schema_CertificateStatus,
                                 Schema_WiresharkCertificateStatus)):
            return Data_Empty()
        multi = isinstance(body, (Schema_WiresharkCertificateStatusRequest, Schema_WiresharkCertificateStatus))
        status_type = Enum_CertificateStatusType.get(body.status_type)
        if status_type != Enum_CertificateStatusType.ocsp and not (
                multi and status_type == Enum_CertificateStatusType.ocsp_multi_RESERVED):
            raise ProtocolError(f'{self.alias}: invalid format: status_request.status_type {int(status_type)} '
                                f'is not {"ocsp or ocsp_multi" if multi else "ocsp"}')
        if isinstance(body, Schema_WiresharkCertificateStatus) and status_type != Enum_CertificateStatusType.ocsp:
            return Data_CertificateStatus(status_type=status_type, response=Data_OCSPResponseList(
                ocsp_response_list=tuple(item.data for item in body.response_list.ocsp_response_list)))
        if isinstance(body, (Schema_CertificateStatus, Schema_WiresharkCertificateStatus)):
            return Data_CertificateStatus(status_type=status_type, response=body.response)
        return Data_CertificateStatusRequest(status_type=status_type, request=_read_ocsp_status_request(body.request))

    def _read_ext_supported_groups(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_SupportedGroupsExtension', *,  # pylint: disable=unused-argument,line-too-long
                                   msg_type: 'Enum_HandshakeType') -> 'Data_NamedGroupList | bytes':  # pylint: disable=unused-argument
        """Read a ``supported_groups`` extension.

        Structure of ``NamedGroupList`` [:rfc:`9846#section-4.3.7`]:

        .. code-block:: text

           struct {
               NamedGroup named_group_list<2..2^16-1>;
           } NamedGroupList;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list in a ``ClientHello`` or ``EncryptedExtensions``, where the
            extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_NamedGroupList(named_group_list=tuple(body.named_group_list))

    def _read_ext_ec_point_formats(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ECPointFormatsExtension', *,  # pylint: disable=unused-argument
                                   msg_type: 'Enum_HandshakeType') -> 'Data_ECPointFormatList | bytes':  # pylint: disable=unused-argument
        """Read an ``ec_point_formats`` extension.

        Structure of ``ECPointFormatList`` [:rfc:`8422#section-5.1.2`]:

        .. code-block:: text

           enum {
               uncompressed (0),
               deprecated (1..2),
               reserved (248..255)
           } ECPointFormat;
           struct {
               ECPointFormat ec_point_format_list<1..2^8-1>
           } ECPointFormatList;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list in a ``ClientHello`` or ``ServerHello``, where the extension is
            defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_ECPointFormatList(ec_point_format_list=tuple(
            Enum_ECPointFormat.get(code) for code in body.ec_point_format_list))

    def _read_ext_signature_algorithms(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_SignatureAlgorithmsExtension', *,  # pylint: disable=unused-argument,line-too-long
                                       msg_type: 'Enum_HandshakeType') -> 'Data_SignatureSchemeList | bytes':  # pylint: disable=unused-argument
        """Read a ``signature_algorithms`` extension.

        Structure of ``SignatureSchemeList`` [:rfc:`9846#section-4.3.3`]:

        .. code-block:: text

           struct {
               SignatureScheme supported_signature_algorithms<2..2^16-2>;
           } SignatureSchemeList;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list in a ``ClientHello`` or ``CertificateRequest``, where the
            extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_SignatureSchemeList(supported_signature_algorithms=tuple(body.supported_signature_algorithms))

    def _read_ext_alpn(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ALPNExtension', *,  # pylint: disable=unused-argument
                       msg_type: 'Enum_HandshakeType') -> 'Data_ProtocolNameList | bytes':  # pylint: disable=unused-argument
        """Read an ``application_layer_protocol_negotiation`` extension.

        Structure of ``ProtocolNameList`` [:rfc:`7301#section-3.1`]:

        .. code-block:: text

           opaque ProtocolName<1..2^8-1>;

           struct {
               ProtocolName protocol_name_list<2..2^16-1>
           } ProtocolNameList;

        A server sends it in a ``ServerHello``, or in TLS 1.3 an
        ``EncryptedExtensions`` (:rfc:`9846#section-4.3`), naming one protocol.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list in a ``ClientHello``, ``ServerHello`` or
            ``EncryptedExtensions``, where the extension is defined; or the
            octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_ProtocolNameList(protocol_name_list=tuple(item.data for item in body.protocol_name_list))

    def _read_ext_status_request_v2(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_StatusRequestV2Extension', *,  # pylint: disable=unused-argument,line-too-long
                                    msg_type: 'Enum_HandshakeType') -> 'Data_CertificateStatusRequestListV2 | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``status_request_v2`` extension.

        Structure of ``CertificateStatusRequestListV2`` [:rfc:`6961#section-2.2`]:

        .. code-block:: text

           struct {
               CertificateStatusType status_type;
               uint16 request_length; /* Length of request field in bytes */
               select (status_type) {
                   case ocsp: OCSPStatusRequest;
                   case ocsp_multi: OCSPStatusRequest;
               } request;
           } CertificateStatusRequestItemV2;

           enum { ocsp(1), ocsp_multi(2), (255) } CertificateStatusType;

           struct {
               CertificateStatusRequestItemV2
                                certificate_status_req_list<1..2^16-1>;
           } CertificateStatusRequestListV2;

        It decodes only with :envvar:`PCAPKIT_MIMIC` at ``wireshark``, as
        :rfc:`9846#section-4.5.1.1` deprecates it: in a ``ClientHello`` as Wireshark's
        ``ssl_dissect_hnd_hello_ext_status_request_v2`` reads it, each item as
        ``ssl_dissect_hnd_hello_ext_status_request`` reads it with ``has_length``, an
        ``OCSPStatusRequest`` for ``ocsp`` and ``ocsp_multi`` whatever
        ``request_length`` says, its ``responder_id_list`` as for
        :meth:`_read_ext_status_request`, and nothing for another type; empty in
        each other message Wireshark reads extensions in.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list for a ``ClientHello``, an empty structure for another
            message Wireshark reads extensions in, or the octets otherwise.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if not isinstance(body, Schema_CertificateStatusRequestListV2):
            return Data_Empty()
        items = []  # type: list[Data_CertificateStatusRequestItemV2]
        for item in body.certificate_status_req_list:
            status_type = Enum_CertificateStatusType.get(item.status_type)
            request = _read_ocsp_status_request(item) if status_type in _OCSP_REQUEST_TYPES else None
            items.append(Data_CertificateStatusRequestItemV2(status_type=status_type,
                                                             request_length=item.request_length, request=request))
        return Data_CertificateStatusRequestListV2(certificate_status_req_list=tuple(items))

    def _read_ext_signed_certificate_timestamp(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_SignedCertificateTimestampExtension', *,  # pylint: disable=unused-argument,line-too-long
                                               msg_type: 'Enum_HandshakeType') -> 'Data_SignedCertificateTimestampList | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``signed_certificate_timestamp`` extension.

        Structure of ``SignedCertificateTimestampList`` [:rfc:`6962#section-3.3`]:

        .. code-block:: text

           opaque SerializedSCT<1..2^16-1>;

           struct {
               SerializedSCT sct_list <1..2^16-1>;
           } SignedCertificateTimestampList;

        A ``ClientHello`` carries the extension empty, and a ``ServerHello``
        the list (:rfc:`6962#section-3.3.1`); a ``CertificateRequest`` carries it
        empty, and a ``Certificate`` the list (:rfc:`9846#section-4.5.1.1`).

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            An empty structure for a ``ClientHello`` or ``CertificateRequest``, the
            decoded list for a ``ServerHello`` or ``Certificate``, or the octets for a
            message the structure does not cover.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if not isinstance(body, Schema_SignedCertificateTimestampList):
            return Data_Empty()
        return Data_SignedCertificateTimestampList(sct_list=tuple(item.data for item in body.sct_list))

    def _read_ext_padding(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_PaddingExtension', *,  # pylint: disable=unused-argument
                          msg_type: 'Enum_HandshakeType') -> 'Data_Padding | bytes':  # pylint: disable=unused-argument
        """Read a ``padding`` extension.

        Its ``extension_data`` is any number of zero octets [:rfc:`7685#section-3`],
        kept as captured.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The padding in a ``ClientHello``, where the extension is defined; or the octets
            in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_Padding(padding=body.padding)

    def _read_ext_extended_main_secret(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ExtendedMainSecretExtension', *,  # pylint: disable=unused-argument,line-too-long
                                       msg_type: 'Enum_HandshakeType') -> 'Data_Empty | bytes':  # pylint: disable=unused-argument
        """Read an ``extended_main_secret`` extension, whose ``extension_data``
        is empty [:rfc:`7627#section-5.1`].

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            An empty structure in a ``ClientHello`` or ``ServerHello``, where the extension
            is defined; or the octets in any other message.

        """
        return _read_empty(schema)

    def _read_ext_compress_certificate(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_CompressCertificateExtension', *,  # pylint: disable=unused-argument,line-too-long
                                       msg_type: 'Enum_HandshakeType') -> 'Data_CertificateCompressionAlgorithms | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``compress_certificate`` extension.

        Structure of ``CertificateCompressionAlgorithms`` [:rfc:`8879#section-3`]:

        .. code-block:: text

           enum {
               zlib(1),
               brotli(2),
               zstd(3),
               (65535)
           } CertificateCompressionAlgorithm;

           struct {
               CertificateCompressionAlgorithm algorithms<2..2^8-2>;
           } CertificateCompressionAlgorithms;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list in a ``ClientHello`` or ``CertificateRequest``, where
            the extension is defined; an empty structure where Wireshark reads one,
            with :envvar:`PCAPKIT_MIMIC` at ``wireshark``; or the octets in any
            other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if not isinstance(body, Schema_CertificateCompressionAlgorithms):
            return Data_Empty()
        return Data_CertificateCompressionAlgorithms(algorithms=tuple(
            Enum_CertificateCompressionAlgorithm.get(code) for code in body.algorithms))

    def _read_ext_record_size_limit(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_RecordSizeLimitExtension', *,  # pylint: disable=unused-argument,line-too-long
                                    msg_type: 'Enum_HandshakeType') -> 'Data_RecordSizeLimit | bytes':  # pylint: disable=unused-argument
        """Read a ``record_size_limit`` extension.

        Structure of ``RecordSizeLimit`` [:rfc:`8449#section-4`]:

        .. code-block:: text

           uint16 RecordSizeLimit;

        The extension is valid in every TLS version (:rfc:`8449#section-1`), so a
        server answers in its ``ServerHello`` before TLS 1.3 and in
        ``EncryptedExtensions`` from it.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded limit in a ``ClientHello``, ``ServerHello`` or
            ``EncryptedExtensions``, where the extension is defined; or the octets in any
            other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_RecordSizeLimit(record_size_limit=body.record_size_limit)

    def _read_ext_session_ticket(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_SessionTicketExtension', *,  # pylint: disable=unused-argument
                                 msg_type: 'Enum_HandshakeType') -> 'Data_SessionTicket | bytes':  # pylint: disable=unused-argument
        """Read a ``session_ticket`` extension, whose ``extension_data`` is the
        ticket itself, with no length of its own [:rfc:`5077#section-3.2`].

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The ticket in a ``ClientHello`` or ``ServerHello``, where the extension is
            defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_SessionTicket(ticket=body.ticket)

    def _read_ext_pre_shared_key(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_PreSharedKeyExtension', *,  # pylint: disable=unused-argument
                                 msg_type: 'Enum_HandshakeType') -> 'Data_OfferedPsks | Data_PreSharedKeyServerHello | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``pre_shared_key`` extension.

        Structure of ``PreSharedKeyExtension`` [:rfc:`9846#section-4.3.11`]:

        .. code-block:: text

           struct {
               opaque identity<1..2^16-1>;
               uint32 obfuscated_ticket_age;
           } PskIdentity;

           opaque PskBinderEntry<32..255>;

           struct {
               PskIdentity identities<7..2^16-1>;
               PskBinderEntry binders<33..2^16-1>;
           } OfferedPsks;

           struct {
               select (Handshake.msg_type) {
                   case client_hello: OfferedPsks;
                   case server_hello: uint16 selected_identity;
               };
           } PreSharedKeyExtension;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded structure for ``msg_type``, or an empty one where
            Wireshark reads one, with :envvar:`PCAPKIT_MIMIC` at ``wireshark``;
            or the octets for a message the structure does not cover.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_PreSharedKeyServerHello):
            return Data_PreSharedKeyServerHello(selected_identity=body.selected_identity)
        if not isinstance(body, Schema_OfferedPsks):
            return Data_Empty()
        return Data_OfferedPsks(
            identities=tuple(Data_PskIdentity(identity=item.identity, obfuscated_ticket_age=item.obfuscated_ticket_age)
                             for item in body.identities),
            binders=tuple(item.data for item in body.binders),
        )

    def _read_ext_early_data(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_EarlyDataExtension', *,  # pylint: disable=unused-argument
                             msg_type: 'Enum_HandshakeType') -> 'Data_EarlyDataNewSessionTicket | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read an ``early_data`` extension.

        Structure of ``EarlyDataIndication`` [:rfc:`9846#section-4.3.10`]:

        .. code-block:: text

           struct {} Empty;

           struct {
               select (Handshake.msg_type) {
                   case new_session_ticket:   uint32 max_early_data_size;
                   case client_hello:         Empty;
                   case encrypted_extensions: Empty;
               };
           } EarlyDataIndication;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            An empty structure for a ``ClientHello`` or ``EncryptedExtensions``, the
            decoded size for a ``NewSessionTicket``, or the octets for a message the
            structure does not cover.

        """
        body = schema.data
        if isinstance(body, Schema_EarlyDataNewSessionTicket):
            return Data_EarlyDataNewSessionTicket(max_early_data_size=body.max_early_data_size)
        return _read_empty(schema)

    def _read_ext_supported_versions(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_SupportedVersionsExtension', *,  # pylint: disable=unused-argument,line-too-long
                                     msg_type: 'Enum_HandshakeType') -> 'Data_SupportedVersionsClientHello | Data_SupportedVersionsServerHello | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``supported_versions`` extension.

        Structure of ``SupportedVersions`` [:rfc:`9846#section-4.3.1`]:

        .. code-block:: text

           struct {
               select (Handshake.msg_type) {
                   case client_hello:
                        ProtocolVersion versions<2..254>;

                   case server_hello: /* and HelloRetryRequest */
                        ProtocolVersion selected_version;
               };
           } SupportedVersions;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded versions for ``msg_type``, or an empty structure where
            Wireshark reads one, with :envvar:`PCAPKIT_MIMIC` at ``wireshark``;
            or the octets for a message the structure does not cover.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_SupportedVersionsServerHello):
            return Data_SupportedVersionsServerHello(selected_version=body.selected_version)
        if not isinstance(body, Schema_SupportedVersionsClientHello):
            return Data_Empty()
        return Data_SupportedVersionsClientHello(versions=tuple(body.versions))

    def _read_ext_cookie(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_CookieExtension', *,  # pylint: disable=unused-argument
                         msg_type: 'Enum_HandshakeType') -> 'Data_Cookie | bytes':  # pylint: disable=unused-argument
        """Read a ``cookie`` extension.

        Structure of ``Cookie`` [:rfc:`9846#section-4.3.2`]:

        .. code-block:: text

           struct {
               opaque cookie<1..2^16-1>;
           } Cookie;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded cookie in a ``ClientHello`` or ``HelloRetryRequest``, where the
            extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_Cookie(cookie=body.cookie)

    def _read_ext_psk_key_exchange_modes(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_PskKeyExchangeModesExtension', *,  # pylint: disable=unused-argument,line-too-long
                                         msg_type: 'Enum_HandshakeType') -> 'Data_PskKeyExchangeModes | bytes':  # pylint: disable=unused-argument
        """Read a ``psk_key_exchange_modes`` extension.

        Structure of ``PskKeyExchangeModes`` [:rfc:`9846#section-4.3.9`]:

        .. code-block:: text

           enum { psk_ke(0), psk_dhe_ke(1), (255) } PskKeyExchangeMode;

           struct {
               PskKeyExchangeMode ke_modes<1..255>;
           } PskKeyExchangeModes;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded modes in a ``ClientHello``, where the extension is defined; or
            the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_PskKeyExchangeModes(ke_modes=tuple(Enum_PskKeyExchangeMode.get(code) for code in body.ke_modes))

    def _read_ext_post_handshake_auth(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_PostHandshakeAuthExtension', *,  # pylint: disable=unused-argument,line-too-long
                                      msg_type: 'Enum_HandshakeType') -> 'Data_Empty | bytes':  # pylint: disable=unused-argument
        """Read a ``post_handshake_auth`` extension, whose ``extension_data`` is
        empty [:rfc:`9846#section-4.3.6`].

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            An empty structure in a ``ClientHello``, where the extension is defined; or
            the octets in any other message.

        """
        return _read_empty(schema)

    def _read_ext_key_share(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_KeyShareExtension', *,  # pylint: disable=unused-argument
                            msg_type: 'Enum_HandshakeType') -> 'Data_KeyShareClientHello | Data_KeyShareHelloRetryRequest | Data_KeyShareServerHello | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``key_share`` extension.

        Structure of ``key_share`` [:rfc:`9846#section-4.3.8`]:

        .. code-block:: text

           struct {
               NamedGroup group;
               opaque key_exchange<1..2^16-1>;
           } KeyShareEntry;

           struct {
               KeyShareEntry client_shares<0..2^16-1>;
           } KeyShareClientHello;

           struct {
               NamedGroup selected_group;
           } KeyShareHelloRetryRequest;

           struct {
               KeyShareEntry server_share;
           } KeyShareServerHello;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded structure for ``msg_type``, or an empty one where
            Wireshark reads one, with :envvar:`PCAPKIT_MIMIC` at ``wireshark``;
            or the octets for a message the structure does not cover.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_KeyShareHelloRetryRequest):
            return Data_KeyShareHelloRetryRequest(selected_group=body.selected_group)
        if isinstance(body, Schema_KeyShareServerHello):
            return Data_KeyShareServerHello(server_share=_read_key_share_entry(body.server_share))
        if not isinstance(body, Schema_KeyShareClientHello):
            return Data_Empty()
        return Data_KeyShareClientHello(client_shares=tuple(map(_read_key_share_entry, body.client_shares)))

    def _read_ext_connection_id(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ConnectionIdExtension', *,  # pylint: disable=unused-argument
                                msg_type: 'Enum_HandshakeType') -> 'Data_ConnectionId | bytes':  # pylint: disable=unused-argument
        """Read a ``connection_id`` extension.

        Structure of ``ConnectionId`` [:rfc:`9146#section-3`]:

        .. code-block:: text

           struct {
               opaque cid<0..2^8-1>;
           } ConnectionId;

        The extension is DTLS-only, in a ``ClientHello`` or ``ServerHello``
        (:rfc:`9146#section-3`, :rfc:`9146#section-10.2`), and DTLS 1.3 keeps it
        in those two messages (:rfc:`9147#section-9.1`). With
        :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, a TLS
        record decodes it too, as Wireshark's
        ``ssl_dissect_hnd_hello_ext_connection_id`` in
        :file:`epan/dissectors/packet-tls-utils.c` does (:issue:`3224`).

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded connection ID in a DTLS ``ClientHello`` or
            ``ServerHello``, where the extension is defined; or the octets in
            any other message, and in a TLS record unless
            :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'``.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_ConnectionId(cid=body.cid)

    def _read_ext_ech(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ECHExtension', *,  # pylint: disable=unused-argument
                      msg_type: 'Enum_HandshakeType') -> 'Data_ECHClientHelloOuter | Data_ECHClientHelloInner | Data_ECHHelloRetryRequest | Data_ECHEncryptedExtensions | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read an ``encrypted_client_hello`` extension.

        Structure of ``encrypted_client_hello`` [:rfc:`9849#section-5`]:

        .. code-block:: text

           enum { outer(0), inner(1) } ECHClientHelloType;

           struct {
              ECHClientHelloType type;
              select (ECHClientHello.type) {
                  case outer:
                      HpkeSymmetricCipherSuite cipher_suite;
                      uint8 config_id;
                      opaque enc<0..2^16-1>;
                      opaque payload<1..2^16-1>;
                  case inner:
                      Empty;
              };
           } ECHClientHello;

           struct {
              ECHConfigList retry_configs;
           } ECHEncryptedExtensions;

           struct {
              opaque confirmation[8];
           } ECHHelloRetryRequest;

        ``ECHConfigList`` is ``ECHConfig ECHConfigList<4..2^16-1>``, each
        ``ECHConfig`` read by :func:`_read_ech_config`.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded structure for ``msg_type``: an ``ECHClientHello`` of
            either type, an ``ECHHelloRetryRequest`` or an
            ``ECHEncryptedExtensions``; an empty structure where Wireshark reads
            one, with :envvar:`PCAPKIT_MIMIC` at ``wireshark``; or the octets for
            a message the structure does not cover.

        Raises:
            ProtocolError: If a ``ClientHello``'s names a type other than
                ``outer`` and ``inner``.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_ECHHelloRetryRequest):
            return Data_ECHHelloRetryRequest(confirmation=body.confirmation)
        if isinstance(body, Schema_ECHEncryptedExtensions):
            return Data_ECHEncryptedExtensions(retry_configs=tuple(map(_read_ech_config, body.retry_configs)))
        if not isinstance(body, Schema_ECHClientHello):
            return Data_Empty()
        if body.type == _ECH_INNER:
            return Data_ECHClientHelloInner()
        if body.type != _ECH_OUTER:
            raise ProtocolError(f'{self.alias}: invalid format: encrypted_client_hello.type {body.type} '
                                'is neither outer nor inner')
        return Data_ECHClientHelloOuter(cipher_suite=_read_hpke_cipher_suite(body.cipher_suite),
                                        config_id=body.config_id, enc=body.enc, payload=body.payload)

    def _read_ext_renegotiation_info(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_RenegotiationInfoExtension', *,  # pylint: disable=unused-argument,line-too-long
                                     msg_type: 'Enum_HandshakeType') -> 'Data_RenegotiationInfo | bytes':  # pylint: disable=unused-argument
        """Read a ``renegotiation_info`` extension.

        Structure of ``RenegotiationInfo`` [:rfc:`5746#section-3.2`]:

        .. code-block:: text

           struct {
               opaque renegotiated_connection<0..255>;
           } RenegotiationInfo;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded structure in a ``ClientHello`` or ``ServerHello``, where the
            extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_RenegotiationInfo(renegotiated_connection=body.renegotiated_connection)

    def _make_ext_unknown(self, ext_type: 'Enum_ExtensionType', data: 'Optional[Data_ExtensionData]' = None, *,  # pylint: disable=unused-argument
                          msg_type: 'Enum_HandshakeType', **kwargs: 'Any') -> 'Schema_UnknownExtension':  # pylint: disable=unused-argument
        """Make an extension with no constructor registered.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``, which this type has no
                structure to write.
            msg_type: Handshake message carrying the extension.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Empty ``extension_data`` when ``data`` is :data:`None`.

        Raises:
            ProtocolError: If ``data`` is given.

        """
        if data is not None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no constructor for '
                                f'{type(data).__name__}; pass the raw octets instead')
        return Schema_UnknownExtension(data=b'')

    def _make_ext_server_name(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                              data: 'Optional[Data_ServerNameList | Data_Empty]' = None, *,
                              msg_type: 'Enum_HandshakeType',
                              server_name_list: 'Iterable[Data_ServerName]' = (),
                              **kwargs: 'Any') -> 'Schema_ServerNameExtension':
        """Make a ``server_name`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise. With
        :envvar:`PCAPKIT_MIMIC` at ``scapy``, no server names build it empty, as
        Scapy's ``ServerLenField`` writes no list length for none.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            server_name_list: Server names for a ``ClientHello``, if ``data``
                is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a structure.

        """
        if data is None:
            layout = _layout(self, Schema_ServerNameExtension, msg_type)
            listed = tuple(server_name_list)
            if layout is Schema_ServerNameList and (
                    listed or not Schema_ServerNameExtension.__structure__.empty(dtls=self._dtls)):
                data = Data_ServerNameList(server_name_list=listed)
            elif layout in (Schema_ServerNameList, Schema_Empty):
                data = Data_Empty()
        if isinstance(data, Data_ServerNameList):
            names = [Schema_ServerName(name_type=name.name_type, length=len(name.name), name=name.name)
                     for name in data.server_name_list]
            return Schema_ServerNameExtension(data=Schema_ServerNameList(length=_items_length(self, names),
                                                                         server_name_list=names))
        if isinstance(data, Data_Empty):
            return Schema_ServerNameExtension(data=Schema_Empty())
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no server_name structure for {msg_type!r}')

    def _make_ext_status_request(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                 data: 'Optional[Data_CertificateStatusRequest | Data_CertificateStatus | Data_Empty]' = None, *,  # pylint: disable=line-too-long
                                 msg_type: 'Enum_HandshakeType',
                                 status_type: 'Enum_CertificateStatusType | int' = Enum_CertificateStatusType.ocsp,
                                 responder_id_list: 'Iterable[bytes] | bytes' = (), request_extensions: 'bytes' = b'',
                                 response: 'Optional[bytes]' = None,
                                 ocsp_response_list: 'Optional[Iterable[bytes]]' = None,
                                 **kwargs: 'Any') -> 'Schema_StatusRequestExtension':
        """Make a ``status_request`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise. Each of
        these builds only in a message whose structure reads it, or in a rebuild of
        parsed data: ``ocsp_multi``, as with :envvar:`PCAPKIT_MIMIC` at
        ``wireshark``; a ``responder_id_list`` given as its octets, as at
        ``wireshark`` or ``scapy``; and a request keeping the octets Scapy read as
        ``__declared__``, written as they are, as at ``scapy``.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            status_type: Status type for a ``ClientHello`` or ``Certificate``, if
                ``data`` is not given.
            responder_id_list: ``ResponderID`` values for a ``ClientHello``, or the
                list's octets, written as they are, if ``data`` is not given.
            request_extensions: OCSP request ``Extensions`` for a ``ClientHello``,
                if ``data`` is not given.
            response: DER-encoded OCSP response for a ``Certificate`` of ``ocsp``,
                if ``data`` is not given.
            ocsp_response_list: DER-encoded OCSP responses for a ``Certificate`` of
                ``ocsp_multi``, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, the status type is neither ``ocsp`` nor ``ocsp_multi``
                where it builds, the ``responder_id_list`` is octets or the
                request keeps ``__declared__`` octets where they do not build, or
                ``response`` or ``ocsp_response_list`` is missing; or, on a
                construction, if those ``__declared__`` octets read as another
                request than its own, through
                :func:`~pcapkit.corekit.schema.declared_length.check_declared`.

        """
        if data is None:
            layout = _layout(self, Schema_StatusRequestExtension, msg_type)
            if layout in (Schema_CertificateStatusRequest, Schema_WiresharkCertificateStatusRequest,
                          Schema_ScapyCertificateStatusRequest):
                code = self._make_index(status_type, Enum_CertificateStatusType, bits=8,
                                        name='status_request.status_type')
                if isinstance(responder_id_list, bytes):
                    # NOTE: empty octets are the empty list, which every structure builds (#3336).
                    ids = responder_id_list or ()  # type: tuple[bytes, ...] | bytes
                else:
                    ids = tuple(responder_id_list)
                data = Data_CertificateStatusRequest(status_type=code, request=Data_OCSPStatusRequest(
                    responder_id_list=ids, request_extensions=request_extensions))
            elif layout in (Schema_CertificateStatus, Schema_WiresharkCertificateStatus):
                code = self._make_index(status_type, Enum_CertificateStatusType, bits=8,
                                        name='status_request.status_type')
                if code != Enum_CertificateStatusType.ocsp_multi_RESERVED:
                    if response is None:
                        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] status_request.response missing')
                    data = Data_CertificateStatus(status_type=code, response=response)
                elif ocsp_response_list is None and layout is Schema_WiresharkCertificateStatus:
                    raise ProtocolError(f'{self.alias}: [Extension {ext_type}] '
                                        'status_request.ocsp_response_list missing')
                else:
                    data = Data_CertificateStatus(status_type=code, response=Data_OCSPResponseList(
                        ocsp_response_list=tuple(ocsp_response_list or ())))
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_CertificateStatus):
            code = self._make_index(data.status_type, Enum_CertificateStatusType, bits=8,
                                    name='status_request.status_type')
            if code == Enum_CertificateStatusType.ocsp and isinstance(data.response, bytes):
                return Schema_StatusRequestExtension(data=Schema_CertificateStatus(
                    status_type=code, length=len(data.response), response=data.response))
            if (code == Enum_CertificateStatusType.ocsp_multi_RESERVED
                    and isinstance(data.response, Data_OCSPResponseList)
                    and _takes_structure(self, Schema_WiresharkCertificateStatus, msg_type)):
                items = [_make_opaque(Schema_Opaque24, item) for item in data.response.ocsp_response_list]
                return Schema_StatusRequestExtension(data=Schema_WiresharkCertificateStatus(
                    status_type=code, response_list=Schema_OCSPResponseList(
                        length=_items_length(self, items), ocsp_response_list=items)))
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no response structure for '
                                f'status type {int(code)}')
        if isinstance(data, Data_CertificateStatusRequest):
            code = self._make_index(data.status_type, Enum_CertificateStatusType, bits=8,
                                    name='status_request.status_type')
            wireshark = _takes_structure(self, Schema_WiresharkCertificateStatusRequest, msg_type)
            scapy = _takes_structure(self, Schema_ScapyCertificateStatusRequest, msg_type)
            multi = code == Enum_CertificateStatusType.ocsp_multi_RESERVED and wireshark
            if code != Enum_CertificateStatusType.ocsp and not multi:
                raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no request structure for '
                                    f'status type {int(code)}')
            declared = replay_declared(data.request)
            if declared is not None:
                if not scapy:
                    raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no request structure for a '
                                        'status_request.request_extensions_length disagreeing with its octets')
                # NOTE: A construction reads the request the octets make again (#3519).
                check_declared(
                    data.request, f'{self.alias}: [Extension {ext_type}]',
                    functools.partial(_reread_status_request, self, ext_type, code, msg_type=msg_type),
                    lambda read, code=code: self._make_ext_status_request(ext_type, Data_CertificateStatusRequest(
                        status_type=code, request=read), msg_type=msg_type).pack()[1:])
                return Schema_StatusRequestExtension(data=bytes([int(code)]) + declared)
            octets = _responder_octets(data.request)
            if octets and not (wireshark or scapy):
                raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no ResponderID structure for '
                                    'the octets of status_request.responder_id_list')
            fields = _make_ocsp_status_request(self, data.request, octets=multi or octets)
            if multi or (octets and wireshark):
                return Schema_StatusRequestExtension(data=Schema_WiresharkCertificateStatusRequest(
                    status_type=code, request=Schema_WiresharkOCSPStatusRequest(**fields)))
            if octets:
                return Schema_StatusRequestExtension(data=Schema_ScapyCertificateStatusRequest(
                    status_type=code, request=Schema_ScapyOCSPStatusRequest(**fields)))
            return Schema_StatusRequestExtension(data=Schema_CertificateStatusRequest(
                status_type=code, request=Schema_OCSPStatusRequest(**fields)))
        if isinstance(data, Data_Empty):
            return Schema_StatusRequestExtension(data=Schema_Empty())
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no status_request structure for {msg_type!r}')

    def _make_ext_supported_groups(self, ext_type: 'Enum_ExtensionType', data: 'Optional[Data_NamedGroupList]' = None, *,  # pylint: disable=unused-argument,line-too-long
                                   msg_type: 'Enum_HandshakeType', named_group_list: 'Iterable[int]' = (),
                                   **kwargs: 'Any') -> 'Schema_SupportedGroupsExtension':
        """Make a ``supported_groups`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            named_group_list: ``NamedGroup`` values, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello`` or ``EncryptedExtensions``.

        """
        if data is None and _layout(self, Schema_SupportedGroupsExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no supported_groups structure '
                                f'for {msg_type!r}')
        groups = list(data.named_group_list if data is not None else named_group_list)
        return Schema_SupportedGroupsExtension(data=Schema_NamedGroupList(length=2 * len(groups),
                                                                          named_group_list=groups))

    def _make_ext_ec_point_formats(self, ext_type: 'Enum_ExtensionType', data: 'Optional[Data_ECPointFormatList]' = None, *,  # pylint: disable=unused-argument,line-too-long
                                   msg_type: 'Enum_HandshakeType',
                                   ec_point_format_list: 'Iterable[Enum_ECPointFormat | int]' = (),
                                   **kwargs: 'Any') -> 'Schema_ECPointFormatsExtension':
        """Make an ``ec_point_formats`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            ec_point_format_list: Point formats, members or codes, if ``data`` is
                not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello`` or ``ServerHello``, or if a point format is not an
                :class:`int` that fits in one octet.

        """
        if data is None and _layout(self, Schema_ECPointFormatsExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no ec_point_formats structure '
                                f'for {msg_type!r}')
        formats = _make_codes(self, data.ec_point_format_list if data is not None else ec_point_format_list,
                              Enum_ECPointFormat, size=1, name='ec_point_formats.ec_point_format')
        return Schema_ECPointFormatsExtension(data=Schema_ECPointFormatList(length=len(formats),
                                                                            ec_point_format_list=formats))

    def _make_ext_signature_algorithms(self, ext_type: 'Enum_ExtensionType', data: 'Optional[Data_SignatureSchemeList]' = None, *,  # pylint: disable=unused-argument,line-too-long
                                       msg_type: 'Enum_HandshakeType',
                                       supported_signature_algorithms: 'Iterable[int]' = (),
                                       **kwargs: 'Any') -> 'Schema_SignatureAlgorithmsExtension':
        """Make a ``signature_algorithms`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            supported_signature_algorithms: ``SignatureScheme`` values, if
                ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello`` or ``CertificateRequest``.

        """
        if data is None and _layout(self, Schema_SignatureAlgorithmsExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no signature_algorithms structure '
                                f'for {msg_type!r}')
        schemes = list(data.supported_signature_algorithms if data is not None else supported_signature_algorithms)
        return Schema_SignatureAlgorithmsExtension(data=Schema_SignatureSchemeList(
            length=2 * len(schemes), supported_signature_algorithms=schemes))

    def _make_ext_alpn(self, ext_type: 'Enum_ExtensionType', data: 'Optional[Data_ProtocolNameList]' = None, *,  # pylint: disable=unused-argument
                       msg_type: 'Enum_HandshakeType',
                       protocol_name_list: 'Iterable[bytes]' = (), **kwargs: 'Any') -> 'Schema_ALPNExtension':
        """Make an ``application_layer_protocol_negotiation`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            protocol_name_list: ``ProtocolName`` octet strings, if ``data`` is
                not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``.

        """
        if data is None and _layout(self, Schema_ALPNExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no application_layer_protocol_negotiation '
                                f'structure for {msg_type!r}')
        names = [_make_opaque(Schema_Opaque8, name)
                 for name in (data.protocol_name_list if data is not None else protocol_name_list)]
        return Schema_ALPNExtension(data=Schema_ProtocolNameList(length=_items_length(self, names),
                                                                 protocol_name_list=names))

    def _make_ext_status_request_v2(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                    data: 'Optional[Data_CertificateStatusRequestListV2 | Data_Empty]' = None, *,
                                    msg_type: 'Enum_HandshakeType',
                                    certificate_status_req_list: 'Iterable[Data_CertificateStatusRequestItemV2]' = (),
                                    **kwargs: 'Any') -> 'Schema_StatusRequestV2Extension':
        """Make a ``status_request_v2`` extension.

        It builds only in a message whose structure reads it, as with
        :envvar:`PCAPKIT_MIMIC` at ``wireshark``, or in a rebuild of parsed data,
        which is never refused (:issue:`3234`). Each item's ``request_length`` is
        written as given, since Wireshark does not check it.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            certificate_status_req_list: Request items for a ``ClientHello``, if
                ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If the structure does not build in ``msg_type``, or an
                item carries a request its status type does not, or lacks one it does.

        """
        layout = _layout(self, Schema_StatusRequestV2Extension, msg_type)
        if data is None and layout is Schema_CertificateStatusRequestListV2:
            data = Data_CertificateStatusRequestListV2(certificate_status_req_list=tuple(certificate_status_req_list))
        elif data is None and layout is Schema_Empty:
            data = Data_Empty()
        rebuild = constructing.get() == 'data'
        if isinstance(data, Data_CertificateStatusRequestListV2) and (
                rebuild or layout is Schema_CertificateStatusRequestListV2):
            items = []  # type: list[Schema_CertificateStatusRequestItemV2]
            for item in data.certificate_status_req_list:
                code = self._make_index(item.status_type, Enum_CertificateStatusType, bits=8,
                                        name='status_request_v2.status_type')
                if (code in _OCSP_REQUEST_TYPES) != (item.request is not None):
                    raise ProtocolError(f'{self.alias}: [Extension {ext_type}] status type {int(code)} '
                                        f'{"takes a" if code in _OCSP_REQUEST_TYPES else "has no"} request')
                fields = {} if item.request is None else _make_ocsp_status_request(self, item.request, octets=True)
                items.append(Schema_CertificateStatusRequestItemV2(
                    status_type=code, request_length=item.request_length, **fields))
            return Schema_StatusRequestV2Extension(data=Schema_CertificateStatusRequestListV2(
                length=_items_length(self, items), certificate_status_req_list=items))
        if isinstance(data, Data_Empty) and (rebuild or layout is Schema_Empty):
            return Schema_StatusRequestV2Extension(data=Schema_Empty())
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no status_request_v2 structure for {msg_type!r}')

    def _make_ext_signed_certificate_timestamp(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                               data: 'Optional[Data_SignedCertificateTimestampList | Data_Empty]' = None, *,  # pylint: disable=line-too-long
                                               msg_type: 'Enum_HandshakeType', sct_list: 'Iterable[bytes]' = (),
                                               **kwargs: 'Any') -> 'Schema_SignedCertificateTimestampExtension':
        """Make a ``signed_certificate_timestamp`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            sct_list: ``SerializedSCT`` octet strings for a ``ServerHello`` or
                ``Certificate``, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a structure.

        """
        if data is None:
            layout = _layout(self, Schema_SignedCertificateTimestampExtension, msg_type)
            if layout is Schema_Empty:
                data = Data_Empty()
            elif layout is Schema_SignedCertificateTimestampList:
                data = Data_SignedCertificateTimestampList(sct_list=tuple(sct_list))
        if isinstance(data, Data_SignedCertificateTimestampList):
            scts = [_make_opaque(Schema_Opaque16, sct) for sct in data.sct_list]
            return Schema_SignedCertificateTimestampExtension(data=Schema_SignedCertificateTimestampList(
                length=_items_length(self, scts), sct_list=scts))
        if isinstance(data, Data_Empty):
            return Schema_SignedCertificateTimestampExtension(data=Schema_Empty())
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no signed_certificate_timestamp structure '
                            f'for {msg_type!r}')

    def _make_ext_padding(self, ext_type: 'Enum_ExtensionType', data: 'Optional[Data_Padding]' = None, *,  # pylint: disable=unused-argument
                          msg_type: 'Enum_HandshakeType',
                          padding: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_PaddingExtension':
        """Make a ``padding`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            padding: Padding octets, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello``.

        """
        if data is None and _layout(self, Schema_PaddingExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no padding structure '
                                f'for {msg_type!r}')
        value = bytes(data.padding if data is not None else padding)
        return Schema_PaddingExtension(data=Schema_Padding(padding=value))

    def _make_ext_extended_main_secret(self, ext_type: 'Enum_ExtensionType', data: 'Optional[Data_Empty]' = None, *,  # pylint: disable=unused-argument
                                       msg_type: 'Enum_HandshakeType',
                                       **kwargs: 'Any') -> 'Schema_ExtendedMainSecretExtension':  # pylint: disable=unused-argument
        """Make an ``extended_main_secret`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema, which is empty.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello`` or ``ServerHello``, or if ``data`` is a structure other than
                an empty one.

        """
        if data is None and _layout(self, Schema_ExtendedMainSecretExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no extended_main_secret structure '
                                f'for {msg_type!r}')
        return Schema_ExtendedMainSecretExtension(data=_make_empty(self, ext_type, data))

    def _make_ext_compress_certificate(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                       data: 'Optional[Data_CertificateCompressionAlgorithms | Data_Empty]' = None, *,
                                       msg_type: 'Enum_HandshakeType',
                                       algorithms: 'Iterable[Enum_CertificateCompressionAlgorithm | int]' = (),
                                       **kwargs: 'Any') -> 'Schema_CompressCertificateExtension':
        """Make a ``compress_certificate`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            algorithms: Compression algorithms, members or codes, if ``data`` is
                not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello`` or ``CertificateRequest``, or if an algorithm is not an
                :class:`int` that fits in two octets.

        """
        if data is None:
            layout = _layout(self, Schema_CompressCertificateExtension, msg_type)
            if layout is None:
                raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no compress_certificate structure '
                                    f'for {msg_type!r}')
            if layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_CompressCertificateExtension(data=Schema_Empty())
        values = _make_codes(self, data.algorithms if data is not None else algorithms,
                             Enum_CertificateCompressionAlgorithm, size=2, name='compress_certificate.algorithm')
        return Schema_CompressCertificateExtension(data=Schema_CertificateCompressionAlgorithms(
            length=2 * len(values), algorithms=values))

    def _make_ext_record_size_limit(self, ext_type: 'Enum_ExtensionType', data: 'Optional[Data_RecordSizeLimit]' = None, *,  # pylint: disable=unused-argument,line-too-long
                                    msg_type: 'Enum_HandshakeType', record_size_limit: 'Optional[int]' = None,
                                    **kwargs: 'Any') -> 'Schema_RecordSizeLimitExtension':
        """Make a ``record_size_limit`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            record_size_limit: Largest record, in octets, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``, or if neither
                ``data`` nor ``record_size_limit`` is given.

        """
        if data is None and _layout(self, Schema_RecordSizeLimitExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no record_size_limit structure '
                                f'for {msg_type!r}')
        limit = data.record_size_limit if data is not None else record_size_limit
        if limit is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] record_size_limit missing')
        return Schema_RecordSizeLimitExtension(data=Schema_RecordSizeLimit(record_size_limit=int(limit)))

    def _make_ext_session_ticket(self, ext_type: 'Enum_ExtensionType', data: 'Optional[Data_SessionTicket]' = None, *,  # pylint: disable=unused-argument,line-too-long
                                 msg_type: 'Enum_HandshakeType',
                                 ticket: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_SessionTicketExtension':
        """Make a ``session_ticket`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            ticket: The ticket, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello`` or ``ServerHello``.

        """
        if data is None and _layout(self, Schema_SessionTicketExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no session_ticket structure '
                                f'for {msg_type!r}')
        return Schema_SessionTicketExtension(data=Schema_SessionTicket(
            ticket=bytes(data.ticket if data is not None else ticket)))

    def _make_ext_pre_shared_key(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                 data: 'Optional[Data_OfferedPsks | Data_PreSharedKeyServerHello | Data_Empty]' = None, *,  # pylint: disable=line-too-long
                                 msg_type: 'Enum_HandshakeType', identities: 'Iterable[Data_PskIdentity]' = (),
                                 binders: 'Iterable[bytes]' = (), selected_identity: 'Optional[int]' = None,
                                 **kwargs: 'Any') -> 'Schema_PreSharedKeyExtension':
        """Make a ``pre_shared_key`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            identities: Identities for a ``ClientHello``, if ``data`` is not given.
            binders: ``PskBinderEntry`` values for a ``ClientHello``, if ``data``
                is not given.
            selected_identity: Index of the identity a ``ServerHello`` selects,
                if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, or ``selected_identity`` is missing.

        """
        if data is None:
            layout = _layout(self, Schema_PreSharedKeyExtension, msg_type)
            if layout is Schema_OfferedPsks:
                data = Data_OfferedPsks(identities=tuple(identities), binders=tuple(binders))
            elif layout is Schema_PreSharedKeyServerHello and selected_identity is not None:
                data = Data_PreSharedKeyServerHello(selected_identity=selected_identity)
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_PreSharedKeyExtension(data=Schema_Empty())
        if isinstance(data, Data_OfferedPsks):
            entries = [Schema_PskIdentity(length=len(entry.identity), identity=entry.identity,
                                          obfuscated_ticket_age=entry.obfuscated_ticket_age)
                       for entry in data.identities]
            proofs = [_make_opaque(Schema_Opaque8, binder) for binder in data.binders]
            return Schema_PreSharedKeyExtension(data=Schema_OfferedPsks(
                identities_length=_items_length(self, entries), identities=entries,
                binders_length=_items_length(self, proofs), binders=proofs))
        if isinstance(data, Data_PreSharedKeyServerHello):
            return Schema_PreSharedKeyExtension(data=Schema_PreSharedKeyServerHello(
                selected_identity=data.selected_identity))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no pre_shared_key structure for {msg_type!r}')

    def _make_ext_early_data(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                             data: 'Optional[Data_EarlyDataNewSessionTicket | Data_Empty]' = None, *,
                             msg_type: 'Enum_HandshakeType', max_early_data_size: 'Optional[int]' = None,
                             **kwargs: 'Any') -> 'Schema_EarlyDataExtension':
        """Make an ``early_data`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            max_early_data_size: Largest amount of 0-RTT data, in octets, for a
                ``NewSessionTicket``, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is neither structure of ``early_data``, or is
                not given for a message with no structure, or for a
                ``NewSessionTicket`` with no ``max_early_data_size``.

        """
        if data is None:
            layout = _layout(self, Schema_EarlyDataExtension, msg_type)
            if layout is None:
                raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no early_data structure for {msg_type!r}')
            if layout is Schema_EarlyDataNewSessionTicket:
                if max_early_data_size is None:
                    raise ProtocolError(f'{self.alias}: [Extension {ext_type}] max_early_data_size missing')
                data = Data_EarlyDataNewSessionTicket(max_early_data_size=max_early_data_size)
        if isinstance(data, Data_EarlyDataNewSessionTicket):
            return Schema_EarlyDataExtension(data=Schema_EarlyDataNewSessionTicket(
                max_early_data_size=data.max_early_data_size))
        return Schema_EarlyDataExtension(data=_make_empty(self, ext_type, data))

    def _make_ext_supported_versions(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                     data: 'Optional[Data_SupportedVersionsClientHello | Data_SupportedVersionsServerHello | Data_Empty]' = None, *,  # pylint: disable=line-too-long
                                     msg_type: 'Enum_HandshakeType', versions: 'Iterable[int]' = (),
                                     selected_version: 'Optional[int]' = None,
                                     **kwargs: 'Any') -> 'Schema_SupportedVersionsExtension':
        """Make a ``supported_versions`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            versions: ``ProtocolVersion`` values for a ``ClientHello``, if
                ``data`` is not given.
            selected_version: ``ProtocolVersion`` selected by a
                ``ServerHello`` or ``HelloRetryRequest``, if ``data`` is not
                given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, or ``selected_version`` is missing.

        """
        if data is None:
            layout = _layout(self, Schema_SupportedVersionsExtension, msg_type)
            if layout is Schema_SupportedVersionsClientHello:
                data = Data_SupportedVersionsClientHello(versions=tuple(versions))
            elif layout is Schema_SupportedVersionsServerHello and selected_version is not None:
                data = Data_SupportedVersionsServerHello(selected_version=selected_version)
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_SupportedVersionsExtension(data=Schema_Empty())
        if isinstance(data, Data_SupportedVersionsClientHello):
            listed = list(data.versions)
            return Schema_SupportedVersionsExtension(data=Schema_SupportedVersionsClientHello(
                length=2 * len(listed), versions=listed))
        if isinstance(data, Data_SupportedVersionsServerHello):
            return Schema_SupportedVersionsExtension(data=Schema_SupportedVersionsServerHello(
                selected_version=data.selected_version))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no supported_versions structure '
                            f'for {msg_type!r}')

    def _make_ext_cookie(self, ext_type: 'Enum_ExtensionType', data: 'Optional[Data_Cookie]' = None, *,  # pylint: disable=unused-argument
                         msg_type: 'Enum_HandshakeType',
                         cookie: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_CookieExtension':
        """Make a ``cookie`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            cookie: The cookie, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello`` or ``HelloRetryRequest``.

        """
        if data is None and _layout(self, Schema_CookieExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no cookie structure '
                                f'for {msg_type!r}')
        value = data.cookie if data is not None else cookie
        return Schema_CookieExtension(data=Schema_Cookie(length=len(value), cookie=value))

    def _make_ext_psk_key_exchange_modes(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                         data: 'Optional[Data_PskKeyExchangeModes]' = None, *,
                                         msg_type: 'Enum_HandshakeType',
                                         ke_modes: 'Iterable[Enum_PskKeyExchangeMode | int]' = (),
                                         **kwargs: 'Any') -> 'Schema_PskKeyExchangeModesExtension':
        """Make a ``psk_key_exchange_modes`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            ke_modes: Key exchange modes, members or codes, if ``data`` is not
                given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello``, or if a mode is not an :class:`int` that fits in one octet.

        """
        if data is None and _layout(self, Schema_PskKeyExchangeModesExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no psk_key_exchange_modes structure '
                                f'for {msg_type!r}')
        modes = _make_codes(self, data.ke_modes if data is not None else ke_modes, Enum_PskKeyExchangeMode,
                            size=1, name='psk_key_exchange_modes.ke_mode')
        return Schema_PskKeyExchangeModesExtension(data=Schema_PskKeyExchangeModes(length=len(modes),
                                                                                    ke_modes=modes))

    def _make_ext_post_handshake_auth(self, ext_type: 'Enum_ExtensionType', data: 'Optional[Data_Empty]' = None, *,  # pylint: disable=unused-argument
                                      msg_type: 'Enum_HandshakeType',
                                      **kwargs: 'Any') -> 'Schema_PostHandshakeAuthExtension':  # pylint: disable=unused-argument
        """Make a ``post_handshake_auth`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema, which is empty.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello``, or if ``data`` is a structure other than an empty one.

        """
        if data is None and _layout(self, Schema_PostHandshakeAuthExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no post_handshake_auth structure '
                                f'for {msg_type!r}')
        return Schema_PostHandshakeAuthExtension(data=_make_empty(self, ext_type, data))

    def _make_ext_key_share(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                            data: 'Optional[Data_KeyShareClientHello | Data_KeyShareHelloRetryRequest | Data_KeyShareServerHello | Data_Empty]' = None, *,  # pylint: disable=line-too-long
                            msg_type: 'Enum_HandshakeType', client_shares: 'Iterable[Data_KeyShareEntry]' = (),
                            selected_group: 'Optional[int]' = None,
                            server_share: 'Optional[Data_KeyShareEntry]' = None,
                            **kwargs: 'Any') -> 'Schema_KeyShareExtension':
        """Make a ``key_share`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise. A
        ``KeyShareServerHello`` keeping ``__declared__`` octets, as one read with
        octets after its ``KeyShareEntry`` does, writes them as they are
        (:issue:`3474`).

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            client_shares: Key shares for a ``ClientHello``, if ``data`` is
                not given.
            selected_group: ``NamedGroup`` for a ``HelloRetryRequest``, if
                ``data`` is not given.
            server_share: Key share for a ``ServerHello``, if ``data`` is
                not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, or the argument it needs is missing; or, on a
                construction, if a ``KeyShareServerHello``'s ``__declared__``
                octets read as another share than its own, through
                :func:`~pcapkit.corekit.schema.declared_length.check_declared`.

        """
        if data is None:
            layout = _layout(self, Schema_KeyShareExtension, msg_type)
            if layout is Schema_KeyShareClientHello:
                data = Data_KeyShareClientHello(client_shares=tuple(client_shares))
            elif layout is Schema_KeyShareHelloRetryRequest and selected_group is not None:
                data = Data_KeyShareHelloRetryRequest(selected_group=selected_group)
            elif layout is Schema_KeyShareServerHello and server_share is not None:
                data = Data_KeyShareServerHello(server_share=server_share)
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_KeyShareExtension(data=Schema_Empty())
        if isinstance(data, Data_KeyShareClientHello):
            shares = [_make_key_share_entry(entry) for entry in data.client_shares]
            return Schema_KeyShareExtension(data=Schema_KeyShareClientHello(length=_items_length(self, shares),
                                                                            client_shares=shares))
        if isinstance(data, Data_KeyShareHelloRetryRequest):
            return Schema_KeyShareExtension(data=Schema_KeyShareHelloRetryRequest(selected_group=data.selected_group))
        if isinstance(data, Data_KeyShareServerHello):
            # NOTE: A construction reads the octets a rebuild writes again (#3519).
            declared = check_declared(
                data, f'{self.alias}: [Extension {ext_type}]',
                functools.partial(_reread_extension, self, ext_type, Data_KeyShareServerHello, msg_type=msg_type),
                lambda read: self._make_ext_key_share(ext_type, read, msg_type=msg_type).pack())
            if declared is not None:
                return Schema_KeyShareExtension(data=declared)
            return Schema_KeyShareExtension(data=Schema_KeyShareServerHello(
                server_share=_make_key_share_entry(data.server_share)))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no key_share structure for {msg_type!r}')

    def _make_ext_connection_id(self, ext_type: 'Enum_ExtensionType', data: 'Optional[Data_ConnectionId]' = None, *,  # pylint: disable=unused-argument
                                msg_type: 'Enum_HandshakeType',
                                cid: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_ConnectionIdExtension':
        """Make a ``connection_id`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            cid: Connection ID, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello`` or ``ServerHello``, or for a TLS record unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'``.

        """
        if data is None and _layout(self, Schema_ConnectionIdExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no connection_id structure '
                                f'for {msg_type!r} in a {"DTLS" if self._dtls else "TLS"} record')
        value = data.cid if data is not None else cid
        return Schema_ConnectionIdExtension(data=Schema_ConnectionId(length=len(value), cid=value))

    def _make_ext_ech(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                      data: 'Optional[Data_ECHClientHelloOuter | Data_ECHClientHelloInner | Data_ECHHelloRetryRequest | Data_ECHEncryptedExtensions | Data_Empty]' = None, *,  # pylint: disable=line-too-long
                      msg_type: 'Enum_HandshakeType', inner: 'bool' = False,
                      cipher_suite: 'Optional[Data_HpkeSymmetricCipherSuite]' = None, config_id: 'int' = 0,
                      enc: 'bytes' = b'', payload: 'bytes' = b'', confirmation: 'Optional[bytes]' = None,
                      retry_configs: 'Iterable[Data_ECHConfig]' = (), **kwargs: 'Any') -> 'Schema_ECHExtension':
        """Make an ``encrypted_client_hello`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            inner: Whether a ``ClientHello`` carries the inner variant, if
                ``data`` is not given.
            cipher_suite: Cipher suite of the outer variant, if ``data`` is not
                given.
            config_id: ``config_id`` of the outer variant, if ``data`` is not given.
            enc: Encapsulated key of the outer variant, if ``data`` is not given.
            payload: Encrypted payload of the outer variant, if ``data`` is not
                given.
            confirmation: Confirmation for a ``HelloRetryRequest``, if ``data``
                is not given.
            retry_configs: Retry configurations for ``EncryptedExtensions``, if
                ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, the argument it needs is missing, a confirmation
                is not 8 octets, or an HPKE identifier, a member or an
                :class:`int` code, does not fit in two octets.

        """
        if data is None:
            layout = _layout(self, Schema_ECHExtension, msg_type)
            if layout is Schema_ECHClientHello and inner:
                data = Data_ECHClientHelloInner()
            elif layout is Schema_ECHClientHello and cipher_suite is not None:
                data = Data_ECHClientHelloOuter(cipher_suite=cipher_suite, config_id=config_id, enc=enc,
                                                payload=payload)
            elif layout is Schema_ECHHelloRetryRequest and confirmation is not None:
                data = Data_ECHHelloRetryRequest(confirmation=confirmation)
            elif layout is Schema_ECHEncryptedExtensions:
                data = Data_ECHEncryptedExtensions(retry_configs=tuple(retry_configs))
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_ECHExtension(data=Schema_Empty())
        if isinstance(data, Data_ECHClientHelloOuter):
            suite = data.cipher_suite
            return Schema_ECHExtension(data=Schema_ECHClientHello(
                type=_ECH_OUTER, cipher_suite=_make_hpke_cipher_suite(self, suite),
                config_id=data.config_id, enc_length=len(data.enc), enc=data.enc,
                payload_length=len(data.payload), payload=data.payload))
        if isinstance(data, Data_ECHClientHelloInner):
            return Schema_ECHExtension(data=Schema_ECHClientHello(type=_ECH_INNER))
        if isinstance(data, Data_ECHHelloRetryRequest):
            if len(data.confirmation) != _ECH_CONFIRMATION_LENGTH:
                raise ProtocolError(f'{self.alias}: [Extension {ext_type}] confirmation must be exactly '
                                    f'{_ECH_CONFIRMATION_LENGTH} octets')
            return Schema_ECHExtension(data=Schema_ECHHelloRetryRequest(confirmation=bytes(data.confirmation)))
        if isinstance(data, Data_ECHEncryptedExtensions):
            configs = [_make_ech_config(self, config) for config in data.retry_configs]
            return Schema_ECHExtension(data=Schema_ECHEncryptedExtensions(length=_items_length(self, configs),
                                                                          retry_configs=configs))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no encrypted_client_hello structure '
                            f'for {msg_type!r}')

    def _make_ext_renegotiation_info(self, ext_type: 'Enum_ExtensionType', data: 'Optional[Data_RenegotiationInfo]' = None, *,  # pylint: disable=unused-argument,line-too-long
                                     msg_type: 'Enum_HandshakeType', renegotiated_connection: 'bytes' = b'',
                                     **kwargs: 'Any') -> 'Schema_RenegotiationInfoExtension':
        """Make a ``renegotiation_info`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            renegotiated_connection: ``verify_data`` of the previous handshake,
                if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than a
                ``ClientHello`` or ``ServerHello``.

        """
        if data is None and _layout(self, Schema_RenegotiationInfoExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no renegotiation_info structure '
                                f'for {msg_type!r}')
        value = data.renegotiated_connection if data is not None else renegotiated_connection
        return Schema_RenegotiationInfoExtension(data=Schema_RenegotiationInfo(length=len(value),
                                                                               renegotiated_connection=value))

    def _adopt_dispatched(self, obj: 'Any') -> 'Any':
        """Adopt the parse of a sibling tier this dispatcher delegated to.

        Copies the delegate's :attr:`alias` and :attr:`name`, and any next
        layer it already decoded, so the dispatcher reports the tier that
        actually parsed the record.

        Args:
            obj: The delegate's own, already-parsed instance.

        Returns:
            ``obj``'s parsed data model, which becomes this dispatcher's own
            :attr:`~pcapkit.protocols.protocol.ProtocolBase.info`.

        """
        self._alias = obj.alias  # pylint: disable=attribute-defined-outside-init
        self._name = obj.name  # pylint: disable=attribute-defined-outside-init
        next_ = getattr(obj, '_next', None)
        if next_ is not None and not isinstance(next_, NoPayload):
            self._next = next_  # pylint: disable=attribute-defined-outside-init
            self._protos = ProtoChain(self.__class__, self.alias, basis=next_.protochain)  # pylint: disable=attribute-defined-outside-init
        return obj.info

    def _validate_tls_record(self, schema: 'Any', *, available: 'int', dtls: 'bool') -> 'None':
        """Reject octets that cannot be a genuine TLS/DTLS record.

        Dispatch hands this class every payload on its port, most of them
        mid-stream continuations with no record header. Without this check
        any octets decode as a record: the content-type registry mints a
        member for unknown values, and a ``length`` past the buffer is
        zero-padded by :meth:`FieldBase.unpack
        <pcapkit.corekit.fields.field.FieldBase.unpack>`.

        Args:
            schema: The just-parsed record header.
            available: Octets actually available to this layer -- the record
                header plus its fragment, and anything coalesced after it.
            dtls: Whether this is a DTLS record, for the legacy-version range
                it checks.

        Raises:
            ProtocolError: If ``schema`` cannot be a genuine record, so that
                :func:`~pcapkit.corekit.decorators.beholder` degrades
                dispatch to :class:`~pcapkit.protocols.misc.raw.protocol.Raw` instead
                of accepting a fabricated one.

        Note:
            A record split across TCP segments is rejected too: this layer
            holds only a fragment of it, and reassembly is
            :class:`~pcapkit.foundation.reassembly.tls.reassembly.TLS`'s job.
            A ``length`` past its bound is not refused here but reported by
            :meth:`_check_tls_record`, once the record is known to be TLS or DTLS.

        """
        # NOTE: ``make()`` leaves ``content_type`` a bare :obj:`int`, not the enum member a
        # parse yields, so resolve it through the registry to cover both.
        # NOTE: Checked against ``_WIRE_CONTENT_TYPES``, not by name: ``_missing_`` names
        # even an unassigned or reserved value, which is never a genuine content type.
        content_type = Enum_ContentType.get(int(schema.content_type))
        if content_type not in _WIRE_CONTENT_TYPES:
            raise ProtocolError(
                f'{self.alias}: invalid format: unrecognised content type {int(content_type)}')

        major = schema.version >> 8
        expected_major = _DTLS_VERSION_MAJOR if dtls else _TLS_VERSION_MAJOR
        if major != expected_major:
            raise ProtocolError(
                f'{self.alias}: invalid format: legacy record version {schema.version:#06x} is '
                f'not a {"DTLS" if dtls else "TLS"} one')

        if self.length + schema.length > available:
            raise ProtocolError(
                f'{self.alias}: invalid format: record length {schema.length} runs past '
                'the end of the buffer')

    def _tls_negotiates(self, schema: 'Any', target: 'int', *, dtls: 'bool') -> 'bool':
        """Whether this record's first handshake message negotiates ``target``.

        A best-effort peek ahead of the real parse: any decoding failure here
        is reported as "no", leaving the real parse to raise.

        Args:
            schema: The just-parsed record header.
            target: The negotiated-version value to look for
                (:data:`~pcapkit.protocols.application.ssl.const.TLS13_VERSION`
                or :data:`~pcapkit.protocols.application.ssl.const.DTLS13_VERSION`).
            dtls: Whether this is a DTLS record.

        Returns:
            Whether the record's fragment decodes as cleartext handshake
            messages whose first one carries a ``supported_versions``
            extension listing ``target``. What the fragment breaks is left to
            the parse after it to report (:attr:`_peeking`).

        """
        self._peeking = True  # pylint: disable=attribute-defined-outside-init
        try:
            content = self._read_tls_content(schema.content_type, schema.fragment,
                                             dtls=dtls, epoch=getattr(schema, 'epoch', 0))
        except ProtocolError:
            return False
        finally:
            self._peeking = False  # pylint: disable=attribute-defined-outside-init
        if not isinstance(content, tuple) or not content:
            return False
        body = getattr(content[0], 'body', None)
        return target in _negotiated_versions(body)

    def _tls_content_is_cleartext(self, content_type: 'Enum_ContentType', fragment: 'bytes', *,
                                  dtls: 'bool', epoch: 'int') -> 'bool':
        """Whether a record's fragment is cleartext to decode structurally.

        ``handshake``, ``alert`` and ``change_cipher_spec`` carry ciphertext
        once keys are derived, and the record header does not say so.
        Decoding ciphertext would fabricate content, or fail and lose the
        cleartext header to :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

        * **DTLS**: epoch 0 is cleartext, any later epoch encrypted
          (:rfc:`9147#section-4.2`).
        * **TLS**: ``handshake`` must tile (:func:`_tls_handshake_tiles`);
          ``alert`` must be exactly 2 octets and ``change_cipher_spec``
          exactly 1, which encryption overhead never yields.

        Any other content type is reported as not cleartext.

        Args:
            content_type: Record content type.
            fragment: Record fragment, undecoded.
            dtls: Whether this is a DTLS record.
            epoch: The DTLS record's epoch; unused when ``dtls`` is false.

        Returns:
            Whether to decode ``fragment`` structurally for its content type.

        """
        if dtls:
            return not epoch  # i.e. epoch 0, the cleartext initial handshake
        if content_type == Enum_ContentType.handshake:
            return _tls_handshake_tiles(fragment)
        if content_type == Enum_ContentType.alert:
            return len(fragment) == 2
        if content_type == Enum_ContentType.change_cipher_spec:
            return len(fragment) == 1
        return False

    def _read_tls_content(self, content_type: 'Enum_ContentType', fragment: 'bytes', *,
                          dtls: 'bool', epoch: 'int' = 0) -> 'Any':
        """Decode a record fragment by its content type.

        Args:
            content_type: Record content type.
            fragment: Record fragment, undecoded.
            dtls: Whether this is a DTLS record, i.e. whether a handshake
                message carries DTLS's fragment header.
            epoch: The DTLS record's epoch, which says whether its fragment is
                encrypted; ignored when ``dtls`` is false, since a TLS record
                header carries no equivalent.

        Returns:
            A :obj:`tuple` of handshake messages for
            :attr:`~pcapkit.const.tls.content_type.ContentType.handshake`, an
            :class:`~pcapkit.protocols.application.ssl.data.Alert` for
            :attr:`~pcapkit.const.tls.content_type.ContentType.alert`, a
            :class:`~pcapkit.protocols.application.ssl.data.ChangeCipherSpec`
            for :attr:`~pcapkit.const.tls.content_type.ContentType.change_cipher_spec`,
            or ``fragment`` unchanged for every other content type --
            application data, heartbeat, ACK, and any content type this
            version does not name.

        Raises:
            ProtocolError: If ``fragment`` is malformed for ``content_type``.

        Warns:
            ProtocolWarning: If a ``change_cipher_spec`` is other than 1,
                through :meth:`_conform`.

        Notes:
            ``handshake``, ``alert`` and ``change_cipher_spec`` are kept as
            :obj:`bytes` when :meth:`_tls_content_is_cleartext` says they are
            encrypted, and so are an ``alert`` and a ``change_cipher_spec`` of
            no octets, which :meth:`_check_tls_record` reports.

        """
        if content_type == Enum_ContentType.handshake:
            if not self._tls_content_is_cleartext(content_type, fragment, dtls=dtls, epoch=epoch):
                return fragment
            return self._read_tls_handshake_messages(fragment, dtls=dtls)
        if content_type == Enum_ContentType.alert:
            if not fragment or not self._tls_content_is_cleartext(content_type, fragment, dtls=dtls, epoch=epoch):
                return fragment
            if len(fragment) != 2:
                raise ProtocolError(f'{self.alias}: invalid format: alert record must be exactly two octets')
            level, description = self._read_octets(fragment, size=2, what='alert')
            return Data_Alert(level=level, description=description)
        if content_type == Enum_ContentType.change_cipher_spec:
            if not fragment or not self._tls_content_is_cleartext(content_type, fragment, dtls=dtls, epoch=epoch):
                return fragment
            if len(fragment) != 1:
                raise ProtocolError(f'{self.alias}: invalid format: change_cipher_spec '
                                    'record must be exactly one octet')
            # NOTE: The one value is change_cipher_spec(1) (RFC 5246, section 7.1; RFC 9846, section 5).
            if fragment[0] != 1:
                self._conform(f'invalid change_cipher_spec: {fragment[0]}, not 1')
            return Data_ChangeCipherSpec(msg=fragment[0])
        return fragment

    def _read_tls_handshake_messages(self, fragment: 'bytes', *,
                                     dtls: 'bool') -> 'tuple[Any, ...]':
        """Decode a ``handshake`` record fragment into its handshake messages.

        A record may coalesce several handshake messages.

        Args:
            fragment: Record fragment, i.e. one or more concatenated
                handshake messages.
            dtls: Whether each message carries DTLS's fragment header
                (``message_seq``, ``fragment_offset``, ``fragment_length``;
                :rfc:`6347#section-4.2.2`) after the 4-octet
                ``msg_type``/``length`` header shared with TLS.

        Returns:
            The decoded handshake messages, in order. With
            :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, the octets
            after a TLS ``ServerHello``'s ``KeyShareEntry`` follow the hello as a
            :class:`~pcapkit.protocols.application.ssl.data.ServerShareTail`, as
            Scapy 2.8.0 reads them on (:issue:`3443`).

        Raises:
            ProtocolError: If a message's header or body runs past the end of
                ``fragment``.

        Notes:
            Only an unfragmented ``ClientHello``, ``ServerHello`` or
            ``EncryptedExtensions`` body is decoded; other bodies stay
            undecoded (:issue:`2437`). A fragmented DTLS message is decoded
            once reassembled, by
            :func:`~pcapkit.foundation.analysis.dtls.dtls_handshake` (:issue:`2440`).

        """
        from pcapkit.protocols.application.dtls.data import \
            DTLSHandshake as Data_DTLSHandshake  # pylint: disable=import-outside-toplevel

        messages = []  # type: list[Any]
        pos = 0
        total = len(fragment)
        while pos < total:
            code = self._read_uint(fragment, pos, size=1, what='handshake header')
            length = self._read_uint(fragment, pos + 1, size=3, what='handshake header')
            msg_type = Enum_HandshakeType.get(code)
            pos += 4

            is_fragmented = False
            # NOTE: 0 rather than ``None``: unused when ``dtls`` is false, and
            # :class:`DTLSHandshake` declares these as plain ``int``.
            message_seq = fragment_offset = fragment_length = 0
            if dtls:
                what = 'DTLS fragment header'
                message_seq = self._read_uint(fragment, pos, size=2, what=what)
                fragment_offset = self._read_uint(fragment, pos + 2, size=3, what=what)
                fragment_length = self._read_uint(fragment, pos + 5, size=3, what=what)
                pos += 8
                is_fragmented = bool(fragment_offset) or fragment_length != length
                body_length = fragment_length
            else:
                body_length = length

            body_bytes = self._read_octets(fragment, pos, size=body_length, what='handshake body')
            pos += body_length

            body = body_bytes if is_fragmented else self._read_tls_handshake_body(msg_type, body_bytes, dtls=dtls)

            if dtls:
                messages.append(Data_DTLSHandshake(
                    msg_type=msg_type, length=length, body=body,
                    message_seq=message_seq, fragment_offset=fragment_offset,
                    fragment_length=fragment_length, is_fragmented=is_fragmented,
                ))
                continue
            split = _scapy_split(body) if self._mimic(('scapy',)) == 'refuse' else None
            messages.append(Data_Handshake(msg_type=msg_type, length=length, body=body if split is None else split[0]))
            if split is not None:
                # NOTE: Scapy 2.8.0 reads the octets after a ServerHello's KeyShareEntry as the
                # record's next message; the hello's length still counts them (#3443).
                messages.append(Data_ServerShareTail(data=split[1]))
        return tuple(messages)

    def _make_tls_handshake_messages(self, messages: 'tuple[Any, ...]', *,
                                     dtls: 'bool') -> 'bytes':
        """Encode handshake messages back into a record fragment -- the
        inverse of :meth:`_read_tls_handshake_messages`.

        A DTLS fragment's body is read as its octets, so a construction reads the
        decoded ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions`` one is
        made from with :meth:`_read_tls_handshake_body`, holding it to the rules a
        whole message of its ``msg_type`` is held to (:issue:`3362`,
        :issue:`3403`).

        Args:
            messages: Handshake messages, as returned by
                :meth:`_read_tls_handshake_messages`, or already-encoded
                :obj:`bytes` per message. A
                :class:`~pcapkit.protocols.application.ssl.data.ServerShareTail`
                right after a TLS ``ServerHello`` whose first ``key_share`` is a
                ``KeyShareServerHello`` is written after that share's
                ``KeyShareEntry``, inside the hello's ``length``, and anywhere
                else as octets of their own (:issue:`3443`). A fragmented DTLS message's body is its
                fragment's octets, or the whole message, of which only the
                fragment's range is written.
            dtls: Whether to write DTLS's fragment header after each
                message's ``msg_type``/``length`` header.

        Returns:
            Encoded record fragment.

        Raises:
            ProtocolError: If a fragmented DTLS message's body does not yield
                exactly ``fragment_length`` octets, which a fragment carries
                (:rfc:`6347#section-4.2.3`), or, on a construction, the
                message a fragment is made from breaks a rule
                :meth:`_read_tls_handshake_body` refuses.

        Warns:
            ProtocolWarning: On a construction, of a value in that message its
                RFC allows but the engine :data:`~pcapkit.utilities.config.MIMIC`
                names flags, as :meth:`_read_tls_handshake_body` reports it.

        """
        out = bytearray()
        if not dtls:
            messages = tuple(_scapy_rejoin(self, messages))
        for message in messages:
            if isinstance(message, (bytes, Data_ServerShareTail)):
                out += message if isinstance(message, bytes) else message.data
                continue

            body = message.body
            whole = None  # type: Optional[bytes]
            if isinstance(body, Data_ClientHello):
                whole = self._make_tls_client_hello(body, dtls=dtls)
            elif isinstance(body, Data_ServerHello):
                whole = self._make_tls_server_hello(body)
            elif isinstance(body, Data_EncryptedExtensions):
                whole = self._make_tls_encrypted_extensions(body)
            body_bytes = bytes(body) if whole is None else whole

            # NOTE: the message's ``length`` is trusted only for a fragmented DTLS message;
            # otherwise it is recomputed from ``body_bytes``, so a rebuild stays exact.
            is_fragmented = dtls and message.is_fragmented
            length = message.length if is_fragmented else len(body_bytes)

            if is_fragmented:
                fragment_length = message.fragment_length
                # NOTE: a fragment's body is exactly ``fragment_length`` octets (RFC 6347,
                # section 4.2.3); a whole-message body is cut down to this fragment's range.
                if len(body_bytes) != fragment_length and len(body_bytes) == length:
                    start = message.fragment_offset
                    body_bytes = body_bytes[start:start + fragment_length]
                if len(body_bytes) != fragment_length:
                    unit = 'octet' if len(body_bytes) == 1 else 'octets'
                    raise ProtocolError(f'{self.alias}: invalid format: handshake fragment body '
                                        f'of {len(body_bytes)} {unit}, fragment_length '
                                        f'{fragment_length}')
            else:
                fragment_length = len(body_bytes)

            # NOTE: a fragment's body is read as its octets, so a construction reads the decoded
            # message it is made from here, as a whole one of its msg_type is read (#3362, #3403).
            if (dtls and whole is not None and constructing.get() == 'fields'
                    and (message.fragment_offset or fragment_length != length)):
                self._read_tls_handshake_body(message.msg_type, whole, dtls=True)

            out += self._make_pack(int(message.msg_type), size=1) + self._make_pack(length, size=3)
            if dtls:
                out += (self._make_pack(message.message_seq, size=2)
                        + self._make_pack(message.fragment_offset, size=3)
                        + self._make_pack(fragment_length, size=3))
            out += body_bytes
        return bytes(out)

    def _read_tls_handshake_body(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,
                                 dtls: 'bool') -> 'Any':
        """Decode a whole handshake message's body by its ``msg_type``.

        :meth:`_read_tls_handshake_messages` reads an unfragmented message with
        it, and :meth:`_make_tls_handshake_messages` the decoded message a DTLS
        fragment is made from, so each is held to the same rules
        (:issue:`3403`).

        Args:
            msg_type: Handshake message type.
            body: The whole message's body.
            dtls: Whether this is a DTLS message, as for
                :meth:`_read_tls_client_hello`.

        Returns:
            The decoded ``ClientHello``, ``ServerHello`` or
            ``EncryptedExtensions``, or ``body`` for any other type.

        Raises:
            ProtocolError: If ``body`` is malformed, or breaks a rule its
                reader refuses.

        Warns:
            ProtocolWarning: Of a rule its reader reports.

        """
        if msg_type == Enum_HandshakeType.client_hello:
            return self._read_tls_client_hello(body, dtls=dtls)
        if msg_type == Enum_HandshakeType.server_hello:
            return self._read_tls_server_hello(body)
        if msg_type == Enum_HandshakeType.encrypted_extensions:
            return self._read_tls_encrypted_extensions(body)
        return body

    def _read_tls_client_hello(self, body: 'bytes', *, dtls: 'bool') -> 'Data_ClientHello':
        """Decode a ``ClientHello`` handshake message body.

        Structure of TLS's ``ClientHello`` [:rfc:`9846#section-4.2.2`]:

        .. code-block:: text

           uint16 ProtocolVersion;
           opaque Random[32];

           uint8 CipherSuite[2];    /* Cryptographic suite selector */

           struct {
               ProtocolVersion legacy_version = 0x0303;    /* TLS v1.2 */
               Random random;
               opaque legacy_session_id<0..32>;
               CipherSuite cipher_suites<2..2^16-2>;
               opaque legacy_compression_methods<1..2^8-1>;
               Extension extensions<7..2^16-1>;
           } ClientHello;

        DTLS inserts a ``cookie`` after ``legacy_session_id``
        [:rfc:`6347#section-4.2.1`, :rfc:`9147#section-5.3`], which DTLS 1.0
        bounds as ``opaque cookie<0..32>`` [:rfc:`4347#section-4.2.1`]:

        .. code-block:: text

           struct {
               ProtocolVersion legacy_version = { 254,253 }; // DTLSv1.2
               Random random;
               opaque legacy_session_id<0..32>;
               opaque legacy_cookie<0..2^8-1>;                  // DTLS
               CipherSuite cipher_suites<2..2^16-2>;
               opaque legacy_compression_methods<1..2^8-1>;
               Extension extensions<8..2^16-1>;
           } ClientHello;

        A ``legacy_session_id`` past 32 octets, a ``cookie`` past 32 octets in a
        hello whose ``client_version`` is DTLS 1.0's, a ``cookie`` that is not
        empty in a hello whose ``supported_versions`` offers DTLS 1.3 alone, an
        empty or odd ``cipher_suites``, empty ``legacy_compression_methods``,
        and, in a hello offering TLS 1.3 or DTLS 1.3, ``extensions`` under 7 or 8
        octets, are reported by :meth:`_conform`; an odd ``cipher_suites`` is
        kept as its octets. With :data:`~pcapkit.utilities.config.MIMIC` at
        ``'wireshark'``, a ``cookie`` past 32 octets is reported whatever the
        version, as ``ssl_dissect_hnd_cli_hello`` bounds it so, but a later
        version's, which its RFC allows, is not refused on a construction
        (:issue:`3354`), and a DTLS 1.3-only hello's of up to 32 octets is read
        and built silently (:issue:`3365`).

        Args:
            body: Message body.
            dtls: Whether this is a DTLS ``ClientHello``, i.e. whether
                ``cookie`` is present.

        Returns:
            Decoded ``ClientHello``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        """
        alias = self.alias
        version = self._read_uint(body, size=2, what='client_hello.version')
        random = self._read_octets(body, 2, size=32, what='client_hello.random')
        session_id, pos = self._read_vector(body, 34, size=1, what='client_hello.session_id')
        self._check_session_id('client_hello', session_id)

        cookie = None  # type: Optional[bytes]
        if dtls:
            cookie, pos = self._read_vector(body, pos, size=1, what='client_hello.cookie')

        what = 'client_hello.cipher_suites'
        cipher_suites_raw, pos = self._read_vector(body, pos, size=2, what=what)
        if not cipher_suites_raw:
            self._conform(f'invalid {what}: empty', flagged_by=_WIRESHARK)
        # NOTE: A ``CipherSuite`` is 2 octets (RFC 9846, section 4.2.2), so an odd vector is
        # kept as its octets, which rebuild it exactly.
        if len(cipher_suites_raw) % 2:
            self._conform(f'invalid {what}: an odd number of octets', refused_by=('dpkt', 'scapy'),
                          flagged_by=_WIRESHARK)
            cipher_suites = cipher_suites_raw  # type: tuple[int, ...] | bytes
        else:
            cipher_suites = self._read_uints(cipher_suites_raw, size=2, what=what)

        compression_methods_raw, pos = self._read_vector(body, pos, size=1, what='client_hello.compression_methods')
        if not compression_methods_raw:
            self._conform('invalid client_hello.compression_methods: empty', flagged_by=_WIRESHARK)
        compression_methods = tuple(compression_methods_raw)

        extensions = None  # type: Optional[tuple[Data_Extension, ...]]
        extensions_raw = b''
        if pos < len(body):
            extensions_raw, pos = self._read_vector(body, pos, size=2, what='client_hello.extensions')
            extensions = self._read_tls_extensions(
                extensions_raw, msg_type=cast('Enum_HandshakeType', Enum_HandshakeType.client_hello))

        if pos != len(body):
            raise ProtocolError(f'{alias}: invalid format: client_hello carries excess octets')

        hello = Data_ClientHello(
            version=version, random=random, session_id=session_id, cookie=cookie,
            cipher_suites=cipher_suites, compression_methods=compression_methods,
            extensions=extensions,
        )
        if cookie and _offers_only(hello, self._version13):
            # NOTE: Wireshark reads a cookie of up to 32 octets silently, and flags a longer one, in a
            # hello of any version (#3365).
            self._conform('invalid client_hello.cookie: not empty in a hello offering DTLS 1.3 alone',
                          flagged_by=_WIRESHARK if len(cookie) > _DTLS10_COOKIE_MAX_LENGTH else ())
        elif cookie and len(cookie) > _DTLS10_COOKIE_MAX_LENGTH and (version == _DTLSV1_0_VERSION
                                                                   or config.MIMIC == 'wireshark'):
            # NOTE: client_version picks the bound, as a later version's first ClientHello may carry
            # DTLS 1.0's record version (RFC 9147, section 4); Wireshark bounds every version (#3354).
            self._conform(f'invalid client_hello.cookie: longer than {_DTLS10_COOKIE_MAX_LENGTH} octets',
                          flagged_by=_WIRESHARK, permitted=version != _DTLSV1_0_VERSION)
        # NOTE: Only TLS 1.3 and DTLS 1.3 bound the list (RFC 9846, section 4.2.2; RFC 9147, section 5.3).
        minimum = 8 if dtls else 7
        if self._version13 in _negotiated_versions(hello) and len(extensions_raw) < minimum:
            self._conform(f'invalid client_hello.extensions: shorter than {minimum} octets')
        return hello

    def _read_tls_server_hello(self, body: 'bytes') -> 'Data_ServerHello':
        """Decode a ``ServerHello`` handshake message body, or a
        ``HelloRetryRequest``'s, whose ``random`` is
        :data:`~pcapkit.protocols.application.ssl.const._HRR_RANDOM`.

        Structure of ``ServerHello`` [:rfc:`9846#section-4.2.3`]:

        .. code-block:: text

           struct {
               ProtocolVersion legacy_version = 0x0303;    /* TLS v1.2 */
               Random random;
               opaque legacy_session_id_echo<0..32>;
               CipherSuite cipher_suite;
               uint8 legacy_compression_method = 0;
               Extension extensions<6..2^16-1>;
           } ServerHello;

        A ``legacy_session_id_echo`` past 32 octets is reported by :meth:`_conform`.

        Args:
            body: Message body.

        Returns:
            Decoded ``ServerHello``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        """
        version = self._read_uint(body, size=2, what='server_hello.version')
        random = self._read_octets(body, 2, size=32, what='server_hello.random')
        session_id, pos = self._read_vector(body, 34, size=1, what='server_hello.session_id')
        self._check_session_id('server_hello', session_id)

        cipher_suite = self._read_uint(body, pos, size=2, what='server_hello.cipher_suite')
        compression_method = self._read_uint(body, pos + 2, size=1, what='server_hello.compression_method')
        pos += 3

        extensions = None  # type: Optional[tuple[Data_Extension, ...]]
        if pos < len(body):
            extensions_raw, pos = self._read_vector(body, pos, size=2, what='server_hello.extensions')
            extensions = self._read_tls_extensions(extensions_raw, msg_type=_hello_type(random))

        if pos != len(body):
            raise ProtocolError(f'{self.alias}: invalid format: server_hello carries excess octets')

        return Data_ServerHello(
            version=version, random=random, session_id=session_id, cipher_suite=cipher_suite,
            compression_method=compression_method, extensions=extensions,
        )

    def _read_tls_encrypted_extensions(self, body: 'bytes') -> 'Data_EncryptedExtensions':
        """Decode an ``EncryptedExtensions`` handshake message body.

        Structure of ``EncryptedExtensions`` [:rfc:`9846#section-4.4.1`]:

        .. code-block:: text

           struct {
               Extension extensions<0..2^16-1>;
           } EncryptedExtensions;

        Args:
            body: Message body.

        Returns:
            Decoded ``EncryptedExtensions``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        """
        extensions_raw = self._read_whole_vector(body, size=2, what='encrypted_extensions.extensions')
        msg_type = cast('Enum_HandshakeType', Enum_HandshakeType.encrypted_extensions)
        return Data_EncryptedExtensions(extensions=self._read_tls_extensions(extensions_raw, msg_type=msg_type))

    def _read_tls_extensions(self, data: 'bytes', *, msg_type: 'Enum_HandshakeType') -> 'tuple[Data_Extension, ...]':
        """Decode an extension list.

        Structure of one extension [:rfc:`9846#section-4.3`]:

        .. code-block:: text

           struct {
               ExtensionType extension_type;
               opaque extension_data<0..2^16-1>;
           } Extension;

        Each ``extension_data`` is unpacked by the schema
        :class:`~pcapkit.protocols.application.ssl.schema.Extension` registers
        for its type (:meth:`_read_ext_schema`), then read by the parser
        :attr:`__extension__` registers. The framing delimits it, so one its
        schema or parser rejects with a
        :exc:`~pcapkit.utilities.exceptions.ProtocolError` is kept as its raw
        octets rather than failing the message, but for a ``ServerHello``'s
        ``key_share`` holding octets after its ``KeyShareEntry``, which reads
        from the entry (:func:`_read_server_share`). Both run in a
        :class:`~pcapkit.utilities.exceptions.CaughtByCaller` block, so that
        error is quiet: nothing is logged and no exception hook installed.
        Each vector bound and value rule an extension breaks is then reported
        by :meth:`_check_extension`, and each extension a TLS 1.3 message does
        not carry by :meth:`_check_placement`.

        Args:
            data: The extension list, i.e. one or more concatenated
                extensions, with no further length prefix of its own.
            msg_type: Handshake message carrying the list, which the structure
                of some extensions depends on; ``hello_retry_request`` for a
                ``ServerHello`` that is a ``HelloRetryRequest``.

        Returns:
            The decoded extensions, in order.

        Raises:
            ProtocolError: If an extension's header or body runs past the
                end of ``data``.

        """
        extensions = []  # type: list[Data_Extension]
        afters = []  # type: list[bytes]
        pos = 0
        total = len(data)
        while pos < total:
            code = self._read_uint(data, pos, size=2, what='extension header')
            ext_len = self._read_uint(data, pos + 2, size=2, what='extension header')
            ext_type = Enum_ExtensionType.get(code)
            pos += 4
            ext_data = self._read_octets(data, pos, size=ext_len, what='extension data')
            pos += ext_len

            ext_body = _read_extension(self, ext_type, ext_data, msg_type=msg_type)
            # NOTE: Outside _read_extension's block, so that a construction this refuses is not kept raw.
            self._check_extension(ext_type, ext_body, msg_type=msg_type, after=data[pos:])
            extensions.append(Data_Extension(type=ext_type, data=ext_body))
            afters.append(data[pos:])
        self._check_placement(extensions, afters, msg_type=msg_type)
        return tuple(extensions)

    def _read_ext_schema(self, ext_type: 'Enum_ExtensionType', data: 'bytes', *,
                         msg_type: 'Enum_HandshakeType') -> 'Schema_Extension':
        """Unpack an ``extension_data`` by the schema registered for its type.

        Args:
            ext_type: Extension type.
            data: ``extension_data`` octets.
            msg_type: Handshake message carrying the extension, which the
                schema reads as ``__msg_type__``, as it reads :attr:`_dtls`
                as ``__dtls__``.

        Returns:
            The schema :class:`~pcapkit.protocols.application.ssl.schema.Extension`
            registers for ``ext_type``, or
            :class:`~pcapkit.protocols.application.ssl.schema.UnknownExtension`.

        Raises:
            ProtocolError: If ``data`` ends inside a field, leaves octets of a
                vector unread, or holds a vector its items do not tile.

        """
        layout = Schema_Extension.registry[ext_type]
        try:
            with CaughtByCaller(FieldValueError):
                schema = layout.unpack(data, len(data), {'__msg_type__': msg_type, '__dtls__': self._dtls,
                                                         '__data_end__': True})
        except FieldValueError as error:
            raise ProtocolError(f'{self.alias}: invalid format: [Extension {ext_type}] {error}') from error
        if not _read_whole(schema, len(data)):
            raise ProtocolError(f'{self.alias}: invalid format: [Extension {ext_type}] extension_data '
                                'does not match its structure')
        return schema

    def _make_tls_content(self, content_type: 'Enum_ContentType', content: 'Any', *,
                          dtls: 'bool') -> 'bytes':
        """Encode a record fragment by its content type -- the inverse of
        :meth:`_read_tls_content`.

        Args:
            content_type: Record content type.
            content: Decoded record content, or already-encoded :obj:`bytes`.
            dtls: Whether this is a DTLS record.

        Returns:
            Encoded record fragment.

        """
        if isinstance(content, bytes):
            return content
        if content_type == Enum_ContentType.handshake:
            return self._make_tls_handshake_messages(content, dtls=dtls)
        if content_type == Enum_ContentType.alert:
            return self._make_uints((content.level, content.description), size=1)
        if content_type == Enum_ContentType.change_cipher_spec:
            return self._make_pack(int(content.msg), size=1)
        return bytes(content)

    def _make_tls_client_hello(self, data: 'Data_ClientHello', *, dtls: 'bool') -> 'bytes':
        """Encode a ``ClientHello`` handshake message body -- the inverse of
        :meth:`_read_tls_client_hello`.

        Args:
            data: Decoded ``ClientHello``, whose ``cipher_suites`` given as
                :obj:`bytes` are written as they are.
            dtls: Whether this is a DTLS ``ClientHello``, i.e. whether to
                write the ``cookie`` field.

        Returns:
            Encoded message body.

        """
        out = bytearray()
        out += self._make_pack(int(data.version), size=2)
        out += data.random
        out += self._make_vector(data.session_id, size=1)

        if dtls:
            out += self._make_vector(data.cookie if data.cookie is not None else b'', size=1)

        cipher_suites = data.cipher_suites
        if not isinstance(cipher_suites, bytes):
            cipher_suites = self._make_uints(cipher_suites, size=2)
        out += self._make_vector(cipher_suites, size=2)
        out += self._make_vector(self._make_uints(data.compression_methods, size=1), size=1)

        if data.extensions is not None:
            extensions_raw = self._make_tls_extensions(
                data.extensions, msg_type=cast('Enum_HandshakeType', Enum_HandshakeType.client_hello))
            out += self._make_vector(extensions_raw, size=2)
        return bytes(out)

    def _make_tls_server_hello(self, data: 'Data_ServerHello') -> 'bytes':
        """Encode a ``ServerHello`` handshake message body -- the inverse of
        :meth:`_read_tls_server_hello`.

        Args:
            data: Decoded ``ServerHello``.

        Returns:
            Encoded message body.

        """
        out = bytearray()
        out += self._make_pack(int(data.version), size=2)
        out += data.random
        out += self._make_vector(data.session_id, size=1)
        out += self._make_pack(int(data.cipher_suite), size=2)
        out += self._make_pack(int(data.compression_method), size=1)

        if data.extensions is not None:
            extensions_raw = self._make_tls_extensions(data.extensions, msg_type=_hello_type(data.random))
            out += self._make_vector(extensions_raw, size=2)
        return bytes(out)

    def _make_tls_encrypted_extensions(self, data: 'Data_EncryptedExtensions') -> 'bytes':
        """Encode an ``EncryptedExtensions`` handshake message body -- the
        inverse of :meth:`_read_tls_encrypted_extensions`.

        Args:
            data: Decoded ``EncryptedExtensions``.

        Returns:
            Encoded message body.

        """
        msg_type = cast('Enum_HandshakeType', Enum_HandshakeType.encrypted_extensions)
        return self._make_vector(self._make_tls_extensions(data.extensions, msg_type=msg_type), size=2)

    def _make_tls_extensions(self, extensions: 'Iterable[Data_Extension | tuple[Enum_ExtensionType | int, dict[str, Any]]]',  # pylint: disable=line-too-long
                             *, msg_type: 'Enum_HandshakeType') -> 'bytes':
        """Encode an extension list -- the inverse of :meth:`_read_tls_extensions`.

        Raw ``extension_data`` octets are written as they are; anything else
        goes to the constructor :attr:`__extension__` registers for the type,
        which returns the ``extension_data`` schema, checked by
        :meth:`_make_ext_values` before it is packed.

        Args:
            extensions: Decoded extensions, or ``(type, kwargs)`` pairs for the
                registered constructor to build from.
            msg_type: Handshake message carrying the list, as for
                :meth:`_read_tls_extensions`.

        Returns:
            Encoded extension list, with no further length prefix of its own.

        Raises:
            ProtocolError: If the type of a ``(type, kwargs)`` pair is a name,
                a :obj:`bool`, or a member or code the 16-bit extension type
                field cannot carry; or if a constructor returns anything but a
                :class:`~pcapkit.protocols.schema.Schema`, as one written for
                1.6.x returns :obj:`bytes`.

        """
        out = bytearray()
        for extension in extensions:
            if isinstance(extension, tuple):
                code, kwargs = extension
                ext_type = self._make_index(code, Enum_ExtensionType, bits=16, name='extension type')
                data = None  # type: Optional[Data_ExtensionData | bytes]
            else:
                ext_type, data, kwargs = extension.type, extension.data, {}

            if isinstance(data, bytes):
                ext_data = data
            else:
                name = self._lookup_registry(self.__extension__, ext_type)
                if isinstance(name, str):
                    meth = cast('ExtensionConstructor', getattr(self, f'_make_ext_{name}', self._make_ext_unknown))
                else:
                    meth = name[1]
                schema = meth(ext_type, data, msg_type=msg_type, **kwargs)
                if not isinstance(schema, Schema):
                    raise ProtocolError(f'{self.alias}: [Extension {ext_type}] constructor must return a Schema, '
                                        f'not {type(schema).__name__}')
                self._make_ext_values(schema)
                ext_data = bytes(schema)

            out += self._make_pack(int(ext_type), size=2) + self._make_vector(ext_data, size=2)
        return bytes(out)

    def _make_ext_values(self, schema: 'Schema') -> 'None':
        """Check the values of a made ``extension_data`` schema fit their fields.

        A :class:`~pcapkit.corekit.fields.numbers.NumberField` masks an
        out-of-range value when it packs, so each integer, a vector's length
        included, is packed by :meth:`~pcapkit.protocols.protocol.Protocol._make_pack`
        first and stored as the :class:`int` it packed. Each octet string is
        stored as the :obj:`bytes` its buffer holds. A
        :class:`~pcapkit.corekit.fields.misc.ConditionalField` whose test the
        schema's values fail is absent, and is passed over.

        Args:
            schema: The schema, and every schema nested in it.

        Raises:
            StructError: If an integer does not fit in its field.
            TypeError: If an integer field holds what :class:`int` cannot
                convert, :obj:`None` included, or an octet field holds what is
                not bytes-like.

        """
        for name, field in schema.__fields__.items():
            key = schema.__map__.get(name, name)
            value = schema.__dict__.get(key)  # type: Any
            if isinstance(field, ConditionalField):
                if not field.test(dict(schema.__dict__)):
                    continue
                field = field.field
            if isinstance(value, Schema):
                self._make_ext_values(value)
            elif isinstance(field, ListField) and isinstance(value, list):
                item_type = field._item_type  # pylint: disable=protected-access
                for index, item in enumerate(value):
                    if isinstance(item, Schema):
                        self._make_ext_values(item)
                    elif isinstance(item_type, NumberField):
                        value[index] = self._make_ext_value(item, item_type.length)
            elif isinstance(field, NumberField):
                schema.__dict__[key] = self._make_ext_value(value, field.length)
            elif isinstance(field, BytesField):
                schema.__dict__[key] = bytes(memoryview(value))

    def _make_ext_value(self, value: 'Any', size: 'int') -> 'int':
        """Check ``value`` fits a ``size``-octet field, as :meth:`_make_ext_values` does each.

        Args:
            value: The value, or anything :class:`int` converts to one.
            size: Octets in the field.

        Returns:
            The value as an :class:`int`.

        Raises:
            StructError: If it does not fit.
            TypeError: If :class:`int` cannot convert it.

        """
        integer = int(value)
        self._make_pack(integer, size=size)
        return integer

    def _check_tls_record(self, schema: 'Any', *, tls13: 'bool', trailing: 'bool') -> 'None':
        """Report the format rules a legacy-format record header breaks, through :meth:`_conform`.

        * A ``length`` past ``2 ** 14 + 2048`` (:rfc:`5246#section-6.2.3`), or past
          ``2 ** 14 + 256`` in a record known to be TLS 1.3 or DTLS 1.3
          (:rfc:`9846#section-5.2`, :rfc:`9147#section-4`).
        * A ``handshake``, ``alert`` or ``change_cipher_spec`` record of no octets
          (:rfc:`5246#section-6.2.1`, :rfc:`9846#section-5.1`).

        Under ``'wireshark'``, a length past ``2 ** 14 + 2048`` and an empty
        record are as unset, as ``ssl_check_record_length`` flags each
        (:issue:`3316`), bounding a record by ``2 ** 14 + 256`` only once an
        earlier hello has made its session TLS 1.3; an empty record ending the
        octets read is refused, as ``dissect_ssl3_record`` and
        ``dissect_dtls_record`` read the octet after its header.

        Args:
            schema: The just-parsed record header.
            tls13: Whether :meth:`read` identified the record as TLS 1.3 or DTLS 1.3.
            trailing: Whether octets follow the record.

        """
        limit = _TLS13_RECORD_MAX_LENGTH if tls13 else _RECORD_MAX_LENGTH
        if schema.length > limit:
            self._conform(f'invalid record length {schema.length}: exceeds {limit} (record_overflow)',
                          flagged_by=_WIRESHARK if schema.length > _RECORD_MAX_LENGTH else ())
        content_type = Enum_ContentType.get(int(schema.content_type))
        if not schema.length and content_type in (Enum_ContentType.handshake, Enum_ContentType.alert,
                                                  Enum_ContentType.change_cipher_spec):
            self._conform(f'invalid {content_type.name} record: empty',
                          refused_by=() if trailing else _WIRESHARK, flagged_by=_WIRESHARK)

    def _check_session_id(self, message: 'str', session_id: 'bytes') -> 'None':
        """Report a ``legacy_session_id`` past its 32 octets (:rfc:`9846#section-4.2.2`,
        :rfc:`5246#section-7.4.1.2`), through :meth:`_conform`.

        Args:
            message: ``'client_hello'`` or ``'server_hello'``.
            session_id: The session ID.

        """
        if len(session_id) > _SESSION_ID_MAX_LENGTH:
            self._conform(f'invalid {message}.session_id: longer than {_SESSION_ID_MAX_LENGTH} octets')

    def _check_extension(self, ext_type: 'Enum_ExtensionType', data: 'Any', *,
                         msg_type: 'Enum_HandshakeType', after: 'bytes') -> 'None':
        """Report the vector bounds and value rules an extension breaks, through :meth:`_conform`.

        Those of a decoded ``extension_data`` are :func:`_extension_rules`'s,
        octets after a ``ServerHello``'s ``KeyShareEntry`` among them
        (:func:`_read_server_share`, :issue:`3474`), which ``ssl_end_vector``
        flags and Scapy reads on as the record's next message. A
        ``ClientHello``'s ``supported_versions``, a ``supported_groups`` or a
        ``signature_algorithms`` of an odd number of octets
        (:rfc:`9846#section-4.3.1`, :rfc:`9846#section-4.3.7`,
        :rfc:`9846#section-4.3.3`), a body too short for the two-octet field its
        structure opens with (:func:`_short_rules`, :issue:`3447`), or for the
        one-octet one of an empty ``status_request`` or
        ``encrypted_client_hello`` or the ``max_early_data_size`` of a
        ``NewSessionTicket``'s ``early_data`` (:issue:`3509`), a
        ``HelloRetryRequest``'s ``encrypted_client_hello`` of other than the 8
        octets of its ``confirmation`` (:rfc:`9849#section-6.1.4`,
        :issue:`3518`), one holding octets after a structure of fixed-width
        fields alone (:rfc:`9846#section-4.3`, :issue:`3526`), one whose fixed
        fields lead to a vector whose length the body cuts, runs past the body,
        or leaves octets after where the vector ends the structure, each in
        turn (:rfc:`9846#section-3.4`, :issue:`3490`, :issue:`3509`), an
        ``encrypted_client_hello`` config's ``cipher_suites`` of no whole number
        of 4-octet suites (:rfc:`9849#section-4`), and an ``extension_data``
        that holds octets where its RFC defines it empty in the message carrying it
        (:func:`_defined_empty`, :issue:`3357`, :issue:`3395`), are kept as the
        extension's octets, and reported too; Wireshark's ``ssl_add_vector`` and
        ``ssl_end_vector`` flag each (:issue:`3316`). That last covers
        ``signed_certificate_timestamp`` in a ``ClientHello``, which a client
        should send empty (:rfc:`6962#section-3.3.1`), or a
        ``CertificateRequest``, a request as a client's is;
        ``extended_main_secret`` in either hello (:rfc:`7627#section-5.1`);
        ``early_data`` in a ``ClientHello`` or ``EncryptedExtensions``
        (:rfc:`9846#section-4.3.10`); ``post_handshake_auth`` in a
        ``ClientHello`` (:rfc:`9846#section-4.3.6`); ``server_name`` in a
        ``ServerHello`` (:rfc:`6066#section-3`) or ``EncryptedExtensions``,
        where TLS 1.3 sends it (:rfc:`9846#section-4.3`); and ``status_request``
        in a ``ServerHello`` (:rfc:`6066#section-8`) or ``CertificateRequest``
        (:rfc:`9846#section-4.5.1.1`). Under ``'scapy'``, such a
        ``server_name`` of one octet is refused, as ``TLS_Ext_ServerName`` reads
        two for its list's length, and so is each TLS hello body
        :func:`_scapy_unread` finds Scapy's class for the type fails on: a
        ``ClientHello``'s or ``HelloRetryRequest``'s ``server_name`` of one
        octet (:issue:`3425`), and a ``key_share`` or ``pre_shared_key`` in a
        ``ClientHello``, ``ServerHello`` or ``HelloRetryRequest`` that ends
        before a length or field Scapy reads, or holds a key it cannot import
        (:issue:`3408`, :issue:`3442`). Under any other value, each is read on,
        kept as its octets where no structure its RFC defines reads from it
        (:rfc:`6066#section-3`, :rfc:`9846#section-4.3.8`,
        :rfc:`9846#section-4.3.11`), and reported as a short body where it is
        one. Under ``'scapy'``, another body too short for its structure but
        not empty is refused too, as ``Field.getfield`` reads past it
        (:file:`scapy/fields.py`), and so is an odd list, or a list of
        two-octet items whose length disagrees with the body where Scapy reads
        an odd number of octets of it. Under ``'wireshark'``, a short body is
        as unset, but for an empty ``server_name`` or ``key_share``, which
        Wireshark reads silently, and one whose structure opens with a field
        rather than a vector's length, which is refused where the field read
        from the body's start runs past the extension list, as Wireshark then
        reads it past the octets it bounds, or, for an ``encrypted_client_hello``
        in a ``ClientHello``, where the ``ECHClientHello`` read from it runs past
        the hello (:func:`_ech_past`); so is a
        length that disagrees with the body, but for an ``ec_point_formats`` or
        ``connection_id`` whose length Wireshark reads on past the extension
        list (:data:`~pcapkit.protocols.application.ssl.const._WIRESHARK_UNBOUNDED`),
        which is refused.

        Args:
            ext_type: Extension type.
            data: The decoded ``extension_data``, or its octets.
            msg_type: Handshake message carrying the extension.
            after: The octets of the extension list after the extension, none
                where it ends its list.

        """
        ends_hello = not after and msg_type == Enum_HandshakeType.client_hello
        for message, refused_by, flagged_by in _extension_rules(ext_type, data, ends_hello=ends_hello):
            self._conform(f'[Extension {ext_type}] {message}', refused_by=refused_by, flagged_by=flagged_by)
        if (isinstance(data, bytes) and ext_type == Enum_ExtensionType.encrypted_client_hello
                and msg_type == Enum_HandshakeType.encrypted_extensions):
            for size in _ech_cipher_suites_lengths(data):
                if size < 4:
                    self._conform(f'[Extension {ext_type}] invalid cipher_suites: shorter than 4 octets',
                                  flagged_by=_WIRESHARK)
                elif size % 4:
                    self._conform(f'[Extension {ext_type}] invalid cipher_suites: {size} octets, '
                                  'not a whole number of suites', flagged_by=_WIRESHARK)
        empty = isinstance(data, bytes) and _defined_empty(ext_type, msg_type, dtls=self._dtls)
        if empty and data:
            # NOTE: each such type's case in ssl_dissect_hnd_extension reads nothing in that message, so
            # ssl_end_vector flags the octets; TLS_Ext_ServerName fails on a lone one (#3357, #3395).
            lone = ext_type == Enum_ExtensionType.server_name and len(data) == 1
            self._conform(f'[Extension {ext_type}] invalid extension_data: not empty',
                          refused_by=('scapy',) if lone else (), flagged_by=_WIRESHARK)
        unread = _scapy_unread(ext_type, msg_type, data) if self._mimic(('scapy',)) == 'refuse' else None
        if unread is not None:
            # NOTE: Scapy 2.8.0's class for the type fails on the body, so the hello is Raw;
            # other values keep the octets (#3408, #3425, #3442).
            self._conform(f'[Extension {ext_type}] {unread}', refused_by=('scapy',))
        elif isinstance(data, bytes) and not empty:
            for message, refused_by, flagged_by in _short_rules(ext_type, msg_type, data,
                                                                dtls=self._dtls, after=after):
                self._conform(f'[Extension {ext_type}] {message}', refused_by=refused_by, flagged_by=flagged_by)

    def _check_placement(self, extensions: 'list[Data_Extension]', afters: 'list[bytes]', *,
                         msg_type: 'Enum_HandshakeType') -> 'None':
        """Report each extension a TLS 1.3 or DTLS 1.3 message does not carry, through :meth:`_conform`.

        The table of :rfc:`9846#section-4.3`, the ``TLS 1.3`` column of the IANA
        registry, lists the messages each type may appear in, and a receiver
        aborts the handshake with ``illegal_parameter`` on one it recognises in
        another (:issue:`3528`). Its row is the ``tls13`` of the type's
        ``__structure__``; one TLS 1.3 does not define, which TLS 1.2 alone
        carries (:rfc:`5246#section-7.4.1.4`), and a DTLS-only type in a TLS
        record are left as they are, and so is a message the table does not
        name, as none carries extensions. A ``HelloRetryRequest``,
        ``EncryptedExtensions``, ``Certificate``, ``CertificateRequest`` and
        ``NewSessionTicket`` carry extensions in TLS 1.3 alone, and a
        ``ClientHello`` or ``ServerHello`` is TLS 1.3's where its
        ``supported_versions`` lists :attr:`_version13`: as one it offers
        (:rfc:`9846#section-4.2.2`), or the one it selects
        (:rfc:`9846#section-4.3.1`). The extension is read as its type reads in
        that message. Wireshark's ``ssl_dissect_hnd_extension`` checks no message,
        so under ``'wireshark'`` the rule is accepted, but where the ``case`` for
        the type reads nothing in that message, whose octets ``ssl_end_vector``
        flags, and for a ``connection_id``, whose length octet
        ``ssl_dissect_hnd_hello_ext_connection_id`` reads before it looks at the
        message, throwing past the list on an empty body ending it. Under
        ``'scapy'``, a ``key_share``, and a ``Certificate``'s ``pre_shared_key``,
        ``early_data`` or ``supported_versions``, are refused, as
        ``_ExtensionsField.m2i`` reads the ``msgtype`` or ``random_bytes`` of the
        message or entry, which it lacks, failing it.

        Args:
            extensions: The decoded extension list.
            afters: The octets of the list after each extension.
            msg_type: Handshake message carrying the list.

        """
        if msg_type not in _TLS13_MESSAGES.values():
            return
        if msg_type in (Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello):
            if self._version13 not in _listed_versions(extensions):
                return
        where = f'{Enum_HandshakeType.get(int(msg_type)).name} in {"DTLS" if self._dtls else "TLS"} 1.3'
        for extension, after in zip(extensions, afters):
            structures = getattr(Schema_Extension.registry.get(extension.type), '__structure__', None)
            if (structures is None or structures.tls13 is None or int(msg_type) in structures.tls13
                    or structures.dtls_only and not self._dtls):
                continue
            # NOTE: The structure is the one MIMIC reads the type by, as for _short_rules.
            layout = structures.layout(msg_type, dtls=self._dtls)
            unread = layout is None or layout is Schema_Empty
            octets = extension.data if isinstance(extension.data, bytes) else None
            flagged_by = _WIRESHARK if unread and octets else ()
            past = unread and extension.type in _WIRESHARK_UNBOUNDED and octets == b'' and not after
            entry = msg_type == Enum_HandshakeType.certificate and extension.type in _SCAPY_BY_MESSAGE
            scapy = ('scapy',) if entry or extension.type == Enum_ExtensionType.key_share else ()
            self._conform(f'[Extension {extension.type}] invalid placement: not specified for {where}',
                          refused_by=scapy + (_WIRESHARK if past else ()), flagged_by=flagged_by)

    def _conform(self, message: 'str', *, refused_by: 'tuple[str, ...]' = (),
                 flagged_by: 'tuple[str, ...]' = (), permitted: 'bool' = False) -> 'None':
        """Report a format or value rule the record breaks, through
        :func:`~pcapkit.utilities.conformance.nonconforming` (:ref:`rfc-conformance`).

        Nothing is reported while :meth:`_tls_negotiates` peeks at the record, so
        the parse after it reports each rule once.

        Args:
            message: What is wrong, after the alias.
            refused_by: The engines that refuse the value, where
                :data:`~pcapkit.utilities.config.MIMIC` names one; see :meth:`_mimic`.
            flagged_by: The engines that read the value on but flag it; see
                :meth:`_mimic`.
            permitted: Whether the RFC allows the value, and only the engine
                :data:`~pcapkit.utilities.config.MIMIC` names breaks a rule of
                its own; it is then reported through
                :func:`~pcapkit.utilities.conformance.anomalous`, so that a
                construction warns of it rather than refusing it (:issue:`3354`).

        Raises:
            ProtocolError: As :func:`~pcapkit.utilities.conformance.nonconforming` does.

        Warns:
            ProtocolWarning: As :func:`~pcapkit.utilities.conformance.nonconforming` does.

        """
        if not self._peeking:
            report = anomalous if permitted else nonconforming
            report(f'{self.alias}: {message}', mimic=self._mimic(refused_by, flagged_by))

    def _mimic(self, refused_by: 'tuple[str, ...]',
               flagged_by: 'tuple[str, ...]' = ()) -> 'Optional[Literal["accept", "refuse"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a value
        :meth:`_conform` reports.

        Args:
            refused_by: The engines that refuse it.
            flagged_by: The engines that read it on but flag it, as Wireshark's
                expert info does at any severity.

        Returns:
            :obj:`None` under ``'dpkt'`` or ``'scapy'`` for a DTLS record, since
            neither dissects DTLS. Otherwise ``'refuse'`` under an engine
            ``refused_by`` names; :obj:`None` under one ``flagged_by`` names, as
            unset (:issue:`3316`); ``'accept'`` under another, whose dissectors
            read the value on silently, Wireshark's in
            :file:`epan/dissectors/packet-tls.c`,
            :file:`epan/dissectors/packet-dtls.c` and
            :file:`epan/dissectors/packet-tls-utils.c`; and :obj:`None` unset.

        """
        engine = config.MIMIC
        if engine in ('dpkt', 'scapy') and self._dtls:
            return None
        if engine in refused_by:
            return 'refuse'
        if engine in flagged_by:
            return None
        return 'accept' if engine else None
