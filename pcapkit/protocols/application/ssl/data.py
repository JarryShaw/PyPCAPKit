# -*- coding: utf-8 -*-
"""data models the SSL family shares

:mod:`pcapkit.protocols.application.ssl.data` holds the data models
:class:`~pcapkit.protocols.application.ssl.protocol.SSL` and its members read:
a family's shared pieces live in its base's package (:issue:`2534`).

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data

if TYPE_CHECKING:
    from typing import Optional, Union

    from pcapkit.const.tls.certificate_compression_algorithm import \
        CertificateCompressionAlgorithm as Enum_CertificateCompressionAlgorithm
    from pcapkit.const.tls.certificate_status_type import \
        CertificateStatusType as Enum_CertificateStatusType
    from pcapkit.const.tls.ec_point_format import ECPointFormat as Enum_ECPointFormat
    from pcapkit.const.tls.extension_type import ExtensionType as Enum_ExtensionType
    from pcapkit.const.tls.handshake_type import HandshakeType as Enum_HandshakeType
    from pcapkit.const.tls.hpke_aead_id import HpkeAeadId as Enum_HpkeAeadId
    from pcapkit.const.tls.hpke_kdf_id import HpkeKdfId as Enum_HpkeKdfId
    from pcapkit.const.tls.hpke_kem_id import HpkeKemId as Enum_HpkeKemId
    from pcapkit.const.tls.psk_key_exchange_mode import \
        PskKeyExchangeMode as Enum_PskKeyExchangeMode
    from pcapkit.const.tls.supplemental_data_type import \
        SupplementalDataType as Enum_SupplementalDataType

__all__ = [
    'Handshake', 'HandshakeBody', 'ClientHello', 'ServerHello', 'EncryptedExtensions',
    'HelloRequest', 'HelloVerifyRequest', 'NewSessionTicket', 'NewSessionTicket13', 'EndOfEarlyData',
    'RequestConnectionId', 'NewConnectionId', 'Certificate', 'CertificateEntry', 'Certificate13',
    'ServerDHParams', 'ServerECDHParams', 'ServerKeyExchange',
    'CertificateRequest', 'CertificateRequest13', 'ServerHelloDone', 'CertificateVerify', 'ClientKeyExchange',
    'Finished',
    'KeyUpdate', 'ClientCertificateRequest', 'URLAndHash', 'CertificateURL', 'SupplementalDataEntry',
    'SupplementalData', 'CompressedCertificate', 'EKTKey', 'Extension', 'ExtensionData',
    'ServerName', 'ServerNameList', 'NamedGroupList', 'SignatureSchemeList', 'ProtocolNameList',
    'SupportedVersionsClientHello', 'SupportedVersionsServerHello', 'KeyShareEntry',
    'KeyShareClientHello', 'KeyShareHelloRetryRequest', 'KeyShareServerHello', 'ConnectionId',
    'Empty', 'CertificateStatusRequest', 'OCSPStatusRequest', 'CertificateStatus', 'OCSPResponseList',
    'CertificateStatusRequestItemV2', 'CertificateStatusRequestListV2', 'ECPointFormatList',
    'SignedCertificateTimestampList', 'Padding', 'CertificateCompressionAlgorithms', 'RecordSizeLimit',
    'SessionTicket', 'OfferedPsks', 'PskIdentity', 'PreSharedKeyServerHello', 'EarlyDataNewSessionTicket',
    'Cookie',
    'PskKeyExchangeModes', 'ECHClientHelloOuter', 'ECHClientHelloInner', 'ECHHelloRetryRequest',
    'ECHEncryptedExtensions', 'ECHConfig', 'ECHConfigContents', 'HpkeKeyConfig',
    'HpkeSymmetricCipherSuite', 'ECHConfigExtension', 'RenegotiationInfo',
    'MaxFragmentLength', 'TrustedAuthority', 'TrustedAuthorities', 'UserMappingTypeList', 'AuthzDataFormats',
    'CertificateTypeList', 'CertificateTypeSelection', 'ScapyCertificateTypeList', 'SRPIdentity', 'UseSRTPData',
    'HeartbeatMode',
    'ClientCertificateTypeList', 'ClientCertificateTypeSelection', 'ServerCertificateTypeList',
    'ServerCertificateTypeSelection', 'TokenBindingParameters', 'CachedObject', 'CachedInformationClient',
    'CachedInformationServer', 'PwdName', 'PasswordSalt', 'PinningTicketClient', 'PinningTicketServer',
    'Credential', 'DelegatedCredential', 'TLMSPAddress', 'TLMSPContextAccess', 'TLMSPMboxAlternativeCipherSuite',
    'TLMSPMiddleboxInfo', 'TLMSPContextDescription', 'TLMSPClient', 'TLMSPServer', 'TLMSPHandshakeID',
    'TLMSPDelegateToken', 'SupportedEKTCiphers', 'SelectedEKTCipher', 'CertificateAuthorities',
    'OIDFilter', 'OIDFilterExtension', 'TransItemList', 'ExternalIdentityHash', 'ExternalSessionId',
    'ClientTicketRequest', 'ServerTicketRequestHint', 'DnssecChainClient', 'DnssecChainServer',
    'SupportedSeqNumEncAlgs', 'SelectedSeqNumEncAlg', 'FlagExtensions', 'ClientName', 'RequestedTrustAnchorList',
    'AvailableTrustAnchorList', 'OuterExtensions',
    'ServerShareTail', 'Alert', 'ChangeCipherSpec', 'HeartbeatMessage', 'RecordNumber', 'ACK',
]


class ExtensionData(Data):
    """Data model for a decoded TLS/DTLS ``extension_data`` field.

    Each subclass is a structure an
    :class:`~pcapkit.const.tls.extension_type.ExtensionType` carries, named
    as its specification names it; :class:`Empty` serves every type whose
    ``extension_data`` is empty.

    """


class HandshakeBody(Data):
    """Data model for a decoded TLS/DTLS handshake message body.

    Each subclass is a structure a
    :class:`~pcapkit.const.tls.handshake_type.HandshakeType` carries, named as its
    specification names it. A message whose structure TLS 1.3 and DTLS 1.3 change
    has a subclass for each, the later one's name ending in ``13``.

    .. versionadded:: 1.11.0

    """


@info_final
class Extension(Data):
    """Data model for a TLS/DTLS extension list entry (:rfc:`9846#section-4.3`).

    :attr:`data` holds the decoded ``extension_data`` where
    :attr:`SSL.__extension__ <pcapkit.protocols.application.ssl.protocol.SSL.__extension__>`
    registers a decoder for :attr:`type`, and the raw octets otherwise --
    including a body its decoder cannot read exactly, or one in a message
    whose structure for it the decoder does not know.

    """

    #: Extension type.
    type: 'Enum_ExtensionType'
    #: Extension data -- decoded, or the raw octets.
    data: 'Union[ExtensionData, bytes]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_ExtensionType', data: 'Union[ExtensionData, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin,line-too-long


@info_final
class ServerName(Data):
    """Data model for one ``ServerName`` of a ``server_name`` extension (:rfc:`6066#section-3`)."""

    #: Name type; ``0`` is ``host_name``, the only one defined.
    name_type: 'int'
    #: Name, i.e. the ``HostName`` octets.
    name: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, name_type: 'int', name: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ServerNameList(ExtensionData):
    """Data model for the ``server_name`` extension (:rfc:`6066#section-3`).

    A ``ServerHello`` or ``EncryptedExtensions`` carries the extension with
    empty ``extension_data``, which stays ``b''``.

    """

    #: Server names.
    server_name_list: 'tuple[ServerName, ...]'

    if TYPE_CHECKING:
        def __init__(self, server_name_list: 'tuple[ServerName, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class NamedGroupList(ExtensionData):
    """Data model for the ``supported_groups`` extension (:rfc:`9846#section-4.3.7`)."""

    #: ``NamedGroup`` values, most preferred first.
    named_group_list: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, named_group_list: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class SignatureSchemeList(ExtensionData):
    """Data model for the ``signature_algorithms`` extension (:rfc:`9846#section-4.3.3`)."""

    #: ``SignatureScheme`` values, most preferred first.
    supported_signature_algorithms: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, supported_signature_algorithms: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ProtocolNameList(ExtensionData):
    """Data model for the ``application_layer_protocol_negotiation`` extension
    (:rfc:`7301#section-3.1`)."""

    #: ``ProtocolName`` octet strings, e.g. ``b'h2'``.
    protocol_name_list: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, protocol_name_list: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class SupportedVersionsClientHello(ExtensionData):
    """Data model for a ``ClientHello``'s ``supported_versions`` extension
    (:rfc:`9846#section-4.3.1`)."""

    #: ``ProtocolVersion`` values, most preferred first.
    versions: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, versions: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class SupportedVersionsServerHello(ExtensionData):
    """Data model for a ``ServerHello``'s or ``HelloRetryRequest``'s
    ``supported_versions`` extension (:rfc:`9846#section-4.3.1`)."""

    #: The ``ProtocolVersion`` selected.
    selected_version: 'int'

    if TYPE_CHECKING:
        def __init__(self, selected_version: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class KeyShareEntry(Data):
    """Data model for one ``KeyShareEntry`` of a ``key_share`` extension (:rfc:`9846#section-4.3.8`)."""

    #: ``NamedGroup`` of the key.
    group: 'int'
    #: Key exchange information.
    key_exchange: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, group: 'int', key_exchange: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class KeyShareClientHello(ExtensionData):
    """Data model for a ``ClientHello``'s ``key_share`` extension (:rfc:`9846#section-4.3.8`)."""

    #: Key shares offered, most preferred first.
    client_shares: 'tuple[KeyShareEntry, ...]'

    if TYPE_CHECKING:
        def __init__(self, client_shares: 'tuple[KeyShareEntry, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class KeyShareHelloRetryRequest(ExtensionData):
    """Data model for a ``HelloRetryRequest``'s ``key_share`` extension (:rfc:`9846#section-4.3.8`)."""

    #: ``NamedGroup`` the server asks a retried ``ClientHello`` to share.
    selected_group: 'int'

    if TYPE_CHECKING:
        def __init__(self, selected_group: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class KeyShareServerHello(ExtensionData):
    """Data model for a ``ServerHello``'s ``key_share`` extension (:rfc:`9846#section-4.3.8`).

    One read from an ``extension_data`` holding octets after its ``KeyShareEntry``
    keeps all of that ``extension_data`` as ``__declared__``, which its rebuild
    writes (:func:`~pcapkit.corekit.schema.declared_length.keep_declared`). A
    construction refuses a ``__declared__`` that reads as another share, under
    every :envvar:`PCAPKIT_MIMIC` value
    (:func:`~pcapkit.corekit.schema.declared_length.check_declared`, :issue:`3519`).

    .. versionchanged:: 1.10.0

       An ``extension_data`` holding octets after its ``KeyShareEntry``, which
       was kept as its octets, reads as this model, keeping all of it as
       ``__declared__`` (:issue:`3474`).

    """

    #: The server's key share.
    server_share: 'KeyShareEntry'

    if TYPE_CHECKING:
        def __init__(self, server_share: 'KeyShareEntry') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ConnectionId(ExtensionData):
    """Data model for the ``connection_id`` extension (:rfc:`9146#section-3`).

    The extension is DTLS-only (:rfc:`9146#section-10.2`); a TLS hello that
    carries it, which does not conform, decodes to this model all the same.

    """

    #: The connection ID its sender wants to receive; empty when it wants none.
    cid: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, cid: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Empty(ExtensionData):
    """Data model for an ``extension_data`` that is empty in the message carrying it,
    the ``Empty`` structure of :rfc:`9846#section-4.3.10`.

    ``extended_main_secret`` (:rfc:`7627#section-5.1`) and ``post_handshake_auth``
    (:rfc:`9846#section-4.3.6`) are always empty, ``early_data`` in a ``ClientHello``
    and ``EncryptedExtensions`` (:rfc:`9846#section-4.3.10`),
    ``signed_certificate_timestamp`` in a ``ClientHello`` (:rfc:`6962#section-3.3.1`)
    or ``CertificateRequest``, and ``status_request`` in a ``ServerHello``
    (:rfc:`6066#section-8`) or ``CertificateRequest`` (:rfc:`9846#section-4.5.1.1`).
    ``client_certificate_url``, ``truncated_hmac`` (:rfc:`6066`), ``encrypt_then_mac``
    (:rfc:`7366#section-2`), ``tls_cert_with_extern_psk`` (:rfc:`9973#section-5`) and
    ``rrc`` (:rfc:`9853#section-3`) are always empty too, ``trusted_ca_keys`` in a
    ``ServerHello`` (:rfc:`6066#section-6`), and ``transparency_info`` in a
    ``ClientHello``, or in a server's message omitting its list
    (:rfc:`9162#section-6.5`). With :data:`~pcapkit.utilities.config.MIMIC` at
    ``'wireshark'``, so is an extension in a message where Wireshark reads nothing of
    it (:class:`~pcapkit.protocols.application.ssl.protocol.SSL`).

    .. versionadded:: 1.7.0

    """

    if TYPE_CHECKING:
        def __init__(self) -> 'None': ...  # pylint: disable=super-init-not-called,multiple-statements


@info_final
class OCSPStatusRequest(Data):
    """Data model for the ``OCSPStatusRequest`` of a ``status_request`` extension (:rfc:`6066#section-8`).

    With :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, one whose
    ``request_extensions_length`` disagrees with the octets Scapy reads after it
    keeps its octets as ``__declared__``, which its rebuild writes
    (:func:`~pcapkit.corekit.schema.declared_length.keep_declared`). A
    construction refuses a ``__declared__`` that reads as another request, under
    every :envvar:`PCAPKIT_MIMIC` value
    (:func:`~pcapkit.corekit.schema.declared_length.check_declared`, :issue:`3519`).

    .. versionadded:: 1.7.0

    .. versionchanged:: 1.10.0

       The octets of a request whose ``request_extensions_length`` disagrees
       with them (:issue:`3351`).

    """

    #: DER-encoded ``ResponderID`` values; empty when the server knows the responders.
    #: With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` or ``'scapy'``,
    #: the list's octets where they are not ``ResponderID`` items, as each engine
    #: reads the list by its length.
    #:
    #: .. versionchanged:: 1.10.0
    #:
    #:    The octets of a list that is not ``ResponderID`` items (:issue:`3336`,
    #:    :issue:`3351`).
    responder_id_list: 'tuple[bytes, ...] | bytes'
    #: DER-encoded OCSP request ``Extensions``; empty for none. With
    #: :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, the octets left in the
    #: request, as Scapy reads them whatever their length says.
    request_extensions: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, responder_id_list: 'tuple[bytes, ...] | bytes', request_extensions: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class CertificateStatusRequest(ExtensionData):
    """Data model for a ``ClientHello``'s ``status_request`` extension (:rfc:`6066#section-8`).

    Only ``ocsp`` has a ``request`` structure, so a body naming another
    :attr:`status_type` stays raw octets. With
    :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, ``ocsp_multi``
    has the same one, as Wireshark reads it.

    .. versionadded:: 1.7.0

    """

    #: Status type.
    status_type: 'Enum_CertificateStatusType'
    #: The OCSP request.
    request: 'OCSPStatusRequest'

    if TYPE_CHECKING:
        def __init__(self, status_type: 'Enum_CertificateStatusType', request: 'OCSPStatusRequest') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class CertificateStatus(ExtensionData, HandshakeBody):
    """Data model for a ``CertificateStatus`` (:rfc:`6066#section-8`): a ``Certificate``'s
    ``status_request`` extension (:rfc:`9846#section-4.5.1.1`), and a
    ``certificate_status`` handshake message body.

    Only ``ocsp`` has a ``response`` structure, so a body naming another
    :attr:`status_type` stays raw octets on read, and building this model with
    one raises :exc:`~pcapkit.utilities.exceptions.ProtocolError`. With
    :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, ``ocsp_multi``'s
    is an :class:`OCSPResponseList` (:rfc:`6961#section-2.2`), as Wireshark reads it.

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.11.0

       A :class:`HandshakeBody` too (:issue:`2969`).

    """

    #: Status type.
    status_type: 'Enum_CertificateStatusType'
    #: DER-encoded OCSP response for ``ocsp``, or the responses for ``ocsp_multi``.
    response: 'bytes | OCSPResponseList'

    if TYPE_CHECKING:
        def __init__(self, status_type: 'Enum_CertificateStatusType', response: 'bytes | OCSPResponseList') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class OCSPResponseList(Data):
    """Data model for the ``OCSPResponseList`` of an ``ocsp_multi`` ``CertificateStatus``
    (:rfc:`6961#section-2.2`).

    .. versionadded:: 1.10.0

    """

    #: DER-encoded ``OCSPResponse`` values; an empty one for a certificate with no response.
    ocsp_response_list: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, ocsp_response_list: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class CertificateStatusRequestItemV2(Data):
    """Data model for one ``CertificateStatusRequestItemV2`` of a ``status_request_v2``
    extension (:rfc:`6961#section-2.2`), as Wireshark reads it.

    .. versionadded:: 1.10.0

    """

    #: Status type.
    status_type: 'Enum_CertificateStatusType'
    #: The ``request_length`` declared, which Wireshark reads but does not check.
    request_length: 'int'
    #: The OCSP request for ``ocsp`` and ``ocsp_multi``; :data:`None` for another
    #: type, whose request Wireshark reads nothing of.
    request: 'Optional[OCSPStatusRequest]'

    if TYPE_CHECKING:
        def __init__(self, status_type: 'Enum_CertificateStatusType', request_length: 'int', request: 'Optional[OCSPStatusRequest]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class CertificateStatusRequestListV2(ExtensionData):
    """Data model for a ``ClientHello``'s ``status_request_v2`` extension (:rfc:`6961#section-2.2`).

    It decodes only with :data:`~pcapkit.utilities.config.MIMIC` at
    ``'wireshark'``, as Wireshark reads it, since :rfc:`9846#section-4.5.1.1`
    deprecates it.

    .. versionadded:: 1.10.0

    """

    #: The request items, in order.
    certificate_status_req_list: 'tuple[CertificateStatusRequestItemV2, ...]'

    if TYPE_CHECKING:
        def __init__(self, certificate_status_req_list: 'tuple[CertificateStatusRequestItemV2, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ECPointFormatList(ExtensionData):
    """Data model for the ``ec_point_formats`` extension (:rfc:`8422#section-5.1.2`).

    .. versionadded:: 1.7.0

    """

    #: Point formats, most preferred first.
    ec_point_format_list: 'tuple[Enum_ECPointFormat, ...]'

    if TYPE_CHECKING:
        def __init__(self, ec_point_format_list: 'tuple[Enum_ECPointFormat, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class SignedCertificateTimestampList(ExtensionData):
    """Data model for a ``ServerHello``'s or ``Certificate``'s ``signed_certificate_timestamp``
    extension (:rfc:`6962#section-3.3`, :rfc:`9846#section-4.5.1.1`).

    .. versionadded:: 1.7.0

    """

    #: ``SerializedSCT`` octet strings.
    sct_list: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, sct_list: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Padding(ExtensionData):
    """Data model for the ``padding`` extension (:rfc:`7685#section-3`).

    .. versionadded:: 1.7.0

    """

    #: Padding octets as captured, which :rfc:`7685#section-3` requires to be zero.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class CertificateCompressionAlgorithms(ExtensionData):
    """Data model for the ``compress_certificate`` extension (:rfc:`8879#section-3`).

    .. versionadded:: 1.7.0

    """

    #: Compression algorithms, most preferred first.
    algorithms: 'tuple[Enum_CertificateCompressionAlgorithm, ...]'

    if TYPE_CHECKING:
        def __init__(self, algorithms: 'tuple[Enum_CertificateCompressionAlgorithm, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class RecordSizeLimit(ExtensionData):
    """Data model for the ``record_size_limit`` extension (:rfc:`8449#section-4`).

    .. versionadded:: 1.7.0

    """

    #: Largest record, in octets, the sender is willing to receive.
    record_size_limit: 'int'

    if TYPE_CHECKING:
        def __init__(self, record_size_limit: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class SessionTicket(ExtensionData):
    """Data model for the ``session_ticket`` extension (:rfc:`5077#section-3.2`).

    .. versionadded:: 1.7.0

    """

    #: The ticket; empty when the client has none to offer, and in a ``ServerHello``.
    ticket: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, ticket: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class PskIdentity(Data):
    """Data model for one ``PskIdentity`` of a ``pre_shared_key`` extension (:rfc:`9846#section-4.3.11`).

    .. versionadded:: 1.7.0

    """

    #: Label of the key, e.g. a ticket.
    identity: 'bytes'
    #: Obfuscated age of the key.
    obfuscated_ticket_age: 'int'

    if TYPE_CHECKING:
        def __init__(self, identity: 'bytes', obfuscated_ticket_age: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class OfferedPsks(ExtensionData):
    """Data model for a ``ClientHello``'s ``pre_shared_key`` extension (:rfc:`9846#section-4.3.11`).

    .. versionadded:: 1.7.0

    """

    #: Identities offered.
    identities: 'tuple[PskIdentity, ...]'
    #: ``PskBinderEntry`` HMAC values, one per identity.
    binders: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, identities: 'tuple[PskIdentity, ...]', binders: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class PreSharedKeyServerHello(ExtensionData):
    """Data model for a ``ServerHello``'s ``pre_shared_key`` extension (:rfc:`9846#section-4.3.11`).

    .. versionadded:: 1.7.0

    """

    #: Index of the identity selected, into the ``ClientHello``'s list.
    selected_identity: 'int'

    if TYPE_CHECKING:
        def __init__(self, selected_identity: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class EarlyDataNewSessionTicket(ExtensionData):
    """Data model for a ``NewSessionTicket``'s ``early_data`` extension (:rfc:`9846#section-4.3.10`).

    .. versionadded:: 1.10.0

    """

    #: Largest amount of 0-RTT data, in octets, the client may send under the ticket.
    max_early_data_size: 'int'

    if TYPE_CHECKING:
        def __init__(self, max_early_data_size: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Cookie(ExtensionData):
    """Data model for the ``cookie`` extension (:rfc:`9846#section-4.3.2`).

    .. versionadded:: 1.7.0

    """

    #: The cookie, which a ``ClientHello`` copies from the ``HelloRetryRequest``.
    cookie: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, cookie: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class PskKeyExchangeModes(ExtensionData):
    """Data model for the ``psk_key_exchange_modes`` extension (:rfc:`9846#section-4.3.9`).

    .. versionadded:: 1.7.0

    """

    #: Key exchange modes the client supports with a PSK.
    ke_modes: 'tuple[Enum_PskKeyExchangeMode, ...]'

    if TYPE_CHECKING:
        def __init__(self, ke_modes: 'tuple[Enum_PskKeyExchangeMode, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class HpkeSymmetricCipherSuite(Data):
    """Data model for an ``HpkeSymmetricCipherSuite`` (:rfc:`9849#section-4`).

    .. versionadded:: 1.7.0

    """

    #: HPKE KDF identifier (:rfc:`9180#section-7.2`).
    kdf_id: 'Enum_HpkeKdfId'
    #: HPKE AEAD identifier (:rfc:`9180#section-7.3`).
    aead_id: 'Enum_HpkeAeadId'

    if TYPE_CHECKING:
        def __init__(self, kdf_id: 'Enum_HpkeKdfId', aead_id: 'Enum_HpkeAeadId') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ECHClientHelloOuter(ExtensionData):
    """Data model for the outer variant of a ``ClientHello``'s ``encrypted_client_hello``
    extension (:rfc:`9849#section-5`).

    .. versionadded:: 1.7.0

    """

    #: Cipher suite encrypting the inner ``ClientHello``.
    cipher_suite: 'HpkeSymmetricCipherSuite'
    #: ``config_id`` of the ``ECHConfig`` chosen.
    config_id: 'int'
    #: HPKE encapsulated key; empty after a ``HelloRetryRequest``.
    enc: 'bytes'
    #: Encrypted ``EncodedClientHelloInner``.
    payload: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, cipher_suite: 'HpkeSymmetricCipherSuite', config_id: 'int', enc: 'bytes', payload: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ECHClientHelloInner(ExtensionData):
    """Data model for the inner variant of a ``ClientHello``'s ``encrypted_client_hello``
    extension (:rfc:`9849#section-5`), which carries its type alone.

    .. versionadded:: 1.7.0

    """

    if TYPE_CHECKING:
        def __init__(self) -> 'None': ...  # pylint: disable=super-init-not-called,multiple-statements


@info_final
class ECHHelloRetryRequest(ExtensionData):
    """Data model for a ``HelloRetryRequest``'s ``encrypted_client_hello`` extension
    (:rfc:`9849#section-5`).

    .. versionadded:: 1.7.0

    """

    #: Acceptance confirmation (8 octets).
    confirmation: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, confirmation: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ECHConfigExtension(Data):
    """Data model for one ``ECHConfigExtension`` of an ``ECHConfig`` (:rfc:`9849#section-4.2`).

    .. versionadded:: 1.7.0

    """

    #: ``ECHConfigExtensionType``.
    type: 'int'
    #: Extension data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class HpkeKeyConfig(Data):
    """Data model for the ``HpkeKeyConfig`` of an ``ECHConfig`` (:rfc:`9849#section-4`).

    .. versionadded:: 1.7.0

    """

    #: Identifier of the configuration.
    config_id: 'int'
    #: HPKE KEM identifier (:rfc:`9180#section-7.1`).
    kem_id: 'Enum_HpkeKemId'
    #: HPKE public key.
    public_key: 'bytes'
    #: Cipher suites a client may encrypt with.
    cipher_suites: 'tuple[HpkeSymmetricCipherSuite, ...]'

    if TYPE_CHECKING:
        def __init__(self, config_id: 'int', kem_id: 'Enum_HpkeKemId', public_key: 'bytes', cipher_suites: 'tuple[HpkeSymmetricCipherSuite, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ECHConfigContents(Data):
    """Data model for the ``ECHConfigContents`` of an ``ECHConfig`` (:rfc:`9849#section-4`).

    .. versionadded:: 1.7.0

    """

    #: HPKE key configuration.
    key_config: 'HpkeKeyConfig'
    #: Longest name of a backend server, or ``0`` if not known.
    maximum_name_length: 'int'
    #: DNS name of the client-facing server.
    public_name: 'bytes'
    #: Configuration extensions.
    extensions: 'tuple[ECHConfigExtension, ...]'

    if TYPE_CHECKING:
        def __init__(self, key_config: 'HpkeKeyConfig', maximum_name_length: 'int', public_name: 'bytes', extensions: 'tuple[ECHConfigExtension, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ECHConfig(Data):
    """Data model for one ``ECHConfig`` of an ``ECHConfigList`` (:rfc:`9849#section-4`).

    .. versionadded:: 1.7.0

    """

    #: ECH version of the configuration.
    version: 'int'
    #: The decoded contents for the version :rfc:`9849` defines, ``0xFE0D``, and
    #: the raw octets for any other, which a client skips.
    contents: 'Union[ECHConfigContents, bytes]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', contents: 'Union[ECHConfigContents, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ECHEncryptedExtensions(ExtensionData):
    """Data model for an ``EncryptedExtensions``' ``encrypted_client_hello`` extension
    (:rfc:`9849#section-5`).

    .. versionadded:: 1.7.0

    """

    #: The server's retry configurations, most preferred first.
    retry_configs: 'tuple[ECHConfig, ...]'

    if TYPE_CHECKING:
        def __init__(self, retry_configs: 'tuple[ECHConfig, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class RenegotiationInfo(ExtensionData):
    """Data model for the ``renegotiation_info`` extension (:rfc:`5746#section-3.2`).

    .. versionadded:: 1.7.0

    """

    #: ``verify_data`` of the previous handshake; empty on an initial one.
    renegotiated_connection: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, renegotiated_connection: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class MaxFragmentLength(ExtensionData):
    """Data model for the ``max_fragment_length`` extension (:rfc:`6066#section-4`).

    .. versionadded:: 1.11.0

    """

    #: ``MaxFragmentLength`` code, ``1`` to ``4`` for 2^9 to 2^12 octets.
    max_fragment_length: 'int'

    if TYPE_CHECKING:
        def __init__(self, max_fragment_length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class TrustedAuthority(Data):
    """Data model for a ``TrustedAuthority`` of a ``trusted_ca_keys`` extension
    (:rfc:`6066#section-6`).

    .. versionadded:: 1.11.0

    """

    #: ``IdentifierType``.
    identifier_type: 'int'
    #: The ``SHA1Hash`` or ``DistinguishedName``; :data:`None` for
    #: ``pre_agreed``, and for a type :rfc:`6066#section-6` does not define.
    identifier: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, identifier_type: 'int', identifier: 'Optional[bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class TrustedAuthorities(ExtensionData):
    """Data model for a ``ClientHello``'s ``trusted_ca_keys`` extension
    (:rfc:`6066#section-6`).

    .. versionadded:: 1.11.0

    """

    #: The authorities the client trusts.
    trusted_authorities_list: 'tuple[TrustedAuthority, ...]'

    if TYPE_CHECKING:
        def __init__(self, trusted_authorities_list: 'tuple[TrustedAuthority, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class UserMappingTypeList(ExtensionData):
    """Data model for the ``user_mapping`` extension (:rfc:`4681#section-2`).

    .. versionadded:: 1.11.0

    """

    #: ``UserMappingType`` values.
    user_mapping_types: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, user_mapping_types: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class AuthzDataFormats(ExtensionData):
    """Data model for the ``client_authz`` and ``server_authz`` extensions
    (:rfc:`5878#section-2.3`).

    .. versionadded:: 1.11.0

    """

    #: ``AuthzDataFormat`` values.
    authz_format_list: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, authz_format_list: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class CertificateTypeList(ExtensionData):
    """Data model for a ``ClientHello``'s ``cert_type`` extension (:rfc:`6091#section-3.1`).

    .. versionadded:: 1.11.0

    """

    #: ``CertificateType`` values, most preferred first.
    certificate_types: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, certificate_types: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class CertificateTypeSelection(ExtensionData):
    """Data model for a ``ServerHello``'s ``cert_type`` extension
    (:rfc:`6091#section-3.1`).

    .. versionadded:: 1.11.0

    """

    #: ``CertificateType`` selected.
    certificate_type: 'int'

    if TYPE_CHECKING:
        def __init__(self, certificate_type: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ScapyCertificateTypeList(ExtensionData):
    """Data model for a ``cert_type`` extension as Scapy's ``TLS_Ext_ClientCertType`` reads it,
    with :envvar:`PCAPKIT_MIMIC` at ``scapy`` (:rfc:`6091#section-3.1`).

    .. versionadded:: 1.11.0

    """

    #: ``CertificateType`` values, behind a two-octet length.
    certificate_types: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, certificate_types: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class SRPIdentity(ExtensionData):
    """Data model for the ``srp`` extension (:rfc:`5054#section-2.8.1`).

    .. versionadded:: 1.11.0

    """

    #: ``srp_I``, the user name.
    identity: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, identity: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class UseSRTPData(ExtensionData):
    """Data model for the ``use_srtp`` extension (:rfc:`5764#section-4.1.1`).

    .. versionadded:: 1.11.0

    """

    #: ``SRTPProtectionProfile`` values, each its two octets as an
    #: integer.
    protection_profiles: 'tuple[int, ...]'
    #: ``srtp_mki``, empty for no MKI.
    srtp_mki: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, protection_profiles: 'tuple[int, ...]', srtp_mki: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class HeartbeatMode(ExtensionData):
    """Data model for the ``heartbeat`` extension (:rfc:`6520#section-2`).

    .. versionadded:: 1.11.0

    """

    #: ``HeartbeatMode``; ``1`` is ``peer_allowed_to_send``, ``2``
    #: ``peer_not_allowed_to_send``.
    mode: 'int'

    if TYPE_CHECKING:
        def __init__(self, mode: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ClientCertificateTypeList(ExtensionData):
    """Data model for a ``ClientHello``'s ``client_certificate_type`` extension
    (:rfc:`7250#section-3`).

    .. versionadded:: 1.11.0

    """

    #: ``CertificateType`` values, most preferred first.
    client_certificate_types: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, client_certificate_types: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ClientCertificateTypeSelection(ExtensionData):
    """Data model for a server's ``client_certificate_type`` extension
    (:rfc:`7250#section-3`).

    .. versionadded:: 1.11.0

    """

    #: ``CertificateType`` selected.
    client_certificate_type: 'int'

    if TYPE_CHECKING:
        def __init__(self, client_certificate_type: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ServerCertificateTypeList(ExtensionData):
    """Data model for a ``ClientHello``'s ``server_certificate_type`` extension
    (:rfc:`7250#section-3`).

    .. versionadded:: 1.11.0

    """

    #: ``CertificateType`` values, most preferred first.
    server_certificate_types: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, server_certificate_types: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ServerCertificateTypeSelection(ExtensionData):
    """Data model for a server's ``server_certificate_type`` extension
    (:rfc:`7250#section-3`).

    .. versionadded:: 1.11.0

    """

    #: ``CertificateType`` selected.
    server_certificate_type: 'int'

    if TYPE_CHECKING:
        def __init__(self, server_certificate_type: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class TokenBindingParameters(ExtensionData):
    """Data model for the ``token_binding`` extension (:rfc:`8472#section-2`).

    .. versionadded:: 1.11.0

    """

    #: ``major`` of the ``token_binding_version``.
    major: 'int'
    #: ``minor`` of the ``token_binding_version``.
    minor: 'int'
    #: ``TokenBindingKeyParameters`` values, most preferred first.
    key_parameters_list: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, major: 'int', minor: 'int', key_parameters_list: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class CachedObject(Data):
    """Data model for a client's ``CachedObject`` (:rfc:`7924#section-3`).

    .. versionadded:: 1.11.0

    """

    #: ``CachedInformationType``; ``1`` is ``cert``, ``2`` ``cert_req``.
    type: 'int'
    #: Fingerprint of the cached message.
    hash_value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', hash_value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin,line-too-long


@info_final
class CachedInformationClient(ExtensionData):
    """Data model for a ``ClientHello``'s ``cached_info`` extension
    (:rfc:`7924#section-3`).

    .. versionadded:: 1.11.0

    """

    #: The objects the client has cached.
    cached_info: 'tuple[CachedObject, ...]'

    if TYPE_CHECKING:
        def __init__(self, cached_info: 'tuple[CachedObject, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class CachedInformationServer(ExtensionData):
    """Data model for a server's ``cached_info`` extension (:rfc:`7924#section-3`).

    .. versionadded:: 1.11.0

    """

    #: ``CachedInformationType`` values the server will replace by
    #: fingerprint.
    cached_info: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, cached_info: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class PwdName(ExtensionData):
    """Data model for the ``pwd_protect`` and ``pwd_clear`` extensions
    (:rfc:`8492#section-4.4.3`).

    .. versionadded:: 1.11.0

    """

    #: The name of the password; protected for ``pwd_protect``
    #: (:rfc:`8492#section-4.3.1`), a UTF-8 string for ``pwd_clear``.
    pwd_name: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, pwd_name: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class PasswordSalt(ExtensionData):
    """Data model for the ``password_salt`` extension (:rfc:`8492#section-4.5.2.4`).

    .. versionadded:: 1.11.0

    """

    #: The salt of the password.
    pwd_salt: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, pwd_salt: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class PinningTicketClient(ExtensionData):
    """Data model for a ``ClientHello``'s ``ticket_pinning`` extension
    (:rfc:`8672#section-3`).

    .. versionadded:: 1.11.0

    """

    #: ``pinning_ticket`` values, none on the first connection.
    ticket: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, ticket: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class PinningTicketServer(ExtensionData):
    """Data model for an ``EncryptedExtensions``' ``ticket_pinning`` extension
    (:rfc:`8672#section-3`).

    .. versionadded:: 1.11.0

    """

    #: ``pinning_proof`` values, none on the first connection.
    proof: 'tuple[bytes, ...]'
    #: ``pinning_ticket`` values, none on ramp-down.
    ticket: 'tuple[bytes, ...]'
    #: Seconds the server commits to accept the ticket for.
    lifetime: 'int'

    if TYPE_CHECKING:
        def __init__(self, proof: 'tuple[bytes, ...]', ticket: 'tuple[bytes, ...]', lifetime: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class Credential(Data):
    """Data model for the ``Credential`` of a ``DelegatedCredential``
    (:rfc:`9345#section-4`).

    .. versionadded:: 1.11.0

    """

    #: Seconds from the certificate's ``notBefore`` the credential is valid for.
    valid_time: 'int'
    #: ``SignatureScheme`` of the ``CertificateVerify`` it signs.
    dc_cert_verify_algorithm: 'int'
    #: DER-encoded ``SubjectPublicKeyInfo``.
    asn1_subject_public_key_info: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, valid_time: 'int', dc_cert_verify_algorithm: 'int', asn1_subject_public_key_info: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class DelegatedCredential(ExtensionData):
    """Data model for a ``Certificate``'s ``delegated_credential`` extension
    (:rfc:`9345#section-4`).

    .. versionadded:: 1.11.0

    """

    #: The credential.
    cred: 'Credential'
    #: ``SignatureScheme`` of :attr:`signature`.
    algorithm: 'int'
    #: The delegation signature.
    signature: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, cred: 'Credential', algorithm: 'int', signature: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class TLMSPAddress(Data):
    """Data model for a TLMSP ``Address`` over TCP
    (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).

    .. versionadded:: 1.11.0

    """

    #: Address type, ``uri`` (0), ``fqdn`` (1), ``ipv4_adr`` (2), ``ipv6_adr`` (3)
    #: or ``mac_adr`` (4).
    type: 'int'
    #: The address.
    primary: 'bytes'
    #: The TCP port, for ``fqdn``, ``ipv4_adr`` and ``ipv6_adr``;
    #: :data:`None` for the others.
    secondary: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', primary: 'bytes', secondary: 'Optional[bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin,line-too-long


@info_final
class TLMSPContextAccess(Data):
    """Data model for a TLMSP ``ContextAccess``
    (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).

    .. versionadded:: 1.11.0

    """

    #: ID of the context.
    context_id: 'int'
    #: Privilege level, ``none`` (0), ``read`` (1), ``delete`` (2) or
    #: ``write`` (3).
    authorization: 'int'

    if TYPE_CHECKING:
        def __init__(self, context_id: 'int', authorization: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class TLMSPMboxAlternativeCipherSuite(Data):
    """Data model for a TLMSP ``MboxAlternativeCipherSuite``
    (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).

    .. versionadded:: 1.11.0

    """

    #: Key exchange method, ``anon`` (0), ``psk`` (1) or ``gba`` (2).
    method_id: 'int'
    #: Hint to the credential to use.
    credential_hint: 'bytes'
    #: Whether the middlebox authenticates itself with a certificate.
    use_certificate: 'int'

    if TYPE_CHECKING:
        def __init__(self, method_id: 'int', credential_hint: 'bytes', use_certificate: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class TLMSPMiddleboxInfo(Data):
    """Data model for a TLMSP ``MiddleboxInfo``, its ``Middlebox`` inline
    (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).

    .. versionadded:: 1.11.0

    """

    #: ``entity_id`` of the ``Middlebox``.
    entity_id: 'int'
    #: ``address`` of the ``Middlebox``.
    address: 'TLMSPAddress'
    #: How the middlebox was added, ``static`` (0), ``dynamic`` (1) or
    #: ``forbidden`` (2).
    inserted: 'int'
    #: Whether the middlebox is transparent.
    transparency: 'int'
    #: Session ticket, for resumption.
    ticket: 'bytes'
    #: The contexts for the middlebox; :data:`None` in a list whose
    #: ``is_client_resumption_req`` is true.
    contexts: 'Optional[tuple[TLMSPContextAccess, ...]]'
    #: Cipher suites, ``standard`` (0) or ``alternative`` (1); :data:`None`
    #: as :attr:`contexts` is.
    cipher_suite_options: 'Optional[int]'
    #: The alternative cipher suite, for ``alternative``.
    alt_cs: 'Optional[TLMSPMboxAlternativeCipherSuite]'

    if TYPE_CHECKING:
        def __init__(self, entity_id: 'int', address: 'TLMSPAddress', inserted: 'int', transparency: 'int', ticket: 'bytes', contexts: 'Optional[tuple[TLMSPContextAccess, ...]]', cipher_suite_options: 'Optional[int]', alt_cs: 'Optional[TLMSPMboxAlternativeCipherSuite]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class TLMSPContextDescription(Data):
    """Data model for a TLMSP ``ContextDescription``
    (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).

    .. versionadded:: 1.11.0

    """

    #: ID of the context.
    context_id: 'int'
    #: Audit, ``unconfirmed`` (0), ``audit_info`` (1) or ``audit_trail`` (2).
    audit: 'int'
    #: Purpose string, meaningful only to the application.
    purpose: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, context_id: 'int', audit: 'int', purpose: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class TLMSPClient(ExtensionData):
    """Data model for a ``ClientHello``'s ``TLMSP`` extension
    (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).

    .. versionadded:: 1.11.0

    """

    #: ``tlmsp_version``, its ``major`` and ``minor``.
    tlmsp_version: 'int'
    #: TLMSP ``CipherSuite`` values.
    tlmsp_cipher_suites: 'tuple[int, ...]'
    #: Whether the client accepts a server that does not authenticate.
    server_anon: 'int'
    #: ``HopID``.
    hbh_id: 'bytes'
    #: The entity forwarding the ``ClientHello``.
    previous_entity_id: 'int'
    #: Whether the hello follows a dynamic discovery of middleboxes.
    discovery_ack: 'int'
    #: ``HandshakeID``, where :attr:`discovery_ack` is true.
    hs_id: 'Optional[bytes]'
    #: Hash of the messages before the hello, where :attr:`discovery_ack`
    #: is true.
    pre_discovery: 'Optional[bytes]'
    #: The middleboxes authorized, where :attr:`discovery_ack` is true.
    ml_d: 'Optional[tuple[TLMSPMiddleboxInfo, ...]]'
    #: The client's ``Address``.
    client_address: 'TLMSPAddress'
    #: The server's ``Address``.
    server_address: 'TLMSPAddress'
    #: Whether the client requests a resumption.
    is_client_resumption_req: 'int'
    #: ``HandshakeID`` of the session resumed, where
    #: :attr:`is_client_resumption_req` is true.
    resumption_hs_id: 'Optional[bytes]'
    #: ``ContextList``, where :attr:`is_client_resumption_req` is false.
    context_list: 'Optional[tuple[TLMSPContextDescription, ...]]'
    #: The middleboxes known.
    ml_i: 'tuple[TLMSPMiddleboxInfo, ...]'

    if TYPE_CHECKING:
        def __init__(self, tlmsp_version: 'int', tlmsp_cipher_suites: 'tuple[int, ...]', server_anon: 'int', hbh_id: 'bytes', previous_entity_id: 'int', discovery_ack: 'int', hs_id: 'Optional[bytes]', pre_discovery: 'Optional[bytes]', ml_d: 'Optional[tuple[TLMSPMiddleboxInfo, ...]]', client_address: 'TLMSPAddress', server_address: 'TLMSPAddress', is_client_resumption_req: 'int', resumption_hs_id: 'Optional[bytes]', context_list: 'Optional[tuple[TLMSPContextDescription, ...]]', ml_i: 'tuple[TLMSPMiddleboxInfo, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class TLMSPServer(ExtensionData):
    """Data model for a ``ServerHello``'s ``TLMSP`` extension
    (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).

    .. versionadded:: 1.11.0

    """

    #: ``tlmsp_version``, its ``major`` and ``minor``.
    tlmsp_version: 'int'
    #: TLMSP ``CipherSuite`` selected.
    tlmsp_cipher_suites: 'tuple[int, ...]'
    #: Whether the server does not authenticate.
    server_anon: 'int'
    #: ``HopID``.
    hbh_id: 'bytes'
    #: ``HandshakeID`` the server assigns.
    hs_id: 'bytes'
    #: ``SignatureAndHashAlgorithm`` values the server supports.
    supported_sig_algs: 'tuple[int, ...]'
    #: The client's ``Address``.
    client_address: 'TLMSPAddress'
    #: The server's ``Address``.
    server_address: 'TLMSPAddress'
    #: Whether the session resumes.
    is_client_resumption_req: 'int'
    #: ``HandshakeID`` of the session resumed, where
    #: :attr:`is_client_resumption_req` is true.
    resumption_hs_id: 'Optional[bytes]'
    #: ``ContextList``, where :attr:`is_client_resumption_req` is false.
    context_list: 'Optional[tuple[TLMSPContextDescription, ...]]'
    #: The middleboxes.
    ml_i: 'tuple[TLMSPMiddleboxInfo, ...]'

    if TYPE_CHECKING:
        def __init__(self, tlmsp_version: 'int', tlmsp_cipher_suites: 'tuple[int, ...]', server_anon: 'int', hbh_id: 'bytes', hs_id: 'bytes', supported_sig_algs: 'tuple[int, ...]', client_address: 'TLMSPAddress', server_address: 'TLMSPAddress', is_client_resumption_req: 'int', resumption_hs_id: 'Optional[bytes]', context_list: 'Optional[tuple[TLMSPContextDescription, ...]]', ml_i: 'tuple[TLMSPMiddleboxInfo, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class TLMSPHandshakeID(ExtensionData):
    """Data model for the ``TLMSP_proxying`` extension
    (ETSI TS 103 523-2 V1.2.1 clause C.2.3.1).

    .. versionadded:: 1.11.0

    """

    #: The ``HandshakeID``.
    hs_id: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, hs_id: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class TLMSPDelegateToken(ExtensionData):
    """Data model for the ``TLMSP_delegate`` extension, a ``DelegateToken``
    (ETSI TS 103 523-2 V1.2.1 clause C.2.3.1).

    .. versionadded:: 1.11.0

    """

    #: ``HandshakeID``.
    hs_id: 'bytes'
    #: The token.
    token_value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, hs_id: 'bytes', token_value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class SupportedEKTCiphers(ExtensionData):
    """Data model for a ``ClientHello``'s ``supported_ekt_ciphers`` extension
    (:rfc:`8870#section-5.2.1`).

    .. versionadded:: 1.11.0

    """

    #: ``EKTCipherType`` values.
    supported_ciphers: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, supported_ciphers: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class SelectedEKTCipher(ExtensionData):
    """Data model for a server's ``supported_ekt_ciphers`` extension
    (:rfc:`8870#section-5.2.1`).

    .. versionadded:: 1.11.0

    """

    #: ``EKTCipherType`` selected.
    selected_cipher: 'int'

    if TYPE_CHECKING:
        def __init__(self, selected_cipher: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class CertificateAuthorities(ExtensionData):
    """Data model for the ``certificate_authorities`` extension
    (:rfc:`9846#section-4.3.4`).

    .. versionadded:: 1.11.0

    """

    #: DER-encoded ``DistinguishedName`` values.
    authorities: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, authorities: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class OIDFilter(Data):
    """Data model for an ``OIDFilter`` of an ``oid_filters`` extension
    (:rfc:`9846#section-4.3.5`).

    .. versionadded:: 1.11.0

    """

    #: DER-encoded certificate extension OID.
    certificate_extension_oid: 'bytes'
    #: DER-encoded values the extension is allowed.
    certificate_extension_values: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, certificate_extension_oid: 'bytes', certificate_extension_values: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class OIDFilterExtension(ExtensionData):
    """Data model for the ``oid_filters`` extension (:rfc:`9846#section-4.3.5`).

    .. versionadded:: 1.11.0

    """

    #: The filters.
    filters: 'tuple[OIDFilter, ...]'

    if TYPE_CHECKING:
        def __init__(self, filters: 'tuple[OIDFilter, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class TransItemList(ExtensionData):
    """Data model for a server's ``transparency_info`` extension (:rfc:`9162#section-6.3`).

    .. versionadded:: 1.11.0

    """

    #: ``SerializedTransItem`` octet strings.
    trans_item_list: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, trans_item_list: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ExternalIdentityHash(ExtensionData):
    """Data model for the ``external_id_hash`` extension (:rfc:`8844#section-3.2`).

    .. versionadded:: 1.11.0

    """

    #: SHA-256 hash of the identity assertion; empty for none.
    binding_hash: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, binding_hash: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ExternalSessionId(ExtensionData):
    """Data model for the ``external_session_id`` extension (:rfc:`8844#section-4.3`).

    .. versionadded:: 1.11.0

    """

    #: The ``tls-id`` of the session description.
    session_id: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, session_id: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ClientTicketRequest(ExtensionData):
    """Data model for a ``ClientHello``'s ``ticket_request`` extension
    (:rfc:`9149#section-3`).

    .. versionadded:: 1.11.0

    """

    #: Tickets the client wants for a new connection.
    new_session_count: 'int'
    #: Tickets the client wants for a resumed connection.
    resumption_count: 'int'

    if TYPE_CHECKING:
        def __init__(self, new_session_count: 'int', resumption_count: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ServerTicketRequestHint(ExtensionData):
    """Data model for an ``EncryptedExtensions``' ``ticket_request`` extension
    (:rfc:`9149#section-3`).

    .. versionadded:: 1.11.0

    """

    #: Tickets the server expects to send.
    expected_count: 'int'

    if TYPE_CHECKING:
        def __init__(self, expected_count: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class DnssecChainClient(ExtensionData):
    """Data model for a ``ClientHello``'s ``dnssec_chain`` extension
    (:rfc:`9102#section-2.3`).

    .. versionadded:: 1.11.0

    """

    #: ``PortNumber`` the client connects to.
    port_number: 'int'

    if TYPE_CHECKING:
        def __init__(self, port_number: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class DnssecChainServer(ExtensionData):
    """Data model for a server's ``dnssec_chain`` extension (:rfc:`9102#section-2.3`).

    .. versionadded:: 1.11.0

    """

    #: ``ExtSupportLifetime``, in hours.
    ext_support_lifetime: 'int'
    #: ``AuthenticationChain``, the DNSSEC records.
    authentication_chain: 'bytes'
    #: Whether :attr:`authentication_chain` is led by the two-octet length
    #: :rfc:`9102#section-2.3` gives it, rather than bare, as in the vector of
    #: :rfc:`9102#appendix-A.1`.
    prefixed: 'bool'

    if TYPE_CHECKING:
        def __init__(self, ext_support_lifetime: 'int', authentication_chain: 'bytes', prefixed: 'bool') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class SupportedSeqNumEncAlgs(ExtensionData):
    """Data model for a ``ClientHello``'s ``sequence_number_encryption_algorithms``
    extension (draft-pismenny-tls-dtls-plaintext-sequence-number-02 section 3).

    .. versionadded:: 1.11.0

    """

    #: ``SeqNumEncAlgs`` values, most preferred first.
    supported_algs: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, supported_algs: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class SelectedSeqNumEncAlg(ExtensionData):
    """Data model for a server's ``sequence_number_encryption_algorithms`` extension
    (draft-pismenny-tls-dtls-plaintext-sequence-number-02 section 3).

    .. versionadded:: 1.11.0

    """

    #: ``SeqNumEncAlgs`` selected.
    selected_alg: 'int'

    if TYPE_CHECKING:
        def __init__(self, selected_alg: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class FlagExtensions(ExtensionData):
    """Data model for the ``tls_flags`` extension (draft-ietf-tls-tlsflags-18 section 2).

    .. versionadded:: 1.11.0

    """

    #: The flags, 8 in each octet, the first the least significant bit of
    #: the first octet.
    flags: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, flags: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ClientName(ExtensionData):
    """Data model for the ``dane_clientid`` extension (draft-ietf-dance-client-auth-18
    section 7).

    .. versionadded:: 1.11.0

    """

    #: Owner name of the client's TLSA record, without the trailing dot;
    #: empty in a ``CertificateRequest``.
    client_name: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, client_name: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class RequestedTrustAnchorList(ExtensionData):
    """Data model for a ``ClientHello``'s or ``CertificateRequest``'s ``trust_anchors``
    extension (draft-ietf-tls-trust-anchor-ids-08 section 5.1).

    .. versionadded:: 1.11.0

    """

    #: ``TrustAnchorID`` values.
    trust_anchors: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, trust_anchors: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class AvailableTrustAnchorList(ExtensionData):
    """Data model for an ``EncryptedExtensions``' ``trust_anchors`` extension
    (draft-ietf-tls-trust-anchor-ids-08 section 5.1).

    .. versionadded:: 1.11.0

    """

    #: ``TrustAnchorID`` values, most preferred first.
    trust_anchors: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, trust_anchors: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class OuterExtensions(ExtensionData):
    """Data model for the ``ech_outer_extensions`` extension (:rfc:`9849#section-5.1`).

    .. versionadded:: 1.11.0

    """

    #: Types of the extensions copied from the
    #: ``ClientHelloOuter``.
    outer_extensions: 'tuple[Enum_ExtensionType, ...]'

    if TYPE_CHECKING:
        def __init__(self, outer_extensions: 'tuple[Enum_ExtensionType, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ClientHello(HandshakeBody):
    """Data model for a TLS/DTLS ``ClientHello`` handshake message body."""

    #: Client (legacy) version.
    version: 'int'
    #: Client random (32 octets).
    random: 'bytes'
    #: Session ID.
    session_id: 'bytes'
    #: DTLS's ``cookie`` (:rfc:`6347#section-4.2.1`; carried forward as
    #: ``legacy_cookie`` by :rfc:`9147#section-5.3`), or :data:`None` for
    #: TLS, whose ``ClientHello`` carries no cookie field at all -- distinct
    #: from DTLS's *empty* cookie, which is ``b''``.
    cookie: 'Optional[bytes]'
    #: Cipher suites offered; the octets as sent where their vector holds an odd
    #: number of octets, which no 2-octet ``CipherSuite`` tiles (:rfc:`9846#section-4.2.2`).
    #:
    #: .. versionchanged:: 1.10.0
    #:
    #:    The octets of an odd vector, which was refused (:issue:`3272`).
    cipher_suites: 'tuple[int, ...] | bytes'
    #: Compression methods offered.
    compression_methods: 'tuple[int, ...]'
    #: Extensions, or :data:`None` when the message carries no extensions
    #: field at all -- distinct from an *empty* extension list, which is
    #: ``()``.
    extensions: 'Optional[tuple[Extension, ...]]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', random: 'bytes', session_id: 'bytes', cookie: 'Optional[bytes]', cipher_suites: 'tuple[int, ...] | bytes', compression_methods: 'tuple[int, ...]', extensions: 'Optional[tuple[Extension, ...]]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ServerHello(HandshakeBody):
    """Data model for a TLS/DTLS ``ServerHello`` handshake message body.

    A ``HelloRetryRequest`` shares the structure and is told apart by its
    :attr:`random` (:rfc:`9846#section-4.2.3`); its extensions decode in the
    shapes a ``HelloRetryRequest`` gives them.

    """

    #: Server (legacy) version.
    version: 'int'
    #: Server random (32 octets).
    random: 'bytes'
    #: Session ID.
    session_id: 'bytes'
    #: Cipher suite selected.
    cipher_suite: 'int'
    #: Compression method selected.
    compression_method: 'int'
    #: Extensions, or :data:`None` when the message carries no extensions
    #: field at all -- distinct from an *empty* extension list, which is
    #: ``()``.
    extensions: 'Optional[tuple[Extension, ...]]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', random: 'bytes', session_id: 'bytes', cipher_suite: 'int', compression_method: 'int', extensions: 'Optional[tuple[Extension, ...]]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class EncryptedExtensions(HandshakeBody):
    """Data model for a TLS/DTLS ``EncryptedExtensions`` handshake message body
    (:rfc:`9846#section-4.4.1`)."""

    #: Extensions.
    extensions: 'tuple[Extension, ...]'

    if TYPE_CHECKING:
        def __init__(self, extensions: 'tuple[Extension, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class HelloRequest(HandshakeBody):
    """Data model for a ``HelloRequest`` handshake message body, which is empty
    (:rfc:`5246#section-7.4.1.1`).

    .. versionadded:: 1.11.0

    """

    if TYPE_CHECKING:
        def __init__(self) -> 'None': ...  # pylint: disable=super-init-not-called,multiple-statements


@info_final
class HelloVerifyRequest(HandshakeBody):
    """Data model for a DTLS ``HelloVerifyRequest`` handshake message body
    (:rfc:`6347#section-4.2.1`).

    .. versionadded:: 1.11.0

    """

    #: Server version.
    server_version: 'int'
    #: Cookie the client echoes in its next ``ClientHello``.
    cookie: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, server_version: 'int', cookie: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class NewSessionTicket(HandshakeBody):
    """Data model for a ``NewSessionTicket`` handshake message body before TLS 1.3 and
    DTLS 1.3 (:rfc:`5077#section-3.3`).

    .. versionadded:: 1.11.0

    """

    #: Lifetime hint of the ticket, in seconds; 0 for none.
    ticket_lifetime_hint: 'int'
    #: Ticket.
    ticket: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, ticket_lifetime_hint: 'int', ticket: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class NewSessionTicket13(HandshakeBody):
    """Data model for a TLS 1.3 or DTLS 1.3 ``NewSessionTicket`` handshake message body
    (:rfc:`9846#section-4.7.1`, :rfc:`9147#section-5.2`).

    .. versionadded:: 1.11.0

    """

    #: Lifetime of the ticket, in seconds.
    ticket_lifetime: 'int'
    #: Value obscuring the age of the ticket.
    ticket_age_add: 'int'
    #: Nonce of the ticket, unique on its connection.
    ticket_nonce: 'bytes'
    #: Ticket, the PSK identity.
    ticket: 'bytes'
    #: Extensions.
    extensions: 'tuple[Extension, ...]'

    if TYPE_CHECKING:
        def __init__(self, ticket_lifetime: 'int', ticket_age_add: 'int', ticket_nonce: 'bytes', ticket: 'bytes', extensions: 'tuple[Extension, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class EndOfEarlyData(HandshakeBody):
    """Data model for a TLS 1.3 ``EndOfEarlyData`` handshake message body, which is empty
    (:rfc:`9846#section-4.6`).

    .. versionadded:: 1.11.0

    """

    if TYPE_CHECKING:
        def __init__(self) -> 'None': ...  # pylint: disable=super-init-not-called,multiple-statements


@info_final
class RequestConnectionId(HandshakeBody):
    """Data model for a DTLS 1.3 ``RequestConnectionId`` handshake message body
    (:rfc:`9147#section-9`).

    .. versionadded:: 1.11.0

    """

    #: Number of connection IDs desired.
    num_cids: 'int'

    if TYPE_CHECKING:
        def __init__(self, num_cids: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class NewConnectionId(HandshakeBody):
    """Data model for a DTLS 1.3 ``NewConnectionId`` handshake message body
    (:rfc:`9147#section-9`).

    .. versionadded:: 1.11.0

    """

    #: Connection IDs the sender wishes its peer to use.
    cids: 'tuple[bytes, ...]'
    #: How the connection IDs are used, a ``ConnectionIdUsage`` value, ``cid_immediate`` (0) or
    #: ``cid_spare`` (1).
    usage: 'int'

    if TYPE_CHECKING:
        def __init__(self, cids: 'tuple[bytes, ...]', usage: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class Certificate(HandshakeBody):
    """Data model for a ``Certificate`` handshake message body before TLS 1.3 and
    DTLS 1.3 (:rfc:`5246#section-7.4.2`).

    .. versionadded:: 1.11.0

    """

    #: Certificates, each the DER octets of an X.509 certificate, the sender's
    #: first.
    certificate_list: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, certificate_list: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class CertificateEntry(Data):
    """Data model for one ``CertificateEntry`` of a TLS 1.3 or DTLS 1.3 ``Certificate``
    (:rfc:`9846#section-4.5.1`).

    .. versionadded:: 1.11.0

    """

    #: The DER octets of an X.509 certificate, or of a raw public key's
    #: ``subjectPublicKeyInfo`` (:rfc:`7250#section-3`).
    cert_data: 'bytes'
    #: Extensions.
    extensions: 'tuple[Extension, ...]'

    if TYPE_CHECKING:
        def __init__(self, cert_data: 'bytes', extensions: 'tuple[Extension, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class Certificate13(HandshakeBody):
    """Data model for a TLS 1.3 or DTLS 1.3 ``Certificate`` handshake message body
    (:rfc:`9846#section-4.5.1`).

    .. versionadded:: 1.11.0

    """

    #: Context of the ``CertificateRequest`` answered; empty for a server's.
    certificate_request_context: 'bytes'
    #: Certificate entries, the sender's first.
    certificate_list: 'tuple[CertificateEntry, ...]'

    if TYPE_CHECKING:
        def __init__(self, certificate_request_context: 'bytes', certificate_list: 'tuple[CertificateEntry, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ServerDHParams(Data):
    """Data model for the ``ServerDHParams`` of a ``ServerKeyExchange``
    (:rfc:`5246#section-7.4.3`).

    .. versionadded:: 1.12.0

    """

    #: Prime modulus, ``dh_p``.
    dh_p: 'bytes'
    #: Generator, ``dh_g``.
    dh_g: 'bytes'
    #: Server's Diffie-Hellman public value, ``dh_Ys``.
    dh_ys: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, dh_p: 'bytes', dh_g: 'bytes', dh_ys: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ServerECDHParams(Data):
    """Data model for the ``ServerECDHParams`` of a ``ServerKeyExchange``, whose
    ``curve_type`` is ``named_curve`` (3), the only one :rfc:`8422#section-5.4` keeps.

    .. versionadded:: 1.12.0

    """

    #: ``NamedCurve`` value of ``curve_params``.
    named_curve: 'int'
    #: The ``point`` of ``public``, the server's ephemeral ECDH public key.
    public: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, named_curve: 'int', public: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ServerKeyExchange(HandshakeBody):
    """Data model for a ``ServerKeyExchange`` handshake message body, of the key
    exchange its cipher suite selects (:rfc:`5246#section-7.4.3`,
    :rfc:`8422#section-5.4`, :rfc:`4279#section-2`, :rfc:`5489#section-2`).

    .. versionadded:: 1.12.0

    """

    #: ``psk_identity_hint``, or :data:`None` for a key exchange with no PSK.
    psk_identity_hint: 'Optional[bytes]'
    #: ``params``, or :data:`None` for ``psk`` and ``rsa_psk``, which carry none.
    params: 'Optional[Union[ServerDHParams, ServerECDHParams]]'
    #: ``SignatureAndHashAlgorithm`` of ``signed_params``, or :data:`None` before
    #: TLS 1.2 and DTLS 1.2, whose ``digitally-signed`` element names none
    #: (:rfc:`4346#section-4.7`), and for a key exchange that signs nothing.
    algorithm: 'Optional[int]'
    #: Signature of ``signed_params``, or :data:`None` for an anonymous or PSK key
    #: exchange, which signs nothing.
    signature: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, psk_identity_hint: 'Optional[bytes]', params: 'Optional[Union[ServerDHParams, ServerECDHParams]]', algorithm: 'Optional[int]', signature: 'Optional[bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class CertificateRequest(HandshakeBody):
    """Data model for a ``CertificateRequest`` handshake message body before TLS 1.3 and
    DTLS 1.3 (:rfc:`5246#section-7.4.4`, :rfc:`4346#section-7.4.4`).

    .. versionadded:: 1.11.0

    """

    #: ``ClientCertificateType`` values.
    certificate_types: 'tuple[int, ...]'
    #: ``SignatureAndHashAlgorithm`` values, or :data:`None` before TLS 1.2 and
    #: DTLS 1.2, whose message has no such field.
    supported_signature_algorithms: 'Optional[tuple[int, ...]]'
    #: Distinguished names of the acceptable certificate authorities, each its
    #: DER octets.
    certificate_authorities: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, certificate_types: 'tuple[int, ...]', supported_signature_algorithms: 'Optional[tuple[int, ...]]', certificate_authorities: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class CertificateRequest13(HandshakeBody):
    """Data model for a TLS 1.3 or DTLS 1.3 ``CertificateRequest`` handshake message body
    (:rfc:`9846#section-4.4.2`).

    .. versionadded:: 1.11.0

    """

    #: Context the client echoes in its ``Certificate``.
    certificate_request_context: 'bytes'
    #: Extensions.
    extensions: 'tuple[Extension, ...]'

    if TYPE_CHECKING:
        def __init__(self, certificate_request_context: 'bytes', extensions: 'tuple[Extension, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ServerHelloDone(HandshakeBody):
    """Data model for a ``ServerHelloDone`` handshake message body, which is empty
    (:rfc:`5246#section-7.4.5`).

    .. versionadded:: 1.11.0

    """

    if TYPE_CHECKING:
        def __init__(self) -> 'None': ...  # pylint: disable=super-init-not-called,multiple-statements


@info_final
class CertificateVerify(HandshakeBody):
    """Data model for a ``CertificateVerify`` handshake message body
    (:rfc:`5246#section-7.4.8`, :rfc:`9846#section-4.5.2`).

    .. versionadded:: 1.11.0

    """

    #: ``SignatureAndHashAlgorithm`` or ``SignatureScheme``, or :data:`None` before
    #: TLS 1.2 and DTLS 1.2, whose ``digitally-signed`` element names none
    #: (:rfc:`4346#section-4.7`).
    algorithm: 'Optional[int]'
    #: Signature.
    signature: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, algorithm: 'Optional[int]', signature: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ClientKeyExchange(HandshakeBody):
    """Data model for a ``ClientKeyExchange`` handshake message body, of the key
    exchange its cipher suite selects (:rfc:`5246#section-7.4.7`,
    :rfc:`8422#section-5.7`, :rfc:`4279#section-2`, :rfc:`5489#section-2`).

    .. versionadded:: 1.12.0

    """

    #: ``psk_identity``, or :data:`None` for a key exchange with no PSK.
    psk_identity: 'Optional[bytes]'
    #: ``pre_master_secret`` of an ``EncryptedPreMasterSecret``, as the client
    #: encrypted it, or :data:`None` for a key exchange that sends none.
    pre_master_secret: 'Optional[bytes]'
    #: ``dh_Yc`` of a ``ClientDiffieHellmanPublic``, or :data:`None` where it is
    #: implicit, in the client's certificate, or the key exchange sends none
    #: (:rfc:`5246#section-7.4.7.2`).
    dh_yc: 'Optional[bytes]'
    #: ``point`` of a ``ClientECDiffieHellmanPublic``'s ``ecdh_Yc``, or
    #: :data:`None` for a key exchange that sends none.
    ecdh_yc: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, psk_identity: 'Optional[bytes]', pre_master_secret: 'Optional[bytes]', dh_yc: 'Optional[bytes]', ecdh_yc: 'Optional[bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class Finished(HandshakeBody):
    """Data model for a ``Finished`` handshake message body
    (:rfc:`5246#section-7.4.9`, :rfc:`9846#section-4.5.3`).

    .. versionadded:: 1.11.0

    """

    #: ``verify_data``, as long as the message.
    verify_data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, verify_data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class KeyUpdate(HandshakeBody):
    """Data model for a TLS 1.3 or DTLS 1.3 ``KeyUpdate`` handshake message body
    (:rfc:`9846#section-4.7.3`).

    .. versionadded:: 1.11.0

    """

    #: Whether the peer is to update its keys too, a ``KeyUpdateRequest`` value,
    #: ``update_not_requested`` (0) or ``update_requested`` (1).
    request_update: 'int'

    if TYPE_CHECKING:
        def __init__(self, request_update: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ClientCertificateRequest(HandshakeBody):
    """Data model for a ``ClientCertificateRequest`` handshake message body, an exported
    authenticator request a client generates (:rfc:`9261#section-4`).

    .. versionadded:: 1.11.0

    """

    #: Context the authenticator echoes.
    certificate_request_context: 'bytes'
    #: Extensions, as a TLS 1.3 ``CertificateRequest`` carries, and ``server_name``.
    extensions: 'tuple[Extension, ...]'

    if TYPE_CHECKING:
        def __init__(self, certificate_request_context: 'bytes', extensions: 'tuple[Extension, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class URLAndHash(Data):
    """Data model for one ``URLAndHash`` of a ``CertificateURL`` (:rfc:`6066#section-5`).

    .. versionadded:: 1.11.0

    """

    #: Absolute URI reference of a certificate or certificate chain.
    url: 'bytes'
    #: ``padding``, which is 1.
    padding: 'int'
    #: SHA-1 hash of the certificate or chain the URL refers to.
    sha1_hash: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, url: 'bytes', padding: 'int', sha1_hash: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class CertificateURL(HandshakeBody):
    """Data model for a ``CertificateURL`` handshake message body, which a client sends in
    place of its ``Certificate`` (:rfc:`6066#section-5`).

    .. versionadded:: 1.11.0

    """

    #: Kind of the URLs, a ``CertChainType`` value, ``individual_certs`` (0) or
    #: ``pkipath`` (1).
    type: 'int'
    #: URLs and hashes.
    url_and_hash_list: 'tuple[URLAndHash, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', url_and_hash_list: 'tuple[URLAndHash, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SupplementalDataEntry(Data):
    """Data model for one ``SupplementalDataEntry`` of a ``SupplementalData``
    (:rfc:`4680#section-2`).

    .. versionadded:: 1.11.0

    """

    #: Kind of the data.
    supp_data_type: 'Enum_SupplementalDataType'
    #: Data, of the structure :attr:`supp_data_type` names, as its octets.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, supp_data_type: 'Enum_SupplementalDataType', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class SupplementalData(HandshakeBody):
    """Data model for a ``SupplementalData`` handshake message body (:rfc:`4680#section-2`).

    .. versionadded:: 1.11.0

    """

    #: Entries.
    supp_data: 'tuple[SupplementalDataEntry, ...]'

    if TYPE_CHECKING:
        def __init__(self, supp_data: 'tuple[SupplementalDataEntry, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class CompressedCertificate(HandshakeBody):
    """Data model for a TLS 1.3 or DTLS 1.3 ``CompressedCertificate`` handshake message body,
    which replaces a ``Certificate`` (:rfc:`8879#section-4`).

    .. versionadded:: 1.11.0

    """

    #: Compression algorithm.
    algorithm: 'Enum_CertificateCompressionAlgorithm'
    #: Length of the ``Certificate`` once decompressed.
    uncompressed_length: 'int'
    #: The ``Certificate`` compressed, as its octets.
    compressed_certificate_message: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, algorithm: 'Enum_CertificateCompressionAlgorithm', uncompressed_length: 'int', compressed_certificate_message: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class EKTKey(HandshakeBody):
    """Data model for a DTLS ``EKTKey`` handshake message body (:rfc:`8870#section-5.2.2`).

    .. versionadded:: 1.11.0

    """

    #: Key the recipient generates ``EKTCiphertext`` values with.
    ekt_key_value: 'bytes'
    #: SRTP master salt of any master key the key encrypts.
    srtp_master_salt: 'bytes'
    #: SPI the EKT tags reference the key and salt by.
    ekt_spi: 'int'
    #: Longest time, in seconds, the key may be used for.
    ekt_ttl: 'int'

    if TYPE_CHECKING:
        def __init__(self, ekt_key_value: 'bytes', srtp_master_salt: 'bytes', ekt_spi: 'int', ekt_ttl: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


class Handshake(Data):
    """Data model for a TLS/DTLS handshake message.

    :attr:`body` holds the :class:`HandshakeBody` the parser
    :attr:`SSL.__handshake__ <pcapkit.protocols.application.ssl.protocol.SSL.__handshake__>`
    registers for :attr:`msg_type` decodes, and the raw message body for any other
    :class:`~pcapkit.const.tls.handshake_type.HandshakeType`, for a type the
    record's version defines no structure of, for a ``ServerKeyExchange`` or
    ``ClientKeyExchange`` whose key exchange neither a ``ServerHello`` before it in
    its record nor the parse's
    :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext` selects, and
    for a body its parser rejects.

    .. versionchanged:: 1.11.0

       Every handshake message an RFC defines decodes, but for
       ``ServerKeyExchange`` and ``ClientKeyExchange``, whose structure the cipher
       suite selects, and ``message_hash``, which is never sent; only the hellos
       and ``EncryptedExtensions`` did (:issue:`2969`).

    .. versionchanged:: 1.12.0

       A ``ServerKeyExchange`` and a ``ClientKeyExchange`` decode by the key
       exchange of the cipher suite a ``ServerHello`` before them in their record
       selects (:issue:`3653`), or else a
       :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext` holds
       (:issue:`3679`).

    """

    #: Handshake message type.
    msg_type: 'Enum_HandshakeType'
    #: Message length (24-bit), the 4-octet handshake header excluded.
    length: 'int'
    #: Message body.
    body: 'Union[HandshakeBody, bytes]'

    if TYPE_CHECKING:
        def __init__(self, msg_type: 'Enum_HandshakeType', length: 'int', body: 'Union[HandshakeBody, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ServerShareTail(Data):
    """Data model for the octets after a TLS ``ServerHello``'s ``KeyShareEntry``, which
    follow the hello in its record's content with :data:`~pcapkit.utilities.config.MIMIC`
    at ``'scapy'``, as Scapy 2.8.0 reads them as the record's next message (:issue:`3443`).

    Built right after a TLS ``ServerHello`` whose first ``key_share`` is a
    ``KeyShareServerHello``, the octets are written after that share's ``KeyShareEntry``,
    inside the hello's ``length``; anywhere else, they are written as octets of their own,
    outside any message's ``length``.

    .. versionadded:: 1.10.0

    """

    #: The octets, which the hello's ``length`` counts where read.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Alert(Data):
    """Data model for a TLS/DTLS ``Alert`` record."""

    #: Alert level.
    level: 'int'
    #: Alert description.
    description: 'int'

    if TYPE_CHECKING:
        def __init__(self, level: 'int', description: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ChangeCipherSpec(Data):
    """Data model for a TLS/DTLS ``ChangeCipherSpec`` record."""

    #: ``change_cipher_spec`` message, ``1`` (:rfc:`5246#section-7.1`).
    msg: 'int'

    if TYPE_CHECKING:
        def __init__(self, msg: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class HeartbeatMessage(Data):
    """Data model for a TLS/DTLS ``heartbeat`` record (:rfc:`6520#section-4`).

    .. versionadded:: 1.11.0

    """

    #: Message type, a ``HeartbeatMessageType`` value, ``heartbeat_request`` (1) or
    #: ``heartbeat_response`` (2).
    type: 'int'
    #: Payload, which a response echoes.
    payload: 'bytes'
    #: Padding after the payload.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', payload: 'bytes', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin,line-too-long


@info_final
class RecordNumber(Data):
    """Data model for one ``RecordNumber`` of a DTLS ``ACK`` (:rfc:`9147#section-4`).

    .. versionadded:: 1.11.0

    """

    #: Epoch.
    epoch: 'int'
    #: Sequence number within :attr:`epoch`.
    sequence_number: 'int'

    if TYPE_CHECKING:
        def __init__(self, epoch: 'int', sequence_number: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class ACK(Data):
    """Data model for a DTLS ``ack`` record (:rfc:`9147#section-7`, :rfc:`8870#section-5.2.2`).

    .. versionadded:: 1.11.0

    """

    #: Records holding the handshake messages received.
    record_numbers: 'tuple[RecordNumber, ...]'

    if TYPE_CHECKING:
        def __init__(self, record_numbers: 'tuple[RecordNumber, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long
