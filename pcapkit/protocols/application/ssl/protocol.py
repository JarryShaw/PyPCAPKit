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
from pcapkit.const.tls.supplemental_data_type import \
    SupplementalDataType as Enum_SupplementalDataType
from pcapkit.corekit.context import ProtocolContext
from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.misc import ConditionalField, SchemaField
from pcapkit.corekit.fields.numbers import NumberField
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.corekit.protochain import ProtoChain
from pcapkit.corekit.schema.declared_length import check_declared, keep_declared, replay_declared
from pcapkit.corekit.schema.short_read import carry_cut, cut_at
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.ssl.const import (_ARIA_SUITES, _AUTHORITIES_MIN,
                                                     _BINDING_HASH_LENGTHS,
                                                     _CACHED_INFO_HASH_LENGTH,
                                                     _CACHED_INFO_SHA256_TYPES,
                                                     _CLIENT_NAME_LABEL_MAX, _CLIENT_NAME_MAX,
                                                     _CLIENT_NAME_OCTETS, _DELEGATE_TOKEN_LENGTH,
                                                     _DH_KEY_EXCHANGES, _DTLS10_COOKIE_MAX_LENGTH,
                                                     _DTLS_TLS_VERSIONS, _DTLS_VERSION_MAJOR,
                                                     _DTLSV1_0_VERSION, _ECDH_KEY_EXCHANGES,
                                                     _ECH_CONFIG_VERSION, _ECH_CONFIRMATION_LENGTH,
                                                     _ECH_INNER, _ECH_OUTER, _EKT_KEY_MAX,
                                                     _EXTERNAL_SESSION_ID_MIN, _GREASE_VERSIONS,
                                                     _HEARTBEAT_HEADER_LENGTH, _HEARTBEAT_MODES,
                                                     _HEARTBEAT_PADDING_MIN, _HEARTBEAT_TYPES,
                                                     _HOST_NAME, _HRR_RANDOM, _IDENTIFIER_TYPES,
                                                     _KEY_EXCHANGES, _KEY_UPDATE_REQUESTS,
                                                     _MAX_FRAGMENT_LENGTHS, _NAMED_CURVE,
                                                     _OCSP_REQUEST_TYPES, _PSK_KEY_EXCHANGES,
                                                     _RECORD_MAX_LENGTH, _RECORD_NUMBER_LENGTH,
                                                     _RECORD_SIZE_LIMIT_MIN, _RSA_KEY_EXCHANGES,
                                                     _RSAE_SCHEMES, _SCAPY_BY_MESSAGE,
                                                     _SCAPY_CURVE_NAMES, _SCAPY_CURVES,
                                                     _SCAPY_KEY_EXCHANGE_SUITES,
                                                     _SESSION_ID_MAX_LENGTH, _SHA1_HASH_LENGTH,
                                                     _SHA1_HASH_TYPES, _SIGNED_KEY_EXCHANGES,
                                                     _SSL30_KEY_EXCHANGES, _STATIC_KEY_EXCHANGES,
                                                     _STRICT_MESSAGES, _TICKET_LIFETIME_MAX,
                                                     _TLMSP_ADDRESS_LENGTHS, _TLMSP_ADDRESS_TYPES,
                                                     _TLMSP_CLIENT, _TLMSP_DELETE, _TLMSP_ENUMS,
                                                     _TLMSP_FALSE, _TLMSP_FQDN, _TLMSP_FQDN_LENGTHS,
                                                     _TLMSP_ID_LENGTH, _TLMSP_PORT_LENGTH,
                                                     _TLMSP_PORT_TYPES, _TLMSP_RESERVED_ENTITY_IDS,
                                                     _TLMSP_TRUE, _TLMSP_URI, _TLMSP_URI_MIN,
                                                     _TLMSP_VERSION, _TLS13_MESSAGES,
                                                     _TLS13_ONLY_MESSAGES, _TLS13_RECORD_MAX_LENGTH,
                                                     _TLS_VERSION_MAJOR, _TLSV1_0_VERSION,
                                                     _TLSV1_2_VERSION, _TRUST_ANCHOR_ID_MAX,
                                                     _URL_AND_HASH_PADDING, _WIRE_CONTENT_TYPES,
                                                     _WIRESHARK, _WIRESHARK_DEFAULT,
                                                     _WIRESHARK_EMPTY_READ, _WIRESHARK_UNBOUNDED,
                                                     _X509_NAME)
from pcapkit.protocols.application.ssl.const import TLS13_VERSION as _TLS13_VERSION
from pcapkit.protocols.application.ssl.data import ACK as Data_ACK
from pcapkit.protocols.application.ssl.data import Alert as Data_Alert
from pcapkit.protocols.application.ssl.data import AuthzDataFormats as Data_AuthzDataFormats
from pcapkit.protocols.application.ssl.data import \
    AvailableTrustAnchorList as Data_AvailableTrustAnchorList
from pcapkit.protocols.application.ssl.data import \
    CachedInformationClient as Data_CachedInformationClient
from pcapkit.protocols.application.ssl.data import \
    CachedInformationServer as Data_CachedInformationServer
from pcapkit.protocols.application.ssl.data import CachedObject as Data_CachedObject
from pcapkit.protocols.application.ssl.data import Certificate as Data_Certificate
from pcapkit.protocols.application.ssl.data import Certificate13 as Data_Certificate13
from pcapkit.protocols.application.ssl.data import \
    CertificateAuthorities as Data_CertificateAuthorities
from pcapkit.protocols.application.ssl.data import \
    CertificateCompressionAlgorithms as Data_CertificateCompressionAlgorithms
from pcapkit.protocols.application.ssl.data import CertificateEntry as Data_CertificateEntry
from pcapkit.protocols.application.ssl.data import CertificateRequest as Data_CertificateRequest
from pcapkit.protocols.application.ssl.data import CertificateRequest13 as Data_CertificateRequest13
from pcapkit.protocols.application.ssl.data import CertificateStatus as Data_CertificateStatus
from pcapkit.protocols.application.ssl.data import \
    CertificateStatusRequest as Data_CertificateStatusRequest
from pcapkit.protocols.application.ssl.data import \
    CertificateStatusRequestItemV2 as Data_CertificateStatusRequestItemV2
from pcapkit.protocols.application.ssl.data import \
    CertificateStatusRequestListV2 as Data_CertificateStatusRequestListV2
from pcapkit.protocols.application.ssl.data import CertificateTypeList as Data_CertificateTypeList
from pcapkit.protocols.application.ssl.data import \
    CertificateTypeSelection as Data_CertificateTypeSelection
from pcapkit.protocols.application.ssl.data import CertificateURL as Data_CertificateURL
from pcapkit.protocols.application.ssl.data import CertificateVerify as Data_CertificateVerify
from pcapkit.protocols.application.ssl.data import ChangeCipherSpec as Data_ChangeCipherSpec
from pcapkit.protocols.application.ssl.data import \
    ClientCertificateRequest as Data_ClientCertificateRequest
from pcapkit.protocols.application.ssl.data import \
    ClientCertificateTypeList as Data_ClientCertificateTypeList
from pcapkit.protocols.application.ssl.data import \
    ClientCertificateTypeSelection as Data_ClientCertificateTypeSelection
from pcapkit.protocols.application.ssl.data import ClientHello as Data_ClientHello
from pcapkit.protocols.application.ssl.data import ClientKeyExchange as Data_ClientKeyExchange
from pcapkit.protocols.application.ssl.data import ClientName as Data_ClientName
from pcapkit.protocols.application.ssl.data import ClientTicketRequest as Data_ClientTicketRequest
from pcapkit.protocols.application.ssl.data import \
    CompressedCertificate as Data_CompressedCertificate
from pcapkit.protocols.application.ssl.data import ConnectionId as Data_ConnectionId
from pcapkit.protocols.application.ssl.data import Cookie as Data_Cookie
from pcapkit.protocols.application.ssl.data import Credential as Data_Credential
from pcapkit.protocols.application.ssl.data import DelegatedCredential as Data_DelegatedCredential
from pcapkit.protocols.application.ssl.data import DnssecChainClient as Data_DnssecChainClient
from pcapkit.protocols.application.ssl.data import DnssecChainServer as Data_DnssecChainServer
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
from pcapkit.protocols.application.ssl.data import EKTKey as Data_EKTKey
from pcapkit.protocols.application.ssl.data import Empty as Data_Empty
from pcapkit.protocols.application.ssl.data import EncryptedExtensions as Data_EncryptedExtensions
from pcapkit.protocols.application.ssl.data import EndOfEarlyData as Data_EndOfEarlyData
from pcapkit.protocols.application.ssl.data import Extension as Data_Extension
from pcapkit.protocols.application.ssl.data import ExtensionData as Data_ExtensionData
from pcapkit.protocols.application.ssl.data import ExternalIdentityHash as Data_ExternalIdentityHash
from pcapkit.protocols.application.ssl.data import ExternalSessionId as Data_ExternalSessionId
from pcapkit.protocols.application.ssl.data import Finished as Data_Finished
from pcapkit.protocols.application.ssl.data import FlagExtensions as Data_FlagExtensions
from pcapkit.protocols.application.ssl.data import Handshake as Data_Handshake
from pcapkit.protocols.application.ssl.data import HandshakeBody as Data_HandshakeBody
from pcapkit.protocols.application.ssl.data import HeartbeatMessage as Data_HeartbeatMessage
from pcapkit.protocols.application.ssl.data import HeartbeatMode as Data_HeartbeatMode
from pcapkit.protocols.application.ssl.data import HelloRequest as Data_HelloRequest
from pcapkit.protocols.application.ssl.data import HelloVerifyRequest as Data_HelloVerifyRequest
from pcapkit.protocols.application.ssl.data import HpkeKeyConfig as Data_HpkeKeyConfig
from pcapkit.protocols.application.ssl.data import \
    HpkeSymmetricCipherSuite as Data_HpkeSymmetricCipherSuite
from pcapkit.protocols.application.ssl.data import KeyShareClientHello as Data_KeyShareClientHello
from pcapkit.protocols.application.ssl.data import KeyShareEntry as Data_KeyShareEntry
from pcapkit.protocols.application.ssl.data import \
    KeyShareHelloRetryRequest as Data_KeyShareHelloRetryRequest
from pcapkit.protocols.application.ssl.data import KeyShareServerHello as Data_KeyShareServerHello
from pcapkit.protocols.application.ssl.data import KeyUpdate as Data_KeyUpdate
from pcapkit.protocols.application.ssl.data import MaxFragmentLength as Data_MaxFragmentLength
from pcapkit.protocols.application.ssl.data import NamedGroupList as Data_NamedGroupList
from pcapkit.protocols.application.ssl.data import NewConnectionId as Data_NewConnectionId
from pcapkit.protocols.application.ssl.data import NewSessionTicket as Data_NewSessionTicket
from pcapkit.protocols.application.ssl.data import NewSessionTicket13 as Data_NewSessionTicket13
from pcapkit.protocols.application.ssl.data import OCSPResponseList as Data_OCSPResponseList
from pcapkit.protocols.application.ssl.data import OCSPStatusRequest as Data_OCSPStatusRequest
from pcapkit.protocols.application.ssl.data import OfferedPsks as Data_OfferedPsks
from pcapkit.protocols.application.ssl.data import OIDFilter as Data_OIDFilter
from pcapkit.protocols.application.ssl.data import OIDFilterExtension as Data_OIDFilterExtension
from pcapkit.protocols.application.ssl.data import OuterExtensions as Data_OuterExtensions
from pcapkit.protocols.application.ssl.data import Padding as Data_Padding
from pcapkit.protocols.application.ssl.data import PasswordSalt as Data_PasswordSalt
from pcapkit.protocols.application.ssl.data import PinningTicketClient as Data_PinningTicketClient
from pcapkit.protocols.application.ssl.data import PinningTicketServer as Data_PinningTicketServer
from pcapkit.protocols.application.ssl.data import \
    PreSharedKeyServerHello as Data_PreSharedKeyServerHello
from pcapkit.protocols.application.ssl.data import ProtocolNameList as Data_ProtocolNameList
from pcapkit.protocols.application.ssl.data import PskIdentity as Data_PskIdentity
from pcapkit.protocols.application.ssl.data import PskKeyExchangeModes as Data_PskKeyExchangeModes
from pcapkit.protocols.application.ssl.data import PwdName as Data_PwdName
from pcapkit.protocols.application.ssl.data import RecordNumber as Data_RecordNumber
from pcapkit.protocols.application.ssl.data import RecordSizeLimit as Data_RecordSizeLimit
from pcapkit.protocols.application.ssl.data import RenegotiationInfo as Data_RenegotiationInfo
from pcapkit.protocols.application.ssl.data import RequestConnectionId as Data_RequestConnectionId
from pcapkit.protocols.application.ssl.data import \
    RequestedTrustAnchorList as Data_RequestedTrustAnchorList
from pcapkit.protocols.application.ssl.data import \
    ScapyCertificateTypeList as Data_ScapyCertificateTypeList
from pcapkit.protocols.application.ssl.data import SelectedEKTCipher as Data_SelectedEKTCipher
from pcapkit.protocols.application.ssl.data import SelectedSeqNumEncAlg as Data_SelectedSeqNumEncAlg
from pcapkit.protocols.application.ssl.data import \
    ServerCertificateTypeList as Data_ServerCertificateTypeList
from pcapkit.protocols.application.ssl.data import \
    ServerCertificateTypeSelection as Data_ServerCertificateTypeSelection
from pcapkit.protocols.application.ssl.data import ServerDHParams as Data_ServerDHParams
from pcapkit.protocols.application.ssl.data import ServerECDHParams as Data_ServerECDHParams
from pcapkit.protocols.application.ssl.data import ServerHello as Data_ServerHello
from pcapkit.protocols.application.ssl.data import ServerHelloDone as Data_ServerHelloDone
from pcapkit.protocols.application.ssl.data import ServerKeyExchange as Data_ServerKeyExchange
from pcapkit.protocols.application.ssl.data import ServerName as Data_ServerName
from pcapkit.protocols.application.ssl.data import ServerNameList as Data_ServerNameList
from pcapkit.protocols.application.ssl.data import ServerShareTail as Data_ServerShareTail
from pcapkit.protocols.application.ssl.data import \
    ServerTicketRequestHint as Data_ServerTicketRequestHint
from pcapkit.protocols.application.ssl.data import SessionTicket as Data_SessionTicket
from pcapkit.protocols.application.ssl.data import SignatureSchemeList as Data_SignatureSchemeList
from pcapkit.protocols.application.ssl.data import \
    SignedCertificateTimestampList as Data_SignedCertificateTimestampList
from pcapkit.protocols.application.ssl.data import SRPIdentity as Data_SRPIdentity
from pcapkit.protocols.application.ssl.data import SupplementalData as Data_SupplementalData
from pcapkit.protocols.application.ssl.data import \
    SupplementalDataEntry as Data_SupplementalDataEntry
from pcapkit.protocols.application.ssl.data import SupportedEKTCiphers as Data_SupportedEKTCiphers
from pcapkit.protocols.application.ssl.data import \
    SupportedSeqNumEncAlgs as Data_SupportedSeqNumEncAlgs
from pcapkit.protocols.application.ssl.data import \
    SupportedVersionsClientHello as Data_SupportedVersionsClientHello
from pcapkit.protocols.application.ssl.data import \
    SupportedVersionsServerHello as Data_SupportedVersionsServerHello
from pcapkit.protocols.application.ssl.data import TLMSPAddress as Data_TLMSPAddress
from pcapkit.protocols.application.ssl.data import TLMSPClient as Data_TLMSPClient
from pcapkit.protocols.application.ssl.data import TLMSPContextAccess as Data_TLMSPContextAccess
from pcapkit.protocols.application.ssl.data import \
    TLMSPContextDescription as Data_TLMSPContextDescription
from pcapkit.protocols.application.ssl.data import TLMSPDelegateToken as Data_TLMSPDelegateToken
from pcapkit.protocols.application.ssl.data import TLMSPHandshakeID as Data_TLMSPHandshakeID
from pcapkit.protocols.application.ssl.data import \
    TLMSPMboxAlternativeCipherSuite as Data_TLMSPMboxAlternativeCipherSuite
from pcapkit.protocols.application.ssl.data import TLMSPMiddleboxInfo as Data_TLMSPMiddleboxInfo
from pcapkit.protocols.application.ssl.data import TLMSPServer as Data_TLMSPServer
from pcapkit.protocols.application.ssl.data import \
    TokenBindingParameters as Data_TokenBindingParameters
from pcapkit.protocols.application.ssl.data import TransItemList as Data_TransItemList
from pcapkit.protocols.application.ssl.data import TrustedAuthorities as Data_TrustedAuthorities
from pcapkit.protocols.application.ssl.data import TrustedAuthority as Data_TrustedAuthority
from pcapkit.protocols.application.ssl.data import URLAndHash as Data_URLAndHash
from pcapkit.protocols.application.ssl.data import UserMappingTypeList as Data_UserMappingTypeList
from pcapkit.protocols.application.ssl.data import UseSRTPData as Data_UseSRTPData
from pcapkit.protocols.application.ssl.schema import ALPNExtension as Schema_ALPNExtension
from pcapkit.protocols.application.ssl.schema import AuthzDataFormats as Schema_AuthzDataFormats
from pcapkit.protocols.application.ssl.schema import \
    AvailableTrustAnchorList as Schema_AvailableTrustAnchorList
from pcapkit.protocols.application.ssl.schema import \
    CachedInfoExtension as Schema_CachedInfoExtension
from pcapkit.protocols.application.ssl.schema import \
    CachedInformationClient as Schema_CachedInformationClient
from pcapkit.protocols.application.ssl.schema import \
    CachedInformationServer as Schema_CachedInformationServer
from pcapkit.protocols.application.ssl.schema import CachedObject as Schema_CachedObject
from pcapkit.protocols.application.ssl.schema import \
    CertificateAuthorities as Schema_CertificateAuthorities
from pcapkit.protocols.application.ssl.schema import \
    CertificateAuthoritiesExtension as Schema_CertificateAuthoritiesExtension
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
    CertificateTypeList as Schema_CertificateTypeList
from pcapkit.protocols.application.ssl.schema import \
    CertificateTypeSelection as Schema_CertificateTypeSelection
from pcapkit.protocols.application.ssl.schema import CertTypeExtension as Schema_CertTypeExtension
from pcapkit.protocols.application.ssl.schema import \
    ClientAuthzExtension as Schema_ClientAuthzExtension
from pcapkit.protocols.application.ssl.schema import \
    ClientCertificateTypeExtension as Schema_ClientCertificateTypeExtension
from pcapkit.protocols.application.ssl.schema import \
    ClientCertificateTypeList as Schema_ClientCertificateTypeList
from pcapkit.protocols.application.ssl.schema import \
    ClientCertificateTypeSelection as Schema_ClientCertificateTypeSelection
from pcapkit.protocols.application.ssl.schema import \
    ClientCertificateURLExtension as Schema_ClientCertificateURLExtension
from pcapkit.protocols.application.ssl.schema import ClientName as Schema_ClientName
from pcapkit.protocols.application.ssl.schema import \
    ClientTicketRequest as Schema_ClientTicketRequest
from pcapkit.protocols.application.ssl.schema import \
    CompressCertificateExtension as Schema_CompressCertificateExtension
from pcapkit.protocols.application.ssl.schema import ConnectionId as Schema_ConnectionId
from pcapkit.protocols.application.ssl.schema import \
    ConnectionIdExtension as Schema_ConnectionIdExtension
from pcapkit.protocols.application.ssl.schema import Cookie as Schema_Cookie
from pcapkit.protocols.application.ssl.schema import CookieExtension as Schema_CookieExtension
from pcapkit.protocols.application.ssl.schema import \
    DaneClientIdExtension as Schema_DaneClientIdExtension
from pcapkit.protocols.application.ssl.schema import \
    DelegatedCredential as Schema_DelegatedCredential
from pcapkit.protocols.application.ssl.schema import \
    DelegatedCredentialExtension as Schema_DelegatedCredentialExtension
from pcapkit.protocols.application.ssl.schema import DnssecChainClient as Schema_DnssecChainClient
from pcapkit.protocols.application.ssl.schema import \
    DnssecChainExtension as Schema_DnssecChainExtension
from pcapkit.protocols.application.ssl.schema import DnssecChainServer as Schema_DnssecChainServer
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
from pcapkit.protocols.application.ssl.schema import \
    ECHOuterExtensionsExtension as Schema_ECHOuterExtensionsExtension
from pcapkit.protocols.application.ssl.schema import ECPointFormatList as Schema_ECPointFormatList
from pcapkit.protocols.application.ssl.schema import \
    ECPointFormatsExtension as Schema_ECPointFormatsExtension
from pcapkit.protocols.application.ssl.schema import Empty as Schema_Empty
from pcapkit.protocols.application.ssl.schema import \
    EncryptThenMACExtension as Schema_EncryptThenMACExtension
from pcapkit.protocols.application.ssl.schema import \
    ExtendedMainSecretExtension as Schema_ExtendedMainSecretExtension
from pcapkit.protocols.application.ssl.schema import Extension as Schema_Extension
from pcapkit.protocols.application.ssl.schema import \
    ExternalIdentityHash as Schema_ExternalIdentityHash
from pcapkit.protocols.application.ssl.schema import \
    ExternalIdHashExtension as Schema_ExternalIdHashExtension
from pcapkit.protocols.application.ssl.schema import ExternalSessionId as Schema_ExternalSessionId
from pcapkit.protocols.application.ssl.schema import \
    ExternalSessionIdExtension as Schema_ExternalSessionIdExtension
from pcapkit.protocols.application.ssl.schema import FlagExtensions as Schema_FlagExtensions
from pcapkit.protocols.application.ssl.schema import HeartbeatExtension as Schema_HeartbeatExtension
from pcapkit.protocols.application.ssl.schema import HeartbeatMode as Schema_HeartbeatMode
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
from pcapkit.protocols.application.ssl.schema import MaxFragmentLength as Schema_MaxFragmentLength
from pcapkit.protocols.application.ssl.schema import \
    MaxFragmentLengthExtension as Schema_MaxFragmentLengthExtension
from pcapkit.protocols.application.ssl.schema import NamedGroupList as Schema_NamedGroupList
from pcapkit.protocols.application.ssl.schema import OCSPResponseList as Schema_OCSPResponseList
from pcapkit.protocols.application.ssl.schema import OCSPStatusRequest as Schema_OCSPStatusRequest
from pcapkit.protocols.application.ssl.schema import OfferedPsks as Schema_OfferedPsks
from pcapkit.protocols.application.ssl.schema import OIDFilter as Schema_OIDFilter
from pcapkit.protocols.application.ssl.schema import OIDFilterExtension as Schema_OIDFilterExtension
from pcapkit.protocols.application.ssl.schema import \
    OIDFiltersExtension as Schema_OIDFiltersExtension
from pcapkit.protocols.application.ssl.schema import Opaque8 as Schema_Opaque8
from pcapkit.protocols.application.ssl.schema import Opaque16 as Schema_Opaque16
from pcapkit.protocols.application.ssl.schema import Opaque24 as Schema_Opaque24
from pcapkit.protocols.application.ssl.schema import OuterExtensions as Schema_OuterExtensions
from pcapkit.protocols.application.ssl.schema import Padding as Schema_Padding
from pcapkit.protocols.application.ssl.schema import PaddingExtension as Schema_PaddingExtension
from pcapkit.protocols.application.ssl.schema import PasswordSalt as Schema_PasswordSalt
from pcapkit.protocols.application.ssl.schema import \
    PasswordSaltExtension as Schema_PasswordSaltExtension
from pcapkit.protocols.application.ssl.schema import \
    PinningTicketClient as Schema_PinningTicketClient
from pcapkit.protocols.application.ssl.schema import \
    PinningTicketServer as Schema_PinningTicketServer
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
from pcapkit.protocols.application.ssl.schema import PwdClearExtension as Schema_PwdClearExtension
from pcapkit.protocols.application.ssl.schema import PwdName as Schema_PwdName
from pcapkit.protocols.application.ssl.schema import \
    PwdProtectExtension as Schema_PwdProtectExtension
from pcapkit.protocols.application.ssl.schema import RecordSizeLimit as Schema_RecordSizeLimit
from pcapkit.protocols.application.ssl.schema import \
    RecordSizeLimitExtension as Schema_RecordSizeLimitExtension
from pcapkit.protocols.application.ssl.schema import RenegotiationInfo as Schema_RenegotiationInfo
from pcapkit.protocols.application.ssl.schema import \
    RenegotiationInfoExtension as Schema_RenegotiationInfoExtension
from pcapkit.protocols.application.ssl.schema import \
    RequestedTrustAnchorList as Schema_RequestedTrustAnchorList
from pcapkit.protocols.application.ssl.schema import RRCExtension as Schema_RRCExtension
from pcapkit.protocols.application.ssl.schema import \
    ScapyCertificateStatusRequest as Schema_ScapyCertificateStatusRequest
from pcapkit.protocols.application.ssl.schema import \
    ScapyCertificateTypeList as Schema_ScapyCertificateTypeList
from pcapkit.protocols.application.ssl.schema import \
    ScapyOCSPStatusRequest as Schema_ScapyOCSPStatusRequest
from pcapkit.protocols.application.ssl.schema import SelectedEKTCipher as Schema_SelectedEKTCipher
from pcapkit.protocols.application.ssl.schema import \
    SelectedSeqNumEncAlg as Schema_SelectedSeqNumEncAlg
from pcapkit.protocols.application.ssl.schema import \
    SequenceNumberEncryptionAlgorithmsExtension as \
    Schema_SequenceNumberEncryptionAlgorithmsExtension
from pcapkit.protocols.application.ssl.schema import \
    ServerAuthzExtension as Schema_ServerAuthzExtension
from pcapkit.protocols.application.ssl.schema import \
    ServerCertificateTypeExtension as Schema_ServerCertificateTypeExtension
from pcapkit.protocols.application.ssl.schema import \
    ServerCertificateTypeList as Schema_ServerCertificateTypeList
from pcapkit.protocols.application.ssl.schema import \
    ServerCertificateTypeSelection as Schema_ServerCertificateTypeSelection
from pcapkit.protocols.application.ssl.schema import ServerName as Schema_ServerName
from pcapkit.protocols.application.ssl.schema import \
    ServerNameExtension as Schema_ServerNameExtension
from pcapkit.protocols.application.ssl.schema import ServerNameList as Schema_ServerNameList
from pcapkit.protocols.application.ssl.schema import \
    ServerTicketRequestHint as Schema_ServerTicketRequestHint
from pcapkit.protocols.application.ssl.schema import SessionTicket as Schema_SessionTicket
from pcapkit.protocols.application.ssl.schema import \
    SessionTicketExtension as Schema_SessionTicketExtension
from pcapkit.protocols.application.ssl.schema import \
    SignatureAlgorithmsCertExtension as Schema_SignatureAlgorithmsCertExtension
from pcapkit.protocols.application.ssl.schema import \
    SignatureAlgorithmsExtension as Schema_SignatureAlgorithmsExtension
from pcapkit.protocols.application.ssl.schema import \
    SignatureSchemeList as Schema_SignatureSchemeList
from pcapkit.protocols.application.ssl.schema import \
    SignedCertificateTimestampExtension as Schema_SignedCertificateTimestampExtension
from pcapkit.protocols.application.ssl.schema import \
    SignedCertificateTimestampList as Schema_SignedCertificateTimestampList
from pcapkit.protocols.application.ssl.schema import SRPExtension as Schema_SRPExtension
from pcapkit.protocols.application.ssl.schema import SRPIdentity as Schema_SRPIdentity
from pcapkit.protocols.application.ssl.schema import \
    StatusRequestExtension as Schema_StatusRequestExtension
from pcapkit.protocols.application.ssl.schema import \
    StatusRequestV2Extension as Schema_StatusRequestV2Extension
from pcapkit.protocols.application.ssl.schema import \
    SupportedEKTCiphers as Schema_SupportedEKTCiphers
from pcapkit.protocols.application.ssl.schema import \
    SupportedEKTCiphersExtension as Schema_SupportedEKTCiphersExtension
from pcapkit.protocols.application.ssl.schema import \
    SupportedGroupsExtension as Schema_SupportedGroupsExtension
from pcapkit.protocols.application.ssl.schema import \
    SupportedSeqNumEncAlgs as Schema_SupportedSeqNumEncAlgs
from pcapkit.protocols.application.ssl.schema import \
    SupportedVersionsClientHello as Schema_SupportedVersionsClientHello
from pcapkit.protocols.application.ssl.schema import \
    SupportedVersionsExtension as Schema_SupportedVersionsExtension
from pcapkit.protocols.application.ssl.schema import \
    SupportedVersionsServerHello as Schema_SupportedVersionsServerHello
from pcapkit.protocols.application.ssl.schema import \
    TicketPinningExtension as Schema_TicketPinningExtension
from pcapkit.protocols.application.ssl.schema import \
    TicketRequestExtension as Schema_TicketRequestExtension
from pcapkit.protocols.application.ssl.schema import TLMSPAddress as Schema_TLMSPAddress
from pcapkit.protocols.application.ssl.schema import TLMSPClient as Schema_TLMSPClient
from pcapkit.protocols.application.ssl.schema import TLMSPContextAccess as Schema_TLMSPContextAccess
from pcapkit.protocols.application.ssl.schema import \
    TLMSPContextDescription as Schema_TLMSPContextDescription
from pcapkit.protocols.application.ssl.schema import \
    TLMSPDelegateExtension as Schema_TLMSPDelegateExtension
from pcapkit.protocols.application.ssl.schema import TLMSPDelegateToken as Schema_TLMSPDelegateToken
from pcapkit.protocols.application.ssl.schema import TLMSPExtension as Schema_TLMSPExtension
from pcapkit.protocols.application.ssl.schema import TLMSPHandshakeID as Schema_TLMSPHandshakeID
from pcapkit.protocols.application.ssl.schema import \
    TLMSPMboxAlternativeCipherSuite as Schema_TLMSPMboxAlternativeCipherSuite
from pcapkit.protocols.application.ssl.schema import TLMSPMiddleboxInfo as Schema_TLMSPMiddleboxInfo
from pcapkit.protocols.application.ssl.schema import TLMSPMiddleboxList as Schema_TLMSPMiddleboxList
from pcapkit.protocols.application.ssl.schema import \
    TLMSPProxyingExtension as Schema_TLMSPProxyingExtension
from pcapkit.protocols.application.ssl.schema import \
    TLMSPResumedMiddleboxInfo as Schema_TLMSPResumedMiddleboxInfo
from pcapkit.protocols.application.ssl.schema import TLMSPServer as Schema_TLMSPServer
from pcapkit.protocols.application.ssl.schema import \
    TLSCertWithExternPSKExtension as Schema_TLSCertWithExternPSKExtension
from pcapkit.protocols.application.ssl.schema import TLSFlagsExtension as Schema_TLSFlagsExtension
from pcapkit.protocols.application.ssl.schema import TLSLTSExtension as Schema_TLSLTSExtension
from pcapkit.protocols.application.ssl.schema import \
    TokenBindingExtension as Schema_TokenBindingExtension
from pcapkit.protocols.application.ssl.schema import \
    TokenBindingParameters as Schema_TokenBindingParameters
from pcapkit.protocols.application.ssl.schema import TransItemList as Schema_TransItemList
from pcapkit.protocols.application.ssl.schema import \
    TransparencyInfoExtension as Schema_TransparencyInfoExtension
from pcapkit.protocols.application.ssl.schema import \
    TruncatedHMACExtension as Schema_TruncatedHMACExtension
from pcapkit.protocols.application.ssl.schema import \
    TrustAnchorsExtension as Schema_TrustAnchorsExtension
from pcapkit.protocols.application.ssl.schema import TrustedAuthorities as Schema_TrustedAuthorities
from pcapkit.protocols.application.ssl.schema import TrustedAuthority as Schema_TrustedAuthority
from pcapkit.protocols.application.ssl.schema import \
    TrustedCAKeysExtension as Schema_TrustedCAKeysExtension
from pcapkit.protocols.application.ssl.schema import UnknownExtension as Schema_UnknownExtension
from pcapkit.protocols.application.ssl.schema import \
    UserMappingExtension as Schema_UserMappingExtension
from pcapkit.protocols.application.ssl.schema import \
    UserMappingTypeList as Schema_UserMappingTypeList
from pcapkit.protocols.application.ssl.schema import UseSRTPData as Schema_UseSRTPData
from pcapkit.protocols.application.ssl.schema import UseSRTPExtension as Schema_UseSRTPExtension
from pcapkit.protocols.application.ssl.schema import \
    WiresharkCertificateStatus as Schema_WiresharkCertificateStatus
from pcapkit.protocols.application.ssl.schema import \
    WiresharkCertificateStatusRequest as Schema_WiresharkCertificateStatusRequest
from pcapkit.protocols.application.ssl.schema import \
    WiresharkOCSPStatusRequest as Schema_WiresharkOCSPStatusRequest
from pcapkit.protocols.misc.no_payload.protocol import NoPayload
from pcapkit.protocols.protocol import _PT, _ST
from pcapkit.protocols.schema import Schema
from pcapkit.utilities.conformance import Rule, Rules, engine_verdict, report
from pcapkit.utilities.contextvars import constructing
from pcapkit.utilities.exceptions import CaughtByCaller, FieldValueError, ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, Callable, DefaultDict, Iterable, Iterator, Optional, Type, Union

    from mypy_extensions import DefaultArg, KwArg, NamedArg
    from typing_extensions import Literal

    from pcapkit.protocols.protocol import _ET
    from pcapkit.utilities.conformance import Verdict

    #: Parser of an ``extension_data`` field registered as a callable.
    ExtensionParser = Callable[[Enum_ExtensionType, Schema_Extension, NamedArg(Enum_HandshakeType, 'msg_type')],
                               Union[Data_ExtensionData, bytes]]
    #: Constructor of an ``extension_data`` field registered as a callable.
    ExtensionConstructor = Callable[[Enum_ExtensionType, DefaultArg(Optional[Data_ExtensionData]),
                                     NamedArg(Enum_HandshakeType, 'msg_type'), KwArg(Any)], Schema_Extension]
    #: Parser of a handshake message body registered as a callable.
    HandshakeParser = Callable[[Enum_HandshakeType, bytes, NamedArg(bool, 'dtls'), NamedArg(int, 'version')],
                               Union[Data_HandshakeBody, bytes]]
    #: Constructor of a handshake message body registered as a callable.
    HandshakeConstructor = Callable[[Enum_HandshakeType, Data_HandshakeBody, NamedArg(bool, 'dtls'),
                                     NamedArg(int, 'version')], bytes]

__all__ = ['SSL', 'TLSContext']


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
    if cut_at(schema) is not None or '__remainder__' in schema.__dict__:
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


def _make_trusted_authority(proto: 'SSL', ext_type: 'Enum_ExtensionType',
                            authority: 'Data_TrustedAuthority') -> 'Schema_TrustedAuthority':
    """Make one ``TrustedAuthority`` (:rfc:`6066#section-6`).

    Args:
        proto: Protocol making the extension, whose alias the error message names.
        ext_type: Extension type.
        authority: The authority.

    Returns:
        Its schema.

    Raises:
        ProtocolError: If the identifier does not fit the ``IdentifierType``: a
            20-octet ``SHA1Hash`` for ``key_sha1_hash`` and ``cert_sha1_hash``, a
            ``DistinguishedName`` for ``x509_name``, and none for any other; or
            if the type is not one the RFC defines, but with
            :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` and in a
            rebuild of parsed data (:issue:`3234`).

    """
    kind = int(authority.identifier_type)
    identifier = authority.identifier
    if (kind not in _IDENTIFIER_TYPES and constructing.get() != 'data'
            and engine_verdict(_SSL_MIMIC, 'identifier_type') != 'accept'):
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] unknown identifier_type {kind}')
    if kind in _SHA1_HASH_TYPES:
        if identifier is None or len(identifier) != _SHA1_HASH_LENGTH:
            raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] identifier_type {kind} takes a '
                                f'{_SHA1_HASH_LENGTH}-octet SHA1Hash')
        return Schema_TrustedAuthority(identifier_type=kind, sha1_hash=identifier)
    if kind == _X509_NAME:
        if identifier is None:
            raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] identifier_type {kind} takes a '
                                'DistinguishedName')
        return Schema_TrustedAuthority(identifier_type=kind, length=len(identifier), distinguished_name=identifier)
    if identifier is not None:
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] identifier_type {kind} takes no identifier')
    return Schema_TrustedAuthority(identifier_type=kind)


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
    if structures is None or (structures.dtls_only and not dtls) or (structures.tls_only and dtls):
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


def _tlmsp_flag(proto: 'SSL', ext_type: 'Enum_ExtensionType', value: 'int', name: 'str') -> 'bool':
    """Whether a TLMSP ``enum { false(0), true(1), (255) }`` that a ``select`` reads,
    or a ``cipher_suite_options``, is its second value (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).

    Args:
        proto: Protocol reading or making the extension, whose alias the error message names.
        ext_type: Extension type.
        value: The value.
        name: Name of the field, for the error message.

    Returns:
        Whether it is ``true``, or ``alternative``.

    Raises:
        ProtocolError: If it is neither value the specification defines, a
            ``select`` on which reads no structure.

    """
    if value not in (_TLMSP_FALSE, _TLMSP_TRUE):
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] undefined {name} {value}')
    return value == _TLMSP_TRUE


def _tlmsp_id(proto: 'SSL', ext_type: 'Enum_ExtensionType', value: 'bytes', name: 'str') -> 'bytes':
    """Check a TLMSP ``HopID`` or ``HandshakeID`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).

    Args:
        proto: Protocol making the extension, whose alias the error message names.
        ext_type: Extension type.
        value: The ID.
        name: Name of the field, for the error message.

    Returns:
        The ID.

    Raises:
        ProtocolError: If it is not 4 octets.

    """
    if len(value) != _TLMSP_ID_LENGTH:
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] {name} takes {_TLMSP_ID_LENGTH} octets')
    return value


def _read_tlmsp_address(proto: 'SSL', ext_type: 'Enum_ExtensionType',
                        address: 'Schema_TLMSPAddress') -> 'Data_TLMSPAddress':
    """Read a TLMSP ``Address`` over TCP (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).

    Args:
        proto: Protocol reading the extension, whose alias the error message names.
        ext_type: Extension type.
        address: Parsed ``Address`` schema.

    Returns:
        The decoded address.

    Raises:
        ProtocolError: If its type is not one the specification defines.

    """
    kind = address.type
    if kind not in _TLMSP_ADDRESS_TYPES:
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] undefined Address type {kind}')
    return Data_TLMSPAddress(type=kind, primary=address.primary,
                             secondary=address.secondary if kind in _TLMSP_PORT_TYPES else None)


def _make_tlmsp_address(proto: 'SSL', ext_type: 'Enum_ExtensionType',
                        address: 'Data_TLMSPAddress') -> 'Schema_TLMSPAddress':
    """Make a TLMSP ``Address`` over TCP -- the inverse of :func:`_read_tlmsp_address`.

    Args:
        proto: Protocol making the extension, whose alias the error message names.
        ext_type: Extension type.
        address: The address.

    Returns:
        Its schema.

    Raises:
        ProtocolError: If its type is not one the specification defines, its
            ``primary`` is not the length the type fixes, or its ``secondary``
            is not the 2-octet TCP port of a type that has one.

    """
    kind = int(address.type)
    if kind not in _TLMSP_ADDRESS_TYPES:
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] undefined Address type {kind}')
    fixed = _TLMSP_ADDRESS_LENGTHS.get(kind)
    if fixed is not None and len(address.primary) != fixed:
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] Address type {kind} takes a '
                            f'{fixed}-octet primary')
    port = kind in _TLMSP_PORT_TYPES
    if port and (address.secondary is None or len(address.secondary) != _TLMSP_PORT_LENGTH):
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] Address type {kind} takes a '
                            f'{_TLMSP_PORT_LENGTH}-octet secondary')
    if not port and address.secondary is not None:
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] Address type {kind} takes no secondary')
    fields = {'type': kind, 'primary': address.primary}  # type: dict[str, Any]
    if kind == _TLMSP_URI:
        fields['uri_length'] = len(address.primary)
    elif kind == _TLMSP_FQDN:
        fields['fqdn_length'] = len(address.primary)
    if port:
        fields['secondary'] = address.secondary
    return Schema_TLMSPAddress(**fields)


def _read_tlmsp_middlebox(proto: 'SSL', ext_type: 'Enum_ExtensionType',
                          item: 'Schema_TLMSPMiddleboxInfo | Schema_TLMSPResumedMiddleboxInfo') -> 'Data_TLMSPMiddleboxInfo':  # pylint: disable=line-too-long
    """Read a TLMSP ``MiddleboxInfo`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).

    Args:
        proto: Protocol reading the extension, whose alias the error message names.
        ext_type: Extension type.
        item: Parsed ``MiddleboxInfo`` schema.

    Returns:
        The decoded middlebox.

    Raises:
        ProtocolError: If its ``Address`` type or ``cipher_suite_options`` is
            not one the specification defines.

    """
    address = _read_tlmsp_address(proto, ext_type, item.address)
    if isinstance(item, Schema_TLMSPResumedMiddleboxInfo):
        return Data_TLMSPMiddleboxInfo(entity_id=item.entity_id, address=address, inserted=item.inserted,
                                       transparency=item.transparency, ticket=item.ticket, contexts=None,
                                       cipher_suite_options=None, alt_cs=None)
    alt_cs = None  # type: Optional[Data_TLMSPMboxAlternativeCipherSuite]
    if _tlmsp_flag(proto, ext_type, item.cipher_suite_options, 'cipher_suite_options'):
        alt_cs = Data_TLMSPMboxAlternativeCipherSuite(method_id=item.alt_cs.method_id,
                                                      credential_hint=item.alt_cs.credential_hint,
                                                      use_certificate=item.alt_cs.use_certificate)
    contexts = tuple(Data_TLMSPContextAccess(context_id=context.context_id, authorization=context.authorization)
                     for context in item.contexts)
    return Data_TLMSPMiddleboxInfo(entity_id=item.entity_id, address=address, inserted=item.inserted,
                                   transparency=item.transparency, ticket=item.ticket, contexts=contexts,
                                   cipher_suite_options=item.cipher_suite_options, alt_cs=alt_cs)


def _make_tlmsp_middlebox(proto: 'SSL', ext_type: 'Enum_ExtensionType', item: 'Data_TLMSPMiddleboxInfo', *,
                          resumed: 'bool') -> 'Schema_TLMSPMiddleboxInfo | Schema_TLMSPResumedMiddleboxInfo':
    """Make a TLMSP ``MiddleboxInfo`` -- the inverse of :func:`_read_tlmsp_middlebox`.

    Args:
        proto: Protocol making the extension, whose alias the error message names.
        ext_type: Extension type.
        item: The middlebox.
        resumed: Whether the extension's ``is_client_resumption_req`` is true.

    Returns:
        Its schema.

    Raises:
        ProtocolError: If its ``Address`` does not fit its type, or its fields
            do not fit the structure ``resumed`` and its ``cipher_suite_options``
            select.

    """
    common = {
        'entity_id': item.entity_id, 'address': _make_tlmsp_address(proto, ext_type, item.address),
        'inserted': item.inserted, 'transparency': item.transparency, 'ticket_length': len(item.ticket),
        'ticket': item.ticket,
    }  # type: dict[str, Any]
    if resumed:
        if item.contexts is not None or item.cipher_suite_options is not None or item.alt_cs is not None:
            raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] a MiddleboxInfo of a resumption takes no '
                                'contexts, cipher_suite_options or alt_cs')
        return Schema_TLMSPResumedMiddleboxInfo(**common)
    if item.contexts is None or item.cipher_suite_options is None:
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] a MiddleboxInfo takes contexts and '
                            'cipher_suite_options')
    alternative = _tlmsp_flag(proto, ext_type, int(item.cipher_suite_options), 'cipher_suite_options')
    if alternative != (item.alt_cs is not None):
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] cipher_suite_options '
                            f'{int(item.cipher_suite_options)} takes {"an" if alternative else "no"} alt_cs')
    contexts = [Schema_TLMSPContextAccess(context_id=context.context_id, authorization=context.authorization)
                for context in item.contexts]
    common.update(n_contexts=len(contexts), contexts=contexts, cipher_suite_options=int(item.cipher_suite_options))
    if item.alt_cs is not None:
        common['alt_cs'] = Schema_TLMSPMboxAlternativeCipherSuite(
            method_id=item.alt_cs.method_id, credential_hint_length=len(item.alt_cs.credential_hint),
            credential_hint=item.alt_cs.credential_hint, use_certificate=item.alt_cs.use_certificate)
    return Schema_TLMSPMiddleboxInfo(**common)


def _read_tlmsp_middlebox_list(proto: 'SSL', ext_type: 'Enum_ExtensionType', octets: 'bytes', *,
                               resumed: 'bool') -> 'tuple[Data_TLMSPMiddleboxInfo, ...]':
    """Read the octets of a TLMSP ``MiddleboxList`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).

    Args:
        proto: Protocol reading the extension, whose alias the error message names.
        ext_type: Extension type.
        octets: The list's octets.
        resumed: Whether the extension's ``is_client_resumption_req`` is true,
            which selects the structure of each item.

    Returns:
        The decoded middleboxes.

    Raises:
        ProtocolError: If the items do not tile the octets, or an item does
            not fit its structure.

    """
    flag = _TLMSP_TRUE if resumed else _TLMSP_FALSE
    try:
        with CaughtByCaller(FieldValueError):
            schema = cast('Schema_TLMSPMiddleboxList', Schema_TLMSPMiddleboxList.unpack(  # type: ignore[call-arg,misc]
                octets, len(octets), carry_cut({'is_client_resumption_req': flag})))
    except FieldValueError as error:
        raise ProtocolError(f'{proto.alias}: invalid format: [Extension {ext_type}] {error}') from error
    if not _read_whole(schema, len(octets)):
        raise ProtocolError(f'{proto.alias}: invalid format: [Extension {ext_type}] ml_d does not match '
                            'its structure')
    items = schema.resumed_middleboxes if resumed else schema.middleboxes
    return tuple(_read_tlmsp_middlebox(proto, ext_type, item) for item in items)


def _make_tlmsp(proto: 'SSL', ext_type: 'Enum_ExtensionType',
                data: 'Data_TLMSPClient | Data_TLMSPServer') -> 'Schema_TLMSPClient | Schema_TLMSPServer':
    """Make a ``TLMSP`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5), a client's or a server's as ``data`` is.

    Args:
        proto: Protocol making the extension, whose alias the error message names.
        ext_type: Extension type.
        data: The decoded extension.

    Returns:
        Its schema.

    Raises:
        ProtocolError: If a field does not fit the structure its ``select``
            values name, as a value the specification does not define for
            one, an ID of other than 4 octets, or a field present where the
            structure has none.

    """
    resumed = _tlmsp_flag(proto, ext_type, int(data.is_client_resumption_req), 'is_client_resumption_req')
    suites = [int(suite) for suite in data.tlmsp_cipher_suites]
    fields = {
        'tlmsp_version': data.tlmsp_version, 'tlmsp_cipher_suites_length': 2 * len(suites),
        'tlmsp_cipher_suites': suites, 'server_anon': data.server_anon,
        'hbh_id': _tlmsp_id(proto, ext_type, data.hbh_id, 'hbh_id'),
        'client_address': _make_tlmsp_address(proto, ext_type, data.client_address),
        'server_address': _make_tlmsp_address(proto, ext_type, data.server_address),
        'is_client_resumption_req': int(data.is_client_resumption_req),
    }  # type: dict[str, Any]
    if resumed:
        if data.resumption_hs_id is None or data.context_list is not None:
            raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] a resumption takes a resumption_hs_id '
                                'and no context_list')
        fields['resumption_hs_id'] = _tlmsp_id(proto, ext_type, data.resumption_hs_id, 'resumption_hs_id')
    else:
        if data.resumption_hs_id is not None or data.context_list is None:
            raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] a TLMSP that resumes no session takes '
                                'a context_list and no resumption_hs_id')
        contexts = [Schema_TLMSPContextDescription(context_id=item.context_id, audit=item.audit,
                                                   purpose_length=len(item.purpose), purpose=item.purpose)
                    for item in data.context_list]
        fields.update(context_list_length=_items_length(proto, contexts), context_list=contexts)
    middleboxes = [_make_tlmsp_middlebox(proto, ext_type, item, resumed=resumed) for item in data.ml_i]
    fields.update({'ml_i_length': _items_length(proto, middleboxes),
                   'resumed_ml_i' if resumed else 'ml_i': middleboxes})
    if isinstance(data, Data_TLMSPServer):
        algorithms = [int(algorithm) for algorithm in data.supported_sig_algs]
        return Schema_TLMSPServer(hs_id=_tlmsp_id(proto, ext_type, data.hs_id, 'hs_id'),
                                  supported_sig_algs_length=2 * len(algorithms), supported_sig_algs=algorithms,
                                  **fields)
    fields.update(previous_entity_id=data.previous_entity_id, discovery_ack=int(data.discovery_ack))
    if _tlmsp_flag(proto, ext_type, int(data.discovery_ack), 'discovery_ack'):
        if data.hs_id is None or data.pre_discovery is None or data.ml_d is None:
            raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] a discovery_ack of true takes an hs_id, '
                                'a pre_discovery and an ml_d')
        discovered = [_make_tlmsp_middlebox(proto, ext_type, item, resumed=resumed) for item in data.ml_d]
        _items_length(proto, discovered)
        octets = b''.join(bytes(item) for item in discovered)
        fields.update(hs_id=_tlmsp_id(proto, ext_type, data.hs_id, 'hs_id'),
                      pre_discovery_length=len(data.pre_discovery), pre_discovery=data.pre_discovery,
                      ml_d_length=len(octets), ml_d=octets)
    elif data.hs_id is not None or data.pre_discovery is not None or data.ml_d is not None:
        raise ProtocolError(f'{proto.alias}: [Extension {ext_type}] a discovery_ack of false takes no hs_id, '
                            'pre_discovery or ml_d')
    return Schema_TLMSPClient(**fields)


def _hello_type(random: 'bytes') -> 'Enum_HandshakeType':
    """The message a ``ServerHello`` with ``random`` is: a ``HelloRetryRequest``
    for :data:`~pcapkit.protocols.application.ssl.const._HRR_RANDOM`, a
    ``ServerHello`` otherwise."""
    if random == _HRR_RANDOM:
        return cast('Enum_HandshakeType', Enum_HandshakeType.hello_retry_request)
    return cast('Enum_HandshakeType', Enum_HandshakeType.server_hello)


def _tls_version(version: 'int', *, dtls: 'bool') -> 'int':
    """The TLS version whose structures a handshake message read under ``version`` keeps.

    Args:
        version: A record's legacy version, or the version a ``ServerHello``
            selects (:func:`_selected_version`).
        dtls: Whether ``version`` is a DTLS one, which is mapped to the TLS
            version it is defined from
            (:data:`~pcapkit.protocols.application.ssl.const._DTLS_TLS_VERSIONS`),
            or to TLS 1.2 where that table does not name it.

    Returns:
        The TLS version.

    """
    if dtls:
        return _DTLS_TLS_VERSIONS.get(int(version), _TLSV1_2_VERSION)
    return int(version)


def _selected_version(hello: 'Data_ServerHello') -> 'int':
    """The version a ``ServerHello`` selects: the one its ``supported_versions``
    selects (:rfc:`9846#section-4.3.1`), else its ``legacy_version``.

    Args:
        hello: A decoded ``ServerHello``, or one to make, whose extensions may be
            ``(type, kwargs)`` pairs (:meth:`SSL._make_tls_extensions`).

    Returns:
        The version.

    """
    for extension in cast('tuple[Any, ...]', hello.extensions or ()):
        if not isinstance(extension, tuple):
            selected = _listed_versions((extension,)) if extension.type == Enum_ExtensionType.supported_versions else ()
        elif extension[0] == Enum_ExtensionType.supported_versions:
            selected = tuple(item for item in (extension[1].get('selected_version'),) if item is not None)
        else:
            continue
        return int(selected[0]) if selected else int(hello.version)
    return int(hello.version)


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


def _tlmsp_rules(data: 'Data_TLMSPClient | Data_TLMSPServer') -> 'Iterator[str]':
    """The vector bounds and value rules a decoded ``TLMSP`` breaks (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).

    Args:
        data: The decoded extension.

    Yields:
        What is wrong, once per rule, however many of its fields break it.

    """
    found = []  # type: list[str]
    if not data.tlmsp_cipher_suites:
        found.append('invalid tlmsp_cipher_suites: empty')
    elif isinstance(data, Data_TLMSPServer) and len(data.tlmsp_cipher_suites) > 1:
        found.append('invalid tlmsp_cipher_suites: more than one from a server')
    if isinstance(data, Data_TLMSPClient) and data.pre_discovery == b'':
        found.append('invalid pre_discovery: empty')
    middleboxes = data.ml_i + (data.ml_d or () if isinstance(data, Data_TLMSPClient) else ())
    for address in (data.client_address, data.server_address, *(item.address for item in middleboxes)):
        if address.type == _TLMSP_URI and len(address.primary) < _TLMSP_URI_MIN:
            found.append(f'invalid primary: uri shorter than {_TLMSP_URI_MIN} octets')
        elif address.type == _TLMSP_FQDN and len(address.primary) not in _TLMSP_FQDN_LENGTHS:
            found.append(f'invalid primary: fqdn of other than {_TLMSP_FQDN_LENGTHS.start} to '
                         f'{_TLMSP_FQDN_LENGTHS.stop - 1} octets')
    if data.context_list is not None:
        identities = sorted(item.context_id for item in data.context_list)
        if not identities:
            found.append('invalid ContextList: empty')
        elif not identities[0]:
            found.append('invalid ContextList: an entry for context 0')
        elif identities != list(range(1, len(identities) + 1)):
            found.append('invalid ContextList: context_id values not 1 to the number of contexts')
    enums = [('server_anon', data.server_anon)]  # type: list[tuple[str, int]]
    enums.extend(('audit', item.audit) for item in data.context_list or ())
    for item in middleboxes:
        if item.entity_id in _TLMSP_RESERVED_ENTITY_IDS:
            found.append(f'invalid entity_id: {item.entity_id:#04x}, reserved')
        if any(not access.context_id and access.authorization == _TLMSP_DELETE for access in item.contexts or ()):
            found.append('invalid ContextAccess: delete for context 0')
        enums.extend((('inserted', item.inserted), ('transparency', item.transparency)))
        enums.extend(('authorization', access.authorization) for access in item.contexts or ())
        if item.alt_cs is not None:
            enums.extend((('method_id', item.alt_cs.method_id), ('use_certificate', item.alt_cs.use_certificate)))
    found.extend(f'invalid {name}: an undefined value' for name, value in enums if value not in _TLMSP_ENUMS[name])
    yield from dict.fromkeys(found)


def _client_name(name: 'bytes') -> 'bool':
    """Whether ``name`` is a ``dane_clientid``'s ``ClientName``: a domain name of at most 253 octets,
    without the trailing dot, whose labels are ASCII letters, digits, hyphens and underscores
    (draft-ietf-dance-client-auth-18 section 7).

    Args:
        name: The name.

    Returns:
        Whether it is.

    """
    return len(name) <= _CLIENT_NAME_MAX and all(
        0 < len(label) <= _CLIENT_NAME_LABEL_MAX and not label.strip(_CLIENT_NAME_OCTETS) for label in name.split(b'.'))


#: The extension types each ``extension_data`` data model :func:`_extension_rules`
#: checks is the shipped decoding of.
_RULED_TYPES = {
    Data_ServerNameList: frozenset({Enum_ExtensionType.server_name}),
    Data_MaxFragmentLength: frozenset({Enum_ExtensionType.max_fragment_length}),
    Data_TrustedAuthorities: frozenset({Enum_ExtensionType.trusted_ca_keys}),
    Data_CertificateStatusRequest: frozenset({Enum_ExtensionType.status_request}),
    Data_CertificateStatus: frozenset({Enum_ExtensionType.status_request}),
    Data_UserMappingTypeList: frozenset({Enum_ExtensionType.user_mapping}),
    Data_AuthzDataFormats: frozenset({Enum_ExtensionType.client_authz, Enum_ExtensionType.server_authz}),
    Data_CertificateTypeList: frozenset({Enum_ExtensionType.cert_type}),
    Data_NamedGroupList: frozenset({Enum_ExtensionType.supported_groups}),
    Data_ECPointFormatList: frozenset({Enum_ExtensionType.ec_point_formats}),
    Data_SRPIdentity: frozenset({Enum_ExtensionType.srp}),
    Data_SignatureSchemeList: frozenset({Enum_ExtensionType.signature_algorithms,
                                         Enum_ExtensionType.delegated_credential,
                                         Enum_ExtensionType.signature_algorithms_cert}),
    Data_UseSRTPData: frozenset({Enum_ExtensionType.use_srtp}),
    Data_HeartbeatMode: frozenset({Enum_ExtensionType.heartbeat}),
    Data_ProtocolNameList: frozenset({Enum_ExtensionType.application_layer_protocol_negotiation}),
    Data_CertificateStatusRequestListV2: frozenset({Enum_ExtensionType.status_request_v2}),
    Data_SignedCertificateTimestampList: frozenset({Enum_ExtensionType.signed_certificate_timestamp}),
    Data_ClientCertificateTypeList: frozenset({Enum_ExtensionType.client_certificate_type}),
    Data_ServerCertificateTypeList: frozenset({Enum_ExtensionType.server_certificate_type}),
    Data_Padding: frozenset({Enum_ExtensionType.padding}),
    Data_TokenBindingParameters: frozenset({Enum_ExtensionType.token_binding}),
    Data_CachedInformationClient: frozenset({Enum_ExtensionType.cached_info}),
    Data_CachedInformationServer: frozenset({Enum_ExtensionType.cached_info}),
    Data_CertificateCompressionAlgorithms: frozenset({Enum_ExtensionType.compress_certificate}),
    Data_RecordSizeLimit: frozenset({Enum_ExtensionType.record_size_limit}),
    Data_PwdName: frozenset({Enum_ExtensionType.pwd_protect, Enum_ExtensionType.pwd_clear}),
    Data_PinningTicketClient: frozenset({Enum_ExtensionType.ticket_pinning}),
    Data_PinningTicketServer: frozenset({Enum_ExtensionType.ticket_pinning}),
    Data_DelegatedCredential: frozenset({Enum_ExtensionType.delegated_credential}),
    Data_TLMSPClient: frozenset({Enum_ExtensionType.TLMSP}),
    Data_TLMSPServer: frozenset({Enum_ExtensionType.TLMSP}),
    Data_TLMSPDelegateToken: frozenset({Enum_ExtensionType.TLMSP_delegate}),
    Data_SupportedEKTCiphers: frozenset({Enum_ExtensionType.supported_ekt_ciphers}),
    Data_OfferedPsks: frozenset({Enum_ExtensionType.pre_shared_key}),
    Data_SupportedVersionsClientHello: frozenset({Enum_ExtensionType.supported_versions}),
    Data_Cookie: frozenset({Enum_ExtensionType.cookie}),
    Data_PskKeyExchangeModes: frozenset({Enum_ExtensionType.psk_key_exchange_modes}),
    Data_CertificateAuthorities: frozenset({Enum_ExtensionType.certificate_authorities}),
    Data_OIDFilterExtension: frozenset({Enum_ExtensionType.oid_filters}),
    Data_KeyShareClientHello: frozenset({Enum_ExtensionType.key_share}),
    Data_KeyShareServerHello: frozenset({Enum_ExtensionType.key_share}),
    Data_TransItemList: frozenset({Enum_ExtensionType.transparency_info}),
    Data_ExternalIdentityHash: frozenset({Enum_ExtensionType.external_id_hash}),
    Data_ExternalSessionId: frozenset({Enum_ExtensionType.external_session_id}),
    Data_DnssecChainServer: frozenset({Enum_ExtensionType.dnssec_chain}),
    Data_SupportedSeqNumEncAlgs: frozenset({Enum_ExtensionType.sequence_number_encryption_algorithms}),
    Data_FlagExtensions: frozenset({Enum_ExtensionType.tls_flags}),
    Data_ClientName: frozenset({Enum_ExtensionType.dane_clientid}),
    Data_RequestedTrustAnchorList: frozenset({
        Enum_ExtensionType.trust_anchors_TEMPORARY_registered_2026_11_18_expires_2027_11_18}),
    Data_AvailableTrustAnchorList: frozenset({
        Enum_ExtensionType.trust_anchors_TEMPORARY_registered_2026_11_18_expires_2027_11_18}),
    Data_OuterExtensions: frozenset({Enum_ExtensionType.ech_outer_extensions}),
    Data_ECHClientHelloOuter: frozenset({Enum_ExtensionType.encrypted_client_hello}),
    Data_ECHEncryptedExtensions: frozenset({Enum_ExtensionType.encrypted_client_hello}),
}  # type: dict[Type[Any], frozenset[Enum_ExtensionType | int]]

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


def _extension_rules(ext_type: 'Enum_ExtensionType', data: 'Any', *, ends_hello: 'bool' = False,
                     msg_type: 'Optional[Enum_HandshakeType]' = None) -> 'Iterator[tuple[str, tuple[str, ...], tuple[str, ...]]]':  # pylint: disable=line-too-long
    """The vector bounds and value rules a decoded ``extension_data`` breaks.

    Each is a bound its RFC gives a vector, or a value rule, that the decoder
    reads past, as :meth:`SSL._read_tls_extensions` reports them.

    Args:
        ext_type: Extension type.
        data: A decoded ``extension_data``. One that is not the shipped decoding
            of ``ext_type``, as :data:`_RULED_TYPES` has it, breaks none.
        ends_hello: Whether the extension ends a ``ClientHello``, past which
            Wireshark's JA4 fingerprint reads an empty first ``ProtocolName``.
        msg_type: Handshake message carrying the extension, for the rules of a
            server's ``use_srtp`` and ``token_binding``, which select one value;
            :data:`None` is a ``ClientHello``.

    Yields:
        What is wrong, once per offending field; the engines of
        :meth:`SSL._mimic` that refuse it; and those that read it on but flag
        it, as Wireshark's dissector for the type does where it reads the
        vector through ``ssl_add_vector`` with the RFC's bound (:issue:`3316`).

    """
    if ext_type not in _RULED_TYPES.get(type(data), ()):
        return
    server = msg_type is not None and msg_type != Enum_HandshakeType.client_hello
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
    elif isinstance(data, Data_MaxFragmentLength):  # RFC 6066, section 4
        if data.max_fragment_length not in _MAX_FRAGMENT_LENGTHS:
            yield f'invalid MaxFragmentLength: {data.max_fragment_length}', (), ()
    elif isinstance(data, Data_TrustedAuthorities):  # RFC 6066, section 6
        dns = [item.identifier for item in data.trusted_authorities_list if item.identifier_type == _X509_NAME]
        if any(not name for name in dns):
            yield 'invalid DistinguishedName: empty', (), _WIRESHARK
    elif isinstance(data, Data_UserMappingTypeList):  # RFC 4681, section 2
        if not data.user_mapping_types:
            yield 'invalid user_mapping_types: empty', (), ()
    elif isinstance(data, Data_AuthzDataFormats):  # RFC 5878, section 2.3
        if not data.authz_format_list:
            yield 'invalid authz_format_list: empty', (), ()
    elif isinstance(data, Data_CertificateTypeList):  # RFC 6091, section 3.1
        if not data.certificate_types:
            yield 'invalid certificate_types: empty', (), ()
    elif isinstance(data, Data_ClientCertificateTypeList):  # RFC 7250, section 3
        if not data.client_certificate_types:
            yield 'invalid client_certificate_types: empty', (), ()
    elif isinstance(data, Data_ServerCertificateTypeList):  # RFC 7250, section 3
        if not data.server_certificate_types:
            yield 'invalid server_certificate_types: empty', (), ()
    elif isinstance(data, Data_SRPIdentity):  # RFC 5054, section 2.8.1
        if not data.identity:
            yield 'invalid srp_I: empty', (), _WIRESHARK
    elif isinstance(data, Data_UseSRTPData):  # RFC 5764, section 4.1.1
        # NOTE: dtls_dissect_hnd_hello_ext_use_srtp flags a server's list of other than one profile.
        if not data.protection_profiles:
            yield 'invalid SRTPProtectionProfiles: empty', (), _WIRESHARK if server else ()
        elif server and len(data.protection_profiles) > 1:
            yield 'invalid SRTPProtectionProfiles: more than one from a server', (), _WIRESHARK
    elif isinstance(data, Data_HeartbeatMode):  # RFC 6520, section 2
        if data.mode not in _HEARTBEAT_MODES:
            yield f'invalid HeartbeatMode: {data.mode}', (), ()
    elif isinstance(data, Data_TokenBindingParameters):  # RFC 8472, sections 2 and 3
        if not data.key_parameters_list:
            yield 'invalid key_parameters_list: empty', (), _WIRESHARK
        elif server and len(data.key_parameters_list) > 1:
            yield 'invalid key_parameters_list: more than one from a server', (), ()
    elif isinstance(data, (Data_CachedInformationClient, Data_CachedInformationServer)):  # RFC 7924, section 3
        if not data.cached_info:
            yield 'invalid cached_info: empty', (), ()
        if isinstance(data, Data_CachedInformationClient):
            if any(not item.hash_value for item in data.cached_info):
                yield 'invalid hash_value: empty', (), ()
            sizes = (len(item.hash_value) for item in data.cached_info
                     if item.type in _CACHED_INFO_SHA256_TYPES and item.hash_value)
            for size in dict.fromkeys(size for size in sizes if size != _CACHED_INFO_HASH_LENGTH):
                yield f'invalid hash_value: {size} octets, not {_CACHED_INFO_HASH_LENGTH}', (), ()
    elif isinstance(data, Data_PwdName):  # RFC 8492, section 4.4.3
        if not data.pwd_name:
            yield 'invalid pwd_name: empty', (), ()
    elif isinstance(data, (Data_PinningTicketClient, Data_PinningTicketServer)):  # RFC 8672, section 3
        if len(data.ticket) > 1:
            yield 'invalid ticket: more than one', (), ()
        if isinstance(data, Data_PinningTicketServer) and len(data.proof) > 1:
            yield 'invalid proof: more than one', (), ()
    elif isinstance(data, Data_DelegatedCredential):  # RFC 9345, section 4
        if int(data.cred.dc_cert_verify_algorithm) in _RSAE_SCHEMES:
            yield (f'invalid dc_cert_verify_algorithm: {int(data.cred.dc_cert_verify_algorithm):#06x}, '
                   'an rsa_pss_rsae scheme'), (), ()
        if not data.cred.asn1_subject_public_key_info:
            yield 'invalid ASN1_subjectPublicKeyInfo: empty', (), _WIRESHARK
        if not data.signature:
            yield 'invalid signature: empty', (), _WIRESHARK
    elif isinstance(data, Data_SupportedEKTCiphers):  # RFC 8870, section 5.2.1
        if not data.supported_ciphers:
            yield 'invalid supported_ciphers: empty', (), ()
    elif isinstance(data, Data_CertificateAuthorities):  # RFC 9846, section 4.3.4
        if sum(2 + len(name) for name in data.authorities) < _AUTHORITIES_MIN:
            yield f'invalid authorities: shorter than {_AUTHORITIES_MIN} octets', (), ()
        if any(not name for name in data.authorities):
            yield 'invalid DistinguishedName: empty', (), _WIRESHARK
    elif isinstance(data, Data_OIDFilterExtension):  # RFC 9846, section 4.3.5
        oids = [item.certificate_extension_oid for item in data.filters]
        if any(not oid for oid in oids):
            yield 'invalid certificate_extension_oid: empty', (), _WIRESHARK
        if len(set(oids)) < len(oids):
            yield 'invalid filters: an OID more than once', (), ()
    elif isinstance(data, Data_TransItemList):  # RFC 9162, sections 6.3 and 6.5
        # NOTE: a server may send an empty trans_item_list, so only an empty item breaks a bound.
        if any(not item for item in data.trans_item_list):
            yield 'invalid SerializedTransItem: empty', (), ()
    elif isinstance(data, Data_ExternalIdentityHash):  # RFC 8844, section 3.2
        if len(data.binding_hash) not in _BINDING_HASH_LENGTHS:
            yield f'invalid binding_hash: {len(data.binding_hash)} octets, not 0 or 32', (), ()
    elif isinstance(data, Data_ExternalSessionId):  # RFC 8844, section 4.3
        if len(data.session_id) < _EXTERNAL_SESSION_ID_MIN:
            yield f'invalid session_id: shorter than {_EXTERNAL_SESSION_ID_MIN} octets', (), ()
    elif isinstance(data, Data_DnssecChainServer):  # RFC 9102, section 2.3
        if not data.authentication_chain:
            yield 'invalid AuthenticationChain: empty', (), ()
    elif isinstance(data, Data_OuterExtensions):  # RFC 9849, section 5.1
        codes = [int(item) for item in data.outer_extensions]
        if not codes:
            yield 'invalid OuterExtensions: empty', (), _WIRESHARK
        if len(set(codes)) < len(codes):
            yield 'invalid OuterExtensions: an extension more than once', (), ()
        if Enum_ExtensionType.encrypted_client_hello in codes:
            yield 'invalid OuterExtensions: encrypted_client_hello', (), ()
    elif isinstance(data, (Data_TLMSPClient, Data_TLMSPServer)):  # ETSI TS 103 523-2 V1.2.1, clause 4.3.5
        for message in _tlmsp_rules(data):
            yield message, (), ()
    elif isinstance(data, Data_TLMSPDelegateToken):  # ETSI TS 103 523-2 V1.2.1, clause C.2.3.2
        if len(data.token_value) != _DELEGATE_TOKEN_LENGTH:
            yield f'invalid token_value: {len(data.token_value)} octets, not {_DELEGATE_TOKEN_LENGTH}', (), ()
    elif isinstance(data, Data_SupportedSeqNumEncAlgs):
        # draft-pismenny-tls-dtls-plaintext-sequence-number-02, section 3
        if not data.supported_algs:
            yield 'invalid supported_algs: empty', (), ()
    elif isinstance(data, Data_FlagExtensions):  # draft-ietf-tls-tlsflags-18, sections 2 and 3
        if not data.flags:
            yield 'invalid flags: empty', (), ()
        elif not data.flags.strip(b'\x00'):
            yield 'invalid flags: all zeros', (), ()
        elif not data.flags[-1]:
            yield 'invalid flags: trailing zero octet', (), ()
    elif isinstance(data, Data_ClientName):  # draft-ietf-dance-client-auth-18, section 7
        if msg_type == Enum_HandshakeType.certificate_request and data.client_name:
            yield 'invalid ClientName: not empty in a CertificateRequest', (), ()
        elif msg_type == Enum_HandshakeType.certificate and not data.client_name:
            yield 'invalid ClientName: empty in a Certificate', (), ()
        if data.client_name and not _client_name(data.client_name):
            yield 'invalid ClientName: not a name of letter, digit, hyphen and underscore labels', (), ()
    elif isinstance(data, (Data_RequestedTrustAnchorList, Data_AvailableTrustAnchorList)):
        # draft-ietf-tls-trust-anchor-ids-08, sections 4 and 5.1
        if isinstance(data, Data_AvailableTrustAnchorList) and not data.trust_anchors:
            yield 'invalid AvailableTrustAnchorList: empty', (), ()
        if any(not item for item in data.trust_anchors):
            yield 'invalid TrustAnchorID: empty', (), ()
        if any(len(item) > _TRUST_ANCHOR_ID_MAX for item in data.trust_anchors):
            yield f'invalid TrustAnchorID: longer than {_TRUST_ANCHOR_ID_MAX} octets', (), ()
    else:
        for (klass, field, flagged_by) in _NONEMPTY:
            if isinstance(data, klass) and not getattr(data, field):
                yield f'invalid {field}: empty', (), flagged_by


#: The ``extension_data`` structures holding a list of two-octet items, which an
#: odd number of octets holds no whole number of, by the list's name:
#: ``SupportedVersions`` of a ``ClientHello`` (:rfc:`9846#section-4.3.1`),
#: ``NamedGroupList`` (:rfc:`9846#section-4.3.7`), ``SignatureSchemeList``
#: (:rfc:`9846#section-4.3.3`), ``UseSRTPData`` (:rfc:`5764#section-4.1.1`) and
#: ``OuterExtensions`` (:rfc:`9849#section-5.1`).
_PAIRED = {
    Schema_SupportedVersionsClientHello: 'versions',
    Schema_NamedGroupList: 'named_group_list',
    Schema_SignatureSchemeList: 'supported_signature_algorithms',
    Schema_UseSRTPData: 'protection_profiles',
    Schema_OuterExtensions: 'outer_extensions',
}  # type: dict[Type[Schema], str]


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
    layout = None if structures is None else structures.layout(msg_type, dtls=dtls, length=len(data))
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
        odd = _PAIRED.get(layout) == vector and min(length, left) % 2
        # NOTE: Scapy's class reads as many of the length's octets as the body holds, failing on half an
        # item (#3490); a type it has no class for it keeps raw.
        scapy = ('scapy',) if odd and structures is not None and structures.scapy.get(int(msg_type)) is not None else ()
        if length > left:
            unit = 'octet' if left == 1 else 'octets'
            yield f'invalid {vector}: length {length} runs past the {left} {unit} left', scapy + wireshark, _WIRESHARK
            return
        if length < left and ends:
            unit = 'octet' if left - length == 1 else 'octets'
            yield f'invalid extension_data: {left - length} {unit} after {vector}', scapy, _WIRESHARK
            return
        if odd:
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


def _scapy_unloaded(params: 'Data_ServerDHParams | Data_ServerECDHParams') -> 'bool':
    """Whether Scapy 2.8.0's ``register_pubkey`` loads no key from a ``ServerKeyExchange``'s
    ``params``, so that its ``post_dissection`` fails and Scapy keeps the message as ``Raw``
    (:file:`scapy/layers/tls/keyexchange.py`).

    ``ServerDHParams`` reads each vector as an integer with ``pkcs_os2ip``, which fails on
    an empty one, and builds the group with |cryptography|_'s ``DHParameterNumbers``,
    which refuses a ``dh_p`` under 512 bits or a ``dh_g`` under 2. The check OpenSSL then
    makes of the group is not followed, as it would run the finite-field Diffie-Hellman
    |cryptography|_ deprecates, which :mod:`pcapkit.foundation.engines.scapy` notes
    :mod:`pcapkit` never runs. ``ServerECDHNamedCurveParams`` imports its point as
    ``_tls_named_groups_import`` imports a ``key_share``'s (:func:`_scapy_imports`), an
    empty one of a curve :data:`~pcapkit.protocols.application.ssl.const._SCAPY_CURVES`
    holds failing as an empty ``key_exchange`` does.

    Args:
        params: Parameters of the ``ServerKeyExchange``.

    Returns:
        Whether the load fails.

    """
    if isinstance(params, Data_ServerDHParams):
        if not (params.dh_p and params.dh_g and params.dh_ys):
            return True
        return int.from_bytes(params.dh_p, 'big').bit_length() < 512 or int.from_bytes(params.dh_g, 'big') < 2
    curve = int(params.named_curve)
    if not params.public:
        return curve in _SCAPY_CURVES
    return not _scapy_imports(curve, params.public)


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


def _dtls(dtls: 'bool', *_: 'Any') -> 'bool':
    """Whether the record is DTLS's, which neither DPKT nor Scapy dissects."""
    return dtls


def _wireshark_refuses(dtls: 'bool', refused_by: 'tuple[str, ...]', *_: 'Any') -> 'bool':  # pylint: disable=unused-argument
    """Whether Wireshark refuses a value :meth:`SSL._conform` reports: where ``refused_by`` names it."""
    return 'wireshark' in refused_by


def _dpkt_refuses(dtls: 'bool', refused_by: 'tuple[str, ...]', *_: 'Any') -> 'bool':  # pylint: disable=unused-argument
    """Whether DPKT refuses a value :meth:`SSL._conform` reports: where ``refused_by`` names it."""
    return 'dpkt' in refused_by


def _scapy_refuses(dtls: 'bool', refused_by: 'tuple[str, ...]', *_: 'Any') -> 'bool':  # pylint: disable=unused-argument
    """Whether Scapy refuses a value :meth:`SSL._conform` reports: where ``refused_by`` names it."""
    return 'scapy' in refused_by


def _wireshark_flags(dtls: 'bool', refused_by: 'tuple[str, ...]',  # pylint: disable=unused-argument
                     flagged_by: 'tuple[str, ...]') -> 'bool':
    """Whether Wireshark flags a value :meth:`SSL._conform` reports: where ``flagged_by`` names it."""
    return 'wireshark' in flagged_by


def _dpkt_flags(dtls: 'bool', refused_by: 'tuple[str, ...]',  # pylint: disable=unused-argument
                flagged_by: 'tuple[str, ...]') -> 'bool':
    """Whether DPKT flags a value :meth:`SSL._conform` reports: where ``flagged_by`` names it."""
    return 'dpkt' in flagged_by


def _scapy_flags(dtls: 'bool', refused_by: 'tuple[str, ...]',  # pylint: disable=unused-argument
                 flagged_by: 'tuple[str, ...]') -> 'bool':
    """Whether Scapy flags a value :meth:`SSL._conform` reports: where ``flagged_by`` names it."""
    return 'scapy' in flagged_by


def _scapy_unloaded_params(dtls: 'bool',  # pylint: disable=unused-argument
                           params: 'Data_ServerDHParams | Data_ServerECDHParams') -> 'bool':
    """Whether Scapy refuses a ``ServerKeyExchange``'s ``params``: where
    :func:`_scapy_unloaded` finds it loads no key from them."""
    return _scapy_unloaded(params)


#: Each site's verdicts, as :class:`~pcapkit.utilities.conformance.Rule` records
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads (:ref:`mimic-mode-ssl`).
_SSL_MIMIC = Rules(
    # A value SSL._conform reports, given the record's DTLS-ness and the site's refused_by
    # and flagged_by. Wireshark's dissectors, in packet-tls.c, packet-dtls.c and
    # packet-tls-utils.c, read every other value on silently, and so do DPKT's and Scapy's
    # TLS ones; neither dissects DTLS.
    Rule('ssl', ('dpkt', 'scapy'), None, when=_dtls),
    Rule('ssl', 'wireshark', 'refuse', when=_wireshark_refuses),
    Rule('ssl', 'dpkt', 'refuse', when=_dpkt_refuses),
    Rule('ssl', 'scapy', 'refuse', when=_scapy_refuses),
    Rule('ssl', 'wireshark', 'flag', when=_wireshark_flags),
    Rule('ssl', 'dpkt', 'flag', when=_dpkt_flags),
    Rule('ssl', 'scapy', 'flag', when=_scapy_flags),
    Rule('ssl', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    # A TrustedAuthority of an IdentifierType RFC 6066 does not define, for which
    # ssl_dissect_hnd_hello_ext_trusted_ca_keys reads no identifier.
    Rule('identifier_type', 'wireshark', 'accept'),
    # A ServerKeyExchange's params Scapy's register_pubkey loads no key from, keeping the message Raw.
    Rule('server_key_exchange', 'scapy', None, when=_dtls),
    Rule('server_key_exchange', 'scapy', 'refuse', when=_scapy_unloaded_params),
    Rule('server_key_exchange', 'scapy', 'accept'),
)


class TLSContext(ProtocolContext):
    """The cipher suite one TLS or DTLS connection negotiated, which selects the structure
    of its ``ServerKeyExchange`` and ``ClientKeyExchange`` (:rfc:`5246#section-7.4.3`,
    :rfc:`5246#section-7.4.7`).

    The client sends a ``ClientKeyExchange`` and the server the ``ServerHello``, so no
    record carries both (:issue:`3679`). Given this context, a parse sets
    :attr:`cipher_suite` from each ``ServerHello`` that is no ``HelloRetryRequest``, and
    reads both messages by it where no ``ServerHello`` comes before them in their record,
    so a record of either direction reads the suite of an earlier one.
    :class:`~pcapkit.protocols.application.tls.protocol.TLS` and
    :class:`~pcapkit.protocols.application.dtls.protocol.DTLS` look it up as ``TLS``, as
    :class:`~pcapkit.protocols.application.dtls.protocol.DTLSContext` holds ``DTLS``.

    The layers under TLS and DTLS hand them no endpoints to tell connections apart by, so
    an instance stands for one connection: an extraction given one reads every frame as
    of it. A parse given none creates none.

    Args:
        cipher_suite: Cipher suite known out of band.

    Raises:
        ProtocolError: If ``cipher_suite`` is not an :class:`int` from 0 to 65535.

    .. versionadded:: 1.12.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def cipher_suite(self) -> 'Optional[int]':
        """Cipher suite the connection negotiated, or :data:`None` before one is known."""
        return self.__cipher_suite__

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def protocol(cls) -> 'tuple[Literal["TLS"]]':
        """Index ID of the protocol this context applies to."""
        return ('TLS',)

    def negotiate(self, cipher_suite: 'int') -> 'None':
        """Set :attr:`cipher_suite`, as a ``ServerHello`` selects it.

        Args:
            cipher_suite: The selected cipher suite.

        Raises:
            ProtocolError: If ``cipher_suite`` is not an :class:`int` from 0 to 65535.

        """
        if isinstance(cipher_suite, bool) or not isinstance(cipher_suite, int) or not 0 <= cipher_suite <= 0xFFFF:
            raise ProtocolError(f'TLS: invalid cipher suite: {cipher_suite!r}')
        self.__cipher_suite__ = int(cipher_suite)  # type: Optional[int]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, cipher_suite: 'Optional[int]' = None) -> 'None':
        self.__cipher_suite__ = None
        if cipher_suite is not None:
            self.negotiate(cipher_suite)


class SSL(Application[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """Umbrella base class for the SSL protocol family: the SSL versions, TLS and DTLS.

    - SSL 2.0 (:class:`~pcapkit.protocols.application.sslv2.protocol.SSLv2`) [draft-hickman-netscape-ssl-00]
    - Transport Layer Security, SSLv3 through TLS 1.3
      (:class:`~pcapkit.protocols.application.tls.protocol.TLS`) [:rfc:`6101`, :rfc:`5246`, :rfc:`9846`]
    - Datagram TLS, DTLS 1.0 through DTLS 1.3
      (:class:`~pcapkit.protocols.application.dtls.protocol.DTLS`) [:rfc:`4347`, :rfc:`6347`, :rfc:`9147`]

    These extensions decode, each only in the handshake messages its
    specification defines it in, ``connection_id`` and
    ``sequence_number_encryption_algorithms`` only in a DTLS record
    (:rfc:`9146#section-10.2`, draft-pismenny-tls-dtls-plaintext-sequence-number-02
    section 5), and ``TLMSP``, ``TLMSP_proxying`` and ``TLMSP_delegate`` only
    in a TLS one (ETSI TS 103 523-2 V1.2.1 clause 1), unless
    :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or ``'scapy'``
    (below):

    .. list-table::
       :header-rows: 1

       * - Extension Type
         - Extension Parser
         - Extension Constructor
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.server_name`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_server_name`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_server_name`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.max_fragment_length`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_max_fragment_length`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_max_fragment_length`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.client_certificate_url`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_client_certificate_url`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_client_certificate_url`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.trusted_ca_keys`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_trusted_ca_keys`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_trusted_ca_keys`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.truncated_hmac`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_truncated_hmac`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_truncated_hmac`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.status_request`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_status_request`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_status_request`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.user_mapping`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_user_mapping`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_user_mapping`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.client_authz`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_client_authz`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_client_authz`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.server_authz`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_server_authz`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_server_authz`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.cert_type`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_cert_type`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_cert_type`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.supported_groups`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_supported_groups`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_supported_groups`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.ec_point_formats`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_ec_point_formats`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_ec_point_formats`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.srp`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_srp`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_srp`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.signature_algorithms`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_signature_algorithms`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_signature_algorithms`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.use_srtp`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_use_srtp`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_use_srtp`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.heartbeat`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_heartbeat`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_heartbeat`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.application_layer_protocol_negotiation`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_alpn`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_alpn`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.status_request_v2`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_status_request_v2`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_status_request_v2`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.signed_certificate_timestamp`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_signed_certificate_timestamp`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_signed_certificate_timestamp`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.client_certificate_type`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_client_certificate_type`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_client_certificate_type`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.server_certificate_type`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_server_certificate_type`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_server_certificate_type`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.padding`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_padding`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_padding`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.encrypt_then_mac`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_encrypt_then_mac`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_encrypt_then_mac`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.extended_main_secret`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_extended_main_secret`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_extended_main_secret`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.token_binding`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_token_binding`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_token_binding`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.cached_info`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_cached_info`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_cached_info`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.tls_lts`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_tls_lts`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_tls_lts`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.compress_certificate`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_compress_certificate`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_compress_certificate`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.record_size_limit`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_record_size_limit`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_record_size_limit`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.pwd_protect`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_pwd_protect`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_pwd_protect`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.pwd_clear`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_pwd_clear`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_pwd_clear`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.password_salt`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_password_salt`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_password_salt`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.ticket_pinning`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_ticket_pinning`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_ticket_pinning`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.tls_cert_with_extern_psk`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_tls_cert_with_extern_psk`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_tls_cert_with_extern_psk`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.delegated_credential`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_delegated_credential`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_delegated_credential`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.session_ticket`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_session_ticket`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_session_ticket`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.TLMSP`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_tlmsp`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_tlmsp`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.TLMSP_proxying`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_tlmsp_proxying`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_tlmsp_proxying`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.TLMSP_delegate`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_tlmsp_delegate`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_tlmsp_delegate`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.supported_ekt_ciphers`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_supported_ekt_ciphers`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_supported_ekt_ciphers`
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
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.certificate_authorities`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_certificate_authorities`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_certificate_authorities`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.oid_filters`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_oid_filters`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_oid_filters`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.post_handshake_auth`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_post_handshake_auth`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_post_handshake_auth`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.signature_algorithms_cert`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_signature_algorithms_cert`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_signature_algorithms_cert`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.key_share`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_key_share`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_key_share`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.transparency_info`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_transparency_info`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_transparency_info`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.connection_id`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_connection_id`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_connection_id`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.external_id_hash`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_external_id_hash`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_external_id_hash`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.external_session_id`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_external_session_id`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_external_session_id`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.ticket_request`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_ticket_request`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_ticket_request`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.dnssec_chain`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_dnssec_chain`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_dnssec_chain`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.sequence_number_encryption_algorithms`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_sequence_number_encryption_algorithms`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_sequence_number_encryption_algorithms`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.rrc`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_rrc`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_rrc`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.tls_flags`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_tls_flags`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_tls_flags`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.dane_clientid`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_dane_clientid`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_dane_clientid`
       * - :attr:`~.ExtensionType.trust_anchors_TEMPORARY_registered_2026_11_18_expires_2027_11_18`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_trust_anchors`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_trust_anchors`
       * - :attr:`~pcapkit.const.tls.extension_type.ExtensionType.ech_outer_extensions`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._read_ext_ech_outer_extensions`
         - :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._make_ext_ech_outer_extensions`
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

    .. versionchanged:: 1.11.0

       Each other extension type an RFC, Internet-Draft or ETSI specification
       defines decodes and builds as it lays it out, ``use_srtp``, ``rrc`` and
       ``sequence_number_encryption_algorithms`` in a DTLS record alone, and
       the TLMSP types in a TLS one alone (:issue:`2966`).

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
            Enum_ExtensionType.max_fragment_length: 'max_fragment_length',         # [RFC 6066]
            Enum_ExtensionType.client_certificate_url: 'client_certificate_url',   # [RFC 6066]
            Enum_ExtensionType.trusted_ca_keys: 'trusted_ca_keys',                 # [RFC 6066]
            Enum_ExtensionType.truncated_hmac: 'truncated_hmac',                   # [RFC 6066]
            Enum_ExtensionType.status_request: 'status_request',                   # [RFC 6066]
            Enum_ExtensionType.user_mapping: 'user_mapping',                       # [RFC 4681]
            Enum_ExtensionType.client_authz: 'client_authz',                       # [RFC 5878]
            Enum_ExtensionType.server_authz: 'server_authz',                       # [RFC 5878]
            Enum_ExtensionType.cert_type: 'cert_type',                             # [RFC 6091]
            Enum_ExtensionType.supported_groups: 'supported_groups',               # [RFC 9846]
            Enum_ExtensionType.ec_point_formats: 'ec_point_formats',               # [RFC 8422]
            Enum_ExtensionType.srp: 'srp',                                         # [RFC 5054]
            Enum_ExtensionType.signature_algorithms: 'signature_algorithms',       # [RFC 9846]
            Enum_ExtensionType.use_srtp: 'use_srtp',                               # [RFC 5764]
            Enum_ExtensionType.heartbeat: 'heartbeat',                             # [RFC 6520]
            Enum_ExtensionType.application_layer_protocol_negotiation: 'alpn',     # [RFC 7301]
            Enum_ExtensionType.status_request_v2: 'status_request_v2',             # [RFC 6961]
            Enum_ExtensionType.signed_certificate_timestamp: 'signed_certificate_timestamp',  # [RFC 6962]
            Enum_ExtensionType.client_certificate_type: 'client_certificate_type',  # [RFC 7250]
            Enum_ExtensionType.server_certificate_type: 'server_certificate_type',  # [RFC 7250]
            Enum_ExtensionType.padding: 'padding',                                 # [RFC 7685]
            Enum_ExtensionType.encrypt_then_mac: 'encrypt_then_mac',               # [RFC 7366]
            Enum_ExtensionType.extended_main_secret: 'extended_main_secret',       # [RFC 7627]
            Enum_ExtensionType.token_binding: 'token_binding',                     # [RFC 8472]
            Enum_ExtensionType.cached_info: 'cached_info',                         # [RFC 7924]
            Enum_ExtensionType.tls_lts: 'tls_lts',                                  # [draft-gutmann-tls-lts-18]
            Enum_ExtensionType.compress_certificate: 'compress_certificate',       # [RFC 8879]
            Enum_ExtensionType.record_size_limit: 'record_size_limit',             # [RFC 8449]
            Enum_ExtensionType.pwd_protect: 'pwd_protect',                         # [RFC 8492]
            Enum_ExtensionType.pwd_clear: 'pwd_clear',                             # [RFC 8492]
            Enum_ExtensionType.password_salt: 'password_salt',                     # [RFC 8492]
            Enum_ExtensionType.ticket_pinning: 'ticket_pinning',                   # [RFC 8672]
            Enum_ExtensionType.tls_cert_with_extern_psk: 'tls_cert_with_extern_psk',  # [RFC 9973]
            Enum_ExtensionType.delegated_credential: 'delegated_credential',       # [RFC 9345]
            Enum_ExtensionType.session_ticket: 'session_ticket',                   # [RFC 5077]
            Enum_ExtensionType.TLMSP: 'tlmsp',                                      # [ETSI TS 103 523-2]
            Enum_ExtensionType.TLMSP_proxying: 'tlmsp_proxying',                    # [ETSI TS 103 523-2]
            Enum_ExtensionType.TLMSP_delegate: 'tlmsp_delegate',                    # [ETSI TS 103 523-2]
            Enum_ExtensionType.supported_ekt_ciphers: 'supported_ekt_ciphers',     # [RFC 8870]
            Enum_ExtensionType.pre_shared_key: 'pre_shared_key',                   # [RFC 9846]
            Enum_ExtensionType.early_data: 'early_data',                           # [RFC 9846]
            Enum_ExtensionType.supported_versions: 'supported_versions',           # [RFC 9846]
            Enum_ExtensionType.cookie: 'cookie',                                   # [RFC 9846]
            Enum_ExtensionType.psk_key_exchange_modes: 'psk_key_exchange_modes',   # [RFC 9846]
            Enum_ExtensionType.certificate_authorities: 'certificate_authorities',  # [RFC 9846]
            Enum_ExtensionType.oid_filters: 'oid_filters',                         # [RFC 9846]
            Enum_ExtensionType.post_handshake_auth: 'post_handshake_auth',         # [RFC 9846]
            Enum_ExtensionType.signature_algorithms_cert: 'signature_algorithms_cert',  # [RFC 9846]
            Enum_ExtensionType.key_share: 'key_share',                             # [RFC 9846]
            Enum_ExtensionType.transparency_info: 'transparency_info',             # [RFC 9162]
            Enum_ExtensionType.connection_id: 'connection_id',                     # [RFC 9146]
            Enum_ExtensionType.external_id_hash: 'external_id_hash',               # [RFC 8844]
            Enum_ExtensionType.external_session_id: 'external_session_id',         # [RFC 8844]
            Enum_ExtensionType.ticket_request: 'ticket_request',                   # [RFC 9149]
            Enum_ExtensionType.dnssec_chain: 'dnssec_chain',                       # [RFC 9102]
            # [draft-pismenny-tls-dtls-plaintext-sequence-number-02]
            Enum_ExtensionType.sequence_number_encryption_algorithms: 'sequence_number_encryption_algorithms',
            Enum_ExtensionType.rrc: 'rrc',                                         # [RFC 9853]
            Enum_ExtensionType.tls_flags: 'tls_flags',                              # [draft-ietf-tls-tlsflags-18]
            Enum_ExtensionType.dane_clientid: 'dane_clientid',                      # [draft-ietf-dance-client-auth-18]
            # [draft-ietf-tls-trust-anchor-ids-08]
            Enum_ExtensionType.trust_anchors_TEMPORARY_registered_2026_11_18_expires_2027_11_18: 'trust_anchors',
            Enum_ExtensionType.ech_outer_extensions: 'ech_outer_extensions',       # [RFC 9849]
            Enum_ExtensionType.encrypted_client_hello: 'ech',                      # [RFC 9849]
            Enum_ExtensionType.renegotiation_info: 'renegotiation_info',           # [RFC 5746]
        },
    )  # type: DefaultDict[Enum_ExtensionType | int, str | tuple[ExtensionParser, ExtensionConstructor]]
    #: Handshake message type to method mapping, see :meth:`_read_tls_handshake_body`
    #: and :meth:`_make_tls_handshake_messages`. A :obj:`str` value names the methods
    #: ``_read_hnd_${name}`` and ``_make_hnd_${name}``, falling back to
    #: :meth:`_read_hnd_unknown` and :meth:`_make_hnd_unknown` when the class has no
    #: such method, as an unregistered type does; any other value is a
    #: ``(parser, constructor)`` pair of callables. A parser is handed the message
    #: body's octets and the version it is read under, and returns its data model, or
    #: the octets where that version defines no structure for the type; a
    #: constructor returns the body's octets.
    #:
    #: .. versionadded:: 1.11.0
    __handshake__ = collections.defaultdict(
        lambda: 'unknown',
        {
            Enum_HandshakeType.hello_request: 'hello_request',                     # [RFC 5246]
            Enum_HandshakeType.client_hello: 'client_hello',                       # [RFC 9846]
            Enum_HandshakeType.server_hello: 'server_hello',                       # [RFC 9846]
            Enum_HandshakeType.hello_verify_request: 'hello_verify_request',       # [RFC 6347]
            Enum_HandshakeType.new_session_ticket: 'new_session_ticket',           # [RFC 5077][RFC 9846]
            Enum_HandshakeType.end_of_early_data: 'end_of_early_data',             # [RFC 9846]
            Enum_HandshakeType.encrypted_extensions: 'encrypted_extensions',       # [RFC 9846]
            Enum_HandshakeType.request_connection_id: 'request_connection_id',     # [RFC 9147]
            Enum_HandshakeType.new_connection_id: 'new_connection_id',             # [RFC 9147]
            Enum_HandshakeType.certificate: 'certificate',                         # [RFC 5246][RFC 9846]
            Enum_HandshakeType.server_key_exchange: 'server_key_exchange',         # [RFC 5246][RFC 9846]
            Enum_HandshakeType.certificate_request: 'certificate_request',         # [RFC 5246][RFC 9846]
            Enum_HandshakeType.server_hello_done: 'server_hello_done',             # [RFC 5246]
            Enum_HandshakeType.certificate_verify: 'certificate_verify',           # [RFC 5246][RFC 9846]
            Enum_HandshakeType.client_key_exchange: 'client_key_exchange',         # [RFC 5246][RFC 9846]
            # [RFC 9261]
            Enum_HandshakeType.client_certificate_request: 'client_certificate_request',
            Enum_HandshakeType.finished: 'finished',                               # [RFC 5246][RFC 9846]
            Enum_HandshakeType.certificate_url: 'certificate_url',                 # [RFC 6066]
            Enum_HandshakeType.certificate_status: 'certificate_status',           # [RFC 6066]
            Enum_HandshakeType.supplemental_data: 'supplemental_data',             # [RFC 4680]
            Enum_HandshakeType.key_update: 'key_update',                           # [RFC 9846]
            Enum_HandshakeType.compressed_certificate: 'compressed_certificate',   # [RFC 8879]
            Enum_HandshakeType.ekt_key: 'ekt_key',                                 # [RFC 8870]
        },
    )  # type: DefaultDict[Enum_HandshakeType | int, str | tuple[HandshakeParser, HandshakeConstructor]]

    #: Whether the records are DTLS's, which alone carry a DTLS-only extension
    #: (:rfc:`9146#section-10.2`); :class:`~pcapkit.protocols.application.dtls.protocol.DTLS`
    #: sets it.
    _dtls = False  # type: bool
    #: The ``supported_versions`` value of version 1.3 of the record layer, which
    #: bounds a ``ClientHello``'s extensions (:meth:`_read_hnd_client_hello`);
    #: :class:`~pcapkit.protocols.application.tls.protocol.TLS` and
    #: :class:`~pcapkit.protocols.application.dtls.protocol.DTLS` set it.
    _version13 = None  # type: Optional[int]
    #: Whether :meth:`_tls_negotiates` is peeking at the record, whose parse after
    #: it reports what the record breaks (:meth:`_conform`).
    _peeking = False  # type: bool
    #: The ``cipher_suite`` of the ``ServerHello`` before the handshake message
    #: :meth:`_read_tls_handshake_body` reads in its record, or else the one the
    #: parse's :class:`TLSContext` holds, whose key exchange selects a
    #: ``ServerKeyExchange``'s and a ``ClientKeyExchange``'s structure
    #: (:meth:`_key_exchange`); :data:`None` where neither names one.
    #:
    #: .. versionadded:: 1.12.0
    _cipher_suite = None  # type: Optional[int]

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

    @classmethod
    def register_handshake(cls, code: 'Enum_HandshakeType',
                           meth: 'str | tuple[HandshakeParser, HandshakeConstructor]') -> 'None':
        """Register a handshake message parser.

        Args:
            code: TLS/DTLS handshake message type.
            meth: Name of the ``_read_hnd_${name}`` and ``_make_hnd_${name}``
                methods, or a ``(parser, constructor)`` pair of callables; see
                :attr:`__handshake__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op. The entry
                ``code`` shipped with is accepted like any other, so an
                override can be undone (:issue:`1362`, :issue:`1363`).

        .. versionadded:: 1.11.0

        """
        incumbent = cls.__handshake__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'TLS: [Handshake {code}] handshake message already registered, overwriting', RegistryWarning)
        cls.__handshake__[code] = meth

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

        A ``ServerHello`` or ``EncryptedExtensions`` carries the extension empty,
        and a ``ClientCertificateRequest`` the list (:rfc:`9261#section-4`).

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list for a ``ClientHello`` or ``ClientCertificateRequest``,
            an empty structure for a ``ServerHello`` or ``EncryptedExtensions``, or
            the octets for a message the structure does not cover.

        Raises:
            ProtocolError: If a name is of a type other than ``host_name``,
                whose ``name`` has no defined structure.

        .. versionchanged:: 1.11.0

           A ``ClientCertificateRequest``'s decodes (:issue:`2969`).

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

    def _read_ext_max_fragment_length(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_MaxFragmentLengthExtension', *,  # pylint: disable=unused-argument,line-too-long
                                      msg_type: 'Enum_HandshakeType') -> 'Data_MaxFragmentLength | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``max_fragment_length`` extension.

        Structure of ``MaxFragmentLength`` [:rfc:`6066#section-4`]:

        .. code-block:: text

           enum {
               2^9(1), 2^10(2), 2^11(3), 2^12(4), (255)
           } MaxFragmentLength;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded length code in a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``,
            where the extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_MaxFragmentLength(max_fragment_length=body.max_fragment_length)

    def _read_ext_client_certificate_url(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ClientCertificateURLExtension', *,  # pylint: disable=unused-argument,line-too-long
                                         msg_type: 'Enum_HandshakeType') -> 'Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``client_certificate_url`` extension, whose ``extension_data``
        is empty [:rfc:`6066#section-5`].

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            An empty structure in a ``ClientHello`` or ``ServerHello``, where the extension
            is defined; or the octets in any other message.

        """
        return _read_empty(schema)

    def _read_ext_trusted_ca_keys(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_TrustedCAKeysExtension', *,  # pylint: disable=unused-argument,line-too-long
                                  msg_type: 'Enum_HandshakeType') -> 'Data_TrustedAuthorities | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``trusted_ca_keys`` extension.

        Structure of ``TrustedAuthorities`` [:rfc:`6066#section-6`]:

        .. code-block:: text

           struct {
               TrustedAuthority trusted_authorities_list<0..2^16-1>;
           } TrustedAuthorities;

           struct {
               IdentifierType identifier_type;
               select (identifier_type) {
                   case pre_agreed: struct {};
                   case key_sha1_hash: SHA1Hash;
                   case x509_name: DistinguishedName;
                   case cert_sha1_hash: SHA1Hash;
               } identifier;
           } TrustedAuthority;

           enum {
               pre_agreed(0), key_sha1_hash(1), x509_name(2),
               cert_sha1_hash(3), (255)
           } IdentifierType;

           opaque DistinguishedName<1..2^16-1>;

        A ``ServerHello`` carries the extension empty. A ``TrustedAuthority`` of an
        ``IdentifierType`` the RFC does not define has no identifier the decoder can
        find the length of, so its extension keeps its octets, but with
        :envvar:`PCAPKIT_MIMIC` at ``wireshark``, which reads none for it, as
        ``ssl_dissect_hnd_hello_ext_trusted_ca_keys`` does.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded authorities in a ``ClientHello``, an empty structure in a
            ``ServerHello``, where the extension is defined; or the octets in any other
            message.

        Raises:
            ProtocolError: If an authority's ``IdentifierType`` is not one the RFC
                defines, but with :envvar:`PCAPKIT_MIMIC` at ``wireshark``.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if not isinstance(body, Schema_TrustedAuthorities):
            return Data_Empty()
        authorities = []  # type: list[Data_TrustedAuthority]
        for item in body.trusted_authorities_list:
            kind = item.identifier_type
            if kind not in _IDENTIFIER_TYPES:
                report(f'{self.alias}: [Extension {ext_type}] unknown identifier_type {kind}',
                       verdict=engine_verdict(_SSL_MIMIC, 'identifier_type'), structural=True)
            if kind in _SHA1_HASH_TYPES:
                identifier = item.sha1_hash  # type: Optional[bytes]
            else:
                identifier = item.distinguished_name if kind == _X509_NAME else None
            authorities.append(Data_TrustedAuthority(identifier_type=kind, identifier=identifier))
        return Data_TrustedAuthorities(trusted_authorities_list=tuple(authorities))

    def _read_ext_truncated_hmac(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_TruncatedHMACExtension', *,  # pylint: disable=unused-argument,line-too-long
                                 msg_type: 'Enum_HandshakeType') -> 'Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``truncated_hmac`` extension, whose ``extension_data``
        is empty [:rfc:`6066#section-7`].

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            An empty structure in a ``ClientHello`` or ``ServerHello``, where the extension
            is defined; or the octets in any other message.

        """
        return _read_empty(schema)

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

    def _read_ext_user_mapping(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_UserMappingExtension', *,  # pylint: disable=unused-argument,line-too-long
                               msg_type: 'Enum_HandshakeType') -> 'Data_UserMappingTypeList | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``user_mapping`` extension.

        Structure of ``UserMappingTypeList`` [:rfc:`4681#section-2`]:

        .. code-block:: text

           enum { upn_domain_hint(64), (255) } UserMappingType;

           struct {
               UserMappingType user_mapping_types<1..2^8-1>;
           } UserMappingTypeList;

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
        return Data_UserMappingTypeList(user_mapping_types=tuple(body.user_mapping_types))

    def _read_ext_client_authz(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ClientAuthzExtension', *,  # pylint: disable=unused-argument,line-too-long
                               msg_type: 'Enum_HandshakeType') -> 'Data_AuthzDataFormats | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``client_authz`` extension.

        Structure of ``AuthzDataFormats`` [:rfc:`5878#section-2.3`]:

        .. code-block:: text

           enum {
              x509_attr_cert(0), saml_assertion(1), x509_attr_cert_url(2),
              saml_assertion_url(3), (255)
           } AuthzDataFormat;

           AuthzDataFormats authz_format_list<1..2^8-1>;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list in a ``ClientHello`` or ``ServerHello``, where the extension is
            defined; an empty structure with :envvar:`PCAPKIT_MIMIC` at ``scapy``, as
            ``TLS_Ext_ClientAuthz`` reads no field; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if not isinstance(body, Schema_AuthzDataFormats):
            return Data_Empty()
        return Data_AuthzDataFormats(authz_format_list=tuple(body.authz_format_list))

    def _read_ext_server_authz(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ServerAuthzExtension', *,  # pylint: disable=unused-argument,line-too-long
                               msg_type: 'Enum_HandshakeType') -> 'Data_AuthzDataFormats | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``server_authz`` extension.

        Structure of ``AuthzDataFormats`` [:rfc:`5878#section-2.3`]:

        .. code-block:: text

           enum {
              x509_attr_cert(0), saml_assertion(1), x509_attr_cert_url(2),
              saml_assertion_url(3), (255)
           } AuthzDataFormat;

           AuthzDataFormats authz_format_list<1..2^8-1>;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list in a ``ClientHello`` or ``ServerHello``, where the extension is
            defined; an empty structure with :envvar:`PCAPKIT_MIMIC` at ``scapy``, as
            ``TLS_Ext_ServerAuthz`` reads no field; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if not isinstance(body, Schema_AuthzDataFormats):
            return Data_Empty()
        return Data_AuthzDataFormats(authz_format_list=tuple(body.authz_format_list))

    def _read_ext_cert_type(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_CertTypeExtension', *,  # pylint: disable=unused-argument,line-too-long
                            msg_type: 'Enum_HandshakeType') -> 'Data_CertificateTypeList | Data_ScapyCertificateTypeList | Data_CertificateTypeSelection | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``cert_type`` extension.

        Structure of ``CertificateTypeExtension`` [:rfc:`6091#section-3.1`]:

        .. code-block:: text

           enum { X.509(0), OpenPGP(1), (255) } CertificateType;

           struct {
               select(ClientOrServerExtension) {
                   case client:
                       CertificateType certificate_types<1..2^8-1>;
                   case server:
                       CertificateType certificate_type;
               }
           } CertificateTypeExtension;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list in a ``ClientHello``, the selection in
            a ``ServerHello``; an empty structure where Wireshark reads one,
            with :envvar:`PCAPKIT_MIMIC` at ``wireshark``; the selection for a
            body of one octet and the list as ``TLS_Ext_ClientCertType`` reads
            it otherwise, where Scapy reads extensions, with it at ``scapy``;
            or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_CertificateTypeSelection):
            return Data_CertificateTypeSelection(certificate_type=body.certificate_type)
        if isinstance(body, Schema_CertificateTypeList):
            return Data_CertificateTypeList(certificate_types=tuple(body.certificate_types))
        if isinstance(body, Schema_ScapyCertificateTypeList):
            return Data_ScapyCertificateTypeList(certificate_types=tuple(body.certificate_types))
        return Data_Empty()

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

    def _read_ext_srp(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_SRPExtension', *,  # pylint: disable=unused-argument,line-too-long
                      msg_type: 'Enum_HandshakeType') -> 'Data_SRPIdentity | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``srp`` extension.

        Structure of ``srp_I`` [:rfc:`5054#section-2.8.1`]:

        .. code-block:: text

           opaque srp_I<1..2^8-1>;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded structure in a ``ClientHello``, where the
            extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_SRPIdentity(identity=body.identity)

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

    def _read_ext_use_srtp(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_UseSRTPExtension', *,  # pylint: disable=unused-argument,line-too-long
                           msg_type: 'Enum_HandshakeType') -> 'Data_UseSRTPData | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``use_srtp`` extension.

        Structure of ``UseSRTPData`` [:rfc:`5764#section-4.1.1`]:

        .. code-block:: text

           uint8 SRTPProtectionProfile[2];

           struct {
              SRTPProtectionProfiles SRTPProtectionProfiles;
              opaque srtp_mki<0..255>;
           } UseSRTPData;

           SRTPProtectionProfile SRTPProtectionProfiles<2..2^16-1>;

        The extension is DTLS's alone (:rfc:`5764#section-9`), so a TLS record's
        keeps its octets.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded structure in a DTLS ``ClientHello``, ``ServerHello`` or
            ``EncryptedExtensions``, where the extension is defined; an empty structure
            where Wireshark reads one, with :envvar:`PCAPKIT_MIMIC` at ``wireshark``; or
            the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if not isinstance(body, Schema_UseSRTPData):
            return Data_Empty()
        return Data_UseSRTPData(protection_profiles=tuple(body.protection_profiles), srtp_mki=body.srtp_mki)

    def _read_ext_heartbeat(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_HeartbeatExtension', *,  # pylint: disable=unused-argument,line-too-long
                            msg_type: 'Enum_HandshakeType') -> 'Data_HeartbeatMode | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``heartbeat`` extension.

        Structure of ``HeartbeatExtension`` [:rfc:`6520#section-2`]:

        .. code-block:: text

           enum {
              peer_allowed_to_send(1),
              peer_not_allowed_to_send(2),
              (255)
           } HeartbeatMode;

           struct {
              HeartbeatMode mode;
           } HeartbeatExtension;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded mode in a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``,
            where the extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_HeartbeatMode(mode=body.mode)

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

    def _read_ext_client_certificate_type(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ClientCertificateTypeExtension', *,  # pylint: disable=unused-argument,line-too-long
                                          msg_type: 'Enum_HandshakeType') -> 'Data_ClientCertificateTypeList | Data_ClientCertificateTypeSelection | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``client_certificate_type`` extension.

        Structure of ``ClientCertTypeExtension`` [:rfc:`7250#section-3`]:

        .. code-block:: text

           struct {
                   select(ClientOrServerExtension) {
                       case client:
                         CertificateType client_certificate_types<1..2^8-1>;
                       case server:
                         CertificateType client_certificate_type;
                   }
           } ClientCertTypeExtension;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list in a ``ClientHello``, the selection in
            a ``ServerHello`` or ``EncryptedExtensions``; an empty structure where Wireshark reads one,
            with :envvar:`PCAPKIT_MIMIC` at ``wireshark``; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_ClientCertificateTypeSelection):
            return Data_ClientCertificateTypeSelection(client_certificate_type=body.client_certificate_type)
        if isinstance(body, Schema_ClientCertificateTypeList):
            return Data_ClientCertificateTypeList(client_certificate_types=tuple(body.client_certificate_types))
        return Data_Empty()

    def _read_ext_server_certificate_type(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ServerCertificateTypeExtension', *,  # pylint: disable=unused-argument,line-too-long
                                          msg_type: 'Enum_HandshakeType') -> 'Data_ServerCertificateTypeList | Data_ServerCertificateTypeSelection | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``server_certificate_type`` extension.

        Structure of ``ServerCertTypeExtension`` [:rfc:`7250#section-3`]:

        .. code-block:: text

           struct {
                   select(ClientOrServerExtension) {
                       case client:
                         CertificateType server_certificate_types<1..2^8-1>;
                       case server:
                         CertificateType server_certificate_type;
                   }
           } ServerCertTypeExtension;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list in a ``ClientHello``, the selection in
            a ``ServerHello`` or ``EncryptedExtensions``; an empty structure where Wireshark reads one,
            with :envvar:`PCAPKIT_MIMIC` at ``wireshark``; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_ServerCertificateTypeSelection):
            return Data_ServerCertificateTypeSelection(server_certificate_type=body.server_certificate_type)
        if isinstance(body, Schema_ServerCertificateTypeList):
            return Data_ServerCertificateTypeList(server_certificate_types=tuple(body.server_certificate_types))
        return Data_Empty()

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

    def _read_ext_encrypt_then_mac(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_EncryptThenMACExtension', *,  # pylint: disable=unused-argument,line-too-long
                                   msg_type: 'Enum_HandshakeType') -> 'Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``encrypt_then_mac`` extension, whose ``extension_data``
        is empty [:rfc:`7366#section-2`].

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            An empty structure in a ``ClientHello`` or ``ServerHello``, where the extension
            is defined; or the octets in any other message.

        """
        return _read_empty(schema)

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

    def _read_ext_token_binding(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_TokenBindingExtension', *,  # pylint: disable=unused-argument,line-too-long
                                msg_type: 'Enum_HandshakeType') -> 'Data_TokenBindingParameters | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``token_binding`` extension.

        Structure of ``TokenBindingParameters`` [:rfc:`8472#section-2`]:

        .. code-block:: text

           struct {
               uint8 major;
               uint8 minor;
           } TB_ProtocolVersion;

           enum {
               rsa2048_pkcs1.5(0), rsa2048_pss(1), ecdsap256(2), (255)
           } TokenBindingKeyParameters;

           struct {
               TB_ProtocolVersion token_binding_version;
               TokenBindingKeyParameters key_parameters_list<1..2^8-1>
           } TokenBindingParameters;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded parameters in a ``ClientHello`` or ``ServerHello``, where the extension is
            defined; an empty structure where Wireshark reads one, with
            :envvar:`PCAPKIT_MIMIC` at ``wireshark``; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if not isinstance(body, Schema_TokenBindingParameters):
            return Data_Empty()
        return Data_TokenBindingParameters(major=body.major, minor=body.minor,
                                           key_parameters_list=tuple(body.key_parameters_list))

    def _read_ext_cached_info(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_CachedInfoExtension', *,  # pylint: disable=unused-argument,line-too-long
                              msg_type: 'Enum_HandshakeType') -> 'Data_CachedInformationClient | Data_CachedInformationServer | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``cached_info`` extension.

        Structure of ``CachedInformation`` [:rfc:`7924#section-3`]:

        .. code-block:: text

           enum {
                cert(1), cert_req(2) (255)
           } CachedInformationType;

           struct {
                select (type) {
                  case client:
                    CachedInformationType type;
                    opaque hash_value<1..255>;
                  case server:
                    CachedInformationType type;
                } body;
           } CachedObject;

           struct {
                CachedObject cached_info<1..2^16-1>;
           } CachedInformation;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The client's decoded objects in a ``ClientHello``, the server's in a
            ``ServerHello`` or ``EncryptedExtensions``, where the extension is defined;
            or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_CachedInformationServer):
            return Data_CachedInformationServer(cached_info=tuple(body.cached_info))
        return Data_CachedInformationClient(cached_info=tuple(
            Data_CachedObject(type=item.type, hash_value=item.hash_value) for item in body.cached_info))

    def _read_ext_tls_lts(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_TLSLTSExtension', *,  # pylint: disable=unused-argument,line-too-long
                          msg_type: 'Enum_HandshakeType') -> 'Data_Empty | bytes':  # pylint: disable=unused-argument
        """Read a ``tls_lts`` extension, whose ``extension_data``
        is empty [draft-gutmann-tls-lts-18 section 2].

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

    def _read_ext_pwd_protect(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_PwdProtectExtension', *,  # pylint: disable=unused-argument,line-too-long
                              msg_type: 'Enum_HandshakeType') -> 'Data_PwdName | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``pwd_protect`` extension.

        Structure of ``pwd_name`` [:rfc:`8492#section-4.4.3`]:

        .. code-block:: text

           struct {
               opaque pwd_name<1..2^8-1>;
           } pwd_name;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded structure in a ``ClientHello``, where the
            extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_PwdName(pwd_name=body.pwd_name)

    def _read_ext_pwd_clear(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_PwdClearExtension', *,  # pylint: disable=unused-argument,line-too-long
                            msg_type: 'Enum_HandshakeType') -> 'Data_PwdName | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``pwd_clear`` extension.

        Structure of ``pwd_name`` [:rfc:`8492#section-4.4.3`]:

        .. code-block:: text

           struct {
               opaque pwd_name<1..2^8-1>;
           } pwd_name;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded structure in a ``ClientHello``, where the
            extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_PwdName(pwd_name=body.pwd_name)

    def _read_ext_password_salt(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_PasswordSaltExtension', *,  # pylint: disable=unused-argument,line-too-long
                                msg_type: 'Enum_HandshakeType') -> 'Data_PasswordSalt | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``password_salt`` extension.

        Structure of ``password_salt`` [:rfc:`8492#section-4.5.2.4`]:

        .. code-block:: text

           struct {
               opaque pwd_salt<2^16-1>;
           } password_salt;

        The RFC bounds ``pwd_salt`` by its ceiling alone, read here as
        ``<0..2^16-1>``, a two-octet length.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded structure in a ``HelloRetryRequest``, where the
            extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_PasswordSalt(pwd_salt=body.pwd_salt)

    def _read_ext_ticket_pinning(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_TicketPinningExtension', *,  # pylint: disable=unused-argument,line-too-long
                                 msg_type: 'Enum_HandshakeType') -> 'Data_PinningTicketClient | Data_PinningTicketServer | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``ticket_pinning`` extension.

        Structure of ``PinningTicketExtension`` [:rfc:`8672#section-3`]:

        .. code-block:: text

           opaque pinning_ticket<0..2^16-1>;

           opaque pinning_proof<0..2^8-1>;

           struct {
             select (Role) {
               case client:
                 pinning_ticket ticket<0..2^16-1>; //omitted on 1st connection

               case server:
                 pinning_proof proof<0..2^8-1>; //no proof on 1st connection
                 pinning_ticket ticket<0..2^16-1>; //omitted on ramp down
                 uint32 lifetime;
             }
           } PinningTicketExtension;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The client's decoded structure in a ``ClientHello``, the server's in an
            ``EncryptedExtensions``, where the extension is defined; or the octets in any
            other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_PinningTicketServer):
            return Data_PinningTicketServer(proof=tuple(item.data for item in body.proof),
                                            ticket=tuple(item.data for item in body.ticket), lifetime=body.lifetime)
        return Data_PinningTicketClient(ticket=tuple(item.data for item in body.ticket))

    def _read_ext_tls_cert_with_extern_psk(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_TLSCertWithExternPSKExtension', *,  # pylint: disable=unused-argument,line-too-long
                                           msg_type: 'Enum_HandshakeType') -> 'Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``tls_cert_with_extern_psk`` extension, whose ``extension_data``
        is empty [:rfc:`9973#section-5`].

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            An empty structure in a ``ClientHello`` or ``ServerHello``, where the extension
            is defined; or the octets in any other message.

        """
        return _read_empty(schema)

    def _read_ext_delegated_credential(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_DelegatedCredentialExtension', *,  # pylint: disable=unused-argument,line-too-long
                                       msg_type: 'Enum_HandshakeType') -> 'Data_SignatureSchemeList | Data_DelegatedCredential | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``delegated_credential`` extension.

        Structure of ``DelegatedCredential`` [:rfc:`9345#section-4`]:

        .. code-block:: text

           struct {
             uint32 valid_time;
             SignatureScheme dc_cert_verify_algorithm;
             opaque ASN1_subjectPublicKeyInfo<1..2^24-1>;
           } Credential;

           struct {
             Credential cred;
             SignatureScheme algorithm;
             opaque signature<1..2^16-1>;
           } DelegatedCredential;

        A ``ClientHello`` or ``CertificateRequest`` carries a
        ``SignatureSchemeList`` instead (:rfc:`9345#section-4.1`), as
        ``signature_algorithms`` does.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list in a ``ClientHello`` or ``CertificateRequest``, the
            decoded credential in a ``Certificate``, where the extension is defined; or
            the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_SignatureSchemeList):
            return Data_SignatureSchemeList(supported_signature_algorithms=tuple(body.supported_signature_algorithms))
        cred = Data_Credential(valid_time=body.valid_time, dc_cert_verify_algorithm=body.dc_cert_verify_algorithm,
                               asn1_subject_public_key_info=body.asn1_subject_public_key_info)
        return Data_DelegatedCredential(cred=cred, algorithm=body.algorithm, signature=body.signature)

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

    def _read_ext_tlmsp(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_TLMSPExtension', *,  # pylint: disable=unused-argument,line-too-long
                        msg_type: 'Enum_HandshakeType') -> 'Data_TLMSPClient | Data_TLMSPServer | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``TLMSP`` extension.

        Structure of ``TLMSP`` [ETSI TS 103 523-2 V1.2.1 clause 4.3.5]:

        .. code-block:: text

           struct {
               struct {
                 uint8 major;
                 uint8 minor;
               } tlmsp_version;
               CipherSuite tlmsp_cipher_suites<2..2^16-2>;
               enum { false(0) , true(1), (255) } server_anon;
               HopID hbh_id;
               select (is_server_hello) {
                  case true: struct {
                                 HandshakeID hs_id;
                                 SignatureAndHashAlgorithm supported_sig_algs<2..2^16-2>;
                             };
                  case false: struct {
                                  uint8 previous_entity_id;
                                  enum { false(0) , true(1), (255) } discovery_ack;
                                  select (discovery_ack) {
                                     case true: struct {
                                                    HandshakeID hs_id;
                                                    opaque pre_discovery<1..255>;
                                                    MiddleboxList ml_d;
                                                };
                                     case false: struct { };
                                  };
                              };
               };
               Address client_address, server_address;
               enum { false(0) , true(1), (255) } is_client_resumption_req;
               select (is_client_resumption_req) {
                  case true: HandshakeID hs_id;
                  case false: ContextList cL;
               };
               MiddleboxList ml_i;
           } TLMSP;

        The ``Address``, ``MiddleboxInfo`` and ``ContextDescription`` structures are
        those of the same clause. The specification defines TLMSP over TCP alone
        (clause 1), so a DTLS record keeps the octets; a ``select`` on a value it
        does not define reads no structure, so its extension keeps them too.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The client's decoded extension in a ``ClientHello``, the server's in a
            ``ServerHello``, where the extension is defined; or the octets in any
            other message.

        Raises:
            ProtocolError: If an ``Address`` type, ``discovery_ack``,
                ``is_client_resumption_req`` or ``cipher_suite_options`` is not
                one the specification defines.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        resumed = _tlmsp_flag(self, ext_type, body.is_client_resumption_req, 'is_client_resumption_req')
        middleboxes = ()  # type: Iterable[Schema_TLMSPMiddleboxInfo | Schema_TLMSPResumedMiddleboxInfo]
        if resumed:
            middleboxes = body.resumed_ml_i
            contexts = None  # type: Optional[tuple[Data_TLMSPContextDescription, ...]]
        else:
            middleboxes = body.ml_i
            contexts = tuple(Data_TLMSPContextDescription(context_id=item.context_id, audit=item.audit,
                                                          purpose=item.purpose) for item in body.context_list)
        common = {
            'tlmsp_version': body.tlmsp_version, 'tlmsp_cipher_suites': tuple(body.tlmsp_cipher_suites),
            'server_anon': body.server_anon, 'hbh_id': body.hbh_id,
            'client_address': _read_tlmsp_address(self, ext_type, body.client_address),
            'server_address': _read_tlmsp_address(self, ext_type, body.server_address),
            'is_client_resumption_req': body.is_client_resumption_req, 'resumption_hs_id': body.resumption_hs_id,
            'context_list': contexts,
            'ml_i': tuple(_read_tlmsp_middlebox(self, ext_type, item) for item in middleboxes),
        }  # type: dict[str, Any]
        if isinstance(body, Schema_TLMSPServer):
            return Data_TLMSPServer(hs_id=body.hs_id, supported_sig_algs=tuple(body.supported_sig_algs), **common)
        ml_d = None  # type: Optional[tuple[Data_TLMSPMiddleboxInfo, ...]]
        if _tlmsp_flag(self, ext_type, body.discovery_ack, 'discovery_ack'):
            ml_d = _read_tlmsp_middlebox_list(self, ext_type, body.ml_d, resumed=resumed)
        return Data_TLMSPClient(previous_entity_id=body.previous_entity_id, discovery_ack=body.discovery_ack,
                                hs_id=body.hs_id, pre_discovery=body.pre_discovery, ml_d=ml_d, **common)

    def _read_ext_tlmsp_proxying(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_TLMSPProxyingExtension', *,  # pylint: disable=unused-argument,line-too-long
                                 msg_type: 'Enum_HandshakeType') -> 'Data_TLMSPHandshakeID | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``TLMSP_proxying`` extension.

        Structure of its ``extension_data`` [ETSI TS 103 523-2 V1.2.1 clause C.2.3.1]:

        .. code-block:: text

           HandshakeID hs_id;

           opaque HandshakeID[4];

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded ID in a TLS ``ClientHello`` or ``ServerHello``, where the
            extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_TLMSPHandshakeID(hs_id=body.hs_id)

    def _read_ext_tlmsp_delegate(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_TLMSPDelegateExtension', *,  # pylint: disable=unused-argument,line-too-long
                                 msg_type: 'Enum_HandshakeType') -> 'Data_TLMSPDelegateToken | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``TLMSP_delegate`` extension.

        Structure of ``DelegateToken`` [ETSI TS 103 523-2 V1.2.1 clause C.2.3.1]:

        .. code-block:: text

           struct {
               HandshakeID hs_id;
               uint8 token_length;
               opaque token_value[token_length];
           } DelegateToken;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded token in a TLS ``ClientHello`` or ``ServerHello``, where the
            extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_TLMSPDelegateToken(hs_id=body.hs_id, token_value=body.token_value)

    def _read_ext_supported_ekt_ciphers(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_SupportedEKTCiphersExtension', *,  # pylint: disable=unused-argument,line-too-long
                                        msg_type: 'Enum_HandshakeType') -> 'Data_SupportedEKTCiphers | Data_SelectedEKTCipher | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``supported_ekt_ciphers`` extension.

        Structure of ``EKTCipher`` [:rfc:`8870#section-5.2.1`]:

        .. code-block:: text

           enum {
             reserved(0),
             aeskw_128(1),
             aeskw_256(2),
           } EKTCipherType;

           struct {
               select (Handshake.msg_type) {
                   case client_hello:
                       EKTCipherType supported_ciphers<1..255>;

                   case server_hello:
                       EKTCipherType selected_cipher;

                   case encrypted_extensions:
                       EKTCipherType selected_cipher;

               };
           } EKTCipher;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list in a ``ClientHello``, the selection in
            a ``ServerHello`` or ``EncryptedExtensions``; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_SelectedEKTCipher):
            return Data_SelectedEKTCipher(selected_cipher=body.selected_cipher)
        return Data_SupportedEKTCiphers(supported_ciphers=tuple(body.supported_ciphers))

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

    def _read_ext_certificate_authorities(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_CertificateAuthoritiesExtension', *,  # pylint: disable=unused-argument,line-too-long
                                          msg_type: 'Enum_HandshakeType') -> 'Data_CertificateAuthorities | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``certificate_authorities`` extension.

        Structure of ``CertificateAuthoritiesExtension`` [:rfc:`9846#section-4.3.4`]:

        .. code-block:: text

           opaque DistinguishedName<1..2^16-1>;

           struct {
               DistinguishedName authorities<3..2^16-1>;
           } CertificateAuthoritiesExtension;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded authorities in a ``ClientHello`` or ``CertificateRequest``,
            where the extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_CertificateAuthorities(authorities=tuple(item.data for item in body.authorities))

    def _read_ext_oid_filters(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_OIDFiltersExtension', *,  # pylint: disable=unused-argument,line-too-long
                              msg_type: 'Enum_HandshakeType') -> 'Data_OIDFilterExtension | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read an ``oid_filters`` extension.

        Structure of ``OIDFilterExtension`` [:rfc:`9846#section-4.3.5`]:

        .. code-block:: text

           struct {
               opaque certificate_extension_oid<1..2^8-1>;
               opaque certificate_extension_values<0..2^16-1>;
           } OIDFilter;

           struct {
               OIDFilter filters<0..2^16-1>;
           } OIDFilterExtension;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded filters in a ``CertificateRequest``, where the extension is
            defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_OIDFilterExtension(filters=tuple(Data_OIDFilter(
            certificate_extension_oid=item.certificate_extension_oid,
            certificate_extension_values=item.certificate_extension_values) for item in body.filters))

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

    def _read_ext_signature_algorithms_cert(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_SignatureAlgorithmsCertExtension', *,  # pylint: disable=unused-argument,line-too-long
                                            msg_type: 'Enum_HandshakeType') -> 'Data_SignatureSchemeList | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``signature_algorithms_cert`` extension.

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

    def _read_ext_transparency_info(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_TransparencyInfoExtension', *,  # pylint: disable=unused-argument,line-too-long
                                    msg_type: 'Enum_HandshakeType') -> 'Data_TransItemList | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``transparency_info`` extension.

        Structure of ``TransItemList`` [:rfc:`9162#section-6.3`]:

        .. code-block:: text

           opaque SerializedTransItem<1..2^16-1>;

           struct {
               SerializedTransItem trans_item_list<1..2^16-1>;
           } TransItemList;

        A ``ClientHello`` carries the extension empty, and a ``ServerHello``,
        ``Certificate`` or ``CertificateRequest`` the list, or nothing for one it
        omits, as a server should for no items (:rfc:`9162#section-6.5`).

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            An empty structure in a ``ClientHello``, or a server's message omitting
            the list; the decoded list in a ``ServerHello``, ``Certificate`` or
            ``CertificateRequest``; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if not isinstance(body, Schema_TransItemList):
            return Data_Empty()
        return Data_TransItemList(trans_item_list=tuple(item.data for item in body.trans_item_list))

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

    def _read_ext_external_id_hash(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ExternalIdHashExtension', *,  # pylint: disable=unused-argument,line-too-long
                                   msg_type: 'Enum_HandshakeType') -> 'Data_ExternalIdentityHash | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``external_id_hash`` extension.

        Structure of ``ExternalIdentityHash`` [:rfc:`8844#section-3.2`]:

        .. code-block:: text

           struct {
              opaque binding_hash<0..32>;
           } ExternalIdentityHash;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded structure in a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``, where the
            extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_ExternalIdentityHash(binding_hash=body.binding_hash)

    def _read_ext_external_session_id(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ExternalSessionIdExtension', *,  # pylint: disable=unused-argument,line-too-long
                                      msg_type: 'Enum_HandshakeType') -> 'Data_ExternalSessionId | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``external_session_id`` extension.

        Structure of ``ExternalSessionId`` [:rfc:`8844#section-4.3`]:

        .. code-block:: text

           struct {
              opaque session_id<20..255>;
           } ExternalSessionId;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded structure in a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``, where the
            extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_ExternalSessionId(session_id=body.session_id)

    def _read_ext_ticket_request(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_TicketRequestExtension', *,  # pylint: disable=unused-argument,line-too-long
                                 msg_type: 'Enum_HandshakeType') -> 'Data_ClientTicketRequest | Data_ServerTicketRequestHint | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``ticket_request`` extension.

        Structure of ``ClientTicketRequest`` [:rfc:`9149#section-3`]:

        .. code-block:: text

           struct {
               uint8 new_session_count;
               uint8 resumption_count;
           } ClientTicketRequest;

           struct {
               uint8 expected_count;
           } ServerTicketRequestHint;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded request in a ``ClientHello``, the hint in an
            ``EncryptedExtensions``, where the extension is defined; or the octets in any
            other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_ServerTicketRequestHint):
            return Data_ServerTicketRequestHint(expected_count=body.expected_count)
        return Data_ClientTicketRequest(new_session_count=body.new_session_count,
                                        resumption_count=body.resumption_count)

    def _read_ext_dnssec_chain(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_DnssecChainExtension', *,  # pylint: disable=unused-argument,line-too-long
                               msg_type: 'Enum_HandshakeType') -> 'Data_DnssecChainClient | Data_DnssecChainServer | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``dnssec_chain`` extension.

        Structure of ``DnssecChainExtension`` [:rfc:`9102#section-2.3`]:

        .. code-block:: text

           struct {
               uint16 PortNumber;
           } DnssecChainExtension;

           struct {
               uint16 ExtSupportLifetime;
               opaque AuthenticationChain<1..2^16-1>
           } DnssecChainExtension;

        The first is a client's, the second a server's. Its ``AuthenticationChain``
        has the two-octet length this structure gives it, but the vector of
        :rfc:`9102#appendix-A.1` holds bare records, so it reads as one that has
        where that length spans the rest of the body, and as bare otherwise.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The client's decoded structure in a ``ClientHello``, the server's in a
            ``ServerHello`` or ``Certificate``, where the extension is defined; or the
            octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_DnssecChainServer):
            return Data_DnssecChainServer(ext_support_lifetime=body.ext_support_lifetime,
                                          authentication_chain=body.authentication_chain,
                                          prefixed=body.length is not None)
        return Data_DnssecChainClient(port_number=body.port_number)

    def _read_ext_sequence_number_encryption_algorithms(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_SequenceNumberEncryptionAlgorithmsExtension', *,  # pylint: disable=unused-argument,line-too-long
                                                        msg_type: 'Enum_HandshakeType') -> 'Data_SupportedSeqNumEncAlgs | Data_SelectedSeqNumEncAlg | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``sequence_number_encryption_algorithms`` extension.

        Structure of ``SupportedSequenceNumberEncryptionAlgorithms``
        [draft-pismenny-tls-dtls-plaintext-sequence-number-02 section 3]:

        .. code-block:: text

           enum {
             default_cipher (0),
             plaintext (1),
             (65536)
           } SeqNumEncAlgs;

           struct {
             select (Handshake.msg_type) {
               case CH:
                 SeqNumEncAlgs supported_algs<1..255>;

               case SH:
                 SeqNumEncAlgs selected_alg;
             };
           } SupportedSequenceNumberEncryptionAlgorithms;

        Its maximum of 65536 makes each ``SeqNumEncAlgs`` 3 octets
        (:rfc:`9846#section-3.5`). A ``HelloRetryRequest``, whose ``msg_type`` is a
        ``ServerHello``'s, carries the selection, as the document's IANA
        considerations list it (section 5).

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded list in a DTLS ``ClientHello``, the selection in a
            ``ServerHello`` or ``HelloRetryRequest``; or the octets in any other
            message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_SelectedSeqNumEncAlg):
            return Data_SelectedSeqNumEncAlg(selected_alg=body.selected_alg)
        return Data_SupportedSeqNumEncAlgs(supported_algs=tuple(body.supported_algs))

    def _read_ext_rrc(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_RRCExtension', *,  # pylint: disable=unused-argument,line-too-long
                      msg_type: 'Enum_HandshakeType') -> 'Data_Empty | bytes':  # pylint: disable=unused-argument
        """Read a ``rrc`` extension, whose ``extension_data``
        is empty [:rfc:`9853#section-3`].

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            An empty structure in a DTLS ``ClientHello`` or ``ServerHello``, where the extension
            is defined; or the octets in any other message.

        """
        return _read_empty(schema)

    def _read_ext_tls_flags(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_TLSFlagsExtension', *,  # pylint: disable=unused-argument,line-too-long
                            msg_type: 'Enum_HandshakeType') -> 'Data_FlagExtensions | bytes':  # pylint: disable=unused-argument
        """Read a ``tls_flags`` extension.

        Structure of ``FlagExtensions`` [draft-ietf-tls-tlsflags-18 section 2]:

        .. code-block:: text

           struct {
              opaque flags<1..255>;
           } FlagExtensions;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded flags in each message carrying extensions; or the octets
            where the record keeps them.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_FlagExtensions(flags=body.flags)

    def _read_ext_dane_clientid(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_DaneClientIdExtension', *,  # pylint: disable=unused-argument,line-too-long
                                msg_type: 'Enum_HandshakeType') -> 'Data_ClientName | bytes':  # pylint: disable=unused-argument
        """Read a ``dane_clientid`` extension.

        Structure of its ``extension_data`` [draft-ietf-dance-client-auth-18 section 7]:

        .. code-block:: text

           opaque ClientName<0..2^8-1>;

        A server sends it empty in its ``CertificateRequest``, and a client the
        owner name of its TLSA record in its ``Certificate``.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded name in a ``CertificateRequest`` or ``Certificate``, where
            the extension is defined; or the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_ClientName(client_name=body.client_name)

    def _read_ext_trust_anchors(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_TrustAnchorsExtension', *,  # pylint: disable=unused-argument,line-too-long
                                msg_type: 'Enum_HandshakeType') -> 'Data_RequestedTrustAnchorList | Data_AvailableTrustAnchorList | Data_Empty | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read a ``trust_anchors`` extension.

        Structure of its ``extension_data`` [draft-ietf-tls-trust-anchor-ids-08 section 5.1]:

        .. code-block:: text

           /* Syntax when sent in ClientHello or CertificateRequest: */
           TrustAnchorID RequestedTrustAnchorList<0..2^16-1>;

           /* Syntax when sent in Certificate: */
           struct {} Empty;

           /* Syntax when sent in EncryptedExtensions: */
           TrustAnchorID AvailableTrustAnchorList<1..2^16-1>;

           opaque TrustAnchorID<1..32>;

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded IDs requested in a ``ClientHello`` or ``CertificateRequest``,
            those available in an ``EncryptedExtensions``, an empty structure in a
            ``Certificate``, where the extension is defined; or the octets in any
            other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        if isinstance(body, Schema_AvailableTrustAnchorList):
            return Data_AvailableTrustAnchorList(trust_anchors=tuple(item.data for item in body.trust_anchors))
        if isinstance(body, Schema_RequestedTrustAnchorList):
            return Data_RequestedTrustAnchorList(trust_anchors=tuple(item.data for item in body.trust_anchors))
        return Data_Empty()

    def _read_ext_ech_outer_extensions(self, ext_type: 'Enum_ExtensionType', schema: 'Schema_ECHOuterExtensionsExtension', *,  # pylint: disable=unused-argument,line-too-long
                                       msg_type: 'Enum_HandshakeType') -> 'Data_OuterExtensions | bytes':  # pylint: disable=unused-argument,line-too-long
        """Read an ``ech_outer_extensions`` extension.

        Structure of ``OuterExtensions`` [:rfc:`9849#section-5.1`]:

        .. code-block:: text

           ExtensionType OuterExtensions<2..254>;

        An ``EncodedClientHelloInner`` carries it, in place of the extensions it
        copies from the ``ClientHelloOuter``; such a ``ClientHello`` is the
        ``payload`` of an ``encrypted_client_hello``, encrypted, so the extension
        decodes in any ``ClientHello``.

        Args:
            ext_type: Extension type.
            schema: Parsed ``extension_data`` schema.
            msg_type: Handshake message carrying the extension.

        Returns:
            The decoded types in a ``ClientHello``, where the extension is defined; or
            the octets in any other message.

        """
        body = schema.data
        if isinstance(body, bytes):
            return body
        return Data_OuterExtensions(outer_extensions=tuple(
            Enum_ExtensionType.get(code) for code in body.outer_extensions))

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

    def _read_hnd_unknown(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                          dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Read the body of a handshake message type with no registered parser.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            ``body``, undecoded.

        .. versionadded:: 1.11.0

        """
        return body

    def _read_hnd_hello_request(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                dtls: 'bool', version: 'int') -> 'Data_HelloRequest | bytes':
        """Read a ``HelloRequest`` handshake message body.

        Structure of ``HelloRequest`` [:rfc:`5246#section-7.4.1.1`]:

        .. code-block:: text

           struct { } HelloRequest;

        TLS 1.3 and DTLS 1.3 reserve the type (:rfc:`9846#appendix-B.3`), so a
        message read under either stays its octets.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``HelloRequest``, or ``body`` under TLS 1.3 or DTLS 1.3.

        Raises:
            ProtocolError: If ``body`` is not empty.

        .. versionadded:: 1.11.0

        """
        if _tls_version(version, dtls=dtls) >= _TLS13_VERSION:
            return body
        if body:
            raise ProtocolError(f'{self.alias}: invalid format: hello_request carries octets')
        return Data_HelloRequest()

    def _read_hnd_client_hello(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                               dtls: 'bool', version: 'int') -> 'Data_ClientHello':  # pylint: disable=unused-argument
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
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS ``ClientHello``, i.e. whether
                ``cookie`` is present.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``ClientHello``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionchanged:: 1.11.0

           Renamed from ``_read_tls_client_hello`` (:issue:`2969`).

        """
        alias = self.alias
        client_version = self._read_uint(body, size=2, what='client_hello.version')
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
            version=client_version, random=random, session_id=session_id, cookie=cookie,
            cipher_suites=cipher_suites, compression_methods=compression_methods,
            extensions=extensions,
        )
        if cookie and _offers_only(hello, self._version13):
            # NOTE: Wireshark reads a cookie of up to 32 octets silently, and flags a longer one, in a
            # hello of any version (#3365).
            self._conform('invalid client_hello.cookie: not empty in a hello offering DTLS 1.3 alone',
                          flagged_by=_WIRESHARK if len(cookie) > _DTLS10_COOKIE_MAX_LENGTH else ())
        elif cookie and len(cookie) > _DTLS10_COOKIE_MAX_LENGTH:
            # NOTE: client_version picks the bound, as a later version's first ClientHello may carry
            # DTLS 1.0's record version (RFC 9147, section 4); Wireshark bounds every version (#3354).
            self._conform(f'invalid client_hello.cookie: longer than {_DTLS10_COOKIE_MAX_LENGTH} octets',
                          flagged_by=_WIRESHARK, refused=True if client_version == _DTLSV1_0_VERSION else None)
        # NOTE: Only TLS 1.3 and DTLS 1.3 bound the list (RFC 9846, section 4.2.2; RFC 9147, section 5.3).
        minimum = 8 if dtls else 7
        if self._version13 in _negotiated_versions(hello) and len(extensions_raw) < minimum:
            self._conform(f'invalid client_hello.extensions: shorter than {minimum} octets')
        return hello

    def _read_hnd_server_hello(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                               dtls: 'bool', version: 'int') -> 'Data_ServerHello':  # pylint: disable=unused-argument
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
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``ServerHello``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionchanged:: 1.11.0

           Renamed from ``_read_tls_server_hello`` (:issue:`2969`).

        """
        server_version = self._read_uint(body, size=2, what='server_hello.version')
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
            version=server_version, random=random, session_id=session_id, cipher_suite=cipher_suite,
            compression_method=compression_method, extensions=extensions,
        )

    def _read_hnd_hello_verify_request(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                       dtls: 'bool', version: 'int') -> 'Data_HelloVerifyRequest | bytes':
        """Read a DTLS ``HelloVerifyRequest`` handshake message body.

        Structure of ``HelloVerifyRequest`` [:rfc:`6347#section-4.2.1`]:

        .. code-block:: text

           struct {
               ProtocolVersion server_version;
               opaque cookie<0..2^8-1>;
           } HelloVerifyRequest;

        Only DTLS defines the message, and DTLS 1.3 deprecates it
        (:rfc:`9147#section-5.2`), so a TLS message, or one read under DTLS 1.3,
        stays its octets. DTLS 1.0 bounds the ``cookie`` to 32 octets
        (:rfc:`4347#section-4.2.1`), but a DTLS 1.2 server sends DTLS 1.0's
        ``server_version`` too (:rfc:`6347#section-4.2.1`), so the message does not
        say which bound holds. A longer ``cookie`` is reported by :meth:`_conform`
        only with :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, as
        ``dissect_dtls_hnd_hello_verify_request`` bounds it so, and is built on a
        construction, as :rfc:`6347` allows it (:issue:`3354`).

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``HelloVerifyRequest``, or ``body`` for TLS or DTLS 1.3.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionadded:: 1.11.0

        """
        if not dtls or _tls_version(version, dtls=dtls) >= _TLS13_VERSION:
            return body
        server_version = self._read_uint(body, size=2, what='hello_verify_request.server_version')
        cookie, pos = self._read_vector(body, 2, size=1, what='hello_verify_request.cookie')
        if pos != len(body):
            raise ProtocolError(f'{self.alias}: invalid format: hello_verify_request carries excess octets')
        if len(cookie) > _DTLS10_COOKIE_MAX_LENGTH:
            self._conform(f'invalid hello_verify_request.cookie: longer than {_DTLS10_COOKIE_MAX_LENGTH} octets',
                          flagged_by=_WIRESHARK, refused=None)
        return Data_HelloVerifyRequest(server_version=server_version, cookie=cookie)

    def _read_hnd_new_session_ticket(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,
                                     dtls: 'bool', version: 'int') -> 'Data_NewSessionTicket | Data_NewSessionTicket13':
        """Read a ``NewSessionTicket`` handshake message body.

        Structure of ``NewSessionTicket`` before TLS 1.3 and DTLS 1.3
        [:rfc:`5077#section-3.3`]:

        .. code-block:: text

           struct {
               uint32 ticket_lifetime_hint;
               opaque ticket<0..2^16-1>;
           } NewSessionTicket;

        Structure of ``NewSessionTicket`` of TLS 1.3 and DTLS 1.3
        [:rfc:`9846#section-4.7.1`, :rfc:`9147#section-5.2`]:

        .. code-block:: text

           struct {
               uint32 ticket_lifetime;
               uint32 ticket_age_add;
               opaque ticket_nonce<0..255>;
               opaque ticket<1..2^16-1>;
               Extension extensions<0..2^16-1>;
           } NewSessionTicket;

        An empty ``ticket`` and a ``ticket_lifetime`` past 604800 seconds in the
        later one are reported by :meth:`_conform`.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`), which picks the structure.

        Returns:
            Decoded ``NewSessionTicket``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionadded:: 1.11.0

        """
        if _tls_version(version, dtls=dtls) < _TLS13_VERSION:
            hint = self._read_uint(body, size=4, what='new_session_ticket.ticket_lifetime_hint')
            ticket, pos = self._read_vector(body, 4, size=2, what='new_session_ticket.ticket')
            if pos != len(body):
                raise ProtocolError(f'{self.alias}: invalid format: new_session_ticket carries excess octets')
            return Data_NewSessionTicket(ticket_lifetime_hint=hint, ticket=ticket)

        lifetime = self._read_uint(body, size=4, what='new_session_ticket.ticket_lifetime')
        age_add = self._read_uint(body, 4, size=4, what='new_session_ticket.ticket_age_add')
        nonce, pos = self._read_vector(body, 8, size=1, what='new_session_ticket.ticket_nonce')
        ticket, pos = self._read_vector(body, pos, size=2, what='new_session_ticket.ticket')
        extensions_raw, pos = self._read_vector(body, pos, size=2, what='new_session_ticket.extensions')
        if pos != len(body):
            raise ProtocolError(f'{self.alias}: invalid format: new_session_ticket carries excess octets')
        extensions = self._read_tls_extensions(extensions_raw, msg_type=msg_type)
        if not ticket:
            self._conform('invalid new_session_ticket.ticket: empty', flagged_by=_WIRESHARK)
        if lifetime > _TICKET_LIFETIME_MAX:
            self._conform(f'invalid new_session_ticket.ticket_lifetime: {lifetime}, past {_TICKET_LIFETIME_MAX}')
        return Data_NewSessionTicket13(ticket_lifetime=lifetime, ticket_age_add=age_add, ticket_nonce=nonce,
                                       ticket=ticket, extensions=extensions)

    def _read_hnd_end_of_early_data(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                    dtls: 'bool', version: 'int') -> 'Data_EndOfEarlyData | bytes':
        """Read a TLS 1.3 ``EndOfEarlyData`` handshake message body.

        Structure of ``EndOfEarlyData`` [:rfc:`9846#section-4.6`]:

        .. code-block:: text

           struct {} EndOfEarlyData;

        Only TLS 1.3 defines the message, whose records carry TLS 1.2's legacy
        version (:rfc:`9846#section-5.1`), and DTLS 1.3 omits it from the wire
        (:rfc:`9147#section-5.6`), so a DTLS message, or one read under a version
        before TLS 1.2, stays its octets.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``EndOfEarlyData``, or ``body``.

        Raises:
            ProtocolError: If ``body`` is not empty.

        .. versionadded:: 1.11.0

        """
        if dtls or _tls_version(version, dtls=dtls) < _TLSV1_2_VERSION or self._scapy_reads_raw(version):
            return body
        if body:
            raise ProtocolError(f'{self.alias}: invalid format: end_of_early_data carries octets')
        return Data_EndOfEarlyData()

    def _read_hnd_encrypted_extensions(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                       dtls: 'bool', version: 'int') -> 'Data_EncryptedExtensions':  # pylint: disable=unused-argument
        """Decode an ``EncryptedExtensions`` handshake message body.

        Structure of ``EncryptedExtensions`` [:rfc:`9846#section-4.4.1`]:

        .. code-block:: text

           struct {
               Extension extensions<0..2^16-1>;
           } EncryptedExtensions;

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``EncryptedExtensions``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionchanged:: 1.11.0

           Renamed from ``_read_tls_encrypted_extensions`` (:issue:`2969`).

        """
        extensions_raw = self._read_whole_vector(body, size=2, what='encrypted_extensions.extensions')
        return Data_EncryptedExtensions(extensions=self._read_tls_extensions(extensions_raw, msg_type=msg_type))

    def _read_hnd_request_connection_id(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                        dtls: 'bool', version: 'int') -> 'Data_RequestConnectionId | bytes':
        """Read a DTLS 1.3 ``RequestConnectionId`` handshake message body.

        Structure of ``RequestConnectionId`` [:rfc:`9147#section-9`]:

        .. code-block:: text

           struct {
             uint8 num_cids;
           } RequestConnectionId;

        Only DTLS 1.3 defines the message, whose records carry DTLS 1.2's legacy
        version (:rfc:`9147#section-4`), so a TLS message, or one read under DTLS
        1.0, stays its octets, and so does any with
        :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, as
        ``dissect_dtls_handshake`` has no ``case`` for it.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``RequestConnectionId``, or ``body``.

        Raises:
            ProtocolError: If ``body`` is not exactly one octet.

        .. versionadded:: 1.11.0

        """
        if not self._dtls13_reads(version, dtls=dtls):
            return body
        num_cids = self._read_uint(body, size=1, what='request_connection_id.num_cids')
        if len(body) != 1:
            raise ProtocolError(f'{self.alias}: invalid format: request_connection_id carries excess octets')
        return Data_RequestConnectionId(num_cids=num_cids)

    def _read_hnd_new_connection_id(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                    dtls: 'bool', version: 'int') -> 'Data_NewConnectionId | bytes':
        """Read a DTLS 1.3 ``NewConnectionId`` handshake message body.

        Structure of ``NewConnectionId`` [:rfc:`9147#section-9`]:

        .. code-block:: text

           enum {
               cid_immediate(0), cid_spare(1), (255)
           } ConnectionIdUsage;

           opaque ConnectionId<0..2^8-1>;

           struct {
               ConnectionId cids<0..2^16-1>;
               ConnectionIdUsage usage;
           } NewConnectionId;

        It decodes where :meth:`_read_hnd_request_connection_id` decodes its
        message. A connection ID it issues is not learned (:issue:`2625`).

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``NewConnectionId``, or ``body``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionadded:: 1.11.0

        """
        if not self._dtls13_reads(version, dtls=dtls):
            return body
        cids_raw, pos = self._read_vector(body, size=2, what='new_connection_id.cids')
        cids = self._read_tls_vectors(cids_raw, size=1, what='new_connection_id.cids')
        usage = self._read_uint(body, pos, size=1, what='new_connection_id.usage')
        if pos + 1 != len(body):
            raise ProtocolError(f'{self.alias}: invalid format: new_connection_id carries excess octets')
        return Data_NewConnectionId(cids=cids, usage=usage)

    def _read_hnd_certificate(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,
                              dtls: 'bool', version: 'int') -> 'Data_Certificate | Data_Certificate13':
        """Read a ``Certificate`` handshake message body.

        Structure of ``Certificate`` before TLS 1.3 and DTLS 1.3
        [:rfc:`5246#section-7.4.2`]:

        .. code-block:: text

           opaque ASN.1Cert<1..2^24-1>;

           struct {
               ASN.1Cert certificate_list<0..2^24-1>;
           } Certificate;

        Structure of ``Certificate`` of TLS 1.3 and DTLS 1.3
        [:rfc:`9846#section-4.5.1`]:

        .. code-block:: text

           struct {
               select (certificate_type) {
                   case RawPublicKey:
                     /* From RFC 7250 ASN.1_subjectPublicKeyInfo */
                     opaque ASN1_subjectPublicKeyInfo<1..2^24-1>;

                   case X509:
                     opaque cert_data<1..2^24-1>;
               };
               Extension extensions<0..2^16-1>;
           } CertificateEntry;

           struct {
               opaque certificate_request_context<0..2^8-1>;
               CertificateEntry certificate_list<0..2^24-1>;
           } Certificate;

        Each certificate is kept as its DER octets. An empty certificate is
        reported by :meth:`_conform`, and so is an empty ``certificate_list`` of
        SSL 3.0, which bounds it ``<1..2^24-1>`` (:rfc:`6101#section-5.6.2`). A
        ``RawPublicKey`` ``Certificate`` before TLS 1.3, one key with no list
        (:rfc:`7250#section-3`), reads as no list and stays its octets, as the
        message does not say which type it holds.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`), which picks the structure.

        Returns:
            Decoded ``Certificate``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionadded:: 1.11.0

        """
        tls_version = _tls_version(version, dtls=dtls)
        if tls_version < _TLS13_VERSION:
            certs_raw = self._read_whole_vector(body, size=3, what='certificate.certificate_list')
            certs = self._read_tls_vectors(certs_raw, size=3, what='certificate.certificate_list')
            # NOTE: TLS 1.0 relaxed SSL 3.0's bound to <0..2^24-1> (RFC 2246, section 7.4.2).
            if not certs and tls_version < _TLSV1_0_VERSION:
                self._conform('invalid certificate.certificate_list: empty')
            if not all(certs):
                self._conform('invalid certificate.certificate_list: an empty certificate', flagged_by=_WIRESHARK)
            return Data_Certificate(certificate_list=certs)

        context, pos = self._read_vector(body, size=1, what='certificate.certificate_request_context')
        entries_raw, pos = self._read_vector(body, pos, size=3, what='certificate.certificate_list')
        if pos != len(body):
            raise ProtocolError(f'{self.alias}: invalid format: certificate carries excess octets')
        entries = []  # type: list[Data_CertificateEntry]
        pos = 0
        while pos < len(entries_raw):
            cert_data, pos = self._read_vector(entries_raw, pos, size=3, what='certificate.cert_data')
            extensions_raw, pos = self._read_vector(entries_raw, pos, size=2, what='certificate.extensions')
            extensions = self._read_tls_extensions(extensions_raw, msg_type=msg_type)
            entries.append(Data_CertificateEntry(cert_data=cert_data, extensions=extensions))
        if not all(entry.cert_data for entry in entries):
            self._conform('invalid certificate.cert_data: empty', flagged_by=_WIRESHARK)
        return Data_Certificate13(certificate_request_context=context, certificate_list=tuple(entries))

    def _read_hnd_server_key_exchange(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                      dtls: 'bool', version: 'int') -> 'Data_ServerKeyExchange | bytes':
        """Read a ``ServerKeyExchange`` handshake message body.

        Structure of ``ServerKeyExchange`` [:rfc:`5246#section-7.4.3`,
        :rfc:`8422#section-5.4`, :rfc:`4279#section-2`, :rfc:`4279#section-3`,
        :rfc:`4279#section-4`, :rfc:`5489#section-2`]:

        .. code-block:: text

           struct {
               opaque dh_p<1..2^16-1>;
               opaque dh_g<1..2^16-1>;
               opaque dh_Ys<1..2^16-1>;
           } ServerDHParams;     /* Ephemeral DH parameters */

           struct {
               ECCurveType    curve_type;
               select (curve_type) {
                   case named_curve:
                       NamedCurve namedcurve;
               };
           } ECParameters;

           struct {
               opaque point <1..2^8-1>;
           } ECPoint;

           struct {
               ECParameters    curve_params;
               ECPoint         public;
           } ServerECDHParams;

           struct {
               select (KeyExchangeAlgorithm) {
                   case dh_anon:
                       ServerDHParams params;
                   case dhe_dss:
                   case dhe_rsa:
                       ServerDHParams params;
                       digitally-signed struct {
                           opaque client_random[32];
                           opaque server_random[32];
                           ServerDHParams params;
                       } signed_params;
                   case ec_diffie_hellman:
                       ServerECDHParams    params;
                       Signature           signed_params;
                   case psk:
                   case rsa_psk:
                       opaque psk_identity_hint<0..2^16-1>;
                   case diffie_hellman_psk:
                       opaque psk_identity_hint<0..2^16-1>;
                       ServerDHParams params;
                   case ec_diffie_hellman_psk:
                       opaque psk_identity_hint<0..2^16-1>;
                       ServerECDHParams params;
               };
           } ServerKeyExchange;

        It is read by the key exchange :meth:`_key_exchange` gives, and stays its
        octets where that gives none, or one that sends no ``ServerKeyExchange``,
        ``rsa``, ``dh_dss`` or ``dh_rsa``. ``ecdh_anon`` signs nothing
        (:rfc:`8422#section-2.3`), and ``signed_params`` is a ``digitally-signed``
        element, read as :meth:`_read_tls_signed` reads it. A ``curve_type`` other
        than ``named_curve`` leaves the message its octets, as RFC 8422 defines
        none, and so, with :data:`~pcapkit.utilities.config.MIMIC` at
        ``'scapy'``, do parameters Scapy's ``register_pubkey`` loads no key from.
        An empty ``dh_p``, ``dh_g``, ``dh_Ys`` or ``point`` is reported by
        :meth:`_conform`.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`), which picks the structure.

        Returns:
            Decoded ``ServerKeyExchange``, or ``body``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionadded:: 1.12.0

        """
        kind = self._key_exchange(version, dtls=dtls)
        if kind is None or kind in _STATIC_KEY_EXCHANGES:
            return body
        pos = 0
        hint = None  # type: Optional[bytes]
        if kind in _PSK_KEY_EXCHANGES:
            hint, pos = self._read_vector(body, size=2, what='server_key_exchange.psk_identity_hint')
        params = None  # type: Optional[Data_ServerDHParams | Data_ServerECDHParams]
        empty = []  # type: list[str]
        if kind in _DH_KEY_EXCHANGES:
            dh_params, pos = self._read_tls_dh_params(body, pos)
            params, empty = dh_params, [name for name, value in (
                ('dh_p', dh_params.dh_p), ('dh_g', dh_params.dh_g), ('dh_Ys', dh_params.dh_ys)) if not value]
        elif kind in _ECDH_KEY_EXCHANGES:
            ecdh_params, pos = self._read_tls_ecdh_params(body, pos)
            params, empty = ecdh_params, ([] if ecdh_params.public else ['point'])
        algorithm = None  # type: Optional[int]
        signature = None  # type: Optional[bytes]
        if kind in _SIGNED_KEY_EXCHANGES:
            algorithm, signature, pos = self._read_tls_signed(body, pos, dtls=dtls, version=version,
                                                              what='server_key_exchange')
        if pos != len(body):
            raise ProtocolError(f'{self.alias}: invalid format: server_key_exchange carries excess octets')

        # NOTE: Scapy keeps the message Raw where ``register_pubkey`` loads no key from the
        # parameters, as from an empty vector (``scapy/layers/tls/keyexchange.py``).
        if params is not None:
            report(f'{self.alias}: invalid format: server_key_exchange.params: no key Scapy loads', refused=None,
                   verdict=engine_verdict(_SSL_MIMIC, 'server_key_exchange', self._dtls, params), structural=True)
        for name in empty:
            self._conform(f'invalid server_key_exchange.{name}: empty')
        return Data_ServerKeyExchange(psk_identity_hint=hint, params=params, algorithm=algorithm,
                                      signature=signature)

    def _read_hnd_certificate_request(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *, dtls: 'bool',
                                      version: 'int') -> 'Data_CertificateRequest | Data_CertificateRequest13':
        """Read a ``CertificateRequest`` handshake message body.

        Structure of ``CertificateRequest`` of TLS 1.2 and DTLS 1.2
        [:rfc:`5246#section-7.4.4`], which TLS 1.1 and DTLS 1.0 send without
        ``supported_signature_algorithms`` (:rfc:`4346#section-7.4.4`), and SSL 3.0
        and TLS 1.0 with ``certificate_authorities<3..2^16-1>``
        (:rfc:`6101#section-5.6.4`, :rfc:`2246#section-7.4.4`):

        .. code-block:: text

           opaque DistinguishedName<1..2^16-1>;

           struct {
               ClientCertificateType certificate_types<1..2^8-1>;
               SignatureAndHashAlgorithm
                 supported_signature_algorithms<2^16-1>;
               DistinguishedName certificate_authorities<0..2^16-1>;
           } CertificateRequest;

        Structure of ``CertificateRequest`` of TLS 1.3 and DTLS 1.3
        [:rfc:`9846#section-4.4.2`]:

        .. code-block:: text

           struct {
               opaque certificate_request_context<0..2^8-1>;
               Extension extensions<0..2^16-1>;
           } CertificateRequest;

        An empty ``certificate_types``, an empty
        ``supported_signature_algorithms``, which ``signature_algorithms``
        bounds ``<2..2^16-2>`` (:rfc:`5246#section-7.4.1.4.1`), an empty
        distinguished name, and SSL 3.0's or TLS 1.0's ``certificate_authorities``
        under 3 octets are reported by :meth:`_conform`; an odd
        ``supported_signature_algorithms``, which no 2-octet algorithm tiles,
        leaves the message its octets.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`), which picks the structure.

        Returns:
            Decoded ``CertificateRequest``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionadded:: 1.11.0

        """
        tls_version = _tls_version(version, dtls=dtls)
        if tls_version >= _TLS13_VERSION:
            context, pos = self._read_vector(body, size=1, what='certificate_request.certificate_request_context')
            extensions_raw, pos = self._read_vector(body, pos, size=2, what='certificate_request.extensions')
            if pos != len(body):
                raise ProtocolError(f'{self.alias}: invalid format: certificate_request carries excess octets')
            extensions = self._read_tls_extensions(extensions_raw, msg_type=msg_type)
            return Data_CertificateRequest13(certificate_request_context=context, extensions=extensions)

        types_raw, pos = self._read_vector(body, size=1, what='certificate_request.certificate_types')
        algorithms = None  # type: Optional[tuple[int, ...]]
        if tls_version >= _TLSV1_2_VERSION:
            what = 'certificate_request.supported_signature_algorithms'
            algorithms_raw, pos = self._read_vector(body, pos, size=2, what=what)
            algorithms = self._read_uints(algorithms_raw, size=2, what=what)
        authorities_raw, pos = self._read_vector(body, pos, size=2, what='certificate_request.certificate_authorities')
        if pos != len(body):
            raise ProtocolError(f'{self.alias}: invalid format: certificate_request carries excess octets')
        authorities = self._read_tls_vectors(authorities_raw, size=2,
                                             what='certificate_request.certificate_authorities')

        if not types_raw:
            self._conform('invalid certificate_request.certificate_types: empty', flagged_by=_WIRESHARK)
        if algorithms == ():
            self._conform('invalid certificate_request.supported_signature_algorithms: empty',
                          flagged_by=_WIRESHARK)
        # NOTE: TLS 1.1 relaxed the bound to <0..2^16-1> (RFC 4346, section 7.4.4).
        if len(authorities_raw) < _AUTHORITIES_MIN and tls_version <= _TLSV1_0_VERSION:
            self._conform(f'invalid certificate_request.certificate_authorities: shorter than '
                          f'{_AUTHORITIES_MIN} octets')
        if not all(authorities):
            self._conform('invalid certificate_request.certificate_authorities: an empty name',
                          flagged_by=_WIRESHARK)
        return Data_CertificateRequest(certificate_types=tuple(types_raw), supported_signature_algorithms=algorithms,
                                       certificate_authorities=authorities)

    def _read_hnd_server_hello_done(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                    dtls: 'bool', version: 'int') -> 'Data_ServerHelloDone | bytes':
        """Read a ``ServerHelloDone`` handshake message body.

        Structure of ``ServerHelloDone`` [:rfc:`5246#section-7.4.5`]:

        .. code-block:: text

           struct { } ServerHelloDone;

        TLS 1.3 and DTLS 1.3 reserve the type (:rfc:`9846#appendix-B.3`), so a
        message read under either stays its octets.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``ServerHelloDone``, or ``body`` under TLS 1.3 or DTLS 1.3.

        Raises:
            ProtocolError: If ``body`` is not empty.

        .. versionadded:: 1.11.0

        """
        if _tls_version(version, dtls=dtls) >= _TLS13_VERSION:
            return body
        if body:
            raise ProtocolError(f'{self.alias}: invalid format: server_hello_done carries octets')
        return Data_ServerHelloDone()

    def _read_hnd_certificate_verify(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                     dtls: 'bool', version: 'int') -> 'Data_CertificateVerify':
        """Read a ``CertificateVerify`` handshake message body.

        Structure of ``CertificateVerify`` of TLS 1.3 and DTLS 1.3
        [:rfc:`9846#section-4.5.2`], whose ``algorithm`` is a
        ``SignatureAndHashAlgorithm`` in TLS 1.2 and DTLS 1.2's ``digitally-signed``
        element [:rfc:`5246#section-4.7`] and absent before them
        [:rfc:`4346#section-4.7`]:

        .. code-block:: text

           struct {
               SignatureScheme algorithm;
               opaque signature<0..2^16-1>;
           } CertificateVerify;

        SSL 3.0's ``signature`` (:rfc:`6101#section-5.6.8`) has the length too, as
        OpenSSL 1.0.2's ``ssl3_get_cert_verify`` (:file:`ssl/s3_srvr.c`) reads one:
        the RFC gives a ``digitally-signed`` element no encoding.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`), which picks the structure.

        Returns:
            Decoded ``CertificateVerify``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionadded:: 1.11.0

        .. versionchanged:: 1.11.1

           Reads an SSL 3.0 ``signature``'s length with
           :data:`~pcapkit.utilities.config.MIMIC` unset or ``'dpkt'`` too
           (:issue:`3675`).

        """
        pos = 0
        algorithm = None  # type: Optional[int]
        if _tls_version(version, dtls=dtls) >= _TLSV1_2_VERSION:
            algorithm = self._read_uint(body, size=2, what='certificate_verify.algorithm')
            pos = 2
        signature, pos = self._read_vector(body, pos, size=2, what='certificate_verify.signature')
        if pos != len(body):
            raise ProtocolError(f'{self.alias}: invalid format: certificate_verify carries excess octets')
        return Data_CertificateVerify(algorithm=algorithm, signature=signature)

    def _read_hnd_client_key_exchange(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                      dtls: 'bool', version: 'int') -> 'Data_ClientKeyExchange | bytes':
        """Read a ``ClientKeyExchange`` handshake message body.

        Structure of ``ClientKeyExchange`` [:rfc:`5246#section-7.4.7`,
        :rfc:`8422#section-5.7`, :rfc:`4279#section-2`, :rfc:`4279#section-3`,
        :rfc:`4279#section-4`, :rfc:`5489#section-2`]:

        .. code-block:: text

           struct {
               public-key-encrypted PreMasterSecret pre_master_secret;
           } EncryptedPreMasterSecret;

           struct {
               select (PublicValueEncoding) {
                   case implicit: struct { };
                   case explicit: opaque dh_Yc<1..2^16-1>;
               } dh_public;
           } ClientDiffieHellmanPublic;

           struct {
               ECPoint ecdh_Yc;
           } ClientECDiffieHellmanPublic;

           struct {
               select (KeyExchangeAlgorithm) {
                   case rsa:
                       EncryptedPreMasterSecret;
                   case dhe_dss:
                   case dhe_rsa:
                   case dh_dss:
                   case dh_rsa:
                   case dh_anon:
                       ClientDiffieHellmanPublic;
                   case ec_diffie_hellman:
                       ClientECDiffieHellmanPublic;
                   case psk:
                       opaque psk_identity<0..2^16-1>;
                   case diffie_hellman_psk:
                       opaque psk_identity<0..2^16-1>;
                       ClientDiffieHellmanPublic public;
                   case rsa_psk:
                       opaque psk_identity<0..2^16-1>;
                       EncryptedPreMasterSecret;
                   case ec_diffie_hellman_psk:
                       opaque psk_identity<0..2^16-1>;
                       ClientECDiffieHellmanPublic public;
               } exchange_keys;
           } ClientKeyExchange;

        It is read by the key exchange :meth:`_key_exchange` gives, and stays its
        octets where that gives none. The client sends it and the server the
        ``ServerHello``, so no record on the wire carries both, and one from a
        capture decodes only by the suite a :class:`TLSContext` holds.
        ``pre_master_secret`` is an ``opaque<0..2^16-1>`` from TLS 1.0 on
        (:rfc:`2246#section-4.7`), and in SSL 3.0 the rest of the body, as many
        SSL 3.0 implementations encode it with no length bytes, the
        specification being unclear (:rfc:`5246#section-7.4.7.1`).
        ``dh_public`` is implicit where no octets are left for it
        (:rfc:`5246#section-7.4.7.2`), but stays its octets with
        :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, as
        ``dissect_ssl3_hnd_cli_keyex_dhe`` reads an explicit
        ``dh_Yc`` alone. An empty ``dh_Yc`` or ``ecdh_Yc`` is reported by
        :meth:`_conform`.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`), which picks the structure.

        Returns:
            Decoded ``ClientKeyExchange``, or ``body``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionadded:: 1.12.0

        """
        kind = self._key_exchange(version, dtls=dtls)
        if kind is None:
            return body
        pos = 0
        identity = None  # type: Optional[bytes]
        secret = None  # type: Optional[bytes]
        dh_yc = None  # type: Optional[bytes]
        ecdh_yc = None  # type: Optional[bytes]
        if kind in _PSK_KEY_EXCHANGES:
            identity, pos = self._read_vector(body, size=2, what='client_key_exchange.psk_identity')
        if kind in _RSA_KEY_EXCHANGES:
            if _tls_version(version, dtls=dtls) < _TLSV1_0_VERSION:
                secret, pos = body[pos:], len(body)
            else:
                secret, pos = self._read_vector(body, pos, size=2, what='client_key_exchange.pre_master_secret')
        elif kind in _DH_KEY_EXCHANGES and pos < len(body):
            dh_yc, pos = self._read_vector(body, pos, size=2, what='client_key_exchange.dh_Yc')
        elif kind in _ECDH_KEY_EXCHANGES:
            ecdh_yc, pos = self._read_vector(body, pos, size=1, what='client_key_exchange.ecdh_Yc')
        if pos != len(body):
            raise ProtocolError(f'{self.alias}: invalid format: client_key_exchange carries excess octets')
        if kind in _DH_KEY_EXCHANGES and dh_yc is None:
            report(f'{self.alias}: invalid format: client_key_exchange.dh_Yc is implicit', refused=None,
                   verdict=self._mimic(_WIRESHARK), structural=True)

        if dh_yc == b'':
            self._conform('invalid client_key_exchange.dh_Yc: empty')
        if ecdh_yc == b'':
            self._conform('invalid client_key_exchange.ecdh_Yc: empty')
        return Data_ClientKeyExchange(psk_identity=identity, pre_master_secret=secret, dh_yc=dh_yc, ecdh_yc=ecdh_yc)

    def _read_hnd_client_certificate_request(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,
                                             dtls: 'bool', version: 'int') -> 'Data_ClientCertificateRequest | bytes':
        """Read a ``ClientCertificateRequest`` handshake message body.

        Structure of ``ClientCertificateRequest`` [:rfc:`9261#section-4`]:

        .. code-block:: text

           struct {
              opaque certificate_request_context<0..2^8-1>;
              Extension extensions<2..2^16-1>;
           } ClientCertificateRequest;

        A client's exported authenticator request has a TLS 1.3
        ``CertificateRequest``'s structure and extensions, and ``server_name``, in
        TLS 1.2 and DTLS 1.2 too (:rfc:`9261#section-1`), so one read under an
        earlier version stays its octets, and so does any with
        :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` or ``'scapy'``,
        as neither has a dissector for it. An empty ``extensions`` is reported
        by :meth:`_conform`.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``ClientCertificateRequest``, or ``body``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionadded:: 1.11.0

        """
        if (_tls_version(version, dtls=dtls) < _TLSV1_2_VERSION
                or self._mimic(_WIRESHARK + ('scapy',)) == 'refuse'):
            return body
        what = 'client_certificate_request'
        context, pos = self._read_vector(body, size=1, what=f'{what}.certificate_request_context')
        extensions_raw, pos = self._read_vector(body, pos, size=2, what=f'{what}.extensions')
        if pos != len(body):
            raise ProtocolError(f'{self.alias}: invalid format: {what} carries excess octets')
        extensions = self._read_tls_extensions(extensions_raw, msg_type=msg_type)
        if not extensions_raw:
            self._conform(f'invalid {what}.extensions: empty')
        return Data_ClientCertificateRequest(certificate_request_context=context, extensions=extensions)

    def _read_hnd_finished(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                           dtls: 'bool', version: 'int') -> 'Data_Finished':  # pylint: disable=unused-argument
        """Read a ``Finished`` handshake message body.

        Structure of ``Finished`` [:rfc:`5246#section-7.4.9`, :rfc:`9846#section-4.5.3`]:

        .. code-block:: text

           struct {
               opaque verify_data[verify_data_length];
           } Finished;

        The cipher suite sets ``verify_data_length``, or the hash of the
        handshake in TLS 1.3, so the whole body is ``verify_data``.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``Finished``.

        .. versionadded:: 1.11.0

        """
        return Data_Finished(verify_data=body)

    def _read_hnd_certificate_url(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                  dtls: 'bool', version: 'int') -> 'Data_CertificateURL | bytes':
        """Read a ``CertificateURL`` handshake message body.

        Structure of ``CertificateURL`` [:rfc:`6066#section-5`]:

        .. code-block:: text

           enum {
               individual_certs(0), pkipath(1), (255)
           } CertChainType;

           struct {
               CertChainType type;
               URLAndHash url_and_hash_list<1..2^16-1>;
           } CertificateURL;

           struct {
               opaque url<1..2^16-1>;
               unint8 padding;
               opaque SHA1Hash[20];
           } URLAndHash;

        It decodes where :meth:`_extension_negotiated` says, but not in DTLS with
        :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, as
        ``dissect_dtls_handshake`` reads it as a ``KeyUpdate``. An empty
        ``url_and_hash_list``, an empty ``url`` and a ``padding`` other than 1
        are reported by :meth:`_conform`; with
        :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, such a ``padding``
        leaves the message its octets, as ``URLAndOptionalHash`` reads it as
        :rfc:`4366#section-3.3`'s ``hash_present``, a count of hashes.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``CertificateURL``, or ``body``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionadded:: 1.11.0

        """
        if not self._extension_negotiated(version, dtls=dtls) or (dtls and self._mimic(_WIRESHARK) == 'refuse'):
            return body
        chain_type = self._read_uint(body, size=1, what='certificate_url.type')
        items_raw, pos = self._read_vector(body, 1, size=2, what='certificate_url.url_and_hash_list')
        if pos != len(body):
            raise ProtocolError(f'{self.alias}: invalid format: certificate_url carries excess octets')
        items = []  # type: list[Data_URLAndHash]
        pos = 0
        while pos < len(items_raw):
            url, pos = self._read_vector(items_raw, pos, size=2, what='certificate_url.url')
            padding = self._read_uint(items_raw, pos, size=1, what='certificate_url.padding')
            sha1_hash = self._read_octets(items_raw, pos + 1, size=_SHA1_HASH_LENGTH, what='certificate_url.SHA1Hash')
            pos += 1 + _SHA1_HASH_LENGTH
            items.append(Data_URLAndHash(url=url, padding=padding, sha1_hash=sha1_hash))
        paddings = [item.padding for item in items if item.padding != _URL_AND_HASH_PADDING]
        if paddings:
            report(f'{self.alias}: invalid format: certificate_url.padding {paddings[0]}, '
                   'which Scapy reads as a count of hashes', refused=None, verdict=self._mimic(('scapy',)),
                   structural=True)
        if not items:
            self._conform('invalid certificate_url.url_and_hash_list: empty')
        if not all(item.url for item in items):
            self._conform('invalid certificate_url.url: empty')
        if paddings:
            self._conform(f'invalid certificate_url.padding: {paddings[0]}, not {_URL_AND_HASH_PADDING}')
        return Data_CertificateURL(type=chain_type, url_and_hash_list=tuple(items))

    def _read_hnd_certificate_status(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                     dtls: 'bool', version: 'int') -> 'Data_CertificateStatus | bytes':
        """Read a ``CertificateStatus`` handshake message body.

        Structure of ``CertificateStatus`` [:rfc:`6066#section-8`]:

        .. code-block:: text

           struct {
               CertificateStatusType status_type;
               select (status_type) {
                   case ocsp: OCSPResponse;
               } response;
           } CertificateStatus;

           opaque OCSPResponse<1..2^24-1>;

        It decodes where :meth:`_extension_negotiated` says, TLS 1.3 and DTLS 1.3
        carrying the status in the ``Certificate`` (:rfc:`9846#section-4.5.1.1`).
        Only ``ocsp`` has a ``response`` structure, as :rfc:`9846` obsoletes
        :rfc:`6961`, which gives ``ocsp_multi`` one, and reserves that value
        (:rfc:`9846#section-11`). So a body of another ``status_type`` stays its
        octets, but with :data:`~pcapkit.utilities.config.MIMIC` at
        ``'wireshark'``, an ``ocsp_multi`` one reads as an ``OCSPResponseList``
        (:rfc:`6961#section-2.2`), as ``tls_dissect_hnd_certificate_status``
        reads it. An empty ``OCSPResponse`` or ``ocsp_response_list`` is reported
        by :meth:`_conform`.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``CertificateStatus``, or ``body``.

        Raises:
            ProtocolError: If ``body`` is malformed, or of a ``status_type`` with
                no ``response`` structure.

        .. versionadded:: 1.11.0

        """
        if not self._extension_negotiated(version, dtls=dtls):
            return body
        status_type = Enum_CertificateStatusType.get(self._read_uint(body, size=1,
                                                                     what='certificate_status.status_type'))
        if status_type == Enum_CertificateStatusType.ocsp:
            response, pos = self._read_vector(body, 1, size=3, what='certificate_status.response')
            if pos != len(body):
                raise ProtocolError(f'{self.alias}: invalid format: certificate_status carries excess octets')
            if not response:
                self._conform('invalid certificate_status.response: empty', flagged_by=_WIRESHARK)
            return Data_CertificateStatus(status_type=status_type, response=response)
        if status_type != Enum_CertificateStatusType.ocsp_multi_RESERVED or self._mimic(_WIRESHARK) != 'refuse':
            raise ProtocolError(f'{self.alias}: invalid format: certificate_status.status_type '
                                f'{int(status_type)} has no response structure')
        what = 'certificate_status.ocsp_response_list'
        responses = self._read_tls_vectors(self._read_whole_vector(body[1:], size=3, what=what), size=3, what=what)
        if not responses:
            self._conform(f'invalid {what}: empty', flagged_by=_WIRESHARK)
        return Data_CertificateStatus(status_type=status_type,
                                      response=Data_OCSPResponseList(ocsp_response_list=responses))

    def _read_hnd_supplemental_data(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                    dtls: 'bool', version: 'int') -> 'Data_SupplementalData | bytes':
        """Read a ``SupplementalData`` handshake message body.

        Structure of ``SupplementalData`` [:rfc:`4680#section-2`]:

        .. code-block:: text

           struct {
                 SupplementalDataEntry supp_data<1..2^24-1>;
              } SupplementalData;

           struct {
                 SupplementalDataType supp_data_type;
                 uint16 supp_data_length;
                 select(SupplementalDataType) { }
              } SupplementalDataEntry;

        It decodes where :meth:`_extension_negotiated` says, but not with
        :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, as
        ``dissect_tls_handshake_full`` reads none and ``dissect_dtls_handshake``
        reads it as a ``KeyUpdate``. Each entry's data is kept as its octets. An
        empty ``supp_data`` is reported by :meth:`_conform`.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``SupplementalData``, or ``body``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionadded:: 1.11.0

        """
        if not self._extension_negotiated(version, dtls=dtls) or self._mimic(_WIRESHARK) == 'refuse':
            return body
        entries_raw = self._read_whole_vector(body, size=3, what='supplemental_data.supp_data')
        entries = []  # type: list[Data_SupplementalDataEntry]
        pos = 0
        while pos < len(entries_raw):
            supp_data_type = self._read_uint(entries_raw, pos, size=2, what='supplemental_data.supp_data_type')
            data, pos = self._read_vector(entries_raw, pos + 2, size=2, what='supplemental_data.supp_data_length')
            entries.append(Data_SupplementalDataEntry(supp_data_type=Enum_SupplementalDataType.get(supp_data_type),
                                                      data=data))
        if not entries:
            self._conform('invalid supplemental_data.supp_data: empty')
        return Data_SupplementalData(supp_data=tuple(entries))

    def _read_hnd_key_update(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                             dtls: 'bool', version: 'int') -> 'Data_KeyUpdate | bytes':
        """Read a TLS 1.3 or DTLS 1.3 ``KeyUpdate`` handshake message body.

        Structure of ``KeyUpdate`` [:rfc:`9846#section-4.7.3`]:

        .. code-block:: text

           enum {
               update_not_requested(0), update_requested(1), (255)
           } KeyUpdateRequest;

           struct {
               KeyUpdateRequest request_update;
           } KeyUpdate;

        Only TLS 1.3 and DTLS 1.3 define the message, whose records carry TLS
        1.2's or DTLS 1.2's legacy version, so one read under an earlier version
        stays its octets. A ``request_update`` other than 0 or 1, which its
        receiver answers with ``illegal_parameter``, is reported by
        :meth:`_conform`.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``KeyUpdate``, or ``body``.

        Raises:
            ProtocolError: If ``body`` is not exactly one octet.

        .. versionadded:: 1.11.0

        """
        if _tls_version(version, dtls=dtls) < _TLSV1_2_VERSION or self._scapy_reads_raw(version):
            return body
        request_update = self._read_uint(body, size=1, what='key_update.request_update')
        if len(body) != 1:
            raise ProtocolError(f'{self.alias}: invalid format: key_update carries excess octets')
        if request_update not in _KEY_UPDATE_REQUESTS:
            self._conform(f'invalid key_update.request_update: {request_update}, neither 0 nor 1')
        return Data_KeyUpdate(request_update=request_update)

    def _read_hnd_compressed_certificate(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                                         dtls: 'bool', version: 'int') -> 'Data_CompressedCertificate | bytes':
        """Read a TLS 1.3 or DTLS 1.3 ``CompressedCertificate`` handshake message body.

        Structure of ``CompressedCertificate`` [:rfc:`8879#section-4`]:

        .. code-block:: text

           struct {
                CertificateCompressionAlgorithm algorithm;
                uint24 uncompressed_length;
                opaque compressed_certificate_message<1..2^24-1>;
           } CompressedCertificate;

        Only TLS 1.3 and DTLS 1.3 define the message (:rfc:`8879#section-3`), whose
        records carry TLS 1.2's or DTLS 1.2's legacy version, so one read under an
        earlier version stays its octets. So does a DTLS one with
        :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, as
        ``dissect_dtls_handshake`` reads none, and a TLS one at ``'scapy'``, as
        Scapy has no class for it. The certificate is kept compressed. An empty
        ``compressed_certificate_message`` is reported by :meth:`_conform`, and
        at ``'wireshark'`` an ``uncompressed_length`` of 0, as
        ``ssl_dissect_hnd_compress_certificate`` flags it.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``CompressedCertificate``, or ``body``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionadded:: 1.11.0

        """
        if (_tls_version(version, dtls=dtls) < _TLSV1_2_VERSION or (dtls and self._mimic(_WIRESHARK) == 'refuse')
                or self._mimic(('scapy',)) == 'refuse'):
            return body
        what = 'compressed_certificate'
        algorithm = self._read_uint(body, size=2, what=f'{what}.algorithm')
        uncompressed_length = self._read_uint(body, 2, size=3, what=f'{what}.uncompressed_length')
        message, pos = self._read_vector(body, 5, size=3, what=f'{what}.compressed_certificate_message')
        if pos != len(body):
            raise ProtocolError(f'{self.alias}: invalid format: {what} carries excess octets')
        if not message:
            self._conform(f'invalid {what}.compressed_certificate_message: empty', flagged_by=_WIRESHARK)
        if not uncompressed_length:
            self._conform(f'invalid {what}.uncompressed_length: 0', flagged_by=_WIRESHARK, refused=None)
        return Data_CompressedCertificate(algorithm=Enum_CertificateCompressionAlgorithm.get(algorithm),
                                          uncompressed_length=uncompressed_length,
                                          compressed_certificate_message=message)

    def _read_hnd_ekt_key(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,  # pylint: disable=unused-argument
                          dtls: 'bool', version: 'int') -> 'Data_EKTKey | bytes':  # pylint: disable=unused-argument
        """Read a DTLS ``EKTKey`` handshake message body.

        Structure of ``EKTKey`` [:rfc:`8870#section-5.2.2`]:

        .. code-block:: text

           struct {
             opaque ekt_key_value<1..256>;
             opaque srtp_master_salt<1..256>;
             uint16 ekt_spi;
             uint24 ekt_ttl;
           } EKTKey;

        Only DTLS-SRTP carries EKT, in each DTLS version (:rfc:`8870#section-5.2.2`),
        so a TLS message stays its octets, and so does any with
        :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, as
        ``dissect_dtls_handshake`` has no ``case`` for it. An empty
        ``ekt_key_value`` or ``srtp_master_salt``, and one over 256 octets, are
        reported by :meth:`_conform`.

        Args:
            msg_type: Handshake message type.
            body: Message body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).

        Returns:
            Decoded ``EKTKey``, or ``body``.

        Raises:
            ProtocolError: If ``body`` is malformed.

        .. versionadded:: 1.11.0

        """
        if not dtls or self._mimic(_WIRESHARK) == 'refuse':
            return body
        key, pos = self._read_vector(body, size=2, what='ekt_key.ekt_key_value')
        salt, pos = self._read_vector(body, pos, size=2, what='ekt_key.srtp_master_salt')
        spi = self._read_uint(body, pos, size=2, what='ekt_key.ekt_spi')
        ttl = self._read_uint(body, pos + 2, size=3, what='ekt_key.ekt_ttl')
        if pos + 5 != len(body):
            raise ProtocolError(f'{self.alias}: invalid format: ekt_key carries excess octets')
        for name, value in (('ekt_key_value', key), ('srtp_master_salt', salt)):
            if not value:
                self._conform(f'invalid ekt_key.{name}: empty')
            elif len(value) > _EKT_KEY_MAX:
                self._conform(f'invalid ekt_key.{name}: longer than {_EKT_KEY_MAX} octets')
        return Data_EKTKey(ekt_key_value=key, srtp_master_salt=salt, ekt_spi=spi, ekt_ttl=ttl)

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

    def _make_ext_max_fragment_length(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                      data: 'Optional[Data_MaxFragmentLength]' = None, *,
                                      msg_type: 'Enum_HandshakeType',
                                      max_fragment_length: 'Optional[int]' = None,
                                      **kwargs: 'Any') -> 'Schema_MaxFragmentLengthExtension':
        """Make a ``max_fragment_length`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            max_fragment_length: ``MaxFragmentLength`` code, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``, or if
                neither ``data`` nor ``max_fragment_length`` is given.

        """
        if data is None and _layout(self, Schema_MaxFragmentLengthExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no max_fragment_length structure '
                                f'for {msg_type!r}')
        length = data.max_fragment_length if data is not None else max_fragment_length
        if length is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] max_fragment_length missing')
        return Schema_MaxFragmentLengthExtension(data=Schema_MaxFragmentLength(max_fragment_length=int(length)))

    def _make_ext_client_certificate_url(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                         data: 'Optional[Data_Empty]' = None, *,
                                         msg_type: 'Enum_HandshakeType',
                                         **kwargs: 'Any') -> 'Schema_ClientCertificateURLExtension':  # pylint: disable=line-too-long
        """Make a ``client_certificate_url`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello`` or ``ServerHello``, or if ``data`` is a structure other than
                an empty one.

        """
        if data is None and _layout(self, Schema_ClientCertificateURLExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no client_certificate_url structure '
                                f'for {msg_type!r}')
        return Schema_ClientCertificateURLExtension(data=_make_empty(self, ext_type, data))

    def _make_ext_trusted_ca_keys(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                  data: 'Optional[Data_TrustedAuthorities | Data_Empty]' = None, *,
                                  msg_type: 'Enum_HandshakeType',
                                  trusted_authorities_list: 'Iterable[Data_TrustedAuthority]' = (),
                                  **kwargs: 'Any') -> 'Schema_TrustedCAKeysExtension':
        """Make a ``trusted_ca_keys`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            trusted_authorities_list: Authorities for a ``ClientHello``, if ``data`` is
                not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, if an authority's identifier does not fit its
                ``IdentifierType``, or if that type is not one the RFC defines,
                but with :envvar:`PCAPKIT_MIMIC` at ``wireshark`` and in a rebuild
                of parsed data (:issue:`3234`).

        """
        if data is None:
            layout = _layout(self, Schema_TrustedCAKeysExtension, msg_type)
            if layout is Schema_TrustedAuthorities:
                data = Data_TrustedAuthorities(trusted_authorities_list=tuple(trusted_authorities_list))
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_TrustedCAKeysExtension(data=Schema_Empty())
        if isinstance(data, Data_TrustedAuthorities):
            items = [_make_trusted_authority(self, ext_type, item) for item in data.trusted_authorities_list]
            return Schema_TrustedCAKeysExtension(data=Schema_TrustedAuthorities(
                length=_items_length(self, items), trusted_authorities_list=items))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no trusted_ca_keys structure '
                            f'for {msg_type!r}')

    def _make_ext_truncated_hmac(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                 data: 'Optional[Data_Empty]' = None, *,
                                 msg_type: 'Enum_HandshakeType',
                                 **kwargs: 'Any') -> 'Schema_TruncatedHMACExtension':
        """Make a ``truncated_hmac`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello`` or ``ServerHello``, or if ``data`` is a structure other than
                an empty one.

        """
        if data is None and _layout(self, Schema_TruncatedHMACExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no truncated_hmac structure '
                                f'for {msg_type!r}')
        return Schema_TruncatedHMACExtension(data=_make_empty(self, ext_type, data))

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

    def _make_ext_user_mapping(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                               data: 'Optional[Data_UserMappingTypeList]' = None, *,
                               msg_type: 'Enum_HandshakeType',
                               user_mapping_types: 'Iterable[int]' = (),
                               **kwargs: 'Any') -> 'Schema_UserMappingExtension':
        """Make a ``user_mapping`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            user_mapping_types: ``UserMappingType`` values, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello`` or ``ServerHello``.
            StructError: If a value does not fit in one octet.

        """
        if data is None and _layout(self, Schema_UserMappingExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no user_mapping structure '
                                f'for {msg_type!r}')
        values = [int(value) for value in (data.user_mapping_types if data is not None else user_mapping_types)]
        return Schema_UserMappingExtension(data=Schema_UserMappingTypeList(
            length=len(values), user_mapping_types=values))

    def _make_ext_client_authz(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                               data: 'Optional[Data_AuthzDataFormats | Data_Empty]' = None, *,
                               msg_type: 'Enum_HandshakeType',
                               authz_format_list: 'Iterable[int]' = (),
                               **kwargs: 'Any') -> 'Schema_ClientAuthzExtension':
        """Make a ``client_authz`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            authz_format_list: ``AuthzDataFormat`` values, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure.
            StructError: If a value does not fit in one octet.

        """
        if data is None:
            layout = _layout(self, Schema_ClientAuthzExtension, msg_type)
            if layout is Schema_AuthzDataFormats:
                data = Data_AuthzDataFormats(authz_format_list=tuple(authz_format_list))
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_ClientAuthzExtension(data=Schema_Empty())
        if isinstance(data, Data_AuthzDataFormats):
            values = [int(value) for value in data.authz_format_list]
            return Schema_ClientAuthzExtension(data=Schema_AuthzDataFormats(
                length=len(values), authz_format_list=values))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no client_authz structure '
                            f'for {msg_type!r}')

    def _make_ext_server_authz(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                               data: 'Optional[Data_AuthzDataFormats | Data_Empty]' = None, *,
                               msg_type: 'Enum_HandshakeType',
                               authz_format_list: 'Iterable[int]' = (),
                               **kwargs: 'Any') -> 'Schema_ServerAuthzExtension':
        """Make a ``server_authz`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            authz_format_list: ``AuthzDataFormat`` values, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure.
            StructError: If a value does not fit in one octet.

        """
        if data is None:
            layout = _layout(self, Schema_ServerAuthzExtension, msg_type)
            if layout is Schema_AuthzDataFormats:
                data = Data_AuthzDataFormats(authz_format_list=tuple(authz_format_list))
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_ServerAuthzExtension(data=Schema_Empty())
        if isinstance(data, Data_AuthzDataFormats):
            values = [int(value) for value in data.authz_format_list]
            return Schema_ServerAuthzExtension(data=Schema_AuthzDataFormats(
                length=len(values), authz_format_list=values))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no server_authz structure '
                            f'for {msg_type!r}')

    def _make_ext_cert_type(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                            data: 'Optional[Data_CertificateTypeList | Data_ScapyCertificateTypeList | Data_CertificateTypeSelection | Data_Empty]' = None, *,  # pylint: disable=line-too-long
                            msg_type: 'Enum_HandshakeType',
                            certificate_types: 'Iterable[int]' = (),
                            certificate_type: 'Optional[int]' = None,
                            **kwargs: 'Any') -> 'Schema_CertTypeExtension':
        """Make a ``cert_type`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            certificate_types: ``CertificateType`` values for a ``ClientHello``, if
                ``data`` is not given.
            certificate_type: ``CertificateType`` selected for a ``ServerHello``,
                if ``data`` is not given, and for any message with
                :envvar:`PCAPKIT_MIMIC` at ``scapy``, where Scapy reads a body of
                one octet as it.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, ``certificate_type`` is missing, or ``data`` is the
                list as Scapy reads it, but with :envvar:`PCAPKIT_MIMIC` at
                ``scapy`` and in a rebuild of parsed data (:issue:`3234`).
            StructError: If a value does not fit in one octet.

        """
        if data is None:
            layout = _layout(self, Schema_CertTypeExtension, msg_type)
            if layout is Schema_ScapyCertificateTypeList and certificate_type is None:
                data = Data_ScapyCertificateTypeList(certificate_types=tuple(certificate_types))
            elif layout is Schema_CertificateTypeList:
                data = Data_CertificateTypeList(certificate_types=tuple(certificate_types))
            elif layout in (Schema_CertificateTypeSelection, Schema_ScapyCertificateTypeList) and certificate_type is not None:  # pylint: disable=line-too-long
                data = Data_CertificateTypeSelection(certificate_type=certificate_type)
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_CertTypeExtension(data=Schema_Empty())
        if isinstance(data, Data_CertificateTypeList):
            values = [int(value) for value in data.certificate_types]
            return Schema_CertTypeExtension(data=Schema_CertificateTypeList(
                length=len(values), certificate_types=values))
        if isinstance(data, Data_ScapyCertificateTypeList) and (
                constructing.get() == 'data'
                or _layout(self, Schema_CertTypeExtension, msg_type) is Schema_ScapyCertificateTypeList):
            values = [int(value) for value in data.certificate_types]
            return Schema_CertTypeExtension(data=Schema_ScapyCertificateTypeList(
                length=len(values), certificate_types=values))
        if isinstance(data, Data_CertificateTypeSelection):
            return Schema_CertTypeExtension(data=Schema_CertificateTypeSelection(
                certificate_type=int(data.certificate_type)))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no cert_type structure '
                            f'for {msg_type!r}')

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

    def _make_ext_srp(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                      data: 'Optional[Data_SRPIdentity]' = None, *,
                      msg_type: 'Enum_HandshakeType',
                      identity: 'bytes' = b'',
                      **kwargs: 'Any') -> 'Schema_SRPExtension':
        """Make a ``srp`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            identity: ``srp_I``, the user name, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello``.

        """
        if data is None and _layout(self, Schema_SRPExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no srp structure '
                                f'for {msg_type!r}')
        value = bytes(data.identity if data is not None else identity)
        return Schema_SRPExtension(data=Schema_SRPIdentity(length=len(value), identity=value))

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

    def _make_ext_use_srtp(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                           data: 'Optional[Data_UseSRTPData | Data_Empty]' = None, *,
                           msg_type: 'Enum_HandshakeType',
                           protection_profiles: 'Iterable[int]' = (), srtp_mki: 'bytes' = b'',
                           **kwargs: 'Any') -> 'Schema_UseSRTPExtension':
        """Make a ``use_srtp`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            protection_profiles: ``SRTPProtectionProfile`` values, each its two octets
                as an integer, if ``data`` is not given.
            srtp_mki: ``srtp_mki``, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure.
            StructError: If a profile does not fit in two octets.

        """
        if data is None:
            layout = _layout(self, Schema_UseSRTPExtension, msg_type)
            if layout is Schema_UseSRTPData:
                data = Data_UseSRTPData(protection_profiles=tuple(protection_profiles), srtp_mki=srtp_mki)
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_UseSRTPExtension(data=Schema_Empty())
        if isinstance(data, Data_UseSRTPData):
            profiles = [int(profile) for profile in data.protection_profiles]
            mki = bytes(data.srtp_mki)
            return Schema_UseSRTPExtension(data=Schema_UseSRTPData(
                protection_profiles_length=2 * len(profiles), protection_profiles=profiles,
                mki_length=len(mki), srtp_mki=mki))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no use_srtp structure '
                            f'for {msg_type!r}')

    def _make_ext_heartbeat(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                            data: 'Optional[Data_HeartbeatMode]' = None, *,
                            msg_type: 'Enum_HandshakeType',
                            mode: 'Optional[int]' = None,
                            **kwargs: 'Any') -> 'Schema_HeartbeatExtension':
        """Make a ``heartbeat`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            mode: ``HeartbeatMode``, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``, or if
                neither ``data`` nor ``mode`` is given.

        """
        if data is None and _layout(self, Schema_HeartbeatExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no heartbeat structure '
                                f'for {msg_type!r}')
        mode = data.mode if data is not None else mode
        if mode is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] mode missing')
        return Schema_HeartbeatExtension(data=Schema_HeartbeatMode(mode=int(mode)))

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

    def _make_ext_client_certificate_type(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                          data: 'Optional[Data_ClientCertificateTypeList | Data_ClientCertificateTypeSelection | Data_Empty]' = None, *,  # pylint: disable=line-too-long
                                          msg_type: 'Enum_HandshakeType',
                                          client_certificate_types: 'Iterable[int]' = (),
                                          client_certificate_type: 'Optional[int]' = None,
                                          **kwargs: 'Any') -> 'Schema_ClientCertificateTypeExtension':  # pylint: disable=line-too-long
        """Make a ``client_certificate_type`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            client_certificate_types: ``CertificateType`` values for a ``ClientHello``, if
                ``data`` is not given.
            client_certificate_type: ``CertificateType`` selected for a ``ServerHello`` or ``EncryptedExtensions``,
                if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, or ``client_certificate_type`` is missing.
            StructError: If a value does not fit in one octet.

        """
        if data is None:
            layout = _layout(self, Schema_ClientCertificateTypeExtension, msg_type)
            if layout is Schema_ClientCertificateTypeList:
                data = Data_ClientCertificateTypeList(client_certificate_types=tuple(client_certificate_types))
            elif layout is Schema_ClientCertificateTypeSelection and client_certificate_type is not None:
                data = Data_ClientCertificateTypeSelection(client_certificate_type=client_certificate_type)
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_ClientCertificateTypeExtension(data=Schema_Empty())
        if isinstance(data, Data_ClientCertificateTypeList):
            values = [int(value) for value in data.client_certificate_types]
            return Schema_ClientCertificateTypeExtension(data=Schema_ClientCertificateTypeList(
                length=len(values), client_certificate_types=values))
        if isinstance(data, Data_ClientCertificateTypeSelection):
            return Schema_ClientCertificateTypeExtension(data=Schema_ClientCertificateTypeSelection(
                client_certificate_type=int(data.client_certificate_type)))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no client_certificate_type structure '
                            f'for {msg_type!r}')

    def _make_ext_server_certificate_type(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                          data: 'Optional[Data_ServerCertificateTypeList | Data_ServerCertificateTypeSelection | Data_Empty]' = None, *,  # pylint: disable=line-too-long
                                          msg_type: 'Enum_HandshakeType',
                                          server_certificate_types: 'Iterable[int]' = (),
                                          server_certificate_type: 'Optional[int]' = None,
                                          **kwargs: 'Any') -> 'Schema_ServerCertificateTypeExtension':  # pylint: disable=line-too-long
        """Make a ``server_certificate_type`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            server_certificate_types: ``CertificateType`` values for a ``ClientHello``, if
                ``data`` is not given.
            server_certificate_type: ``CertificateType`` selected for a ``ServerHello`` or ``EncryptedExtensions``,
                if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, or ``server_certificate_type`` is missing.
            StructError: If a value does not fit in one octet.

        """
        if data is None:
            layout = _layout(self, Schema_ServerCertificateTypeExtension, msg_type)
            if layout is Schema_ServerCertificateTypeList:
                data = Data_ServerCertificateTypeList(server_certificate_types=tuple(server_certificate_types))
            elif layout is Schema_ServerCertificateTypeSelection and server_certificate_type is not None:
                data = Data_ServerCertificateTypeSelection(server_certificate_type=server_certificate_type)
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_ServerCertificateTypeExtension(data=Schema_Empty())
        if isinstance(data, Data_ServerCertificateTypeList):
            values = [int(value) for value in data.server_certificate_types]
            return Schema_ServerCertificateTypeExtension(data=Schema_ServerCertificateTypeList(
                length=len(values), server_certificate_types=values))
        if isinstance(data, Data_ServerCertificateTypeSelection):
            return Schema_ServerCertificateTypeExtension(data=Schema_ServerCertificateTypeSelection(
                server_certificate_type=int(data.server_certificate_type)))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no server_certificate_type structure '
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

    def _make_ext_encrypt_then_mac(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                   data: 'Optional[Data_Empty]' = None, *,
                                   msg_type: 'Enum_HandshakeType',
                                   **kwargs: 'Any') -> 'Schema_EncryptThenMACExtension':
        """Make a ``encrypt_then_mac`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello`` or ``ServerHello``, or if ``data`` is a structure other than
                an empty one.

        """
        if data is None and _layout(self, Schema_EncryptThenMACExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no encrypt_then_mac structure '
                                f'for {msg_type!r}')
        return Schema_EncryptThenMACExtension(data=_make_empty(self, ext_type, data))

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

    def _make_ext_token_binding(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                data: 'Optional[Data_TokenBindingParameters | Data_Empty]' = None, *,  # pylint: disable=line-too-long
                                msg_type: 'Enum_HandshakeType',
                                major: 'int' = 1, minor: 'int' = 0, key_parameters_list: 'Iterable[int]' = (),  # pylint: disable=line-too-long
                                **kwargs: 'Any') -> 'Schema_TokenBindingExtension':
        """Make a ``token_binding`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            major: ``major`` of the ``token_binding_version``, if ``data`` is not given.
            minor: ``minor`` of the ``token_binding_version``, if ``data`` is not given.
            key_parameters_list: ``TokenBindingKeyParameters`` values, if ``data`` is
                not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure.
            StructError: If a value does not fit in one octet.

        """
        if data is None:
            layout = _layout(self, Schema_TokenBindingExtension, msg_type)
            if layout is Schema_TokenBindingParameters:
                data = Data_TokenBindingParameters(major=major, minor=minor,
                                                   key_parameters_list=tuple(key_parameters_list))
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_TokenBindingExtension(data=Schema_Empty())
        if isinstance(data, Data_TokenBindingParameters):
            values = [int(value) for value in data.key_parameters_list]
            return Schema_TokenBindingExtension(data=Schema_TokenBindingParameters(
                major=int(data.major), minor=int(data.minor), length=len(values), key_parameters_list=values))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no token_binding structure '
                            f'for {msg_type!r}')

    def _make_ext_cached_info(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                              data: 'Optional[Data_CachedInformationClient | Data_CachedInformationServer]' = None, *,  # pylint: disable=line-too-long
                              msg_type: 'Enum_HandshakeType',
                              cached_info: 'Iterable[Data_CachedObject | int]' = (),
                              **kwargs: 'Any') -> 'Schema_CachedInfoExtension':
        """Make a ``cached_info`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            cached_info: The client's objects for a ``ClientHello``, or the
                ``CachedInformationType`` values for a ``ServerHello`` or
                ``EncryptedExtensions``, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure.
            StructError: If a value does not fit in its field.

        """
        if data is None:
            layout = _layout(self, Schema_CachedInfoExtension, msg_type)
            if layout is Schema_CachedInformationClient:
                data = Data_CachedInformationClient(cached_info=tuple(cast('Iterable[Data_CachedObject]', cached_info)))
            elif layout is Schema_CachedInformationServer:
                data = Data_CachedInformationServer(cached_info=tuple(cast('Iterable[int]', cached_info)))
        if isinstance(data, Data_CachedInformationClient):
            objects = [Schema_CachedObject(type=int(item.type), length=len(item.hash_value), hash_value=item.hash_value)
                       for item in data.cached_info]
            return Schema_CachedInfoExtension(data=Schema_CachedInformationClient(
                length=_items_length(self, objects), cached_info=objects))
        if isinstance(data, Data_CachedInformationServer):
            codes = [int(value) for value in data.cached_info]
            return Schema_CachedInfoExtension(data=Schema_CachedInformationServer(length=len(codes), cached_info=codes))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no cached_info structure '
                            f'for {msg_type!r}')

    def _make_ext_tls_lts(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                          data: 'Optional[Data_Empty]' = None, *,
                          msg_type: 'Enum_HandshakeType',
                          **kwargs: 'Any') -> 'Schema_TLSLTSExtension':
        """Make a ``tls_lts`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello`` or ``ServerHello``, or if ``data`` is a structure other than
                an empty one.

        """
        if data is None and _layout(self, Schema_TLSLTSExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no tls_lts structure '
                                f'for {msg_type!r}')
        return Schema_TLSLTSExtension(data=_make_empty(self, ext_type, data))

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

    def _make_ext_pwd_protect(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                              data: 'Optional[Data_PwdName]' = None, *,
                              msg_type: 'Enum_HandshakeType',
                              pwd_name: 'bytes' = b'',
                              **kwargs: 'Any') -> 'Schema_PwdProtectExtension':
        """Make a ``pwd_protect`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            pwd_name: The name of the password, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello``.

        """
        if data is None and _layout(self, Schema_PwdProtectExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no pwd_protect structure '
                                f'for {msg_type!r}')
        value = bytes(data.pwd_name if data is not None else pwd_name)
        return Schema_PwdProtectExtension(data=Schema_PwdName(length=len(value), pwd_name=value))

    def _make_ext_pwd_clear(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                            data: 'Optional[Data_PwdName]' = None, *,
                            msg_type: 'Enum_HandshakeType',
                            pwd_name: 'bytes' = b'',
                            **kwargs: 'Any') -> 'Schema_PwdClearExtension':
        """Make a ``pwd_clear`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            pwd_name: The name of the password, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello``.

        """
        if data is None and _layout(self, Schema_PwdClearExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no pwd_clear structure '
                                f'for {msg_type!r}')
        value = bytes(data.pwd_name if data is not None else pwd_name)
        return Schema_PwdClearExtension(data=Schema_PwdName(length=len(value), pwd_name=value))

    def _make_ext_password_salt(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                data: 'Optional[Data_PasswordSalt]' = None, *,
                                msg_type: 'Enum_HandshakeType',
                                pwd_salt: 'bytes' = b'',
                                **kwargs: 'Any') -> 'Schema_PasswordSaltExtension':
        """Make a ``password_salt`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            pwd_salt: The salt of the password, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``HelloRetryRequest``.

        """
        if data is None and _layout(self, Schema_PasswordSaltExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no password_salt structure '
                                f'for {msg_type!r}')
        value = bytes(data.pwd_salt if data is not None else pwd_salt)
        return Schema_PasswordSaltExtension(data=Schema_PasswordSalt(length=len(value), pwd_salt=value))

    def _make_ext_ticket_pinning(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                 data: 'Optional[Data_PinningTicketClient | Data_PinningTicketServer]' = None, *,  # pylint: disable=line-too-long
                                 msg_type: 'Enum_HandshakeType',
                                 ticket: 'Iterable[bytes]' = (), proof: 'Iterable[bytes]' = (), lifetime: 'Optional[int]' = None,  # pylint: disable=line-too-long
                                 **kwargs: 'Any') -> 'Schema_TicketPinningExtension':
        """Make a ``ticket_pinning`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            ticket: ``pinning_ticket`` values, if ``data`` is not given.
            proof: ``pinning_proof`` values for an ``EncryptedExtensions``, if ``data``
                is not given.
            lifetime: Seconds the server commits to accept the ticket for, for an
                ``EncryptedExtensions``, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, or ``lifetime`` is missing.

        """
        if data is None:
            layout = _layout(self, Schema_TicketPinningExtension, msg_type)
            if layout is Schema_PinningTicketClient:
                data = Data_PinningTicketClient(ticket=tuple(ticket))
            elif layout is Schema_PinningTicketServer and lifetime is not None:
                data = Data_PinningTicketServer(proof=tuple(proof), ticket=tuple(ticket), lifetime=lifetime)
        if isinstance(data, Data_PinningTicketClient):
            tickets = [_make_opaque(Schema_Opaque16, item) for item in data.ticket]
            return Schema_TicketPinningExtension(data=Schema_PinningTicketClient(
                length=_items_length(self, tickets), ticket=tickets))
        if isinstance(data, Data_PinningTicketServer):
            proofs = [_make_opaque(Schema_Opaque8, item) for item in data.proof]
            tickets = [_make_opaque(Schema_Opaque16, item) for item in data.ticket]
            return Schema_TicketPinningExtension(data=Schema_PinningTicketServer(
                proof_length=_items_length(self, proofs), proof=proofs, ticket_length=_items_length(self, tickets),
                ticket=tickets, lifetime=int(data.lifetime)))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no ticket_pinning structure '
                            f'for {msg_type!r}')

    def _make_ext_tls_cert_with_extern_psk(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                           data: 'Optional[Data_Empty]' = None, *,
                                           msg_type: 'Enum_HandshakeType',
                                           **kwargs: 'Any') -> 'Schema_TLSCertWithExternPSKExtension':  # pylint: disable=line-too-long
        """Make a ``tls_cert_with_extern_psk`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello`` or ``ServerHello``, or if ``data`` is a structure other than
                an empty one.

        """
        if data is None and _layout(self, Schema_TLSCertWithExternPSKExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no tls_cert_with_extern_psk structure '
                                f'for {msg_type!r}')
        return Schema_TLSCertWithExternPSKExtension(data=_make_empty(self, ext_type, data))

    def _make_ext_delegated_credential(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                       data: 'Optional[Data_SignatureSchemeList | Data_DelegatedCredential]' = None, *,  # pylint: disable=line-too-long
                                       msg_type: 'Enum_HandshakeType',
                                       supported_signature_algorithms: 'Iterable[int]' = (), cred: 'Optional[Data_Credential]' = None,  # pylint: disable=line-too-long
                                       algorithm: 'Optional[int]' = None, signature: 'bytes' = b'',
                                       **kwargs: 'Any') -> 'Schema_DelegatedCredentialExtension':
        """Make a ``delegated_credential`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            supported_signature_algorithms: ``SignatureScheme`` values for a
                ``ClientHello`` or ``CertificateRequest``, if ``data`` is not given.
            cred: The credential for a ``Certificate``, if ``data`` is not given.
            algorithm: ``SignatureScheme`` of ``signature``, if ``data`` is not given.
            signature: The delegation signature, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, or ``cred`` or ``algorithm`` is missing.

        """
        if data is None:
            layout = _layout(self, Schema_DelegatedCredentialExtension, msg_type)
            if layout is Schema_SignatureSchemeList:
                data = Data_SignatureSchemeList(supported_signature_algorithms=tuple(supported_signature_algorithms))
            elif layout is Schema_DelegatedCredential and cred is not None and algorithm is not None:
                data = Data_DelegatedCredential(cred=cred, algorithm=algorithm, signature=signature)
        if isinstance(data, Data_SignatureSchemeList):
            schemes = [int(value) for value in data.supported_signature_algorithms]
            return Schema_DelegatedCredentialExtension(data=Schema_SignatureSchemeList(
                length=2 * len(schemes), supported_signature_algorithms=schemes))
        if isinstance(data, Data_DelegatedCredential):
            key, value = bytes(data.cred.asn1_subject_public_key_info), bytes(data.signature)
            return Schema_DelegatedCredentialExtension(data=Schema_DelegatedCredential(
                valid_time=int(data.cred.valid_time), dc_cert_verify_algorithm=int(data.cred.dc_cert_verify_algorithm),
                asn1_subject_public_key_info_length=len(key), asn1_subject_public_key_info=key,
                algorithm=int(data.algorithm), signature_length=len(value), signature=value))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no delegated_credential structure '
                            f'for {msg_type!r}')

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

    def _make_ext_tlmsp(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                        data: 'Optional[Data_TLMSPClient | Data_TLMSPServer]' = None, *,
                        msg_type: 'Enum_HandshakeType',
                        tlmsp_version: 'int' = _TLMSP_VERSION,
                        tlmsp_cipher_suites: 'Iterable[int]' = (),
                        server_anon: 'int' = _TLMSP_FALSE,
                        hbh_id: 'bytes' = bytes(_TLMSP_ID_LENGTH),
                        previous_entity_id: 'int' = _TLMSP_CLIENT,
                        discovery_ack: 'int' = _TLMSP_FALSE,
                        hs_id: 'Optional[bytes]' = None,
                        pre_discovery: 'Optional[bytes]' = None,
                        ml_d: 'Optional[Iterable[Data_TLMSPMiddleboxInfo]]' = None,
                        supported_sig_algs: 'Iterable[int]' = (),
                        client_address: 'Optional[Data_TLMSPAddress]' = None,
                        server_address: 'Optional[Data_TLMSPAddress]' = None,
                        is_client_resumption_req: 'int' = _TLMSP_FALSE,
                        resumption_hs_id: 'Optional[bytes]' = None,
                        context_list: 'Optional[Iterable[Data_TLMSPContextDescription]]' = None,
                        ml_i: 'Iterable[Data_TLMSPMiddleboxInfo]' = (),
                        **kwargs: 'Any') -> 'Schema_TLMSPExtension':
        """Make a ``TLMSP`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise, and
        the keyword arguments are its fields, as the data model has them; a
        ``ServerHello``'s takes ``hs_id`` and ``supported_sig_algs`` but none of
        a client's ``previous_entity_id``, ``discovery_ack``, ``pre_discovery`` or
        ``ml_d``.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            tlmsp_version: ``tlmsp_version``, ``{1, 1}`` by default, the version
                ETSI TS 103 523-2 V1.2.1 clause 4.3.5 defines.
            tlmsp_cipher_suites: TLMSP cipher suites.
            server_anon: ``server_anon``.
            hbh_id: ``HopID``.
            previous_entity_id: The entity forwarding a ``ClientHello``, the
                client's by default.
            discovery_ack: A client's ``discovery_ack``.
            hs_id: ``HandshakeID``, a server's, or a client's where
                ``discovery_ack`` is true.
            pre_discovery: A client's ``pre_discovery``, where ``discovery_ack`` is
                true.
            ml_d: A client's ``ml_d``, where ``discovery_ack`` is true.
            supported_sig_algs: A server's ``supported_sig_algs``.
            client_address: The client's ``Address``.
            server_address: The server's ``Address``.
            is_client_resumption_req: ``is_client_resumption_req``.
            resumption_hs_id: ``HandshakeID`` of the session resumed, where
                ``is_client_resumption_req`` is true.
            context_list: ``ContextList``, where ``is_client_resumption_req`` is
                false.
            ml_i: ``ml_i``.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, if an address is missing, or if a field does not
                fit the structure its ``select`` values name, as a value the
                specification does not define for one, an ID of other than
                4 octets, or a field present where the structure has none.
            StructError: If a value does not fit in its field.

        """
        if data is None:
            layout = _layout(self, Schema_TLMSPExtension, msg_type)
            if layout is not None and (client_address is None or server_address is None):
                raise ProtocolError(f'{self.alias}: [Extension {ext_type}] TLMSP takes a client_address and '
                                    'a server_address')
            common = {
                'tlmsp_version': tlmsp_version, 'tlmsp_cipher_suites': tuple(tlmsp_cipher_suites),
                'server_anon': server_anon, 'hbh_id': hbh_id, 'client_address': client_address,
                'server_address': server_address, 'is_client_resumption_req': is_client_resumption_req,
                'resumption_hs_id': resumption_hs_id,
                'context_list': None if context_list is None else tuple(context_list), 'ml_i': tuple(ml_i),
            }  # type: dict[str, Any]
            if layout is Schema_TLMSPClient:
                data = Data_TLMSPClient(previous_entity_id=previous_entity_id, discovery_ack=discovery_ack,
                                        hs_id=hs_id, pre_discovery=pre_discovery,
                                        ml_d=None if ml_d is None else tuple(ml_d), **common)
            elif layout is Schema_TLMSPServer:
                data = Data_TLMSPServer(hs_id=bytes(_TLMSP_ID_LENGTH) if hs_id is None else hs_id,
                                        supported_sig_algs=tuple(supported_sig_algs), **common)
        if isinstance(data, (Data_TLMSPClient, Data_TLMSPServer)):
            return Schema_TLMSPExtension(data=_make_tlmsp(self, ext_type, data))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no TLMSP structure '
                            f'for {msg_type!r}')

    def _make_ext_tlmsp_proxying(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                 data: 'Optional[Data_TLMSPHandshakeID]' = None, *,
                                 msg_type: 'Enum_HandshakeType',
                                 hs_id: 'bytes' = bytes(_TLMSP_ID_LENGTH),
                                 **kwargs: 'Any') -> 'Schema_TLMSPProxyingExtension':
        """Make a ``TLMSP_proxying`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            hs_id: ``HandshakeID``, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, or if the ``HandshakeID`` is not 4 octets.

        """
        if data is None and _layout(self, Schema_TLMSPProxyingExtension, msg_type) is Schema_TLMSPHandshakeID:
            data = Data_TLMSPHandshakeID(hs_id=hs_id)
        if isinstance(data, Data_TLMSPHandshakeID):
            return Schema_TLMSPProxyingExtension(data=Schema_TLMSPHandshakeID(
                hs_id=_tlmsp_id(self, ext_type, data.hs_id, 'hs_id')))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no TLMSP_proxying structure '
                            f'for {msg_type!r}')

    def _make_ext_tlmsp_delegate(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                 data: 'Optional[Data_TLMSPDelegateToken]' = None, *,
                                 msg_type: 'Enum_HandshakeType',
                                 hs_id: 'bytes' = bytes(_TLMSP_ID_LENGTH),
                                 token_value: 'bytes' = b'',
                                 **kwargs: 'Any') -> 'Schema_TLMSPDelegateExtension':
        """Make a ``TLMSP_delegate`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            hs_id: ``HandshakeID``, if ``data`` is not given.
            token_value: The token, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, or if the ``HandshakeID`` is not 4 octets.
            StructError: If the token is longer than 255 octets.

        """
        if data is None and _layout(self, Schema_TLMSPDelegateExtension, msg_type) is Schema_TLMSPDelegateToken:
            data = Data_TLMSPDelegateToken(hs_id=hs_id, token_value=token_value)
        if isinstance(data, Data_TLMSPDelegateToken):
            return Schema_TLMSPDelegateExtension(data=Schema_TLMSPDelegateToken(
                hs_id=_tlmsp_id(self, ext_type, data.hs_id, 'hs_id'), token_length=len(data.token_value),
                token_value=data.token_value))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no TLMSP_delegate structure '
                            f'for {msg_type!r}')

    def _make_ext_supported_ekt_ciphers(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                        data: 'Optional[Data_SupportedEKTCiphers | Data_SelectedEKTCipher]' = None, *,  # pylint: disable=line-too-long
                                        msg_type: 'Enum_HandshakeType',
                                        supported_ciphers: 'Iterable[int]' = (),
                                        selected_cipher: 'Optional[int]' = None,
                                        **kwargs: 'Any') -> 'Schema_SupportedEKTCiphersExtension':
        """Make a ``supported_ekt_ciphers`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            supported_ciphers: ``EKTCipherType`` values for a ``ClientHello``, if
                ``data`` is not given.
            selected_cipher: ``EKTCipherType`` selected for a ``ServerHello`` or ``EncryptedExtensions``,
                if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, or ``selected_cipher`` is missing.
            StructError: If a value does not fit in one octet.

        """
        if data is None:
            layout = _layout(self, Schema_SupportedEKTCiphersExtension, msg_type)
            if layout is Schema_SupportedEKTCiphers:
                data = Data_SupportedEKTCiphers(supported_ciphers=tuple(supported_ciphers))
            elif layout is Schema_SelectedEKTCipher and selected_cipher is not None:
                data = Data_SelectedEKTCipher(selected_cipher=selected_cipher)
        if isinstance(data, Data_SupportedEKTCiphers):
            values = [int(value) for value in data.supported_ciphers]
            return Schema_SupportedEKTCiphersExtension(data=Schema_SupportedEKTCiphers(
                length=len(values), supported_ciphers=values))
        if isinstance(data, Data_SelectedEKTCipher):
            return Schema_SupportedEKTCiphersExtension(data=Schema_SelectedEKTCipher(
                selected_cipher=int(data.selected_cipher)))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no supported_ekt_ciphers structure '
                            f'for {msg_type!r}')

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

    def _make_ext_certificate_authorities(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                          data: 'Optional[Data_CertificateAuthorities]' = None, *,
                                          msg_type: 'Enum_HandshakeType',
                                          authorities: 'Iterable[bytes]' = (),
                                          **kwargs: 'Any') -> 'Schema_CertificateAuthoritiesExtension':  # pylint: disable=line-too-long
        """Make a ``certificate_authorities`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            authorities: DER-encoded ``DistinguishedName`` values, if ``data`` is not
                given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello`` or ``CertificateRequest``.

        """
        if data is None and _layout(self, Schema_CertificateAuthoritiesExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no certificate_authorities structure '
                                f'for {msg_type!r}')
        values = data.authorities if data is not None else authorities
        names = [_make_opaque(Schema_Opaque16, item) for item in values]
        return Schema_CertificateAuthoritiesExtension(data=Schema_CertificateAuthorities(
            length=_items_length(self, names), authorities=names))

    def _make_ext_oid_filters(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                              data: 'Optional[Data_OIDFilterExtension]' = None, *,
                              msg_type: 'Enum_HandshakeType',
                              filters: 'Iterable[Data_OIDFilter]' = (),
                              **kwargs: 'Any') -> 'Schema_OIDFiltersExtension':
        """Make an ``oid_filters`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            filters: The filters, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``CertificateRequest``.

        """
        if data is None and _layout(self, Schema_OIDFiltersExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no oid_filters structure '
                                f'for {msg_type!r}')
        items = []  # type: list[Schema_OIDFilter]
        for item in (data.filters if data is not None else filters):
            oid, values = bytes(item.certificate_extension_oid), bytes(item.certificate_extension_values)
            items.append(Schema_OIDFilter(certificate_extension_oid_length=len(oid), certificate_extension_oid=oid,
                                          certificate_extension_values_length=len(values),
                                          certificate_extension_values=values))
        return Schema_OIDFiltersExtension(data=Schema_OIDFilterExtension(
            length=_items_length(self, items), filters=items))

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

    def _make_ext_signature_algorithms_cert(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                            data: 'Optional[Data_SignatureSchemeList]' = None, *,
                                            msg_type: 'Enum_HandshakeType',
                                            supported_signature_algorithms: 'Iterable[int]' = (),
                                            **kwargs: 'Any') -> 'Schema_SignatureAlgorithmsCertExtension':  # pylint: disable=line-too-long
        """Make a ``signature_algorithms_cert`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            supported_signature_algorithms: ``SignatureScheme`` values, if ``data`` is
                not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello`` or ``CertificateRequest``.
            StructError: If a value does not fit in two octets.

        """
        if data is None and _layout(self, Schema_SignatureAlgorithmsCertExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no signature_algorithms_cert structure '
                                f'for {msg_type!r}')
        schemes = [int(value) for value in (data.supported_signature_algorithms if data is not None
                                               else supported_signature_algorithms)]
        return Schema_SignatureAlgorithmsCertExtension(data=Schema_SignatureSchemeList(
            length=2 * len(schemes), supported_signature_algorithms=schemes))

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

    def _make_ext_transparency_info(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                    data: 'Optional[Data_TransItemList | Data_Empty]' = None, *,
                                    msg_type: 'Enum_HandshakeType',
                                    trans_item_list: 'Optional[Iterable[bytes]]' = None,
                                    **kwargs: 'Any') -> 'Schema_TransparencyInfoExtension':
        """Make a ``transparency_info`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise; a
        server's message omits the list where ``trans_item_list`` is left out,
        as it should with no items, and sends an empty one where it is empty
        (:rfc:`9162#section-6.5`).

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            trans_item_list: ``SerializedTransItem`` octet strings for a
                ``ServerHello``, ``Certificate`` or ``CertificateRequest``, if ``data``
                is not given; :data:`None` omits the list.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure.

        """
        if data is None:
            layout = _layout(self, Schema_TransparencyInfoExtension, msg_type)
            if layout is Schema_TransItemList and trans_item_list is not None:
                data = Data_TransItemList(trans_item_list=tuple(trans_item_list))
            elif layout is not None:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_TransparencyInfoExtension(data=Schema_Empty())
        if isinstance(data, Data_TransItemList):
            made = [_make_opaque(Schema_Opaque16, item) for item in data.trans_item_list]
            return Schema_TransparencyInfoExtension(data=Schema_TransItemList(
                length=_items_length(self, made), trans_item_list=made))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no transparency_info structure '
                            f'for {msg_type!r}')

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

    def _make_ext_external_id_hash(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                   data: 'Optional[Data_ExternalIdentityHash]' = None, *,
                                   msg_type: 'Enum_HandshakeType',
                                   binding_hash: 'bytes' = b'',
                                   **kwargs: 'Any') -> 'Schema_ExternalIdHashExtension':
        """Make a ``external_id_hash`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            binding_hash: SHA-256 hash of the identity assertion, or none, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``.

        """
        if data is None and _layout(self, Schema_ExternalIdHashExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no external_id_hash structure '
                                f'for {msg_type!r}')
        value = bytes(data.binding_hash if data is not None else binding_hash)
        return Schema_ExternalIdHashExtension(data=Schema_ExternalIdentityHash(length=len(value), binding_hash=value))

    def _make_ext_external_session_id(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                      data: 'Optional[Data_ExternalSessionId]' = None, *,
                                      msg_type: 'Enum_HandshakeType',
                                      session_id: 'bytes' = b'',
                                      **kwargs: 'Any') -> 'Schema_ExternalSessionIdExtension':
        """Make a ``external_session_id`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            session_id: The ``tls-id`` of the session description, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions``.

        """
        if data is None and _layout(self, Schema_ExternalSessionIdExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no external_session_id structure '
                                f'for {msg_type!r}')
        value = bytes(data.session_id if data is not None else session_id)
        return Schema_ExternalSessionIdExtension(data=Schema_ExternalSessionId(length=len(value), session_id=value))

    def _make_ext_ticket_request(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                 data: 'Optional[Data_ClientTicketRequest | Data_ServerTicketRequestHint]' = None, *,  # pylint: disable=line-too-long
                                 msg_type: 'Enum_HandshakeType',
                                 new_session_count: 'Optional[int]' = None, resumption_count: 'Optional[int]' = None,  # pylint: disable=line-too-long
                                 expected_count: 'Optional[int]' = None,
                                 **kwargs: 'Any') -> 'Schema_TicketRequestExtension':
        """Make a ``ticket_request`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            new_session_count: Tickets wanted for a new connection, for a
                ``ClientHello``, if ``data`` is not given.
            resumption_count: Tickets wanted for a resumed connection, for a
                ``ClientHello``, if ``data`` is not given.
            expected_count: Tickets the server expects to send, for an
                ``EncryptedExtensions``, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, or a count it needs is missing.

        """
        if data is None:
            layout = _layout(self, Schema_TicketRequestExtension, msg_type)
            if layout is Schema_ClientTicketRequest and new_session_count is not None and resumption_count is not None:
                data = Data_ClientTicketRequest(new_session_count=new_session_count, resumption_count=resumption_count)
            elif layout is Schema_ServerTicketRequestHint and expected_count is not None:
                data = Data_ServerTicketRequestHint(expected_count=expected_count)
        if isinstance(data, Data_ClientTicketRequest):
            return Schema_TicketRequestExtension(data=Schema_ClientTicketRequest(
                new_session_count=int(data.new_session_count), resumption_count=int(data.resumption_count)))
        if isinstance(data, Data_ServerTicketRequestHint):
            return Schema_TicketRequestExtension(data=Schema_ServerTicketRequestHint(
                expected_count=int(data.expected_count)))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no ticket_request structure '
                            f'for {msg_type!r}')

    def _make_ext_dnssec_chain(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                               data: 'Optional[Data_DnssecChainClient | Data_DnssecChainServer]' = None, *,  # pylint: disable=line-too-long
                               msg_type: 'Enum_HandshakeType',
                               port_number: 'Optional[int]' = None, ext_support_lifetime: 'Optional[int]' = None,  # pylint: disable=line-too-long
                               authentication_chain: 'bytes' = b'', prefixed: 'bool' = True,
                               **kwargs: 'Any') -> 'Schema_DnssecChainExtension':
        """Make a ``dnssec_chain`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            port_number: ``PortNumber``, for a ``ClientHello``, if ``data`` is not given.
            ext_support_lifetime: ``ExtSupportLifetime``, in hours, for a
                ``ServerHello`` or ``Certificate``, if ``data`` is not given.
            authentication_chain: ``AuthenticationChain``, for a ``ServerHello`` or
                ``Certificate``, if ``data`` is not given.
            prefixed: Whether ``authentication_chain`` is led by its two-octet
                length (:rfc:`9102#section-2.3`), rather than bare
                (:rfc:`9102#appendix-A.1`), if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, ``port_number`` or ``ext_support_lifetime`` is
                missing, or a bare ``authentication_chain`` opens with two
                octets giving the length of the rest, which would read back as
                led by its length.

        """
        if data is None:
            layout = _layout(self, Schema_DnssecChainExtension, msg_type)
            if layout is Schema_DnssecChainClient and port_number is not None:
                data = Data_DnssecChainClient(port_number=port_number)
            elif layout is Schema_DnssecChainServer and ext_support_lifetime is not None:
                data = Data_DnssecChainServer(ext_support_lifetime=ext_support_lifetime,
                                              authentication_chain=authentication_chain, prefixed=prefixed)
        if isinstance(data, Data_DnssecChainClient):
            return Schema_DnssecChainExtension(data=Schema_DnssecChainClient(port_number=int(data.port_number)))
        if isinstance(data, Data_DnssecChainServer):
            chain = bytes(data.authentication_chain)
            if not data.prefixed and len(chain) >= 2 and int.from_bytes(chain[:2], 'big') == len(chain) - 2:
                raise ProtocolError(f'{self.alias}: [Extension {ext_type}] a bare AuthenticationChain opening '
                                    'with the length of the rest reads back as led by its length')
            return Schema_DnssecChainExtension(data=Schema_DnssecChainServer(
                ext_support_lifetime=int(data.ext_support_lifetime), length=len(chain) if data.prefixed else None,
                authentication_chain=chain))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no dnssec_chain structure '
                            f'for {msg_type!r}')

    def _make_ext_sequence_number_encryption_algorithms(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                                        data: 'Optional[Data_SupportedSeqNumEncAlgs | Data_SelectedSeqNumEncAlg]' = None, *,  # pylint: disable=line-too-long
                                                        msg_type: 'Enum_HandshakeType',
                                                        supported_algs: 'Iterable[int]' = (),
                                                        selected_alg: 'Optional[int]' = None,
                                                        **kwargs: 'Any') -> 'Schema_SequenceNumberEncryptionAlgorithmsExtension':  # pylint: disable=line-too-long
        """Make a ``sequence_number_encryption_algorithms`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            supported_algs: ``SeqNumEncAlgs`` values for a ``ClientHello``, if
                ``data`` is not given.
            selected_alg: ``SeqNumEncAlgs`` selected for a ``ServerHello`` or
                ``HelloRetryRequest``, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure, or ``selected_alg`` is missing.
            StructError: If a value does not fit in three octets.

        """
        if data is None:
            layout = _layout(self, Schema_SequenceNumberEncryptionAlgorithmsExtension, msg_type)
            if layout is Schema_SupportedSeqNumEncAlgs:
                data = Data_SupportedSeqNumEncAlgs(supported_algs=tuple(supported_algs))
            elif layout is Schema_SelectedSeqNumEncAlg and selected_alg is not None:
                data = Data_SelectedSeqNumEncAlg(selected_alg=selected_alg)
        if isinstance(data, Data_SupportedSeqNumEncAlgs):
            values = [int(value) for value in data.supported_algs]
            return Schema_SequenceNumberEncryptionAlgorithmsExtension(data=Schema_SupportedSeqNumEncAlgs(
                length=len(values) * 3, supported_algs=values))
        if isinstance(data, Data_SelectedSeqNumEncAlg):
            return Schema_SequenceNumberEncryptionAlgorithmsExtension(data=Schema_SelectedSeqNumEncAlg(
                selected_alg=int(data.selected_alg)))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no sequence_number_encryption_algorithms '
                            f'structure for {msg_type!r}')

    def _make_ext_rrc(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                      data: 'Optional[Data_Empty]' = None, *,
                      msg_type: 'Enum_HandshakeType',
                      **kwargs: 'Any') -> 'Schema_RRCExtension':
        """Make a ``rrc`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a DTLS ``ClientHello`` or ``ServerHello``, or if ``data`` is a structure other than
                an empty one.

        """
        if data is None and _layout(self, Schema_RRCExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no rrc structure '
                                f'for {msg_type!r}')
        return Schema_RRCExtension(data=_make_empty(self, ext_type, data))

    def _make_ext_tls_flags(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                            data: 'Optional[Data_FlagExtensions]' = None, *,
                            msg_type: 'Enum_HandshakeType',
                            flags: 'bytes' = b'',
                            **kwargs: 'Any') -> 'Schema_TLSFlagsExtension':
        """Make a ``tls_flags`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            flags: The flags, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure.
            StructError: If the flags are longer than 255 octets.

        """
        if data is None and _layout(self, Schema_TLSFlagsExtension, msg_type) is Schema_FlagExtensions:
            data = Data_FlagExtensions(flags=flags)
        if isinstance(data, Data_FlagExtensions):
            return Schema_TLSFlagsExtension(data=Schema_FlagExtensions(length=len(data.flags), flags=data.flags))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no tls_flags structure '
                            f'for {msg_type!r}')

    def _make_ext_dane_clientid(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                data: 'Optional[Data_ClientName]' = None, *,
                                msg_type: 'Enum_HandshakeType',
                                client_name: 'bytes' = b'',
                                **kwargs: 'Any') -> 'Schema_DaneClientIdExtension':
        """Make a ``dane_clientid`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            client_name: Owner name of the client's TLSA record, empty for a
                ``CertificateRequest``, if ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure.
            StructError: If the name is longer than 255 octets.

        """
        if data is None and _layout(self, Schema_DaneClientIdExtension, msg_type) is Schema_ClientName:
            data = Data_ClientName(client_name=client_name)
        if isinstance(data, Data_ClientName):
            return Schema_DaneClientIdExtension(data=Schema_ClientName(length=len(data.client_name),
                                                                       client_name=data.client_name))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no dane_clientid structure '
                            f'for {msg_type!r}')

    def _make_ext_trust_anchors(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                data: 'Optional[Data_RequestedTrustAnchorList | Data_AvailableTrustAnchorList | Data_Empty]' = None, *,  # pylint: disable=line-too-long
                                msg_type: 'Enum_HandshakeType',
                                trust_anchors: 'Iterable[bytes]' = (),
                                **kwargs: 'Any') -> 'Schema_TrustAnchorsExtension':
        """Make a ``trust_anchors`` extension.

        ``data`` decides the structure when given, ``msg_type`` otherwise.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            trust_anchors: ``TrustAnchorID`` values for a ``ClientHello``,
                ``CertificateRequest`` or ``EncryptedExtensions``, if ``data`` is
                not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If neither ``data`` nor ``msg_type`` names a
                structure.
            StructError: If an ID is longer than 255 octets.

        """
        if data is None:
            layout = _layout(self, Schema_TrustAnchorsExtension, msg_type)
            if layout is Schema_RequestedTrustAnchorList:
                data = Data_RequestedTrustAnchorList(trust_anchors=tuple(trust_anchors))
            elif layout is Schema_AvailableTrustAnchorList:
                data = Data_AvailableTrustAnchorList(trust_anchors=tuple(trust_anchors))
            elif layout is Schema_Empty:
                data = Data_Empty()
        if isinstance(data, Data_Empty):
            return Schema_TrustAnchorsExtension(data=Schema_Empty())
        if isinstance(data, (Data_RequestedTrustAnchorList, Data_AvailableTrustAnchorList)):
            items = [_make_opaque(Schema_Opaque8, item) for item in data.trust_anchors]
            klass = Schema_AvailableTrustAnchorList if isinstance(data, Data_AvailableTrustAnchorList) \
                else Schema_RequestedTrustAnchorList
            return Schema_TrustAnchorsExtension(data=klass(length=_items_length(self, items), trust_anchors=items))
        raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no trust_anchors structure '
                            f'for {msg_type!r}')

    def _make_ext_ech_outer_extensions(self, ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                                       data: 'Optional[Data_OuterExtensions]' = None, *,
                                       msg_type: 'Enum_HandshakeType',
                                       outer_extensions: 'Iterable[Enum_ExtensionType | int]' = (),
                                       **kwargs: 'Any') -> 'Schema_ECHOuterExtensionsExtension':
        """Make an ``ech_outer_extensions`` extension.

        Args:
            ext_type: Extension type.
            data: Decoded ``extension_data``.
            msg_type: Handshake message carrying the extension.
            outer_extensions: Types of the copied extensions, members or codes, if
                ``data`` is not given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed ``extension_data`` schema.

        Raises:
            ProtocolError: If ``data`` is not given for a message other than
                a ``ClientHello``, or if a type is not an :class:`int` that fits in
                two octets.

        """
        if data is None and _layout(self, Schema_ECHOuterExtensionsExtension, msg_type) is None:
            raise ProtocolError(f'{self.alias}: [Extension {ext_type}] no ech_outer_extensions structure '
                                f'for {msg_type!r}')
        codes = _make_codes(self, data.outer_extensions if data is not None else outer_extensions, Enum_ExtensionType,
                            size=2, name='ech_outer_extensions.outer_extension')
        return Schema_ECHOuterExtensionsExtension(data=Schema_OuterExtensions(
            length=2 * len(codes), outer_extensions=codes))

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

    def _make_hnd_unknown(self, msg_type: 'Enum_HandshakeType', data: 'Data_HandshakeBody', *,  # pylint: disable=unused-argument
                          dtls: 'bool', version: 'int') -> 'bytes':
        """Make the body of a handshake message type with no registered constructor.

        Args:
            msg_type: Handshake message type.
            data: Decoded message body, which this type has no structure to write.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Raises:
            ProtocolError: Always; pass the body's octets instead.

        .. versionadded:: 1.11.0

        """
        raise ProtocolError(f'{self.alias}: [Handshake {msg_type}] no constructor for '
                            f'{type(data).__name__}; pass the raw octets instead')

    def _make_hnd_hello_request(self, msg_type: 'Enum_HandshakeType', data: 'Data_HelloRequest', *,  # pylint: disable=unused-argument
                                dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a ``HelloRequest`` handshake message body -- the inverse of
        :meth:`_read_hnd_hello_request`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``HelloRequest``.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body, no octets.

        Raises:
            ProtocolError: If ``data`` is not a ``HelloRequest``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_HelloRequest)
        return b''

    def _make_hnd_client_hello(self, msg_type: 'Enum_HandshakeType', data: 'Data_ClientHello', *,  # pylint: disable=unused-argument
                               dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Encode a ``ClientHello`` handshake message body -- the inverse of
        :meth:`_read_hnd_client_hello`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``ClientHello``, whose ``cipher_suites`` given as
                :obj:`bytes` are written as they are.
            dtls: Whether this is a DTLS ``ClientHello``, i.e. whether to
                write the ``cookie`` field.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``ClientHello``.

        .. versionchanged:: 1.11.0

           Renamed from ``_make_tls_client_hello`` (:issue:`2969`).

        """
        self._check_hnd_body(msg_type, data, Data_ClientHello)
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

    def _make_hnd_server_hello(self, msg_type: 'Enum_HandshakeType', data: 'Data_ServerHello', *,  # pylint: disable=unused-argument
                               dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Encode a ``ServerHello`` handshake message body -- the inverse of
        :meth:`_read_hnd_server_hello`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``ServerHello``.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``ServerHello``.

        .. versionchanged:: 1.11.0

           Renamed from ``_make_tls_server_hello`` (:issue:`2969`).

        """
        self._check_hnd_body(msg_type, data, Data_ServerHello)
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

    def _make_hnd_hello_verify_request(self, msg_type: 'Enum_HandshakeType', data: 'Data_HelloVerifyRequest', *,  # pylint: disable=unused-argument
                                       dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a DTLS ``HelloVerifyRequest`` handshake message body -- the inverse
        of :meth:`_read_hnd_hello_verify_request`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``HelloVerifyRequest``.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``HelloVerifyRequest``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_HelloVerifyRequest)
        return self._make_pack(int(data.server_version), size=2) + self._make_vector(data.cookie, size=1)

    def _make_hnd_new_session_ticket(self, msg_type: 'Enum_HandshakeType',  # pylint: disable=unused-argument
                                     data: 'Data_NewSessionTicket | Data_NewSessionTicket13', *,
                                     dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a ``NewSessionTicket`` handshake message body -- the inverse of
        :meth:`_read_hnd_new_session_ticket`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``NewSessionTicket``, whose type picks the structure.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``NewSessionTicket``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_NewSessionTicket, Data_NewSessionTicket13)
        if isinstance(data, Data_NewSessionTicket):
            return self._make_pack(data.ticket_lifetime_hint, size=4) + self._make_vector(data.ticket, size=2)
        return (self._make_uints((data.ticket_lifetime, data.ticket_age_add), size=4)
                + self._make_vector(data.ticket_nonce, size=1) + self._make_vector(data.ticket, size=2)
                + self._make_vector(self._make_tls_extensions(data.extensions, msg_type=msg_type), size=2))

    def _make_hnd_end_of_early_data(self, msg_type: 'Enum_HandshakeType', data: 'Data_EndOfEarlyData', *,  # pylint: disable=unused-argument
                                    dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a TLS 1.3 ``EndOfEarlyData`` handshake message body -- the inverse of
        :meth:`_read_hnd_end_of_early_data`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``EndOfEarlyData``.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body, no octets.

        Raises:
            ProtocolError: If ``data`` is not an ``EndOfEarlyData``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_EndOfEarlyData)
        return b''

    def _make_hnd_encrypted_extensions(self, msg_type: 'Enum_HandshakeType', data: 'Data_EncryptedExtensions', *,  # pylint: disable=unused-argument
                                       dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Encode an ``EncryptedExtensions`` handshake message body -- the
        inverse of :meth:`_read_hnd_encrypted_extensions`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``EncryptedExtensions``.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not an ``EncryptedExtensions``.

        .. versionchanged:: 1.11.0

           Renamed from ``_make_tls_encrypted_extensions`` (:issue:`2969`).

        """
        self._check_hnd_body(msg_type, data, Data_EncryptedExtensions)
        return self._make_vector(self._make_tls_extensions(data.extensions, msg_type=msg_type), size=2)

    def _make_hnd_request_connection_id(self, msg_type: 'Enum_HandshakeType', data: 'Data_RequestConnectionId', *,  # pylint: disable=unused-argument
                                        dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a DTLS 1.3 ``RequestConnectionId`` handshake message body -- the
        inverse of :meth:`_read_hnd_request_connection_id`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``RequestConnectionId``.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``RequestConnectionId``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_RequestConnectionId)
        return self._make_pack(data.num_cids, size=1)

    def _make_hnd_new_connection_id(self, msg_type: 'Enum_HandshakeType', data: 'Data_NewConnectionId', *,  # pylint: disable=unused-argument
                                    dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a DTLS 1.3 ``NewConnectionId`` handshake message body -- the inverse
        of :meth:`_read_hnd_new_connection_id`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``NewConnectionId``.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``NewConnectionId``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_NewConnectionId)
        return self._make_tls_vectors(data.cids, size=1, outer=2) + self._make_pack(int(data.usage), size=1)

    def _make_hnd_certificate(self, msg_type: 'Enum_HandshakeType', data: 'Data_Certificate | Data_Certificate13', *,  # pylint: disable=unused-argument
                              dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a ``Certificate`` handshake message body -- the inverse of
        :meth:`_read_hnd_certificate`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``Certificate``, whose type picks the structure.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``Certificate``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_Certificate, Data_Certificate13)
        if isinstance(data, Data_Certificate):
            return self._make_tls_vectors(data.certificate_list, size=3, outer=3)
        entries = bytearray()
        for entry in data.certificate_list:
            entries += self._make_vector(entry.cert_data, size=3)
            entries += self._make_vector(self._make_tls_extensions(entry.extensions, msg_type=msg_type), size=2)
        return self._make_vector(data.certificate_request_context, size=1) + self._make_vector(bytes(entries), size=3)

    def _make_hnd_server_key_exchange(self, msg_type: 'Enum_HandshakeType', data: 'Data_ServerKeyExchange', *,  # pylint: disable=unused-argument
                                      dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a ``ServerKeyExchange`` handshake message body -- the inverse of
        :meth:`_read_hnd_server_key_exchange`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``ServerKeyExchange``, whose fields of :data:`None` are
                not written, and whose ``params``' type picks their structure.
                ``signed_params`` is written as :meth:`_make_tls_signed` writes it.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``ServerKeyExchange``.

        .. versionadded:: 1.12.0

        """
        self._check_hnd_body(msg_type, data, Data_ServerKeyExchange)
        out = b'' if data.psk_identity_hint is None else self._make_vector(data.psk_identity_hint, size=2)
        params = data.params
        if isinstance(params, Data_ServerDHParams):
            out += b''.join(self._make_vector(value, size=2) for value in (params.dh_p, params.dh_g, params.dh_ys))
        elif params is not None:
            out += (self._make_pack(_NAMED_CURVE, size=1) + self._make_pack(int(params.named_curve), size=2)
                    + self._make_vector(params.public, size=1))
        if data.signature is not None:
            out += self._make_tls_signed(data.algorithm, data.signature)
        return out

    def _make_hnd_certificate_request(self, msg_type: 'Enum_HandshakeType',  # pylint: disable=unused-argument
                                      data: 'Data_CertificateRequest | Data_CertificateRequest13', *,
                                      dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a ``CertificateRequest`` handshake message body -- the inverse of
        :meth:`_read_hnd_certificate_request`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``CertificateRequest``, whose type picks the structure,
                and whose ``supported_signature_algorithms`` of :data:`None` is
                not written.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``CertificateRequest``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_CertificateRequest, Data_CertificateRequest13)
        if isinstance(data, Data_CertificateRequest13):
            return (self._make_vector(data.certificate_request_context, size=1)
                    + self._make_vector(self._make_tls_extensions(data.extensions, msg_type=msg_type), size=2))
        out = self._make_vector(self._make_uints(data.certificate_types, size=1), size=1)
        if data.supported_signature_algorithms is not None:
            out += self._make_vector(self._make_uints(data.supported_signature_algorithms, size=2), size=2)
        return out + self._make_tls_vectors(data.certificate_authorities, size=2, outer=2)

    def _make_hnd_server_hello_done(self, msg_type: 'Enum_HandshakeType', data: 'Data_ServerHelloDone', *,  # pylint: disable=unused-argument
                                    dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a ``ServerHelloDone`` handshake message body -- the inverse of
        :meth:`_read_hnd_server_hello_done`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``ServerHelloDone``.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body, no octets.

        Raises:
            ProtocolError: If ``data`` is not a ``ServerHelloDone``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_ServerHelloDone)
        return b''

    def _make_hnd_certificate_verify(self, msg_type: 'Enum_HandshakeType', data: 'Data_CertificateVerify', *,  # pylint: disable=unused-argument
                                     dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a ``CertificateVerify`` handshake message body -- the inverse of
        :meth:`_read_hnd_certificate_verify`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``CertificateVerify``, whose ``algorithm`` of
                :data:`None` is not written.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``CertificateVerify``.

        .. versionadded:: 1.11.0

        .. versionchanged:: 1.11.1

           Writes an SSL 3.0 ``signature``'s length with
           :data:`~pcapkit.utilities.config.MIMIC` unset or ``'dpkt'`` too
           (:issue:`3675`).

        """
        self._check_hnd_body(msg_type, data, Data_CertificateVerify)
        algorithm = b'' if data.algorithm is None else self._make_pack(int(data.algorithm), size=2)
        return algorithm + self._make_vector(data.signature, size=2)

    def _make_hnd_client_key_exchange(self, msg_type: 'Enum_HandshakeType', data: 'Data_ClientKeyExchange', *,  # pylint: disable=unused-argument
                                      dtls: 'bool', version: 'int') -> 'bytes':
        """Make a ``ClientKeyExchange`` handshake message body -- the inverse of
        :meth:`_read_hnd_client_key_exchange`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``ClientKeyExchange``, whose fields of :data:`None` are
                not written, nor its ``pre_master_secret``'s length in SSL 3.0.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``ClientKeyExchange``.

        .. versionadded:: 1.12.0

        """
        self._check_hnd_body(msg_type, data, Data_ClientKeyExchange)
        out = b'' if data.psk_identity is None else self._make_vector(data.psk_identity, size=2)
        if data.pre_master_secret is not None:
            if _tls_version(version, dtls=dtls) < _TLSV1_0_VERSION:
                out += bytes(data.pre_master_secret)
            else:
                out += self._make_vector(data.pre_master_secret, size=2)
        if data.dh_yc is not None:
            out += self._make_vector(data.dh_yc, size=2)
        if data.ecdh_yc is not None:
            out += self._make_vector(data.ecdh_yc, size=1)
        return out

    def _make_hnd_client_certificate_request(self, msg_type: 'Enum_HandshakeType',  # pylint: disable=unused-argument
                                             data: 'Data_ClientCertificateRequest', *,
                                             dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a ``ClientCertificateRequest`` handshake message body -- the inverse of
        :meth:`_read_hnd_client_certificate_request`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``ClientCertificateRequest``.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``ClientCertificateRequest``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_ClientCertificateRequest)
        return (self._make_vector(data.certificate_request_context, size=1)
                + self._make_vector(self._make_tls_extensions(data.extensions, msg_type=msg_type), size=2))

    def _make_hnd_finished(self, msg_type: 'Enum_HandshakeType', data: 'Data_Finished', *,  # pylint: disable=unused-argument
                           dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a ``Finished`` handshake message body -- the inverse of
        :meth:`_read_hnd_finished`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``Finished``.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body, its ``verify_data``.

        Raises:
            ProtocolError: If ``data`` is not a ``Finished``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_Finished)
        return bytes(data.verify_data)

    def _make_hnd_certificate_url(self, msg_type: 'Enum_HandshakeType', data: 'Data_CertificateURL', *,  # pylint: disable=unused-argument
                                  dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a ``CertificateURL`` handshake message body -- the inverse of
        :meth:`_read_hnd_certificate_url`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``CertificateURL``.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``CertificateURL``, or a
                ``sha1_hash`` is not 20 octets.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_CertificateURL)
        items = bytearray()
        for item in data.url_and_hash_list:
            if len(item.sha1_hash) != _SHA1_HASH_LENGTH:
                raise ProtocolError(f'{self.alias}: [Handshake {msg_type}] certificate_url.SHA1Hash of '
                                    f'{len(item.sha1_hash)} octets, not {_SHA1_HASH_LENGTH}')
            items += self._make_vector(item.url, size=2) + self._make_pack(int(item.padding), size=1)
            items += bytes(item.sha1_hash)
        return self._make_pack(int(data.type), size=1) + self._make_vector(bytes(items), size=2)

    def _make_hnd_certificate_status(self, msg_type: 'Enum_HandshakeType', data: 'Data_CertificateStatus', *,  # pylint: disable=unused-argument
                                     dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a ``CertificateStatus`` handshake message body -- the inverse of
        :meth:`_read_hnd_certificate_status`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``CertificateStatus``, whose ``status_type`` is a
                :class:`~pcapkit.const.tls.certificate_status_type.CertificateStatusType`
                or its code.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``CertificateStatus``, or holds no
                ``response`` its ``status_type`` writes: octets for ``ocsp``, an
                ``OCSPResponseList`` for ``ocsp_multi``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_CertificateStatus)
        code = self._make_index(data.status_type, Enum_CertificateStatusType, bits=8,
                                name='certificate_status.status_type')
        if code == Enum_CertificateStatusType.ocsp and isinstance(data.response, bytes):
            return self._make_pack(int(code), size=1) + self._make_vector(data.response, size=3)
        if code == Enum_CertificateStatusType.ocsp_multi_RESERVED and isinstance(data.response, Data_OCSPResponseList):
            return (self._make_pack(int(code), size=1)
                    + self._make_tls_vectors(data.response.ocsp_response_list, size=3, outer=3))
        raise ProtocolError(f'{self.alias}: [Handshake {msg_type}] no response structure for '
                            f'status type {int(code)}')

    def _make_hnd_supplemental_data(self, msg_type: 'Enum_HandshakeType', data: 'Data_SupplementalData', *,  # pylint: disable=unused-argument
                                    dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a ``SupplementalData`` handshake message body -- the inverse of
        :meth:`_read_hnd_supplemental_data`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``SupplementalData``, whose entries' ``supp_data_type`` is a
                :class:`~pcapkit.const.tls.supplemental_data_type.SupplementalDataType`
                or its code.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``SupplementalData``, or a
                ``supp_data_type`` is not a member or :class:`int` code of 16 bits.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_SupplementalData)
        entries = b''.join(
            self._make_pack(int(self._make_index(entry.supp_data_type, Enum_SupplementalDataType, bits=16,
                                                 name='supplemental_data.supp_data_type')), size=2)
            + self._make_vector(entry.data, size=2) for entry in data.supp_data)
        return self._make_vector(entries, size=3)

    def _make_hnd_key_update(self, msg_type: 'Enum_HandshakeType', data: 'Data_KeyUpdate', *,  # pylint: disable=unused-argument
                             dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a TLS 1.3 or DTLS 1.3 ``KeyUpdate`` handshake message body -- the
        inverse of :meth:`_read_hnd_key_update`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``KeyUpdate``.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``KeyUpdate``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_KeyUpdate)
        return self._make_pack(int(data.request_update), size=1)

    def _make_hnd_compressed_certificate(self, msg_type: 'Enum_HandshakeType',  # pylint: disable=unused-argument
                                         data: 'Data_CompressedCertificate', *,
                                         dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a TLS 1.3 or DTLS 1.3 ``CompressedCertificate`` handshake message body --
        the inverse of :meth:`_read_hnd_compressed_certificate`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``CompressedCertificate``, whose ``algorithm`` is a
                :class:`~pcapkit.const.tls.certificate_compression_algorithm.CertificateCompressionAlgorithm`
                or its code.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not a ``CompressedCertificate``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_CompressedCertificate)
        algorithm = self._make_index(data.algorithm, Enum_CertificateCompressionAlgorithm, bits=16,
                                     name='compressed_certificate.algorithm')
        return (self._make_pack(int(algorithm), size=2) + self._make_pack(data.uncompressed_length, size=3)
                + self._make_vector(data.compressed_certificate_message, size=3))

    def _make_hnd_ekt_key(self, msg_type: 'Enum_HandshakeType', data: 'Data_EKTKey', *,  # pylint: disable=unused-argument
                          dtls: 'bool', version: 'int') -> 'bytes':  # pylint: disable=unused-argument
        """Make a DTLS ``EKTKey`` handshake message body -- the inverse of
        :meth:`_read_hnd_ekt_key`.

        Args:
            msg_type: Handshake message type.
            data: Decoded ``EKTKey``.
            dtls: Whether this is a DTLS message.
            version: The version the message is made under
                (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded message body.

        Raises:
            ProtocolError: If ``data`` is not an ``EKTKey``.

        .. versionadded:: 1.11.0

        """
        self._check_hnd_body(msg_type, data, Data_EKTKey)
        return (self._make_vector(data.ekt_key_value, size=2) + self._make_vector(data.srtp_master_salt, size=2)
                + self._make_pack(data.ekt_spi, size=2) + self._make_pack(data.ekt_ttl, size=3))

    def _check_hnd_body(self, msg_type: 'Enum_HandshakeType', data: 'Any', *kinds: 'type') -> 'None':
        """Refuse a handshake message body its type's constructor cannot write.

        Args:
            msg_type: Handshake message type.
            data: Decoded message body.
            *kinds: The data models the constructor writes.

        Raises:
            ProtocolError: If ``data`` is none of ``kinds``.

        .. versionadded:: 1.11.0

        """
        if not isinstance(data, kinds):
            raise ProtocolError(f'{self.alias}: [Handshake {msg_type}] no constructor for {type(data).__name__}')

    def _read_tls_vectors(self, data: 'bytes', *, size: 'int', what: 'str') -> 'tuple[bytes, ...]':
        """Decode a vector of opaque vectors, each with a ``size``-octet length.

        Args:
            data: The outer vector's octets, its own length already read.
            size: Octets of each item's length.
            what: Field name for an error.

        Returns:
            Each item's octets, in order.

        Raises:
            ProtocolError: If an item runs past the end of ``data``.

        .. versionadded:: 1.11.0

        """
        items = []  # type: list[bytes]
        pos = 0
        while pos < len(data):
            item, pos = self._read_vector(data, pos, size=size, what=what)
            items.append(item)
        return tuple(items)

    def _make_tls_vectors(self, items: 'Iterable[bytes]', *, size: 'int', outer: 'int') -> 'bytes':
        """Encode a vector of opaque vectors -- the inverse of :meth:`_read_tls_vectors`.

        Args:
            items: Each item's octets.
            size: Octets of each item's length.
            outer: Octets of the outer vector's length.

        Returns:
            The outer vector, its length included.

        .. versionadded:: 1.11.0

        """
        return self._make_vector(b''.join(self._make_vector(item, size=size) for item in items), size=outer)

    def _read_tls_signed(self, body: 'bytes', pos: 'int', *, dtls: 'bool', version: 'int',
                         what: 'str') -> 'tuple[Optional[int], bytes, int]':
        """Read a ``digitally-signed`` element of a handshake message.

        From TLS 1.2 and DTLS 1.2 on, it is a ``SignatureAndHashAlgorithm`` and an
        ``opaque<0..2^16-1>`` signature (:rfc:`5246#section-4.7`), and before them
        the signature alone (:rfc:`4346#section-4.7`). SSL 3.0's has the length
        too, as OpenSSL 1.0.2's ``ssl3_get_key_exchange`` (:file:`ssl/s3_clnt.c`)
        reads one: the RFC gives a ``digitally-signed`` element no encoding.

        Args:
            body: Message body.
            pos: Offset of the element in ``body``.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under.
            what: Name of the message, for an error.

        Returns:
            The ``SignatureAndHashAlgorithm``, or :data:`None` before TLS 1.2 and
            DTLS 1.2, the signature, and the offset past it.

        Raises:
            ProtocolError: If the element runs past the end of ``body``.

        .. versionadded:: 1.12.0

        """
        algorithm = None  # type: Optional[int]
        if _tls_version(version, dtls=dtls) >= _TLSV1_2_VERSION:
            algorithm = self._read_uint(body, pos, size=2, what=f'{what}.algorithm')
            pos += 2
        signature, pos = self._read_vector(body, pos, size=2, what=f'{what}.signature')
        return algorithm, signature, pos

    def _make_tls_signed(self, algorithm: 'Optional[int]', signature: 'bytes') -> 'bytes':
        """Make a ``digitally-signed`` element -- the inverse of :meth:`_read_tls_signed`.

        Args:
            algorithm: ``SignatureAndHashAlgorithm``, not written where :data:`None`.
            signature: Signature.

        Returns:
            Encoded element.

        .. versionadded:: 1.12.0

        """
        out = b'' if algorithm is None else self._make_pack(int(algorithm), size=2)
        return out + self._make_vector(signature, size=2)

    def _key_exchange(self, version: 'int', *, dtls: 'bool') -> 'Optional[str]':
        """The key exchange a ``ServerKeyExchange`` or ``ClientKeyExchange`` is read by.

        It is that of :attr:`_cipher_suite`, the cipher suite a ``ServerHello``
        before the message in its record selects, or else the parse's
        :class:`TLSContext` holds, as :data:`_KEY_EXCHANGE_SUITES` names it. SSL
        3.0 defines the ``rsa`` and finite-field Diffie-Hellman ones alone
        (:rfc:`6101#section-5.6.3`), the others extend TLS from TLS 1.0 on,
        and TLS 1.3 and DTLS 1.3 reserve both types (:rfc:`9846#appendix-B.3`).
        With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, an ARIA
        suite gives none (:data:`_ARIA_SUITES`), and at ``'scapy'``, in a TLS
        record, a suite :data:`_SCAPY_KEY_EXCHANGE_SUITES` leaves out.

        Args:
            version: The version the message is read or made under.
            dtls: Whether this is a DTLS message.

        Returns:
            The key exchange, or :data:`None` where neither names a suite, the
            suite is none of :data:`_KEY_EXCHANGE_SUITES` or one the engine reads
            neither message of, or ``version`` defines no such key exchange.

        .. versionadded:: 1.12.0

        """
        suite = self._cipher_suite
        kind = None if suite is None else _KEY_EXCHANGES.get(suite)
        tls_version = _tls_version(version, dtls=dtls)
        if kind is None or tls_version >= _TLS13_VERSION:
            return None
        if tls_version < _TLSV1_0_VERSION and kind not in _SSL30_KEY_EXCHANGES:
            return None
        if suite in _ARIA_SUITES and self._mimic(_WIRESHARK) == 'refuse':
            return None
        if suite not in _SCAPY_KEY_EXCHANGE_SUITES and self._mimic(('scapy',)) == 'refuse':
            return None
        return kind

    def _tls_context(self) -> 'Optional[TLSContext]':
        """The parse's :class:`TLSContext`, looked up as ``TLS`` from a TLS and a DTLS record alike.

        Returns:
            The context, or :data:`None` where the parse was given none.

        .. versionadded:: 1.12.0

        """
        registry = self._exctx
        return None if registry is None else registry.match(TLSContext.protocol(), TLSContext)

    def _learn_cipher_suite(self, content: 'Any') -> 'None':
        """Set the parse's :class:`TLSContext` to the suite of the last ``ServerHello``
        in ``content`` that is no ``HelloRetryRequest``, before the next record is read.

        Args:
            content: Decoded record content.

        .. versionadded:: 1.12.0

        """
        context = self._tls_context()
        if context is None or not isinstance(content, tuple):
            return
        for message in content:
            body = getattr(message, 'body', None)
            if isinstance(body, Data_ServerHello) and _hello_type(body.random) == Enum_HandshakeType.server_hello:
                context.negotiate(body.cipher_suite)

    def _read_tls_dh_params(self, body: 'bytes', pos: 'int') -> 'tuple[Data_ServerDHParams, int]':
        """Read the ``ServerDHParams`` of a ``ServerKeyExchange``
        (:meth:`_read_hnd_server_key_exchange`).

        Args:
            body: Message body.
            pos: Offset of the parameters in ``body``.

        Returns:
            The parameters, and the offset past them.

        Raises:
            ProtocolError: If a vector runs past the end of ``body``.

        .. versionadded:: 1.12.0

        """
        dh_p, pos = self._read_vector(body, pos, size=2, what='server_key_exchange.dh_p')
        dh_g, pos = self._read_vector(body, pos, size=2, what='server_key_exchange.dh_g')
        dh_ys, pos = self._read_vector(body, pos, size=2, what='server_key_exchange.dh_Ys')
        return Data_ServerDHParams(dh_p=dh_p, dh_g=dh_g, dh_ys=dh_ys), pos

    def _read_tls_ecdh_params(self, body: 'bytes', pos: 'int') -> 'tuple[Data_ServerECDHParams, int]':
        """Read the ``ServerECDHParams`` of a ``ServerKeyExchange``
        (:meth:`_read_hnd_server_key_exchange`).

        Args:
            body: Message body.
            pos: Offset of the parameters in ``body``.

        Returns:
            The parameters, and the offset past them.

        Raises:
            ProtocolError: If they run past the end of ``body``, or their
                ``curve_type`` is not ``named_curve``.

        .. versionadded:: 1.12.0

        """
        curve_type = self._read_uint(body, pos, size=1, what='server_key_exchange.curve_type')
        if curve_type != _NAMED_CURVE:
            raise ProtocolError(f'{self.alias}: invalid format: server_key_exchange.curve_type {curve_type}, '
                                f'not named_curve ({_NAMED_CURVE})')
        named_curve = self._read_uint(body, pos + 1, size=2, what='server_key_exchange.namedcurve')
        public, pos = self._read_vector(body, pos + 3, size=1, what='server_key_exchange.point')
        return Data_ServerECDHParams(named_curve=named_curve, public=public), pos

    def _scapy_reads_raw(self, version: 'int') -> 'bool':
        """Whether Scapy 2.8.0 reads a TLS 1.3-only handshake message as octets.

        ``_tls_handshake_cls`` reads a message under its session's TLS version
        before TLS 1.3, and has no class for an ``EndOfEarlyData`` or a
        ``KeyUpdate``, which ``_tls13_handshake_cls`` alone reads.

        Args:
            version: The version the message is read under.

        Returns:
            Whether :data:`~pcapkit.utilities.config.MIMIC` is ``'scapy'`` and
            ``version`` is before TLS 1.3.

        .. versionadded:: 1.11.0

        """
        return self._mimic(('scapy',)) == 'refuse' and version < _TLS13_VERSION

    def _dtls13_reads(self, version: 'int', *, dtls: 'bool') -> 'bool':
        """Whether a message DTLS 1.3 alone defines decodes.

        Its records carry DTLS 1.2's legacy version (:rfc:`9147#section-4`), so it
        decodes in a DTLS message read under DTLS 1.2 or later, but not with
        :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, as
        ``dissect_dtls_handshake`` has no ``case`` for it.

        Args:
            version: The version the message is read under.
            dtls: Whether this is a DTLS message.

        Returns:
            Whether to decode the message.

        .. versionadded:: 1.11.0

        """
        return (dtls and _tls_version(version, dtls=dtls) >= _TLSV1_2_VERSION
                and self._mimic(_WIRESHARK) != 'refuse')

    def _extension_negotiated(self, version: 'int', *, dtls: 'bool') -> 'bool':
        """Whether a message a hello extension negotiates before TLS 1.3 decodes.

        A ``CertificateURL``, ``CertificateStatus`` or ``SupplementalData`` follows
        hellos that negotiate it (:rfc:`6066#section-5`, :rfc:`6066#section-8`,
        :rfc:`4680#section-2`). SSL 3.0 has no extensions (:rfc:`6101#section-5.6.1.2`),
        and TLS 1.3 and DTLS 1.3 reserve each type (:rfc:`9846#appendix-B.3`).

        Args:
            version: The version the message is read under.
            dtls: Whether this is a DTLS message.

        Returns:
            Whether ``version`` is from TLS 1.0 to TLS 1.2, or DTLS 1.0 or 1.2.

        .. versionadded:: 1.11.0

        """
        return _TLSV1_0_VERSION <= _tls_version(version, dtls=dtls) < _TLS13_VERSION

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
            content = self._read_tls_content(schema.content_type, schema.fragment, dtls=dtls,
                                             version=schema.version, epoch=getattr(schema, 'epoch', 0))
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

        ``handshake``, ``alert``, ``change_cipher_spec`` and ``heartbeat`` carry
        ciphertext once keys are derived, and the record header does not say so.
        Decoding ciphertext would fabricate content, or fail and lose the
        cleartext header to :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

        * **DTLS**: epoch 0 is cleartext, any later epoch encrypted
          (:rfc:`9147#section-4.2`).
        * **TLS**: ``handshake`` must tile (:func:`_tls_handshake_tiles`);
          ``alert`` must be exactly 2 octets and ``change_cipher_spec``
          exactly 1, which encryption overhead never yields; and ``heartbeat``
          must open with a ``heartbeat_request`` or ``heartbeat_response`` whose
          ``payload`` leaves the 16 octets of ``padding`` its sender must write
          (:rfc:`6520#section-4`), as ``dissect_ssl3_heartbeat`` tests it.

        Any other content type is reported as not cleartext.

        Args:
            content_type: Record content type.
            fragment: Record fragment, undecoded.
            dtls: Whether this is a DTLS record.
            epoch: The DTLS record's epoch; unused when ``dtls`` is false.

        Returns:
            Whether to decode ``fragment`` structurally for its content type.

        .. versionchanged:: 1.11.0

           Tests a TLS ``heartbeat`` (:issue:`2969`).

        """
        if dtls:
            return not epoch  # i.e. epoch 0, the cleartext initial handshake
        if content_type == Enum_ContentType.handshake:
            return _tls_handshake_tiles(fragment)
        if content_type == Enum_ContentType.alert:
            return len(fragment) == 2
        if content_type == Enum_ContentType.change_cipher_spec:
            return len(fragment) == 1
        if content_type == Enum_ContentType.heartbeat:
            return (len(fragment) >= _HEARTBEAT_HEADER_LENGTH and fragment[0] in _HEARTBEAT_TYPES
                    and _HEARTBEAT_HEADER_LENGTH + int.from_bytes(fragment[1:3], 'big')
                    + _HEARTBEAT_PADDING_MIN <= len(fragment))
        return False

    def _read_tls_content(self, content_type: 'Enum_ContentType', fragment: 'bytes', *,
                          dtls: 'bool', version: 'int', epoch: 'int' = 0) -> 'Any':
        """Decode a record fragment by its content type.

        Args:
            content_type: Record content type.
            fragment: Record fragment, undecoded.
            dtls: Whether this is a DTLS record, i.e. whether a handshake
                message carries DTLS's fragment header.
            version: The record's legacy version, which the handshake messages
                are read under (:meth:`_read_tls_handshake_messages`).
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
            a :class:`~pcapkit.protocols.application.ssl.data.HeartbeatMessage`
            for :attr:`~pcapkit.const.tls.content_type.ContentType.heartbeat`
            (:meth:`_read_tls_heartbeat`), an
            :class:`~pcapkit.protocols.application.ssl.data.ACK` for a DTLS
            :attr:`~pcapkit.const.tls.content_type.ContentType.ack`
            (:meth:`_read_tls_ack`), or ``fragment`` unchanged for every other
            content type -- application data, a TLS ``ack``, and any content type
            this version does not name.

        Raises:
            ProtocolError: If ``fragment`` is malformed for ``content_type``.

        Warns:
            ProtocolWarning: If a ``change_cipher_spec`` is other than 1,
                through :meth:`_conform`.

        Notes:
            ``handshake``, ``alert``, ``change_cipher_spec``, ``heartbeat`` and
            ``ack`` are kept as :obj:`bytes` when :meth:`_tls_content_is_cleartext`
            says they are encrypted, and so are an ``alert`` and a
            ``change_cipher_spec`` of no octets, which :meth:`_check_tls_record`
            reports. With :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, a
            TLS ``heartbeat`` is kept as :obj:`bytes` too, as Scapy 2.8.0 has no
            class for the content type and reads it as ``Raw``.

        .. versionchanged:: 1.11.0

           Takes ``version``, and decodes a ``heartbeat`` and a DTLS ``ack``
           (:issue:`2969`).

        """
        if content_type == Enum_ContentType.handshake:
            if not self._tls_content_is_cleartext(content_type, fragment, dtls=dtls, epoch=epoch):
                return fragment
            return self._read_tls_handshake_messages(fragment, dtls=dtls, version=version)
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
        if content_type == Enum_ContentType.heartbeat:
            if (not self._tls_content_is_cleartext(content_type, fragment, dtls=dtls, epoch=epoch)
                    or self._mimic(('scapy',)) == 'refuse'):
                return fragment
            return self._read_tls_heartbeat(fragment)
        if content_type == Enum_ContentType.ack:
            # NOTE: DTLS 1.3 defines it (RFC 9147, section 7), and EKT sends it under each earlier
            # DTLS version too (RFC 8870, section 5.2.2).
            if not dtls or not self._tls_content_is_cleartext(content_type, fragment, dtls=dtls, epoch=epoch):
                return fragment
            return self._read_tls_ack(fragment)
        return fragment

    def _read_tls_handshake_messages(self, fragment: 'bytes', *,
                                     dtls: 'bool', version: 'int') -> 'tuple[Any, ...]':
        """Decode a ``handshake`` record fragment into its handshake messages.

        A record may coalesce several handshake messages.

        Args:
            fragment: Record fragment, i.e. one or more concatenated
                handshake messages.
            dtls: Whether each message carries DTLS's fragment header
                (``message_seq``, ``fragment_offset``, ``fragment_length``;
                :rfc:`6347#section-4.2.2`) after the 4-octet
                ``msg_type``/``length`` header shared with TLS.
            version: The version the first message is read under, the record's
                legacy version. A ``ServerHello`` that is no
                ``HelloRetryRequest`` sets it for the messages after it, to the
                version its ``supported_versions`` selects
                (:rfc:`9846#section-4.3.1`), else to its own ``legacy_version``.
                One that selects a version before TLS 1.3 or DTLS 1.3 leaves each
                message after it of a type only they define its octets, whatever
                parser :attr:`__handshake__` registers for it. Its ``cipher_suite``
                selects the structure of a ``ServerKeyExchange`` or
                ``ClientKeyExchange`` after it, and the parse's
                :class:`TLSContext` that of one before any (:meth:`_key_exchange`).

        Returns:
            The decoded handshake messages, in order. With
            :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, the octets
            after a TLS ``ServerHello``'s ``KeyShareEntry`` follow the hello as a
            :class:`~pcapkit.protocols.application.ssl.data.ServerShareTail`, as
            Scapy 2.8.0 reads them on (:issue:`3443`).

        Raises:
            ProtocolError: If a message's header or body runs past the end of
                ``fragment``, or a hello's or an ``EncryptedExtensions``' body is
                malformed (:meth:`_read_tls_handshake_body`).

        Notes:
            An unfragmented message's body is decoded by its ``msg_type``
            (:meth:`_read_tls_handshake_body`). A fragmented DTLS message is
            decoded once reassembled, by
            :func:`~pcapkit.foundation.analysis.dtls.dtls_handshake` (:issue:`2440`).
            No version is kept between records, so a message is read under the
            version of its own record and of any ``ServerHello`` before it in the
            record, rather than the one its session negotiated. A
            ``ServerKeyExchange`` or ``ClientKeyExchange`` with no ``ServerHello``
            before it in the record, as a captured ``ClientKeyExchange`` is, the
            client sending it and the server the ``ServerHello``, stays its octets
            unless the parse is given a :class:`TLSContext`.

        .. versionchanged:: 1.11.0

           Takes ``version`` (:issue:`2969`).

        .. versionchanged:: 1.12.0

           A ``ServerHello``'s ``cipher_suite`` selects the structure of a
           ``ServerKeyExchange`` or ``ClientKeyExchange`` after it (:issue:`3653`),
           and a :class:`TLSContext` that of one before any (:issue:`3679`).

        """
        from pcapkit.protocols.application.dtls.data import \
            DTLSHandshake as Data_DTLSHandshake  # pylint: disable=import-outside-toplevel

        messages = []  # type: list[Any]
        negotiated = False
        context = self._tls_context()
        suite = None if context is None else context.cipher_suite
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

            # NOTE: The legacy version of a TLS 1.3 record does not rule out a type only TLS 1.3
            # defines, but the version a ServerHello selects does (#2969).
            if is_fragmented or (negotiated and msg_type in _TLS13_ONLY_MESSAGES
                                 and _tls_version(version, dtls=dtls) < _TLS13_VERSION):
                body = body_bytes  # type: Any
            else:
                body = self._read_tls_handshake_body(msg_type, body_bytes, dtls=dtls, version=version,
                                                     cipher_suite=suite)
            if isinstance(body, Data_ServerHello) and _hello_type(body.random) == Enum_HandshakeType.server_hello:
                version = _selected_version(body)
                negotiated = True
                suite = body.cipher_suite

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
                                     dtls: 'bool', version: 'int') -> 'bytes':
        """Encode handshake messages back into a record fragment -- the
        inverse of :meth:`_read_tls_handshake_messages`.

        A decoded body is written by the constructor :attr:`__handshake__`
        registers for its ``msg_type``. A DTLS fragment's body is read as its
        octets, so a construction reads the decoded message one is made from
        with :meth:`_read_tls_handshake_body`, holding it to the rules a whole
        message of its ``msg_type`` is held to (:issue:`3362`, :issue:`3403`).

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
            version: The version the first message is made under, the record's
                legacy version, which a ``ServerHello`` sets for the messages
                after it, with the cipher suite a fragment's message is read by,
                as for :meth:`_read_tls_handshake_messages`.

        Returns:
            Encoded record fragment.

        Raises:
            ProtocolError: If a decoded body is not one its ``msg_type``'s
                constructor writes, if a fragmented DTLS message's body does not
                yield exactly ``fragment_length`` octets, which a fragment
                carries (:rfc:`6347#section-4.2.3`), or, on a construction, the
                message a fragment is made from breaks a rule
                :meth:`_read_tls_handshake_body` refuses.

        Warns:
            ProtocolWarning: On a construction, of a value in that message its
                RFC allows but the engine :data:`~pcapkit.utilities.config.MIMIC`
                names flags, as :meth:`_read_tls_handshake_body` reports it.

        .. versionchanged:: 1.11.0

           Takes ``version``, and writes every decoded body through
           :attr:`__handshake__` (:issue:`2969`).

        """
        out = bytearray()
        context = self._tls_context()
        suite = None if context is None else context.cipher_suite
        if not dtls:
            messages = tuple(_scapy_rejoin(self, messages))
        for message in messages:
            if isinstance(message, (bytes, Data_ServerShareTail)):
                out += message if isinstance(message, bytes) else message.data
                continue

            body = message.body
            whole = None  # type: Optional[bytes]
            if not isinstance(body, bytes):
                name = self._lookup_registry(self.__handshake__, message.msg_type)
                if isinstance(name, str):
                    meth = cast('HandshakeConstructor', getattr(self, f'_make_hnd_{name}', self._make_hnd_unknown))
                else:
                    meth = name[1]
                whole = meth(message.msg_type, body, dtls=dtls, version=version)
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
                self._read_tls_handshake_body(message.msg_type, whole, dtls=True, version=version,
                                              cipher_suite=suite)
            if isinstance(body, Data_ServerHello) and _hello_type(body.random) == Enum_HandshakeType.server_hello:
                version = _selected_version(body)
                suite = body.cipher_suite

            out += self._make_pack(int(message.msg_type), size=1) + self._make_pack(length, size=3)
            if dtls:
                out += (self._make_pack(message.message_seq, size=2)
                        + self._make_pack(message.fragment_offset, size=3)
                        + self._make_pack(fragment_length, size=3))
            out += body_bytes
        return bytes(out)

    def _read_tls_handshake_body(self, msg_type: 'Enum_HandshakeType', body: 'bytes', *,
                                 dtls: 'bool', version: 'int', cipher_suite: 'Optional[int]' = None) -> 'Any':
        """Decode a whole handshake message's body by its ``msg_type``, with the
        parser :attr:`__handshake__` registers for it.

        :meth:`_read_tls_handshake_messages` reads an unfragmented message with
        it, and :meth:`_make_tls_handshake_messages` the decoded message a DTLS
        fragment is made from, so each is held to the same rules
        (:issue:`3403`).

        A ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions`` that does
        not decode fails the record, as before any other message decoded. Any
        other body its parser rejects with a
        :exc:`~pcapkit.utilities.exceptions.ProtocolError` stays its octets, as an
        ``extension_data`` does (:meth:`_read_tls_extensions`): it is read first
        as :meth:`_tls_negotiates` peeks, quietly in a
        :class:`~pcapkit.utilities.exceptions.CaughtByCaller` block, and only a
        body that decodes is read again, to report the rules it breaks.

        Args:
            msg_type: Handshake message type.
            body: The whole message's body.
            dtls: Whether this is a DTLS message.
            version: The version the message is read under
                (:meth:`_read_tls_handshake_messages`).
            cipher_suite: The ``cipher_suite`` of the ``ServerHello`` before the
                message in its record, or else of the parse's :class:`TLSContext`,
                or :data:`None` where neither names one, which
                :attr:`_cipher_suite` holds while the parser reads.

        Returns:
            The decoded body, or ``body`` where the version it is read under
            defines no structure for ``msg_type``, or its parser rejects it.

        Raises:
            ProtocolError: If a hello's or an ``EncryptedExtensions``' body is
                malformed, or a body breaks a rule its parser refuses.

        Warns:
            ProtocolWarning: Of a rule its parser reports.

        .. versionchanged:: 1.11.0

           Reads every message type through :attr:`__handshake__`, and takes
           ``version`` (:issue:`2969`).

        .. versionchanged:: 1.12.0

           Takes ``cipher_suite`` (:issue:`3653`).

        """
        name = self._lookup_registry(self.__handshake__, msg_type)
        if isinstance(name, str):
            meth = cast('HandshakeParser', getattr(self, f'_read_hnd_{name}', self._read_hnd_unknown))
        else:
            meth = name[0]
        suite = self._cipher_suite
        self._cipher_suite = cipher_suite  # pylint: disable=attribute-defined-outside-init
        try:
            if msg_type in _STRICT_MESSAGES:
                return meth(msg_type, body, dtls=dtls, version=version)

            peeking = self._peeking
            self._peeking = True  # pylint: disable=attribute-defined-outside-init
            try:
                # NOTE: a rejected body is kept raw below, so its ProtocolError is quiet, as an
                # extension's is (#1845); _peeking holds its rules for the read after it.
                with CaughtByCaller(ProtocolError):
                    meth(msg_type, body, dtls=dtls, version=version)
            except ProtocolError:
                return body
            finally:
                self._peeking = peeking  # pylint: disable=attribute-defined-outside-init
            return meth(msg_type, body, dtls=dtls, version=version)
        finally:
            self._cipher_suite = suite  # pylint: disable=attribute-defined-outside-init

    def _read_tls_heartbeat(self, fragment: 'bytes') -> 'Data_HeartbeatMessage | bytes':
        """Decode a cleartext ``heartbeat`` record fragment.

        Structure of ``HeartbeatMessage`` [:rfc:`6520#section-4`]:

        .. code-block:: text

           enum {
              heartbeat_request(1),
              heartbeat_response(2),
              (255)
           } HeartbeatMessageType;

           struct {
              HeartbeatMessageType type;
              uint16 payload_length;
              opaque payload[HeartbeatMessage.payload_length];
              opaque padding[padding_length];
           } HeartbeatMessage;

        A ``type`` other than the two :rfc:`6520#section-3` defines, and a
        ``payload_length`` past the end of the record, which its receiver
        discards, leave the fragment its octets. A DTLS ``padding`` under 16
        octets is reported by :meth:`_conform`, but with
        :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` leaves the
        fragment its octets, as ``dissect_dtls_heartbeat`` reads such a message
        as an encrypted one; a TLS one is taken for ciphertext
        (:meth:`_tls_content_is_cleartext`).

        Args:
            fragment: Record fragment, cleartext.

        Returns:
            Decoded ``HeartbeatMessage``, or ``fragment``.

        .. versionadded:: 1.11.0

        """
        if len(fragment) < _HEARTBEAT_HEADER_LENGTH or fragment[0] not in _HEARTBEAT_TYPES:
            return fragment
        end = _HEARTBEAT_HEADER_LENGTH + int.from_bytes(fragment[1:3], 'big')
        if end > len(fragment):
            return fragment
        padding = fragment[end:]
        if len(padding) < _HEARTBEAT_PADDING_MIN:
            if self._mimic(_WIRESHARK) == 'refuse':
                return fragment
            self._conform(f'invalid heartbeat.padding: shorter than {_HEARTBEAT_PADDING_MIN} octets')
        return Data_HeartbeatMessage(type=fragment[0], payload=fragment[_HEARTBEAT_HEADER_LENGTH:end],
                                     padding=padding)

    def _read_tls_ack(self, fragment: 'bytes') -> 'Data_ACK | bytes':
        """Decode a cleartext DTLS ``ack`` record fragment.

        Structure of ``ACK`` [:rfc:`9147#section-7`], which EKT sends under DTLS
        1.0 and 1.2 too (:rfc:`8870#section-5.2.2`):

        .. code-block:: text

           struct {
               uint64 epoch;
               uint64 sequence_number;
           } RecordNumber;

           struct {
               RecordNumber record_numbers<0..2^16-1>;
           } ACK;

        A ``record_numbers`` that runs past the end of the record, leaves octets
        after it, or is not tiled by 16-octet ``RecordNumber`` items leaves the
        fragment its octets. With :data:`~pcapkit.utilities.config.MIMIC` at
        ``'wireshark'``, an empty ``record_numbers`` is reported by
        :meth:`_conform`, as ``dissect_dtls_ack`` bounds it ``<2..2^16-2>``, and is
        built on a construction, as :rfc:`9147` allows it (:pr:`3359`).

        Args:
            fragment: Record fragment, cleartext.

        Returns:
            Decoded ``ACK``, or ``fragment``.

        .. versionadded:: 1.11.0

        """
        if (len(fragment) < 2 or int.from_bytes(fragment[:2], 'big') != len(fragment) - 2
                or (len(fragment) - 2) % _RECORD_NUMBER_LENGTH):
            return fragment
        numbers = tuple(
            Data_RecordNumber(epoch=int.from_bytes(fragment[pos:pos + 8], 'big'),
                              sequence_number=int.from_bytes(fragment[pos + 8:pos + _RECORD_NUMBER_LENGTH], 'big'))
            for pos in range(2, len(fragment), _RECORD_NUMBER_LENGTH)
        )
        if not numbers:
            self._conform('invalid ack.record_numbers: empty', flagged_by=_WIRESHARK, refused=None)
        return Data_ACK(record_numbers=numbers)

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
                schema = layout.unpack(data, len(data), carry_cut({'__msg_type__': msg_type, '__dtls__': self._dtls}))
        except FieldValueError as error:
            raise ProtocolError(f'{self.alias}: invalid format: [Extension {ext_type}] {error}') from error
        if not _read_whole(schema, len(data)):
            raise ProtocolError(f'{self.alias}: invalid format: [Extension {ext_type}] extension_data '
                                'does not match its structure')
        return schema

    def _make_tls_content(self, content_type: 'Enum_ContentType', content: 'Any', *,
                          dtls: 'bool', version: 'int') -> 'bytes':
        """Encode a record fragment by its content type -- the inverse of
        :meth:`_read_tls_content`.

        Args:
            content_type: Record content type.
            content: Decoded record content, or already-encoded :obj:`bytes`.
            dtls: Whether this is a DTLS record.
            version: The record's legacy version, which the handshake messages
                are made under (:meth:`_make_tls_handshake_messages`).

        Returns:
            Encoded record fragment.

        .. versionchanged:: 1.11.0

           Takes ``version``, and encodes a ``heartbeat`` and an ``ack``
           (:issue:`2969`).

        """
        if isinstance(content, bytes):
            return content
        if content_type == Enum_ContentType.handshake:
            return self._make_tls_handshake_messages(content, dtls=dtls, version=version)
        if content_type == Enum_ContentType.alert:
            return self._make_uints((content.level, content.description), size=1)
        if content_type == Enum_ContentType.change_cipher_spec:
            return self._make_pack(int(content.msg), size=1)
        if content_type == Enum_ContentType.heartbeat and isinstance(content, Data_HeartbeatMessage):
            return self._make_tls_heartbeat(content)
        if content_type == Enum_ContentType.ack and isinstance(content, Data_ACK):
            return self._make_tls_ack(content)
        return bytes(content)

    def _make_tls_heartbeat(self, data: 'Data_HeartbeatMessage') -> 'bytes':
        """Encode a ``heartbeat`` record fragment -- the inverse of
        :meth:`_read_tls_heartbeat`.

        Args:
            data: Decoded ``HeartbeatMessage``.

        Returns:
            Encoded record fragment.

        Raises:
            ProtocolError: On a construction, of a ``padding`` under the 16 octets
                its sender must write (:rfc:`6520#section-4`), through
                :meth:`_conform`.

        .. versionadded:: 1.11.0

        """
        # NOTE: A parse takes a TLS heartbeat short of its padding for ciphertext, so a
        # construction checks it here rather than on reading the record back.
        if constructing.get() == 'fields' and len(data.padding) < _HEARTBEAT_PADDING_MIN:
            self._conform(f'invalid heartbeat.padding: shorter than {_HEARTBEAT_PADDING_MIN} octets')
        return self._make_pack(int(data.type), size=1) + self._make_vector(data.payload, size=2) + bytes(data.padding)

    def _make_tls_ack(self, data: 'Data_ACK') -> 'bytes':
        """Encode a DTLS ``ack`` record fragment -- the inverse of
        :meth:`_read_tls_ack`.

        Args:
            data: Decoded ``ACK``.

        Returns:
            Encoded record fragment.

        .. versionadded:: 1.11.0

        """
        numbers = b''.join(self._make_pack(number.epoch, size=8) + self._make_pack(number.sequence_number, size=8)
                           for number in data.record_numbers)
        return self._make_vector(numbers, size=2)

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
            UnexpectedKeyword: If a keyword of a ``(type, kwargs)`` pair is none
                its constructor declares (:issue:`4073`).

        .. versionchanged:: 1.13.0

           Builds a parsed collection's item given as a mapping, as a plain
           :class:`~pcapkit.corekit.infoclass.Info` or as a data model short of a field
           as the same fields given as a pair, a missing one at its keyword's default
           (:issue:`4074`).

           Refuses a data model item's key that no field of its data models, nor a
           keyword, names, as its mapping does (:issue:`4079`).

           Refuses a keyword of a ``(type, kwargs)`` pair that its constructor never
           reads, as every builder picking its item by code does (:issue:`4073`).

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
                self._check_builder(meth, kwargs, name=f'[Extension {ext_type}]', positional=2)
                self._check_builder(meth, data, name=f'[Extension {ext_type}]', positional=2, whole=True)
                data = self._fill_item(meth, data, positional=2)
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
        ``ssl_end_vector`` flag each (:issue:`3316`), but the octets of a type its
        ``default`` case reads silently
        (:data:`~pcapkit.protocols.application.ssl.const._WIRESHARK_DEFAULT`). That last covers
        ``signed_certificate_timestamp`` in a ``ClientHello``, which a client
        should send empty (:rfc:`6962#section-3.3.1`), or a
        ``CertificateRequest``, a request as a client's is;
        ``extended_main_secret`` in either hello (:rfc:`7627#section-5.1`);
        ``early_data`` in a ``ClientHello`` or ``EncryptedExtensions``
        (:rfc:`9846#section-4.3.10`); ``post_handshake_auth`` in a
        ``ClientHello`` (:rfc:`9846#section-4.3.6`); ``server_name`` in a
        ``ServerHello`` (:rfc:`6066#section-3`) or ``EncryptedExtensions``,
        where TLS 1.3 sends it (:rfc:`9846#section-4.3`); ``status_request``
        in a ``ServerHello`` (:rfc:`6066#section-8`) or ``CertificateRequest``
        (:rfc:`9846#section-4.5.1.1`); and ``client_certificate_url``,
        ``truncated_hmac``, ``encrypt_then_mac`` and ``tls_cert_with_extern_psk``
        in either hello, ``rrc`` in a DTLS one, ``transparency_info`` in a
        ``ClientHello`` and ``trusted_ca_keys`` in a ``ServerHello``
        (:issue:`2966`). Under ``'scapy'``, such a
        ``server_name`` or ``trusted_ca_keys`` of one octet is refused, as
        ``TLS_Ext_ServerName`` and ``TLS_Ext_TrustedCAInd`` read two for their
        list's length, and so is each TLS hello body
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
        which is refused. An empty body its RFC defines empty where Wireshark
        reads a structure from it, as a server's ``trusted_ca_keys``
        (:rfc:`6066#section-6`), is a short one Wireshark flags, a construction
        warned of rather than refused, as the RFC allows it (:issue:`2966`).

        Args:
            ext_type: Extension type.
            data: The decoded ``extension_data``, or its octets.
            msg_type: Handshake message carrying the extension.
            after: The octets of the extension list after the extension, none
                where it ends its list.

        """
        ends_hello = not after and msg_type == Enum_HandshakeType.client_hello
        for message, refused_by, flagged_by in _extension_rules(ext_type, data, ends_hello=ends_hello,
                                                                msg_type=msg_type):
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
            # NOTE: Wireshark flags the octets but where its default case reads them; TLS_Ext_ServerName and
            # TLS_Ext_TrustedCAInd read two for their list's length, failing on a lone one (#3395, #2966).
            lone = ext_type in (Enum_ExtensionType.server_name, Enum_ExtensionType.trusted_ca_keys) and len(data) == 1
            self._conform(f'[Extension {ext_type}] invalid extension_data: not empty',
                          refused_by=('scapy',) if lone else (),
                          flagged_by=() if ext_type in _WIRESHARK_DEFAULT else _WIRESHARK)
        unread = _scapy_unread(ext_type, msg_type, data) if self._mimic(('scapy',)) == 'refuse' else None
        if unread is not None:
            # NOTE: Scapy 2.8.0's class for the type fails on the body, so the hello is Raw;
            # other values keep the octets (#3408, #3425, #3442).
            self._conform(f'[Extension {ext_type}] {unread}', refused_by=('scapy',))
        elif isinstance(data, bytes) and not (empty and data):
            # NOTE: such a body, empty, is short only for a structure the engine MIMIC names reads in that
            # message, as Wireshark's trusted_ca_keys case does in each one (#2966).
            for message, refused_by, flagged_by in _short_rules(ext_type, msg_type, data,
                                                                dtls=self._dtls, after=after):
                self._conform(f'[Extension {ext_type}] {message}', refused_by=refused_by, flagged_by=flagged_by,
                              refused=not empty)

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
        name, as none carries extensions, but for a ``ClientCertificateRequest``,
        which carries a ``CertificateRequest``'s (:rfc:`9261#section-4`). A ``HelloRetryRequest``,
        ``EncryptedExtensions``, ``Certificate``, ``CertificateRequest`` and
        ``NewSessionTicket`` carry extensions in TLS 1.3 alone, and a
        ``ClientHello`` or ``ServerHello`` is TLS 1.3's where its
        ``supported_versions`` lists :attr:`_version13`: as one it offers
        (:rfc:`9846#section-4.2.2`), or the one it selects
        (:rfc:`9846#section-4.3.1`). The extension is read as its type reads in
        that message. Wireshark's ``ssl_dissect_hnd_extension`` checks no message,
        so under ``'wireshark'`` the rule is accepted, but where the ``case`` for
        the type reads nothing in that message, whose octets ``ssl_end_vector``
        flags unless the ``default`` case reads them
        (:data:`~pcapkit.protocols.application.ssl.const._WIRESHARK_DEFAULT`),
        and for a ``connection_id``, whose length octet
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
        where = f'{Enum_HandshakeType.get(int(msg_type)).name} in {"DTLS" if self._dtls else "TLS"} 1.3'
        row = int(msg_type)
        if msg_type == Enum_HandshakeType.client_certificate_request:
            row, where = int(Enum_HandshakeType.certificate_request), 'client_certificate_request'
        if row not in _TLS13_MESSAGES.values():
            return
        if msg_type in (Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello):
            if self._version13 not in _listed_versions(extensions):
                return
        for extension, after in zip(extensions, afters):
            structures = getattr(Schema_Extension.registry.get(extension.type), '__structure__', None)
            if (structures is None or structures.tls13 is None or row in structures.tls13
                    or structures.dtls_only and not self._dtls):
                continue
            # NOTE: The structure is the one MIMIC reads the type by, as for _short_rules.
            layout = structures.layout(msg_type, dtls=self._dtls)
            unread = layout is None or layout is Schema_Empty
            octets = extension.data if isinstance(extension.data, bytes) else None
            flagged_by = _WIRESHARK if unread and octets and extension.type not in _WIRESHARK_DEFAULT else ()
            past = unread and extension.type in _WIRESHARK_UNBOUNDED and octets == b'' and not after
            entry = msg_type == Enum_HandshakeType.certificate and extension.type in _SCAPY_BY_MESSAGE
            scapy = ('scapy',) if entry or extension.type == Enum_ExtensionType.key_share else ()
            self._conform(f'[Extension {extension.type}] invalid placement: not specified for {where}',
                          refused_by=scapy + (_WIRESHARK if past else ()), flagged_by=flagged_by)

    def _conform(self, message: 'str', *, refused_by: 'tuple[str, ...]' = (),
                 flagged_by: 'tuple[str, ...]' = (), refused: 'Optional[bool]' = True) -> 'None':
        """Report a value at a site of the record, through
        :func:`~pcapkit.utilities.conformance.report` (:ref:`rfc-conformance`).

        Nothing is reported while :meth:`_tls_negotiates` peeks at the record, so
        the parse after it reports each rule once.

        Args:
            message: What is wrong, after the alias.
            refused_by: The engines that refuse the value, where
                :data:`~pcapkit.utilities.config.MIMIC` names one; see :meth:`_mimic`.
            flagged_by: The engines that read the value on but flag it; see
                :meth:`_mimic`.
            refused: :data:`True` where the RFC refuses the value. Where only
                the engine :data:`~pcapkit.utilities.config.MIMIC` names breaks a
                rule of its own, a construction warns of the value rather than
                refusing it (:issue:`3354`): :data:`False` reports it unset too,
                and :data:`None` only under that engine, as
                :func:`~pcapkit.utilities.conformance.report` takes it.

        Raises:
            ProtocolError: As :func:`~pcapkit.utilities.conformance.report` does.

        Warns:
            ProtocolWarning: As :func:`~pcapkit.utilities.conformance.report` does.

        """
        if not self._peeking:
            report(f'{self.alias}: {message}', refused=refused, verdict=self._mimic(refused_by, flagged_by))

    def _mimic(self, refused_by: 'tuple[str, ...]', flagged_by: 'tuple[str, ...]' = ()) -> 'Optional[Verdict]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a value
        :meth:`_conform` reports, as the module's ``_SSL_MIMIC`` gives it.

        Args:
            refused_by: The engines that refuse it.
            flagged_by: The engines that read it on but flag it, as Wireshark's
                expert info does at any severity.

        Returns:
            :obj:`None` unset, and under ``'dpkt'`` or ``'scapy'`` for a DTLS
            record, since neither dissects DTLS. Otherwise ``'refuse'`` under an
            engine ``refused_by`` names; ``'flag'`` under one ``flagged_by``
            names, reported as unset (:issue:`3316`); and ``'accept'`` under
            another.

        """
        return engine_verdict(_SSL_MIMIC, 'ssl', self._dtls, refused_by, flagged_by)
