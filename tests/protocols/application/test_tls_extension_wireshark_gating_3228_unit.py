# -*- coding: utf-8 -*-
"""With ``PCAPKIT_MIMIC=wireshark``, a TLS extension decodes and builds in the handshake
messages Wireshark reads it in (#3228).

:data:`WIRESHARK` is read from Wireshark's ``epan/dissectors/packet-tls-utils.c`` at
``0235e7b9e67b23c2e5a27f826b9ad00069415d81``. Its ``ssl_dissect_hnd_extension`` reads an
extension list in the messages of :data:`READ`, as its callers pass ``hnd_type``, and
reads each type by a ``case`` of its own. A ``case`` reads its structure whatever the
message, or in some messages only; where it reads nothing, ``ssl_end_vector`` flags any
octet left as trailing, so the extension is empty there. ``connection_id``'s
``ssl_dissect_hnd_hello_ext_connection_id`` reads the length octet before it looks at the
message, past the end of an empty body, and #3224 keeps its octets outside the hellos. A type
with no ``case`` falls to the ``default``, which reads its octets as ``hs_ext_data``, so they
stay raw in every message and nothing is flagged (#2966).

A type TLS 1.3 does not list in a message extensions carry only in TLS 1.3 reports that (#3528):
under ``wireshark`` where its ``case`` reads nothing there, so that any octet is flagged, and under
``scapy`` for a ``key_share``, and a ``Certificate``'s ``pre_shared_key``, ``early_data`` or
``supported_versions``, which it refuses.

Unset, and with ``dpkt``, #2853's RFC gating stays, which
``test_tls_extension_message_gating_2853_unit.py`` and ``test_tls_hello_extensions_2810_unit.py``
pin; :class:`OtherValueTests` checks the switch leaves it alone. ``scapy``'s gating is
``test_tls_extension_scapy_gating_3264_unit.py``'s.

"""
from __future__ import annotations

import itertools
import unittest
from typing import TYPE_CHECKING

from tests._support import mimic
from tests.protocols.application._tls import HRR_RANDOM
from tests.protocols.application._tls import ext as _ext
from tests.protocols.application._tls import handshake as _handshake
from tests.protocols.application._tls import vec as _vec

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): a sweep over the extension types and handshake messages, pure Python.
__tier__ = 'LATEST'

#: Handshake message codes (RFC 9846 section 4).
CH, SH, NST, HRR, EE, CT, CR = 1, 2, 4, 6, 8, 11, 13
#: The messages ``ssl_dissect_hnd_extension`` reads an extension list in: ``ClientHello``
#: (``ssl_dissect_hnd_cli_hello``), ``ServerHello`` and ``HelloRetryRequest``
#: (``ssl_dissect_hnd_srv_hello``, by ``is_hrr``; ``ssl_dissect_hnd_hello_retry_request``),
#: ``NewSessionTicket`` (``ssl_dissect_hnd_new_ses_tick``, TLS 1.3), ``EncryptedExtensions``
#: (``ssl_dissect_hnd_encrypted_extensions``), ``Certificate`` (``ssl_dissect_hnd_cert``,
#: TLS 1.3) and ``CertificateRequest`` (``ssl_dissect_hnd_cert_req``, TLS 1.3).
READ = (CH, SH, HRR, NST, EE, CT, CR)
#: Messages Wireshark reads no extension list in.
UNREAD = (16, 20, 15)  # client_key_exchange, finished, certificate_verify
#: The ``(type, message)`` pairs whose RFC defines the body empty, so that one holding octets
#: warns (#3357, #3395): RFC 6962 section 3.3.1, RFC 7627 section 5.1, RFC 9846 sections 4.3.10,
#: 4.3.6 and 4.5.1.1, RFC 6066 sections 3 and 8, and RFC 7366 section 2.
RFC_EMPTY = {(0, SH), (0, EE), (5, SH), (5, CR), (18, CH), (18, CR), (22, CH), (22, SH), (23, CH), (23, SH),
             (42, CH), (42, EE), (49, CH)}

#: The structure each type's ``case`` in ``ssl_dissect_hnd_extension`` reads: ``other`` in
#: every message of :data:`READ` that ``by`` leaves out, by ``by`` where it names one;
#: :data:`None` where the octets stay raw, as for each type with no ``case``.
WIRESHARK = {
    # SSL_HND_HELLO_EXT_SERVER_NAME: ssl_dissect_hnd_hello_ext_server_name under hnd_type == CLIENT_HELLO.
    0: ('Empty', {CH: 'ServerNameList'}),
    # SSL_HND_HELLO_EXT_MAX_FRAGMENT_LENGTH: hs_ext_max_fragment_length, one octet.
    1: ('MaxFragmentLength', {}),
    # client_certificate_url: no case.
    2: (None, {}),
    # SSL_HND_HELLO_EXT_TRUSTED_CA_KEYS: ssl_dissect_hnd_hello_ext_trusted_ca_keys whatever the message.
    3: ('TrustedAuthorities', {}),
    # truncated_hmac: no case.
    4: (None, {}),
    # SSL_HND_HELLO_EXT_STATUS_REQUEST: ..._status_request for CLIENT_HELLO, and
    # tls_dissect_hnd_certificate_status for a TLS 1.3 CERTIFICATE (#3254), each reading ocsp_multi too (#3274).
    5: ('Empty', {CH: 'WiresharkCertificateStatusRequest', CT: 'WiresharkCertificateStatus'}),
    # user_mapping, client_authz and server_authz: no case.
    6: (None, {}),
    7: (None, {}),
    8: (None, {}),
    # SSL_HND_HELLO_EXT_CERT_TYPE: ssl_dissect_hnd_hello_ext_cert_type, a list for CLIENT_HELLO and one
    # type for SERVER_HELLO, ENCRYPTED_EXTENSIONS and CERTIFICATE.
    9: ('Empty', {CH: 'CertificateTypeList', SH: 'CertificateTypeSelection', EE: 'CertificateTypeSelection',
                  CT: 'CertificateTypeSelection'}),
    # SSL_HND_HELLO_EXT_SUPPORTED_GROUPS: ..._supported_groups in either branch.
    10: ('NamedGroupList', {}),
    # SSL_HND_HELLO_EXT_EC_POINT_FORMATS: ..._ec_point_formats in either branch.
    11: ('ECPointFormatList', {}),
    # SSL_HND_HELLO_EXT_SRP: ssl_dissect_hnd_hello_ext_srp.
    12: ('SRPIdentity', {}),
    # SSL_HND_HELLO_EXT_SIGNATURE_ALGORITHMS: ssl_dissect_hnd_hello_ext_sig_hash_algs.
    13: ('SignatureSchemeList', {}),
    # SSL_HND_HELLO_EXT_USE_SRTP: dtls_dissect_hnd_hello_ext_use_srtp in DTLS alone.
    14: ('Empty', {}),
    # SSL_HND_HELLO_EXT_HEARTBEAT: hs_ext_heartbeat_mode, one octet.
    15: ('HeartbeatMode', {}),
    # SSL_HND_HELLO_EXT_ALPN: ssl_dissect_hnd_hello_ext_alpn, hnd_type only naming the session's protocol.
    16: ('ProtocolNameList', {}),
    # SSL_HND_HELLO_EXT_STATUS_REQUEST_V2: ..._status_request_v2 for CLIENT_HELLO (#3309).
    17: ('Empty', {CH: 'CertificateStatusRequestListV2'}),
    # SSL_HND_HELLO_EXT_SIGNED_CERTIFICATE_TIMESTAMP: tls_dissect_sct_list for SERVER_HELLO,
    # ENCRYPTED_EXTENSIONS and CERTIFICATE.
    18: ('Empty', {SH: 'SignedCertificateTimestampList', EE: 'SignedCertificateTimestampList',
                   CT: 'SignedCertificateTimestampList'}),
    # SSL_HND_HELLO_EXT_CLIENT_CERT_TYPE and SSL_HND_HELLO_EXT_SERVER_CERT_TYPE: as for cert_type.
    19: ('Empty', {CH: 'ClientCertificateTypeList', SH: 'ClientCertificateTypeSelection',
                   EE: 'ClientCertificateTypeSelection', CT: 'ClientCertificateTypeSelection'}),
    20: ('Empty', {CH: 'ServerCertificateTypeList', SH: 'ServerCertificateTypeSelection',
                   EE: 'ServerCertificateTypeSelection', CT: 'ServerCertificateTypeSelection'}),
    # SSL_HND_HELLO_EXT_PADDING: hs_ext_padding_data over the whole body.
    21: ('Padding', {}),
    # SSL_HND_HELLO_EXT_ENCRYPT_THEN_MAC: session state alone.
    22: ('Empty', {}),
    # SSL_HND_HELLO_EXT_EXTENDED_MASTER_SECRET: session state alone.
    23: ('Empty', {}),
    # SSL_HND_HELLO_EXT_TOKEN_BINDING: ..._token_binding for CLIENT_HELLO and SERVER_HELLO.
    24: ('Empty', {CH: 'TokenBindingParameters', SH: 'TokenBindingParameters'}),
    # cached_info and tls_lts: no case.
    25: (None, {}),
    26: (None, {}),
    # SSL_HND_HELLO_EXT_COMPRESS_CERTIFICATE: ..._compress_certificate for CLIENT_HELLO and CERT_REQUEST.
    27: ('Empty', {CH: 'CertificateCompressionAlgorithms', CR: 'CertificateCompressionAlgorithms'}),
    # SSL_HND_HELLO_EXT_RECORD_SIZE_LIMIT: hs_ext_record_size_limit, two octets.
    28: ('RecordSizeLimit', {}),
    # pwd_protect, pwd_clear, password_salt, ticket_pinning and tls_cert_with_extern_psk: no case.
    29: (None, {}),
    30: (None, {}),
    31: (None, {}),
    32: (None, {}),
    33: (None, {}),
    # SSL_HND_HELLO_EXT_DELEGATED_CREDENTIALS: ..._delegated_credentials, a SignatureSchemeList for
    # CLIENT_HELLO and CERT_REQUEST.
    34: ('DelegatedCredential', {CH: 'SignatureSchemeList', CR: 'SignatureSchemeList'}),
    # SSL_HND_HELLO_EXT_SESSION_TICKET_TLS: ..._session_ticket, hs_ext_session_ticket over the body.
    35: ('SessionTicket', {}),
    # TLMSP, TLMSP_proxying, TLMSP_delegate and supported_ekt_ciphers: no case.
    36: (None, {}),
    37: (None, {}),
    38: (None, {}),
    39: (None, {}),
    # SSL_HND_HELLO_EXT_PRE_SHARED_KEY: ..._pre_shared_key for CLIENT_HELLO and SERVER_HELLO.
    41: ('Empty', {CH: 'OfferedPsks', SH: 'PreSharedKeyServerHello'}),
    # SSL_HND_HELLO_EXT_EARLY_DATA: ..._early_data, max_early_data_size for NEWSESSION_TICKET (#3254).
    42: ('Empty', {NST: 'EarlyDataNewSessionTicket'}),
    # SSL_HND_HELLO_EXT_SUPPORTED_VERSIONS: CLIENT_HELLO, and SERVER_HELLO or HELLO_RETRY_REQUEST.
    43: ('Empty', {CH: 'SupportedVersionsClientHello', SH: 'SupportedVersionsServerHello',
                   HRR: 'SupportedVersionsServerHello'}),
    # SSL_HND_HELLO_EXT_COOKIE: ssl_dissect_hnd_hello_ext_cookie.
    44: ('Cookie', {}),
    # SSL_HND_HELLO_EXT_PSK_KEY_EXCHANGE_MODES: ..._psk_key_exchange_modes.
    45: ('PskKeyExchangeModes', {}),
    # SSL_HND_HELLO_EXT_CERTIFICATE_AUTHORITIES: ..._certificate_authorities.
    47: ('CertificateAuthorities', {}),
    # SSL_HND_HELLO_EXT_OID_FILTERS: ..._oid_filters.
    48: ('OIDFilterExtension', {}),
    # SSL_HND_HELLO_EXT_POST_HANDSHAKE_AUTH: a bare break.
    49: ('Empty', {}),
    # SSL_HND_HELLO_EXT_SIGNATURE_ALGORITHMS_CERT: ssl_dissect_hnd_hello_ext_sig_hash_algs.
    50: ('SignatureSchemeList', {}),
    # SSL_HND_HELLO_EXT_KEY_SHARE: ..._key_share for CLIENT_HELLO, SERVER_HELLO and HELLO_RETRY_REQUEST.
    51: ('Empty', {CH: 'KeyShareClientHello', SH: 'KeyShareServerHello', HRR: 'KeyShareHelloRetryRequest'}),
    # transparency_info: no case.
    52: (None, {}),
    # SSL_HND_HELLO_EXT_CONNECTION_ID: ..._connection_id for CLIENT_HELLO and SERVER_HELLO (#3224).
    54: (None, {CH: 'ConnectionId', SH: 'ConnectionId'}),
    # external_id_hash, external_session_id, ticket_request, dnssec_chain,
    # sequence_number_encryption_algorithms, rrc, tls_flags, dane_clientid and trust_anchors: no case.
    55: (None, {}),
    56: (None, {}),
    58: (None, {}),
    59: (None, {}),
    60: (None, {}),
    61: (None, {}),
    62: (None, {}),
    63: (None, {}),
    51764: (None, {}),
    # SSL_HND_HELLO_EXT_ECH_OUTER_EXTENSIONS: ssl_dissect_hnd_ech_outer_ext.
    0xFD00: ('OuterExtensions', {}),
    # SSL_HND_HELLO_EXT_ENCRYPTED_CLIENT_HELLO: ..._ech for CLIENT_HELLO, ENCRYPTED_EXTENSIONS and
    # HELLO_RETRY_REQUEST.
    0xFE0D: ('Empty', {CH: 'ECHClientHello', EE: 'ECHEncryptedExtensions', HRR: 'ECHHelloRetryRequest'}),
    # SSL_HND_HELLO_EXT_RENEGOTIATION_INFO: ssl_dissect_hnd_hello_ext_reneg_info.
    0xFF01: ('RenegotiationInfo', {}),
}


#: A ``key_exchange`` for X25519 (RFC 7748 section 6.1), 32 octets.
SHARE = b'\x00\x1d' + _vec(bytes(range(32)))

#: A TLMSP client's and server's ``Address`` of IPv4, with port 443 (ETSI TS 103 523-2 V1.2.1
#: clause 4.3.5), and a ``ContextDescription`` of context 1.
TLMSP_ADDRESSES, TLMSP_CONTEXT = 2 * (b'\x02' + bytes(4) + b'\x01\xbb'), b'\x01\x00' + _vec(b'web', 1)

#: A body of each structure, as its RFC lays it out.
BODIES = {
    'Empty': b'',
    'ServerNameList': _vec(b'\x00' + _vec(b'example.com')),
    'CertificateStatusRequest': b'\x01' + _vec(b'') + _vec(b''),
    'CertificateStatus': b'\x01' + _vec(b'\x30\x00', 3),
    'WiresharkCertificateStatusRequest': b'\x02' + _vec(b'') + _vec(b''),
    'ScapyCertificateStatusRequest': b'\x01' + _vec(b'') + _vec(b''),
    'WiresharkCertificateStatus': b'\x02' + _vec(_vec(b'\x30\x00', 3), 3),
    'CertificateStatusRequestListV2': _vec(b'\x02' + _vec(_vec(b'') + _vec(b''))),
    'NamedGroupList': _vec(b'\x00\x17'),
    'ECPointFormatList': _vec(b'\x00', 1),
    'SignatureSchemeList': _vec(b'\x04\x03'),
    'ProtocolNameList': _vec(_vec(b'h2', 1)),
    'SignedCertificateTimestampList': _vec(_vec(b'\xab')),
    'Padding': bytes(3),
    'CertificateCompressionAlgorithms': _vec(b'\x00\x01', 1),
    'RecordSizeLimit': b'\x40\x00',
    'SessionTicket': b'\xde\xad',
    'OfferedPsks': _vec(_vec(b'id') + b'\x00\x00\x00\x01') + _vec(_vec(bytes(32), 1)),
    'PreSharedKeyServerHello': b'\x00\x00',
    'EarlyDataNewSessionTicket': b'\x00\x00\x40\x00',
    'SupportedVersionsClientHello': _vec(b'\x03\x04', 1),
    'SupportedVersionsServerHello': b'\x03\x04',
    'Cookie': _vec(b'\x01'),
    'PskKeyExchangeModes': _vec(b'\x01', 1),
    'KeyShareClientHello': _vec(SHARE),
    'KeyShareServerHello': SHARE,
    'KeyShareHelloRetryRequest': b'\x00\x1d',
    'ConnectionId': _vec(b'\x01\x02', 1),
    'ECHClientHello': b'\x01',
    'ECHEncryptedExtensions': _vec(b'\x00\x01' + _vec(b'\xaa')),
    'ECHHelloRetryRequest': bytes(8),
    'RenegotiationInfo': _vec(b'', 1),
    'MaxFragmentLength': b'\x04',
    'TrustedAuthorities': _vec(b'\x00'),
    'UserMappingTypeList': _vec(b'\x40', 1),
    'AuthzDataFormats': _vec(b'\x00', 1),
    'CertificateTypeList': _vec(b'\x00\x01', 1),
    'ScapyCertificateTypeList': _vec(b'\x00\x01'),
    'CertificateTypeSelection': b'\x01',
    'SRPIdentity': _vec(b'user', 1),
    'UseSRTPData': _vec(b'\x00\x01') + _vec(b'', 1),
    'HeartbeatMode': b'\x01',
    'ClientCertificateTypeList': _vec(b'\x02\x00', 1),
    'ClientCertificateTypeSelection': b'\x02',
    'ServerCertificateTypeList': _vec(b'\x02\x00', 1),
    'ServerCertificateTypeSelection': b'\x02',
    'TokenBindingParameters': b'\x00\x10' + _vec(b'\x02', 1),
    'CachedInformationClient': _vec(b'\x01' + _vec(bytes(32), 1)),
    'CachedInformationServer': _vec(b'\x01'),
    'PwdName': _vec(b'fred', 1),
    'PasswordSalt': _vec(bytes(16)),
    'PinningTicketClient': _vec(_vec(bytes(16))),
    'PinningTicketServer': _vec(_vec(bytes(4), 1), 1) + _vec(_vec(bytes(16))) + b'\x00\x00\x0e\x10',
    'DelegatedCredential': b'\x00\x00\x0e\x10\x04\x03' + _vec(b'\x30\x00', 3) + b'\x08\x04' + _vec(b'\xab'),
    'SupportedEKTCiphers': _vec(b'\x01', 1),
    'SelectedEKTCipher': b'\x01',
    'CertificateAuthorities': _vec(_vec(b'\x30\x00')),
    'OIDFilterExtension': _vec(_vec(b'\x55\x1d\x25', 1) + _vec(b'\x30\x00')),
    'TransItemList': _vec(_vec(b'\xab')),
    'ExternalIdentityHash': _vec(bytes(32), 1),
    'ExternalSessionId': _vec(bytes(20), 1),
    'ClientTicketRequest': b'\x02\x01',
    'ServerTicketRequestHint': b'\x02',
    'DnssecChainClient': b'\x01\xbb',
    'DnssecChainServer': b'\x00\x18' + _vec(b'\xab'),
    'OuterExtensions': _vec(b'\x00\x0a', 1),
    'TLMSPClient': b'\x01\x01' + _vec(b'\x13\x01') + bytes(5) + b'\x01\x00' + TLMSP_ADDRESSES + b'\x00'
                   + _vec(TLMSP_CONTEXT) + _vec(b''),
    'TLMSPServer': b'\x01\x01' + _vec(b'\x13\x01') + bytes(9) + _vec(b'\x04\x03') + TLMSP_ADDRESSES + b'\x00'
                   + _vec(TLMSP_CONTEXT) + _vec(b''),
    'TLMSPHandshakeID': bytes(4),
    'TLMSPDelegateToken': bytes(4) + _vec(bytes(32), 1),
    'SupportedSeqNumEncAlgs': _vec(b'\x00\x00\x01', 1),
    'SelectedSeqNumEncAlg': b'\x00\x00\x01',
    'FlagExtensions': _vec(b'\x01', 1),
    'ClientName': _vec(b'', 1),
    'RequestedTrustAnchorList': _vec(_vec(b'\x01', 1)),
    'AvailableTrustAnchorList': _vec(_vec(b'\x01', 1)),
}
#: The body and keyword arguments of a structure whose rules differ by message, by ``(name,
#: message)``: a ``Certificate``'s ``ClientName`` names the client, a ``CertificateRequest``'s is
#: empty (draft-ietf-dance-client-auth-18 section 7).
BY_MESSAGE = {('ClientName', CT): (_vec(b'client.example.com', 1), {'client_name': b'client.example.com'})}
#: A body the RFC lays out, for each type with no ``case``.
RAW = {
    2: b'',  # empty
    4: b'',  # empty
    6: BODIES['UserMappingTypeList'],
    7: BODIES['AuthzDataFormats'],
    8: BODIES['AuthzDataFormats'],
    25: BODIES['CachedInformationClient'],
    26: b'',  # empty
    29: _vec(bytes(32), 1),  # pwd_name, protected
    30: BODIES['PwdName'],
    31: BODIES['PasswordSalt'],
    32: BODIES['PinningTicketClient'],
    33: b'',  # empty
    36: BODIES['TLMSPClient'],
    37: BODIES['TLMSPHandshakeID'],
    38: BODIES['TLMSPDelegateToken'],
    39: BODIES['SupportedEKTCiphers'],
    52: b'',  # empty, a client's
    55: BODIES['ExternalIdentityHash'],
    56: BODIES['ExternalSessionId'],
    58: BODIES['ClientTicketRequest'],
    59: BODIES['DnssecChainClient'],
    60: BODIES['SupportedSeqNumEncAlgs'],
    61: b'',  # empty
    62: BODIES['FlagExtensions'],
    63: BODIES['ClientName'],
    51764: BODIES['RequestedTrustAnchorList'],
}


def kwargs(name: str) -> 'dict[str, Any]':
    """The keyword arguments that build :data:`BODIES`'s ``name``."""
    from pcapkit.protocols.application.ssl import data as D

    entry = D.KeyShareEntry(group=0x1D, key_exchange=bytes(range(32)))
    address = D.TLMSPAddress(type=2, primary=bytes(4), secondary=b'\x01\xbb')
    context = D.TLMSPContextDescription(context_id=1, audit=0, purpose=b'web')
    return {
        'Empty': {},
        'ServerNameList': {'server_name_list': (D.ServerName(name_type=0, name=b'example.com'),)},
        'CertificateStatusRequest': {},
        'CertificateStatus': {'response': b'\x30\x00'},
        'WiresharkCertificateStatusRequest': {'status_type': 2},
        'ScapyCertificateStatusRequest': {},
        'WiresharkCertificateStatus': {'status_type': 2, 'ocsp_response_list': (b'\x30\x00',)},
        'CertificateStatusRequestListV2': {'certificate_status_req_list': (D.CertificateStatusRequestItemV2(
            status_type=2, request_length=4,
            request=D.OCSPStatusRequest(responder_id_list=(), request_extensions=b'')),)},
        'NamedGroupList': {'named_group_list': (0x17,)},
        'ECPointFormatList': {'ec_point_format_list': (0,)},
        'SignatureSchemeList': {'supported_signature_algorithms': (0x0403,)},
        'ProtocolNameList': {'protocol_name_list': (b'h2',)},
        'SignedCertificateTimestampList': {'sct_list': (b'\xab',)},
        'Padding': {'padding': bytes(3)},
        'CertificateCompressionAlgorithms': {'algorithms': (1,)},
        'RecordSizeLimit': {'record_size_limit': 0x4000},
        'SessionTicket': {'ticket': b'\xde\xad'},
        'OfferedPsks': {'identities': (D.PskIdentity(identity=b'id', obfuscated_ticket_age=1),),
                        'binders': (bytes(32),)},
        'PreSharedKeyServerHello': {'selected_identity': 0},
        'EarlyDataNewSessionTicket': {'max_early_data_size': 0x4000},
        'SupportedVersionsClientHello': {'versions': (0x0304,)},
        'SupportedVersionsServerHello': {'selected_version': 0x0304},
        'Cookie': {'cookie': b'\x01'},
        'PskKeyExchangeModes': {'ke_modes': (1,)},
        'KeyShareClientHello': {'client_shares': (entry,)},
        'KeyShareServerHello': {'server_share': entry},
        'KeyShareHelloRetryRequest': {'selected_group': 0x1D},
        'ConnectionId': {'cid': b'\x01\x02'},
        'ECHClientHello': {'inner': True},
        'ECHEncryptedExtensions': {'retry_configs': (D.ECHConfig(version=1, contents=b'\xaa'),)},
        'ECHHelloRetryRequest': {'confirmation': bytes(8)},
        'RenegotiationInfo': {'renegotiated_connection': b''},
        'MaxFragmentLength': {'max_fragment_length': 4},
        'TrustedAuthorities': {'trusted_authorities_list': (D.TrustedAuthority(identifier_type=0, identifier=None),)},
        'UserMappingTypeList': {'user_mapping_types': (0x40,)},
        'AuthzDataFormats': {'authz_format_list': (0,)},
        'CertificateTypeList': {'certificate_types': (0, 1)},
        'ScapyCertificateTypeList': {'certificate_types': (0, 1)},
        'CertificateTypeSelection': {'certificate_type': 1},
        'SRPIdentity': {'identity': b'user'},
        'UseSRTPData': {'protection_profiles': (1,), 'srtp_mki': b''},
        'HeartbeatMode': {'mode': 1},
        'ClientCertificateTypeList': {'client_certificate_types': (2, 0)},
        'ClientCertificateTypeSelection': {'client_certificate_type': 2},
        'ServerCertificateTypeList': {'server_certificate_types': (2, 0)},
        'ServerCertificateTypeSelection': {'server_certificate_type': 2},
        'TokenBindingParameters': {'major': 0, 'minor': 16, 'key_parameters_list': (2,)},
        'CachedInformationClient': {'cached_info': (D.CachedObject(type=1, hash_value=bytes(32)),)},
        'CachedInformationServer': {'cached_info': (1,)},
        'PwdName': {'pwd_name': b'fred'},
        'PasswordSalt': {'pwd_salt': bytes(16)},
        'PinningTicketClient': {'ticket': (bytes(16),)},
        'PinningTicketServer': {'proof': (bytes(4),), 'ticket': (bytes(16),), 'lifetime': 3600},
        'DelegatedCredential': {'cred': D.Credential(valid_time=3600, dc_cert_verify_algorithm=0x0403,
                                                     asn1_subject_public_key_info=b'\x30\x00'),
                                'algorithm': 0x0804, 'signature': b'\xab'},
        'SupportedEKTCiphers': {'supported_ciphers': (1,)},
        'SelectedEKTCipher': {'selected_cipher': 1},
        'CertificateAuthorities': {'authorities': (b'\x30\x00',)},
        'OIDFilterExtension': {'filters': (D.OIDFilter(certificate_extension_oid=b'\x55\x1d\x25',
                                                       certificate_extension_values=b'\x30\x00'),)},
        'TransItemList': {'trans_item_list': (b'\xab',)},
        'ExternalIdentityHash': {'binding_hash': bytes(32)},
        'ExternalSessionId': {'session_id': bytes(20)},
        'ClientTicketRequest': {'new_session_count': 2, 'resumption_count': 1},
        'ServerTicketRequestHint': {'expected_count': 2},
        'DnssecChainClient': {'port_number': 443},
        'DnssecChainServer': {'ext_support_lifetime': 24, 'authentication_chain': b'\xab'},
        'OuterExtensions': {'outer_extensions': (10,)},
        'TLMSPClient': {'tlmsp_cipher_suites': (0x1301,), 'client_address': address, 'server_address': address,
                        'context_list': (context,)},
        'TLMSPServer': {'tlmsp_cipher_suites': (0x1301,), 'hs_id': bytes(4), 'supported_sig_algs': (0x0403,),
                        'client_address': address, 'server_address': address, 'context_list': (context,)},
        'TLMSPHandshakeID': {'hs_id': bytes(4)},
        'TLMSPDelegateToken': {'hs_id': bytes(4), 'token_value': bytes(32)},
        'SupportedSeqNumEncAlgs': {'supported_algs': (1,)},
        'SelectedSeqNumEncAlg': {'selected_alg': 1},
        'FlagExtensions': {'flags': b'\x01'},
        'ClientName': {'client_name': b''},
        'RequestedTrustAnchorList': {'trust_anchors': (b'\x01',)},
        'AvailableTrustAnchorList': {'trust_anchors': (b'\x01',)},
    }[name]


#: Each message's name, as the #3528 report has it.
NAMES = {NST: 'new_session_ticket', HRR: 'hello_retry_request', EE: 'encrypted_extensions', CT: 'certificate',
         CR: 'certificate_request'}


def unlisted(code: int, msg_type: int, *, dtls: bool = False) -> bool:
    """Whether TLS 1.3 does not list type ``code`` in ``msg_type``, by the row of its structure (RFC
    9846 section 4.3), in a message extensions carry only in TLS 1.3, as a list alone names no
    ``supported_versions`` for a hello (#3528)."""
    from pcapkit.protocols.application.ssl.schema import Extension

    structures = Extension.registry[code].__structure__
    if msg_type not in NAMES or structures.tls13 is None or structures.dtls_only and not dtls:
        return False
    return msg_type not in structures.tls13


def expected(code: int, msg_type: int) -> 'Optional[str]':
    """The structure :data:`WIRESHARK` names for ``code`` in ``msg_type``."""
    if msg_type not in READ:
        return None
    other, by = WIRESHARK[code]
    return by.get(msg_type, other)


def raw(code: int) -> bytes:
    """A body of ``code`` for where its octets stay raw: the one a ``ClientHello`` decodes, or
    :data:`RAW`'s for a type with no ``case``."""
    name = expected(code, CH)
    return BODIES[name] if name is not None else RAW[code]


def _proto(*, dtls: bool = False) -> 'Any':
    """A parsed TLS or DTLS layer, whose extension helpers the tests call."""
    from pcapkit.protocols.application.dtls.protocol import DTLS
    from pcapkit.protocols.application.tls.protocol import TLS

    if dtls:
        wire = _dtls_server_hello()
        return DTLS(wire, len(wire))
    wire = _record(_handshake(8, _vec(b'')))
    return TLS(wire, len(wire))


def _dtls_server_hello(*extensions: bytes) -> bytes:
    """A DTLS 1.2 record of a ``ServerHello`` carrying ``extensions``."""
    body = b'\xfe\xfd' + bytes(range(32, 64)) + b'\x00' + b'\x13\x01' + b'\x00' + _vec(b''.join(extensions))
    message = b'\x02' + len(body).to_bytes(3, 'big') + bytes(5) + len(body).to_bytes(3, 'big') + body
    return b'\x16\xfe\xfd' + bytes(2) + (1).to_bytes(6, 'big') + _vec(message)


def _record(fragment: bytes) -> bytes:
    return b'\x16\x03\x03' + len(fragment).to_bytes(2, 'big') + fragment


def _message(msg_type: int, *extensions: bytes) -> bytes:
    """A TLS record of a ``ClientHello``, ``ServerHello``, ``HelloRetryRequest`` or
    ``EncryptedExtensions`` carrying ``extensions``."""
    listed = _vec(b''.join(extensions))
    if msg_type == CH:
        return _record(_handshake(CH, b'\x03\x03' + bytes(range(32)) + b'\x00' + _vec(b'\x13\x01')
                                  + _vec(b'\x00', 1) + listed))
    if msg_type == EE:
        return _record(_handshake(EE, listed))
    random = HRR_RANDOM if msg_type == HRR else bytes(range(32, 64))
    return _record(_handshake(SH, b'\x03\x03' + random + b'\x00' + b'\x13\x01' + b'\x00' + listed))


class WiresharkReadTests(unittest.TestCase):
    """Each type decodes in the messages :data:`WIRESHARK` names, and keeps its octets elsewhere."""

    def test_every_decoded_type_has_a_row(self) -> None:
        from pcapkit.protocols.application.ssl.protocol import SSL

        self.assertEqual(sorted(int(code) for code in SSL.__extension__), sorted(WIRESHARK))

    def test_each_structure_decodes_where_wireshark_reads_it(self) -> None:
        from pcapkit.protocols.application.ssl.data import Empty, ExtensionData

        proto = _proto()
        with mimic('wireshark'):
            for code, msg_type in itertools.product(WIRESHARK, READ + UNREAD):
                name = expected(code, msg_type)
                body = BODIES[name] if name is not None else raw(code)
                with self.subTest(code=code, message=msg_type, structure=name):
                    ext, = proto._read_tls_extensions(_ext(code, body), msg_type=msg_type)  # pylint: disable=protected-access
                    if name is None:
                        self.assertEqual(ext.data, body)
                        continue
                    self.assertIsInstance(ext.data, ExtensionData)
                    self.assertEqual(isinstance(ext.data, Empty), name == 'Empty')
                    made = proto._make_tls_extensions([ext], msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(made.hex(), _ext(code, body).hex())

    def test_an_empty_reading_keeps_any_octet(self) -> None:
        """``ssl_end_vector`` flags what a ``case`` that reads nothing leaves, so it stays raw, and
        warns where the RFC defines the body empty in that message too (#3357, #3395), and where TLS
        1.3 does not list the type there (#3528)."""
        from pcapkit.utilities.logging import logger
        from tests.utilities._harness import capture

        proto = _proto()
        with mimic('wireshark'), capture(logger) as logs:
            for code, msg_type in itertools.product(WIRESHARK, READ):
                if expected(code, msg_type) != 'Empty':
                    continue
                with self.subTest(code=code, message=msg_type):
                    ext, = proto._read_tls_extensions(_ext(code, b'\x00'), msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(ext.data, b'\x00')
        want = []
        for code, msg_type in itertools.product(WIRESHARK, READ):
            if expected(code, msg_type) != 'Empty':
                continue
            if (code, msg_type) in RFC_EMPTY:
                want.append(('WARNING', f'TLS 1.2: [Extension {code}] invalid extension_data: not empty'))
            if unlisted(code, msg_type):
                want.append(('WARNING', f'TLS 1.2: [Extension {code}] invalid placement: not specified for '
                                        f'{NAMES[msg_type]} in TLS 1.3'))
        self.assertEqual(logs.messages, want)

    def test_a_record_rebuilds_byte_for_byte_whatever_the_value(self) -> None:
        """A layer read with ``wireshark`` rebuilds the same with the switch unset, as the decoded
        body decides its structure, and an unset read keeps the octets (#2853)."""
        from pcapkit.const.tls.content_type import ContentType
        from pcapkit.protocols.application.ssl.data import ExtensionData
        from pcapkit.protocols.application.tls.protocol import TLS

        for msg_type in (CH, SH, HRR, EE):
            names = {code: expected(code, msg_type) for code in WIRESHARK}
            extensions = [_ext(code, BODIES[name]) for code, name in names.items() if name is not None]
            wire = _message(msg_type, *extensions)
            with self.subTest(message=msg_type):
                with mimic('wireshark'):
                    parsed = TLS(wire, len(wire))
                    exts = parsed.info.content[0].body.extensions
                    self.assertTrue(all(isinstance(ext.data, ExtensionData) for ext in exts))
                    self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
                    made = object.__new__(TLS).make(content_type=ContentType.handshake, version=0x0303,
                                                    content=parsed.info.content)
                    self.assertEqual(bytes(made).hex(), wire.hex())
                self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
                unset = TLS(wire, len(wire))
                self.assertEqual(bytes(TLS.from_data(unset.info)).hex(), wire.hex())
                self.assertTrue(any(isinstance(ext.data, bytes) for ext in unset.info.content[0].body.extensions))

    def test_dtls_reads_the_same_messages(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.ssl.data import NamedGroupList

        wire = _dtls_server_hello(_ext(10, BODIES['NamedGroupList']))
        for value, model in ((None, bytes), ('wireshark', NamedGroupList)):
            with self.subTest(mimic=value), mimic(value):
                parsed = DTLS(wire, len(wire))
                ext, = parsed.info.content[0].body.extensions
                self.assertIsInstance(ext.data, model)
                self.assertEqual(bytes(DTLS.from_data(parsed.info)).hex(), wire.hex())


class WiresharkMakeTests(unittest.TestCase):
    """Keyword arguments build what Wireshark reads, and nothing it does not."""

    def test_keyword_arguments_build_each_structure_wireshark_reads(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        proto = _proto()
        with mimic('wireshark'):
            for code, msg_type in itertools.product(WIRESHARK, READ + UNREAD):
                name = expected(code, msg_type)
                with self.subTest(code=code, message=msg_type, structure=name):
                    if name is None:
                        with self.assertRaises(ProtocolError):
                            proto._make_tls_extensions([(code, {})], msg_type=msg_type)  # pylint: disable=protected-access
                        continue
                    made = proto._make_tls_extensions([(code, kwargs(name))], msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(made.hex(), _ext(code, BODIES[name]).hex())

    def test_a_made_record_reads_back(self) -> None:
        """``make`` -> parse with the switch set: a ``ServerHello`` of what only Wireshark reads there."""
        from pcapkit.const.tls.content_type import ContentType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import Handshake, NamedGroupList, ServerHello, SignatureSchemeList
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        extensions = ((10, kwargs('NamedGroupList')), (13, kwargs('SignatureSchemeList')))
        body = ServerHello(version=0x0303, random=bytes(range(32, 64)), session_id=b'', cipher_suite=0x1301,
                           compression_method=0, extensions=extensions)
        content = (Handshake(msg_type=HandshakeType.server_hello, length=0, body=body),)
        wire = _message(SH, _ext(10, BODIES['NamedGroupList']), _ext(13, BODIES['SignatureSchemeList']))
        with mimic('wireshark'):
            made = bytes(object.__new__(TLS).make(content_type=ContentType.handshake, version=0x0303, content=content))
            self.assertEqual(made.hex(), wire.hex())
            groups, schemes = TLS(made, len(made)).info.content[0].body.extensions
        self.assertEqual(groups.data, NamedGroupList(named_group_list=(0x17,)))
        self.assertEqual(schemes.data, SignatureSchemeList(supported_signature_algorithms=(0x0403,)))
        with self.assertRaises(ProtocolError):
            object.__new__(TLS).make(content_type=ContentType.handshake, version=0x0303, content=content)


class ReadMakeAgreementTests(unittest.TestCase):
    """Keyword arguments build exactly the structure a read takes, whatever the value and record layer."""

    def test_each_constructor_gates_as_its_schema_reads(self) -> None:
        from pcapkit.protocols.application.ssl.data import ExtensionData
        from pcapkit.protocols.application.ssl.schema import Extension
        from pcapkit.utilities.exceptions import ProtocolError

        for dtls in (False, True):
            proto = _proto(dtls=dtls)
            for value, code, msg_type in itertools.product((None, 'dpkt', 'scapy', 'wireshark'), WIRESHARK,
                                                           READ + UNREAD):
                structures = Extension.registry[code].__structure__
                with self.subTest(dtls=dtls, mimic=value, code=code, message=msg_type), mimic(value):
                    layout = structures.layout(msg_type, dtls=dtls)
                    if layout is None:
                        # NOTE: a body the type has a structure for somewhere, kept raw here;
                        # Wireshark's ClientHello one, or RAW's, for a type no RFC structure reads.
                        somewhere = structures.layout(CH, dtls=True)
                        body = BODIES[somewhere.__name__] if somewhere is not None else raw(code)
                        # NOTE: Scapy's lookup fails on the message, which #3528 refuses.
                        if value == 'scapy' and not dtls and unlisted(code, msg_type) and (
                                code == 51 or msg_type == CT and code in (41, 42, 43)):
                            with self.assertRaisesRegex(ProtocolError, rf'\[Extension {code}\] invalid placement'):
                                proto._read_tls_extensions(  # pylint: disable=protected-access
                                    _ext(code, body), msg_type=msg_type)
                            continue
                        ext, = proto._read_tls_extensions(_ext(code, body), msg_type=msg_type)  # pylint: disable=protected-access
                        self.assertEqual(ext.data, body)
                        with self.assertRaises(ProtocolError):
                            proto._make_tls_extensions([(code, {})], msg_type=msg_type)  # pylint: disable=protected-access
                        continue
                    name = layout.__name__
                    octets, fields = BY_MESSAGE.get((name, msg_type), (BODIES[name], kwargs(name)))
                    wire = _ext(code, octets)
                    ext, = proto._read_tls_extensions(wire, msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertIsInstance(ext.data, ExtensionData)
                    made = proto._make_tls_extensions([(code, fields)], msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(made.hex(), wire.hex())


class OtherValueTests(unittest.TestCase):
    """Unset and ``dpkt`` read and build each type alike, under its RFC (#2853)."""

    def test_dpkt_leaves_the_messages_and_wireshark_moves_them(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        proto = _proto()
        moved = 0
        for code, msg_type in itertools.product(WIRESHARK, READ + UNREAD):
            name = expected(code, msg_type)
            wire = _ext(code, BODIES[name] if name is not None else b'\x00')
            outcomes = []
            for value in (None, 'dpkt', 'wireshark'):
                with mimic(value):
                    ext, = proto._read_tls_extensions(wire, msg_type=msg_type)  # pylint: disable=protected-access
                    try:
                        built = proto._make_tls_extensions([(code, kwargs(name or 'Empty'))], msg_type=msg_type)  # pylint: disable=protected-access
                    except ProtocolError:
                        built = None
                outcomes.append((type(ext.data).__name__, built))
            with self.subTest(code=code, message=msg_type):
                self.assertEqual(outcomes[0], outcomes[1])
            moved += outcomes[0] != outcomes[2]
        self.assertTrue(moved)


if __name__ == '__main__':
    unittest.main()
