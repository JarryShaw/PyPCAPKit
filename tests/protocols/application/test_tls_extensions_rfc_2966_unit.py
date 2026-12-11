# -*- coding: utf-8 -*-
"""The TLS extensions a specification defines decode and build by the structure it lays out (#2966).

Each case of :func:`cases` is a body its RFC, Internet-Draft or ETSI specification lays out in a
message it places the type in. It decodes silently, rebuilds byte-exactly, and builds from its
fields; a ``ClientHello`` and a ``ServerHello`` of them round-trip, over TLS and over DTLS. Each
body of :data:`RULES` breaks a bound or value rule of its specification: unset, it warns and reads
on, rebuilds, and its construction is refused; under ``wireshark`` it is as unset where Wireshark
flags it, and silent otherwise (#3316). Where the specification lays out no structure for a
message, the octets stay and a construction is refused. Every octet string is built here, the
RFC 9102 appendix A.1 vector copied from the RFC.

"""
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests._support import mimic
from tests.protocols._rebuild import reported
from tests.protocols.application._tls import ext, handshake, vec

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): per-type field-by-field cases, pure Python.
__tier__ = 'LATEST'

#: Handshake message codes (RFC 9846 section 4).
CH, SH, HRR, EE, CT, CR = 1, 2, 6, 8, 11, 13

#: A ``Credential`` (RFC 9345 section 4) valid for an hour, for ``ecdsa_secp256r1_sha256``, of an
#: empty ``SubjectPublicKeyInfo`` SEQUENCE.
CREDENTIAL = b'\x00\x00\x0e\x10\x04\x03' + vec(b'\x30\x00', 3)

#: The types only a TLS record carries (ETSI TS 103 523-2 V1.2.1 clause 1).
TLS_ONLY = (36, 37, 38)

#: A TLMSP ``Address`` of a host name and one of IPv4, each of port 443, a ``MiddleboxInfo`` of
#: entity 2 at the IPv4 one reading context 1, and a ``ContextDescription`` of context 1
#: (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).
FQDN, IPV4 = b'\x01' + vec(b'example.com', 1) + b'\x01\xbb', b'\x02\xc0\x00\x02\x01\x01\xbb'
MIDDLEBOX, CONTEXT = b'\x02' + IPV4 + bytes(2) + vec(b'') + b'\x01\x01\x01\x00', b'\x01\x01' + vec(b'web', 1)
#: A ``MiddleboxInfo`` of a resumption request, of entity 2 at the IPv4 ``Address``.
RESUMED = b'\x02' + IPV4 + bytes(2) + vec(b'tk')

#: The RFC 9102 appendix A.1 ``extension_data``, an ``ExtSupportLifetime`` of 0 and the records of
#: the ``AuthenticationChain`` with no length before them.
A1 = bytes.fromhex(
    '0000045f343433045f74637003777777076578616d706c6503636f6d000034000100000e1000230301018bd1da95272f7fa4ffb2'
    '4137fc0ed03aae67e5c4d8b3c50734e1050a7920b922045f343433045f74637003777777076578616d706c6503636f6d00002e00'
    '0100000e10005f00340d0500000e105fc6d9005bfdda80074e076578616d706c6503636f6d00ce1d3adeb7dc7cee656d61cfb472'
    'c5977c8c9caeae9b765155c518fb107b6a1fe0355fbaaf753c192832fa621fa73a8b85ed79d374117387598fcc812e1ef3fb0765'
    '78616d706c6503636f6d000030000100000e1000440101030d2670355e0c894d9cfea6c5af6eb7d458b57a50ba88272512d8241d'
    '8541fd54adf96ec956789a51ceb971094b3bb3f4ec49f64c686595be5b2e89e8799c7717cc076578616d706c6503636f6d00002e'
    '000100000e10005f00300d0200000e105fc6d9005bfdda80074e076578616d706c6503636f6d004628383075b8e34b743a209b27'
    'ae148d110d4e1a246138a91083249cb4a12a2d9bc4c2d7ab5eb3afb9f5d1037e4d5da8339c162a9298e9be180741a8ca74accc07'
    '6578616d706c6503636f6d00002b00010002a3000024074e0d02e9b533a049798e900b5c29c90cd25a986e8a44f319ac3cd302ba'
    'fc08f5b81e16076578616d706c6503636f6d00002e00010002a3000057002b0d020002a3005fc6d9005bfdda80861703636f6d00'
    'a203e704a6facbeb13fc9384fdd6de6b50de5659271f38ce81498684e6363172d47e2319fdb4a22a58a231edc2f1ff4fb2811a18'
    '07be72cb5241aa26fdaee03903636f6d00003000010002a30000440100030dec8204e43a25f2348c52a1d3bce3a265aa5d11b43d'
    'c2a471162ff341c49db9f50a2e1a41caf2e9cd20104ea0968f7511219f0bdc56b68012cc3995336751900b03636f6d0000300001'
    '0002a30000440101030d45b91c3bef7a5d99a7a7c8d822e33896bc80a777a04234a605a4a8880ec7efa4e6d112c73cd3d4c65564'
    'fa74347c873723cc5f643370f166b43dedff836400ff03636f6d00003000010002a30000440101030db3373b6e22e8e49e0e1e59'
    '1a9f5bd9ac5e1a0f86187fe34703f180a9d36c958f71c4af48ce0ebc5c792a724e11b43895937ee53404268129476eb1aed32393'
    '9003636f6d00002e00010002a300005700300d010002a3005fc6d9005bfdda8049f303636f6d0018a948eb23d44f80abc99238fc'
    'b43c5a18debe57004f7343593f6deb6ed71e04654a433f7aa1972130d9bd921c73dcf63fcf665f2f05a0aaebafb059dc12c96503'
    '636f6d00002e00010002a300005700300d010002a3005fc6d9005bfdda80708903636f6d006170e6959bd9ed6e575837b6f580bd'
    '99dbd24a44682b0a359626a246b1812f5f9096b75e157e77848f068ae0085e1a609fc19298c33b736863fbccd4d81f5eb203636f'
    '6d00002b000100015180002449f30d0220f7a9db42d0e2042fbbb9f9ea015941202f9eabb94487e658c188e7bcb5211503636f6d'
    '00002b000100015180002470890d02ad66b3276f796223aa45eda773e92c6d98e70643bbde681db342a9e5cf2bb38003636f6d00'
    '002e0001000151800053002b0d01000151805fc6d9005bfdda807cae00122e276d45d9e9816f7922ad6ea2e73e82d26fce0a4b71'
    '8625f314531ac92f8ae82418df9b898f989d32e80bc4deaba7c4a7c8f172adb57ced7fb5e77a784b070000300001000151800044'
    '0100030dccacfe0c25a4340fefba17a254f706aac1f8d14f38299025acc448ca8ce3f561f37fc3ec169fe847c8fcbe68e358ff7c'
    '71bb5ee1df0dbe518bc736d4ce8dfe1400003000010001518000440100030df303196789731ddc8a6787eff24cacfeddd032582f'
    '11a75bb1bcaa5ab321c1d7525c2658191aec01b3e98ab7915b16d571dd55b4eae51417110cc4cdd11d1711000030000100015180'
    '00440101030dcaf5fe54d4d48f16621afb6bd3ad2155bacf57d1faad5bac42d17d948c421736d9389c4c4011666ea95cf17725bd'
    '0fa00ce5e714e4ec82cfdfacc9b1c863ad4600002e000100015180005300300d00000151805fc6d9005bfdda80b79d00de7a6740'
    'eeecba4bda1e5c2dd4899b2c965893f3786ce747f41e50d9de8c0a72df82560dfb48d714de3283ae99a49c0fcb50d3aaadb1a3fc'
    '62ee3a8a0988b6be')


def tlmsp(*, server: bool = False, suites: bytes = b'\xc0\x2f', anon: bytes = b'\x00',
          discovery: 'Optional[bytes]' = None, client: bytes = FQDN, resumed: 'Optional[bytes]' = None,
          contexts: bytes = CONTEXT, middleboxes: bytes = MIDDLEBOX) -> bytes:
    """A client's, or a ``server``'s, ``TLMSP`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5) of ``suites``
    and ``server_anon`` ``anon``, a client's acknowledging the ``discovery`` given, from ``client`` to
    the IPv4 ``Address``, of ``contexts`` and ``middleboxes``, or the ``resumed`` ``HandshakeID`` and
    its ``middleboxes``."""
    body = b'\x01\x01' + vec(suites) + anon + bytes(4)
    if server:
        body += b'\xaa' * 4 + vec(b'\x04\x03')
    else:
        body += b'\x01\x00' if discovery is None else b'\x01\x01\x11\x22\x33\x44' + discovery
    body += client + IPV4
    if resumed is not None:
        return body + b'\x01' + resumed + vec(middleboxes)
    return body + b'\x00' + vec(contexts) + vec(middleboxes)


def cases() -> 'list[tuple[int, int, bool, bytes, Any]]':
    """Each ``(type, message, DTLS, body, data model)``, the body as the type's RFC lays it out there."""
    from pcapkit.protocols.application.ssl import data as D

    authorities = (D.TrustedAuthority(identifier_type=0, identifier=None),
                   D.TrustedAuthority(identifier_type=1, identifier=bytes(20)),
                   D.TrustedAuthority(identifier_type=2, identifier=b'\x30\x00'),
                   D.TrustedAuthority(identifier_type=3, identifier=bytes(range(20))))
    credential = D.Credential(valid_time=3600, dc_cert_verify_algorithm=0x0403,
                              asn1_subject_public_key_info=b'\x30\x00')
    ipv4 = D.TLMSPAddress(type=2, primary=b'\xc0\x00\x02\x01', secondary=b'\x01\xbb')
    middlebox = D.TLMSPMiddleboxInfo(entity_id=2, address=ipv4, inserted=0, transparency=0, ticket=b'',
                                     contexts=(D.TLMSPContextAccess(context_id=1, authorization=1),),
                                     cipher_suite_options=0, alt_cs=None)
    resumed = D.TLMSPMiddleboxInfo(entity_id=2, address=ipv4, inserted=0, transparency=0, ticket=b'tk',
                                   contexts=None, cipher_suite_options=None, alt_cs=None)
    alternative = D.TLMSPMiddleboxInfo(
        entity_id=3, address=D.TLMSPAddress(type=4, primary=bytes(6), secondary=None), inserted=1,
        transparency=1, ticket=b'\xaa', contexts=(), cipher_suite_options=1,
        alt_cs=D.TLMSPMboxAlternativeCipherSuite(method_id=1, credential_hint=b'hint', use_certificate=1))
    tlmsp_shared = {
        'tlmsp_version': 0x0101, 'tlmsp_cipher_suites': (0xC02F,), 'server_anon': 0, 'hbh_id': bytes(4),
        'client_address': D.TLMSPAddress(type=1, primary=b'example.com', secondary=b'\x01\xbb'),
        'server_address': ipv4, 'is_client_resumption_req': 0, 'resumption_hs_id': None,
        'context_list': (D.TLMSPContextDescription(context_id=1, audit=1, purpose=b'web'),), 'ml_i': (middlebox,)}
    tlmsp_client = dict(tlmsp_shared, previous_entity_id=1, discovery_ack=0, hs_id=None, pre_discovery=None,
                        ml_d=None)
    discovered = dict(tlmsp_client, discovery_ack=1, hs_id=b'\x11\x22\x33\x44', pre_discovery=bytes(32))
    return [
        # RFC 6066 sections 4, 5, 6 and 7.
        (1, CH, False, b'\x04', D.MaxFragmentLength(max_fragment_length=4)),
        (1, SH, False, b'\x04', D.MaxFragmentLength(max_fragment_length=4)),
        (1, EE, False, b'\x01', D.MaxFragmentLength(max_fragment_length=1)),
        (2, CH, False, b'', D.Empty()),
        (2, SH, False, b'', D.Empty()),
        (3, CH, False, vec(b'\x00' + b'\x01' + bytes(20) + b'\x02' + vec(b'\x30\x00') + b'\x03' + bytes(range(20))),
         D.TrustedAuthorities(trusted_authorities_list=authorities)),
        (3, SH, False, b'', D.Empty()),
        (4, CH, False, b'', D.Empty()),
        (4, SH, False, b'', D.Empty()),
        # RFC 4681 section 2, RFC 5878 section 2.3 and RFC 6091 section 3.1.
        (6, CH, False, vec(b'\x40', 1), D.UserMappingTypeList(user_mapping_types=(0x40,))),
        (6, SH, False, vec(b'\x40', 1), D.UserMappingTypeList(user_mapping_types=(0x40,))),
        (7, CH, False, vec(b'\x00\x01', 1), D.AuthzDataFormats(authz_format_list=(0, 1))),
        (8, SH, False, vec(b'\x02', 1), D.AuthzDataFormats(authz_format_list=(2,))),
        (9, CH, False, vec(b'\x00\x01', 1), D.CertificateTypeList(certificate_types=(0, 1))),
        (9, SH, False, b'\x01', D.CertificateTypeSelection(certificate_type=1)),
        # RFC 5054 section 2.8.1, RFC 5764 section 4.1.1 and RFC 6520 section 2.
        (12, CH, False, vec(b'user', 1), D.SRPIdentity(identity=b'user')),
        (14, CH, True, vec(b'\x00\x01\x00\x02') + vec(b'', 1), D.UseSRTPData(protection_profiles=(1, 2), srtp_mki=b'')),
        (14, SH, True, vec(b'\x00\x01') + vec(b'\xab', 1), D.UseSRTPData(protection_profiles=(1,), srtp_mki=b'\xab')),
        (15, CH, False, b'\x01', D.HeartbeatMode(mode=1)),
        (15, SH, False, b'\x02', D.HeartbeatMode(mode=2)),
        # RFC 7250 section 3.
        (19, CH, False, vec(b'\x02\x00', 1), D.ClientCertificateTypeList(client_certificate_types=(2, 0))),
        (19, EE, False, b'\x02', D.ClientCertificateTypeSelection(client_certificate_type=2)),
        (20, CH, False, vec(b'\x02', 1), D.ServerCertificateTypeList(server_certificate_types=(2,))),
        (20, SH, False, b'\x00', D.ServerCertificateTypeSelection(server_certificate_type=0)),
        # RFC 7366 section 2, RFC 8472 section 2 and RFC 7924 section 3.
        (22, CH, False, b'', D.Empty()),
        (22, SH, False, b'', D.Empty()),
        (24, CH, False, b'\x00\x10' + vec(b'\x02\x01', 1),
         D.TokenBindingParameters(major=0, minor=16, key_parameters_list=(2, 1))),
        (24, SH, False, b'\x00\x10' + vec(b'\x02', 1),
         D.TokenBindingParameters(major=0, minor=16, key_parameters_list=(2,))),
        # draft-gutmann-tls-lts-18 section 2.
        (26, CH, False, b'', D.Empty()),
        (26, SH, False, b'', D.Empty()),
        (25, CH, False, vec(b'\x01' + vec(bytes(32), 1) + b'\x02' + vec(bytes(range(32)), 1)),
         D.CachedInformationClient(cached_info=(D.CachedObject(type=1, hash_value=bytes(32)),
                                                D.CachedObject(type=2, hash_value=bytes(range(32)))))),
        (25, EE, False, vec(b'\x01'), D.CachedInformationServer(cached_info=(1,))),
        # RFC 8492 sections 4.4.3 and 4.5.2.4, and RFC 8672 section 2.
        (29, CH, False, vec(bytes(range(32)), 1), D.PwdName(pwd_name=bytes(range(32)))),
        (30, CH, False, vec(b'fred', 1), D.PwdName(pwd_name=b'fred')),
        (31, HRR, False, vec(bytes(16)), D.PasswordSalt(pwd_salt=bytes(16))),
        (32, CH, False, vec(vec(bytes(16))), D.PinningTicketClient(ticket=(bytes(16),))),
        (32, EE, False, vec(vec(bytes(4), 1), 1) + vec(vec(bytes(16))) + b'\x00\x00\x0e\x10',
         D.PinningTicketServer(proof=(bytes(4),), ticket=(bytes(16),), lifetime=3600)),
        # RFC 9973 section 5, RFC 9345 section 4 and RFC 8870 section 5.2.
        (33, CH, False, b'', D.Empty()),
        (33, SH, False, b'', D.Empty()),
        (34, CH, False, vec(b'\x08\x04'), D.SignatureSchemeList(supported_signature_algorithms=(0x0804,))),
        (34, CR, False, vec(b'\x08\x04'), D.SignatureSchemeList(supported_signature_algorithms=(0x0804,))),
        (34, CT, False, CREDENTIAL + b'\x08\x04' + vec(b'\xab'),
         D.DelegatedCredential(cred=credential, algorithm=0x0804, signature=b'\xab')),
        # ETSI TS 103 523-2 V1.2.1 clauses 4.3.5 and C.2.3.1.
        (36, CH, False, tlmsp(), D.TLMSPClient(**tlmsp_client)),
        (36, CH, False, tlmsp(discovery=vec(bytes(32), 1) + vec(MIDDLEBOX)),
         D.TLMSPClient(**dict(discovered, ml_d=(middlebox,)))),
        (36, CH, False, tlmsp(discovery=vec(bytes(32), 1) + vec(RESUMED), resumed=b'\x55' * 4, middleboxes=RESUMED),
         D.TLMSPClient(**dict(discovered, ml_d=(resumed,), is_client_resumption_req=1, resumption_hs_id=b'\x55' * 4,
                              context_list=None, ml_i=(resumed,)))),
        (36, CH, False, tlmsp(middleboxes=b'\x03\x04' + bytes(6) + b'\x01\x01' + vec(b'\xaa') + b'\x00\x01\x01'
                              + vec(b'hint') + b'\x01'),
         D.TLMSPClient(**dict(tlmsp_client, ml_i=(alternative,)))),
        (36, SH, False, tlmsp(server=True), D.TLMSPServer(**dict(tlmsp_shared, hs_id=b'\xaa' * 4,
                                                                 supported_sig_algs=(0x0403,)))),
        (37, CH, False, b'\x11\x22\x33\x44', D.TLMSPHandshakeID(hs_id=b'\x11\x22\x33\x44')),
        (37, SH, False, b'\x11\x22\x33\x44', D.TLMSPHandshakeID(hs_id=b'\x11\x22\x33\x44')),
        (38, CH, False, b'\x11\x22\x33\x44' + vec(bytes(32), 1),
         D.TLMSPDelegateToken(hs_id=b'\x11\x22\x33\x44', token_value=bytes(32))),
        (39, CH, False, vec(b'\x01\x02', 1), D.SupportedEKTCiphers(supported_ciphers=(1, 2))),
        (39, EE, False, b'\x01', D.SelectedEKTCipher(selected_cipher=1)),
        # RFC 9846 sections 4.3.3, 4.3.4 and 4.3.5.
        (47, CH, False, vec(vec(b'\x30\x00')), D.CertificateAuthorities(authorities=(b'\x30\x00',))),
        (47, CR, False, vec(vec(b'\x30\x00')), D.CertificateAuthorities(authorities=(b'\x30\x00',))),
        (48, CR, False, vec(vec(b'\x55\x1d\x25', 1) + vec(b'\x30\x00')),
         D.OIDFilterExtension(filters=(D.OIDFilter(certificate_extension_oid=b'\x55\x1d\x25',
                                                   certificate_extension_values=b'\x30\x00'),))),
        (50, CH, False, vec(b'\x04\x03\x08\x04'),
         D.SignatureSchemeList(supported_signature_algorithms=(0x0403, 0x0804))),
        (50, CR, False, vec(b'\x04\x03'), D.SignatureSchemeList(supported_signature_algorithms=(0x0403,))),
        # RFC 9162 section 6.5, by which a server with no item omits the list.
        (52, CH, False, b'', D.Empty()),
        (52, SH, False, vec(vec(b'\xab')), D.TransItemList(trans_item_list=(b'\xab',))),
        (52, CT, False, b'', D.Empty()),
        # RFC 8844 sections 3.2 and 4.3, RFC 9149 section 3 and RFC 9102 section 2.3.
        (55, CH, False, vec(bytes(32), 1), D.ExternalIdentityHash(binding_hash=bytes(32))),
        (55, EE, False, vec(b'', 1), D.ExternalIdentityHash(binding_hash=b'')),
        (56, CH, False, vec(bytes(20), 1), D.ExternalSessionId(session_id=bytes(20))),
        (56, EE, False, vec(bytes(20), 1), D.ExternalSessionId(session_id=bytes(20))),
        (58, CH, False, b'\x02\x01', D.ClientTicketRequest(new_session_count=2, resumption_count=1)),
        (58, EE, False, b'\x02', D.ServerTicketRequestHint(expected_count=2)),
        (59, CH, False, b'\x01\xbb', D.DnssecChainClient(port_number=443)),
        (59, SH, False, b'\x00\x18' + vec(b'\xab'),
         D.DnssecChainServer(ext_support_lifetime=24, prefixed=True, authentication_chain=b'\xab')),
        (59, CT, False, b'\x00\x18' + vec(b'\xab'),
         D.DnssecChainServer(ext_support_lifetime=24, prefixed=True, authentication_chain=b'\xab')),
        # draft-pismenny-tls-dtls-plaintext-sequence-number-02 section 3, RFC 9853 section 3.
        (60, CH, True, vec(b'\x00\x00\x01\x00\x00\x00', 1), D.SupportedSeqNumEncAlgs(supported_algs=(1, 0))),
        (60, SH, True, b'\x00\x00\x01', D.SelectedSeqNumEncAlg(selected_alg=1)),
        (60, HRR, True, b'\x00\x00\x00', D.SelectedSeqNumEncAlg(selected_alg=0)),
        (61, CH, True, b'', D.Empty()),
        (61, SH, True, b'', D.Empty()),
        # draft-ietf-tls-tlsflags-18 section 2 and draft-ietf-dance-client-auth-18 section 7.
        (62, CH, False, vec(b'\x01', 1), D.FlagExtensions(flags=b'\x01')),
        (62, SH, False, vec(b'\x00\x01', 1), D.FlagExtensions(flags=b'\x00\x01')),
        (62, EE, False, vec(b'\x80', 1), D.FlagExtensions(flags=b'\x80')),
        (63, CR, False, vec(b'', 1), D.ClientName(client_name=b'')),
        (63, CT, False, vec(b'_dev-1.client.example.com', 1), D.ClientName(client_name=b'_dev-1.client.example.com')),
        # draft-ietf-tls-trust-anchor-ids-08 section 5.1, and RFC 9849 section 5.1.
        (51764, CH, False, vec(vec(b'\x82\x37\x01', 1)), D.RequestedTrustAnchorList(trust_anchors=(b'\x82\x37\x01',))),
        (51764, CR, False, vec(b''), D.RequestedTrustAnchorList(trust_anchors=())),
        (51764, EE, False, vec(vec(b'\x82\x37\x01', 1) + vec(bytes(32), 1)),
         D.AvailableTrustAnchorList(trust_anchors=(b'\x82\x37\x01', bytes(32)))),
        (51764, CT, False, b'', D.Empty()),
        (0xFD00, CH, False, vec(b'\x00\x0a\x00\x0d', 1), D.OuterExtensions(outer_extensions=(10, 13))),
    ]


#: Each ``(type, message, DTLS, body, warning, flagged)``: a body breaking its specification's bound
#: or value rule, what it warns, and whether Wireshark flags it, which makes ``wireshark`` as unset.
RULES = (
    (1, CH, False, b'\x05', 'invalid MaxFragmentLength: 5', False),
    (3, CH, False, vec(b'\x02' + vec(b'')), 'invalid DistinguishedName: empty', True),
    (6, CH, False, vec(b'', 1), 'invalid user_mapping_types: empty', False),
    (7, CH, False, vec(b'', 1), 'invalid authz_format_list: empty', False),
    (9, CH, False, vec(b'', 1), 'invalid certificate_types: empty', False),
    (12, CH, False, vec(b'', 1), 'invalid srp_I: empty', True),
    (14, CH, True, vec(b'') + vec(b'', 1), 'invalid SRTPProtectionProfiles: empty', False),
    (14, SH, True, vec(b'\x00\x01\x00\x02') + vec(b'', 1),
     'invalid SRTPProtectionProfiles: more than one from a server', True),
    (15, CH, False, b'\x03', 'invalid HeartbeatMode: 3', False),
    (19, CH, False, vec(b'', 1), 'invalid client_certificate_types: empty', False),
    (20, CH, False, vec(b'', 1), 'invalid server_certificate_types: empty', False),
    (24, CH, False, b'\x00\x10' + vec(b'', 1), 'invalid key_parameters_list: empty', True),
    (24, SH, False, b'\x00\x10' + vec(b'\x01\x02', 1), 'invalid key_parameters_list: more than one from a server',
     False),
    (25, CH, False, vec(b''), 'invalid cached_info: empty', False),
    (25, CH, False, vec(b'\x01' + vec(b'', 1)), 'invalid hash_value: empty', False),
    (25, CH, False, vec(b'\x02' + vec(bytes(20), 1)), 'invalid hash_value: 20 octets, not 32', False),
    (29, CH, False, vec(b'', 1), 'invalid pwd_name: empty', False),
    (32, CH, False, vec(vec(b'\x01') + vec(b'\x02')), 'invalid ticket: more than one', False),
    (32, EE, False, vec(vec(b'\x01', 1) + vec(b'\x02', 1), 1) + vec(b'') + bytes(4), 'invalid proof: more than one',
     False),
    (34, CT, False, b'\x00\x00\x0e\x10\x04\x03' + vec(b'', 3) + b'\x08\x04' + vec(b'\xab'),
     'invalid ASN1_subjectPublicKeyInfo: empty', True),
    (34, CT, False, CREDENTIAL + b'\x08\x04' + vec(b''), 'invalid signature: empty', True),
    (34, CT, False, b'\x00\x00\x0e\x10\x08\x05' + vec(b'\x30\x00', 3) + b'\x08\x04' + vec(b'\xab'),
     'invalid dc_cert_verify_algorithm: 0x0805, an rsa_pss_rsae scheme', False),
    (36, CH, False, tlmsp(suites=b''), 'invalid tlmsp_cipher_suites: empty', False),
    (36, SH, False, tlmsp(server=True, suites=b'\xc0\x2f\xc0\x30'),
     'invalid tlmsp_cipher_suites: more than one from a server', False),
    (36, CH, False, tlmsp(discovery=vec(b'', 1) + vec(MIDDLEBOX)), 'invalid pre_discovery: empty', False),
    (36, CH, False, tlmsp(client=b'\x00' + vec(b'a://')), 'invalid primary: uri shorter than 5 octets', False),
    (36, CH, False, tlmsp(client=b'\x01' + vec(b'ab', 1) + b'\x01\xbb'),
     'invalid primary: fqdn of other than 3 to 253 octets', False),
    (36, CH, False, tlmsp(contexts=b''), 'invalid ContextList: empty', False),
    (36, CH, False, tlmsp(contexts=b'\x00' + CONTEXT[1:]), 'invalid ContextList: an entry for context 0', False),
    (36, CH, False, tlmsp(contexts=b'\x02' + CONTEXT[1:]),
     'invalid ContextList: context_id values not 1 to the number of contexts', False),
    (36, SH, False, tlmsp(server=True, middleboxes=b'\xfe' + MIDDLEBOX[1:]), 'invalid entity_id: 0xfe, reserved',
     False),
    (36, CH, False, tlmsp(middleboxes=MIDDLEBOX[:-3] + b'\x00\x02\x00'), 'invalid ContextAccess: delete for context 0',
     False),
    (36, CH, False, tlmsp(anon=b'\x02'), 'invalid server_anon: an undefined value', False),
    (36, SH, False, tlmsp(server=True, anon=b'\x02'), 'invalid server_anon: an undefined value', False),
    (36, CH, False, tlmsp(contexts=b'\x01\x03' + vec(b'web', 1)), 'invalid audit: an undefined value', False),
    (36, SH, False, tlmsp(server=True, middleboxes=b'\x02' + IPV4 + b'\x03\x00' + MIDDLEBOX[10:]),
     'invalid inserted: an undefined value', False),
    (36, CH, False, tlmsp(discovery=vec(bytes(32), 1) + vec(b'\x02' + IPV4 + b'\x03\x00' + vec(b'tk')),
                          resumed=b'\x55' * 4, middleboxes=RESUMED), 'invalid inserted: an undefined value', False),
    (36, CH, False, tlmsp(middleboxes=b'\x02' + IPV4 + b'\x00\x02' + MIDDLEBOX[10:]),
     'invalid transparency: an undefined value', False),
    (36, CH, False, tlmsp(middleboxes=MIDDLEBOX[:-2] + b'\x04\x00'), 'invalid authorization: an undefined value',
     False),
    (36, CH, False, tlmsp(middleboxes=b'\x03\x04' + bytes(6) + b'\x01\x01' + vec(b'\xaa') + b'\x00\x01\x03'
                          + vec(b'hint') + b'\x01'), 'invalid method_id: an undefined value', False),
    (36, CH, False, tlmsp(middleboxes=b'\x03\x04' + bytes(6) + b'\x01\x01' + vec(b'\xaa') + b'\x00\x01\x01'
                          + vec(b'hint') + b'\x02'), 'invalid use_certificate: an undefined value', False),
    (38, CH, False, bytes(4) + vec(bytes(16), 1), 'invalid token_value: 16 octets, not 32', False),
    (39, CH, False, vec(b'', 1), 'invalid supported_ciphers: empty', False),
    (47, CH, False, vec(b''), 'invalid authorities: shorter than 3 octets', False),
    (47, CR, False, vec(vec(b'\x30\x00') + vec(b'')), 'invalid DistinguishedName: empty', True),
    (48, CR, False, vec(vec(b'', 1) + vec(b'')), 'invalid certificate_extension_oid: empty', True),
    (48, CR, False, vec(2 * (vec(b'\x55\x1d\x25', 1) + vec(b'\x30\x00'))), 'invalid filters: an OID more than once',
     False),
    (52, CT, False, vec(vec(b'')), 'invalid SerializedTransItem: empty', False),
    (55, CH, False, vec(bytes(16), 1), 'invalid binding_hash: 16 octets, not 0 or 32', False),
    (56, CH, False, vec(bytes(19), 1), 'invalid session_id: shorter than 20 octets', False),
    (59, SH, False, b'\x00\x18' + vec(b''), 'invalid AuthenticationChain: empty', False),
    (60, CH, True, vec(b'', 1), 'invalid supported_algs: empty', False),
    (62, CH, False, vec(b'', 1), 'invalid flags: empty', False),
    (62, CH, False, vec(b'\x00\x00', 1), 'invalid flags: all zeros', False),
    (62, CH, False, vec(b'\x01\x00', 1), 'invalid flags: trailing zero octet', False),
    (63, CR, False, vec(b'client', 1), 'invalid ClientName: not empty in a CertificateRequest', False),
    (63, CT, False, vec(b'', 1), 'invalid ClientName: empty in a Certificate', False),
    (63, CT, False, vec(b'client.example.com.', 1),
     'invalid ClientName: not a name of letter, digit, hyphen and underscore labels', False),
    (51764, EE, False, vec(b''), 'invalid AvailableTrustAnchorList: empty', False),
    (51764, CH, False, vec(vec(b'', 1)), 'invalid TrustAnchorID: empty', False),
    (51764, CR, False, vec(vec(bytes(33), 1)), 'invalid TrustAnchorID: longer than 32 octets', False),
    (0xFD00, CH, False, vec(b'', 1), 'invalid OuterExtensions: empty', True),
    (0xFD00, CH, False, vec(b'\x00\x0a\x00\x0d\x00\x0a', 1), 'invalid OuterExtensions: an extension more than once',
     False),
    (0xFD00, CH, False, vec(b'\xfe\x0d', 1), 'invalid OuterExtensions: encrypted_client_hello', False),
)

#: Each ``(type, message, DTLS, body, name)``: a message its specification lays out no structure
#: for, and the constructor's name: a ``password_salt`` outside a ``HelloRetryRequest`` (RFC 8492
#: section 4.5.2.4), a ``use_srtp``, ``rrc`` or ``sequence_number_encryption_algorithms`` over TLS
#: (RFC 5764 section 9, RFC 9853 section 3, draft-pismenny-tls-dtls-plaintext-sequence-number-02
#: section 5), a TLMSP type over DTLS (ETSI TS 103 523-2 V1.2.1 clause 1), and what reaches a
#: ``ClientHello``, ``ServerHello`` or ``EncryptedExtensions`` its specification places only elsewhere.
UNLAID = (
    (31, CH, False, vec(bytes(16)), 'password_salt'),
    (14, CH, False, vec(b'\x00\x01') + vec(b'', 1), 'use_srtp'),
    (61, CH, False, b'', 'rrc'),
    (60, CH, False, vec(b'\x00\x00\x01', 1), 'sequence_number_encryption_algorithms'),
    (36, CH, True, tlmsp(), 'TLMSP'),
    (37, SH, True, b'\x11\x22\x33\x44', 'TLMSP_proxying'),
    (26, EE, False, b'', 'tls_lts'),
    (63, CH, False, vec(b'', 1), 'dane_clientid'),
    (51764, SH, False, b'', 'trust_anchors'),
    (48, CH, False, vec(vec(b'\x55\x1d\x25', 1) + vec(b'\x30\x00')), 'oid_filters'),
    (12, SH, False, vec(b'user', 1), 'srp'),
    (58, SH, False, b'\x02', 'ticket_request'),
)


def fields(model: 'Any') -> 'dict[str, Any]':
    """The keyword arguments the constructor of ``model``'s type takes for it."""
    return dict(model.items())


def proto(dtls: bool) -> 'Any':
    """A parsed TLS or DTLS layer, whose extension helpers the tests call."""
    from pcapkit.protocols.application.dtls.protocol import DTLS
    from pcapkit.protocols.application.tls.protocol import TLS

    if dtls:
        wire = record(server_hello(dtls=True), dtls=True)
        return DTLS(wire, len(wire))
    wire = record(handshake(EE, vec(b'')))
    return TLS(wire, len(wire))


def record(message: bytes, *, dtls: bool = False) -> bytes:
    """A TLS 1.2 or DTLS 1.2 ``handshake`` record of ``message``, of epoch 0."""
    if dtls:
        return b'\x16\xfe\xfd' + bytes(8) + vec(message)
    return b'\x16\x03\x03' + vec(message)


def dtls_message(msg_type: int, body: bytes) -> bytes:
    """A DTLS handshake message, unfragmented (RFC 6347 section 4.2.2)."""
    return bytes([msg_type]) + len(body).to_bytes(3, 'big') + bytes(5) + len(body).to_bytes(3, 'big') + body


def client_hello(*extensions: bytes, dtls: bool = False) -> bytes:
    """A ``ClientHello`` offering TLS_AES_128_GCM_SHA256 carrying ``extensions``."""
    if dtls:
        return dtls_message(CH, b'\xfe\xfd' + bytes(range(32)) + vec(b'', 1) + vec(b'', 1) + vec(b'\x13\x01')
                            + vec(b'\x00', 1) + vec(b''.join(extensions)))
    return handshake(CH, b'\x03\x03' + bytes(range(32)) + vec(b'', 1) + vec(b'\x13\x01') + vec(b'\x00', 1)
                     + vec(b''.join(extensions)))


def server_hello(*extensions: bytes, dtls: bool = False) -> bytes:
    """A ``ServerHello`` selecting TLS_AES_128_GCM_SHA256 carrying ``extensions``."""
    body = (b'\xfe\xfd' if dtls else b'\x03\x03') + bytes(range(32, 64)) + vec(b'', 1) + b'\x13\x01\x00' \
        + vec(b''.join(extensions))
    return dtls_message(SH, body) if dtls else handshake(SH, body)


class StructureTests(unittest.TestCase):
    """Each body decodes as its RFC lays it out, and builds back the same."""

    def test_each_body_decodes_rebuilds_and_builds(self) -> None:
        for code, msg_type, dtls, body, model in cases():
            layer = proto(dtls)
            wire = ext(code, body)
            with self.subTest(code=code, message=msg_type, dtls=dtls), reported() as messages:
                parsed, = layer._read_tls_extensions(wire, msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(parsed.data, model)
                self.assertEqual(layer._make_tls_extensions([parsed], msg_type=msg_type).hex(), wire.hex())  # pylint: disable=protected-access
                made = layer._make_tls_extensions([(code, fields(model))], msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(made.hex(), wire.hex())
            self.assertEqual(messages, [])

    def test_a_hello_of_them_round_trips(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.tls.protocol import TLS

        for msg_type, dtls in ((CH, False), (SH, False), (CH, True), (SH, True)):
            # NOTE: a type once in each hello, as RFC 9846 section 4.3 allows no more.
            chosen = {}  # type: dict[int, tuple[bytes, Any]]
            for code, case_type, case_dtls, body, model in cases():
                if case_type == msg_type and (case_dtls == dtls or not case_dtls) and not (dtls and code in TLS_ONLY):
                    chosen.setdefault(code, (body, model))
            hello = client_hello if msg_type == CH else server_hello
            wire = record(hello(*(ext(code, body) for code, (body, _) in chosen.items()), dtls=dtls), dtls=dtls)
            layer = DTLS if dtls else TLS
            with self.subTest(message=msg_type, dtls=dtls), reported() as messages:
                parsed = layer(wire, len(wire))
                extensions = parsed.info.content[0].body.extensions
                self.assertEqual([(int(item.type), item.data) for item in extensions],
                                 [(code, model) for code, (_, model) in chosen.items()])
                self.assertEqual(layer.from_data(parsed.info).data.hex(), wire.hex())
                keys = ('content_type', 'version', 'epoch', 'sequence_number', 'content')
                made = layer.from_fields(**{key: parsed.info[key] for key in keys if key in parsed.info})
                self.assertEqual(made.data.hex(), wire.hex())
            self.assertEqual(messages, [])

    def test_a_type_takes_a_member_or_its_code(self) -> None:
        from pcapkit.const.tls.extension_type import ExtensionType

        layer = proto(False)
        made = layer._make_tls_extensions(  # pylint: disable=protected-access
            [(0xFD00, {'outer_extensions': (ExtensionType.supported_groups, 13)})], msg_type=CH)
        self.assertEqual(made.hex(), ext(0xFD00, vec(b'\x00\x0a\x00\x0d', 1)).hex())

    def test_a_server_may_send_an_empty_list(self) -> None:
        """RFC 9162 section 6.5 lets a server send an empty ``TransItemList``, though it should omit it:
        a construction of an empty list sends one, and one leaving the list out omits it."""
        from pcapkit.protocols.application.ssl.data import Empty, TransItemList

        layer = proto(False)
        for msg_type in (SH, CT, CR):
            with self.subTest(message=msg_type), reported() as messages:
                parsed, = layer._read_tls_extensions(ext(52, vec(b'')), msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(parsed.data, TransItemList(trans_item_list=()))
                made = layer._make_tls_extensions([parsed], msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(made.hex(), ext(52, vec(b'')).hex())
                made = layer._make_tls_extensions([(52, {'trans_item_list': ()})], msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(made.hex(), ext(52, vec(b'')).hex())
                omitted, = layer._read_tls_extensions(ext(52, b''), msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(omitted.data, Empty())
                for item in ((52, {}), omitted):
                    made = layer._make_tls_extensions([item], msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(made.hex(), ext(52, b'').hex())
            self.assertEqual(messages, [])

    def test_a_value_left_out_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        layer = proto(False)
        for code, name in ((1, 'max_fragment_length'), (15, 'mode')):
            with self.subTest(code=code), \
                    self.assertRaisesRegex(ProtocolError, rf'\[Extension {code}\] {name} missing'):
                layer._make_tls_extensions([(code, {})], msg_type=CH)  # pylint: disable=protected-access


class RuleTests(unittest.TestCase):
    """A body breaking its RFC warns and reads on, rebuilds, and is refused on a construction."""

    @staticmethod
    def read(layer: 'Any', wire: bytes, msg_type: int, how: 'Optional[str]' = None) -> 'Any':
        """The extension ``wire`` holds, read as a parse, or as ``how`` builds a layer (#3234)."""
        from pcapkit.utilities.contextvars import constructing

        token = constructing.set(how) if how is not None else None
        try:
            parsed, = layer._read_tls_extensions(wire, msg_type=msg_type)  # pylint: disable=protected-access
        finally:
            if token is not None:
                constructing.reset(token)
        return parsed

    def check(self, value: 'Optional[str]') -> None:
        """Each rule of :data:`RULES` under ``value``: as unset, or silent where the engine reads it on."""
        from pcapkit.protocols.application.ssl.const import _WIRESHARK_DEFAULT
        from pcapkit.protocols.application.ssl.data import ExtensionData
        from pcapkit.utilities.exceptions import ProtocolError

        for code, msg_type, dtls, body, warning, flagged in RULES:
            layer = proto(dtls)
            wire = ext(code, body)
            pattern = rf'\[Extension {code}\] {warning}$'
            with self.subTest(code=code, message=msg_type, warning=warning), mimic(value):
                if value == 'wireshark' and code in _WIRESHARK_DEFAULT:
                    # NOTE: the default case of a type with no case keeps the octets, silently.
                    with reported() as messages:
                        self.assertEqual(self.read(layer, wire, msg_type).data, body)
                        self.assertEqual(self.read(layer, wire, msg_type, 'fields').data, body)
                    self.assertEqual(messages, [])
                    continue
                with reported() as messages:
                    parsed = self.read(layer, wire, msg_type)
                    self.assertIsInstance(parsed.data, ExtensionData)
                    made = layer._make_tls_extensions([(code, fields(parsed.data))], msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(made.hex(), wire.hex())
                    self.assertEqual(self.read(layer, wire, msg_type, 'data').data, parsed.data)
                if value is not None and not flagged:
                    self.assertEqual(messages, [])
                    self.assertEqual(self.read(layer, wire, msg_type, 'fields').data, parsed.data)
                    continue
                # NOTE: logged and warned, on the parse and on the rebuild.
                self.assertEqual(len(messages), 4, messages)
                for message in messages:
                    self.assertRegex(message, pattern)
                with self.assertRaisesRegex(ProtocolError, pattern):
                    self.read(layer, wire, msg_type, 'fields')

    def test_unset(self) -> None:
        self.check(None)

    def test_wireshark(self) -> None:
        self.check('wireshark')

    def test_a_hello_of_one_rebuilds_and_is_refused_on_a_construction(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        for code, msg_type, dtls, body, warning, _ in RULES:
            if msg_type not in (CH, SH):
                continue
            hello = client_hello if msg_type == CH else server_hello
            wire = record(hello(ext(code, body), dtls=dtls), dtls=dtls)
            layer = DTLS if dtls else TLS
            pattern = rf'\[Extension {code}\] {warning}$'
            with self.subTest(code=code, message=msg_type, warning=warning), reported() as messages:
                parsed = layer(wire, len(wire))
                self.assertEqual(layer.from_data(parsed.info).data.hex(), wire.hex())
                keys = ('content_type', 'version', 'epoch', 'sequence_number', 'content')
                with self.assertRaisesRegex(ProtocolError, pattern):
                    layer.from_fields(**{key: parsed.info[key] for key in keys if key in parsed.info})
            self.assertEqual(len([message for message in messages if message.startswith('warned: ')]), 2, messages)


class UnlaidTests(unittest.TestCase):
    """Where the RFC lays out no structure for a message, the octets stay and nothing builds there."""

    def test_the_octets_stay(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for code, msg_type, dtls, body, name in UNLAID:
            layer = proto(dtls)
            with self.subTest(code=code, message=msg_type), reported() as messages:
                parsed, = layer._read_tls_extensions(ext(code, body), msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(parsed.data, body)
                self.assertEqual(layer._make_tls_extensions([parsed], msg_type=msg_type).hex(), ext(code, body).hex())  # pylint: disable=protected-access
            self.assertEqual(messages, [])
            with self.subTest(code=code, message=msg_type), \
                    self.assertRaisesRegex(ProtocolError, rf'\[Extension {code}\] no {name} structure'):
                layer._make_tls_extensions([(code, {})], msg_type=msg_type)  # pylint: disable=protected-access

    def test_a_type_left_raw_builds_no_octets(self) -> None:
        """``connection_id_deprecated`` (RFC 9146 section 10.2) and ``quic_transport_parameters``
        (RFC 9001 section 8.2) stay raw, and a construction of one from no fields builds an empty body."""
        layer = proto(False)
        for code in (53, 57):
            with self.subTest(code=code):
                self.assertEqual(layer._make_tls_extensions([(code, {})], msg_type=CH).hex(), ext(code, b'').hex())  # pylint: disable=protected-access


class TLMSPTests(unittest.TestCase):
    """A ``TLMSP`` off its structure (ETSI TS 103 523-2 V1.2.1 clause 4.3.5) keeps its octets, and its
    construction is refused."""

    def test_a_body_off_its_structure_keeps_its_octets(self) -> None:
        layer = proto(False)
        for name, body in (('Address type', tlmsp(client=b'\x05')),
                           ('is_client_resumption_req', tlmsp().replace(IPV4 + b'\x00', IPV4 + b'\x02')),
                           ('cipher_suite_options', tlmsp(middleboxes=MIDDLEBOX[:-1] + b'\x02')),
                           ('ml_d with an octet over', tlmsp(discovery=vec(bytes(32), 1) + vec(MIDDLEBOX + b'\x00'))),
                           ('ml_d an octet short', tlmsp(discovery=vec(bytes(32), 1) + vec(MIDDLEBOX[:-1])))):
            with self.subTest(name), reported() as messages:
                parsed, = layer._read_tls_extensions(ext(36, body), msg_type=CH)  # pylint: disable=protected-access
                self.assertEqual(parsed.data, body)
            self.assertEqual(messages, [])

    def test_an_ml_d_its_schema_rejects_keeps_its_octets(self) -> None:
        """A ``FieldValueError`` unpacking ``ml_d``, which no octets raise, keeps the body as octets."""
        from unittest import mock

        from pcapkit.protocols.application.ssl.schema import TLMSPMiddleboxList
        from pcapkit.utilities.exceptions import FieldValueError

        layer, body = proto(False), tlmsp(discovery=vec(bytes(32), 1) + vec(MIDDLEBOX))
        with mock.patch.object(TLMSPMiddleboxList, 'unpack', side_effect=FieldValueError('rejected')), \
                reported() as messages:
            parsed, = layer._read_tls_extensions(ext(36, body), msg_type=CH)  # pylint: disable=protected-access
        self.assertEqual(parsed.data, body)
        self.assertEqual(messages, [])

    def test_fields_off_its_structure_are_refused(self) -> None:
        from pcapkit.protocols.application.ssl.data import TLMSPAddress
        from pcapkit.utilities.exceptions import ProtocolError

        layer = proto(False)
        client = next(fields(model) for code, msg_type, _, _, model in cases() if (code, msg_type) == (36, CH))
        middlebox, = client['ml_i']
        resumed = dict(fields(middlebox), contexts=None, cipher_suite_options=None)
        for change, error in (
                ({'is_client_resumption_req': 2}, 'undefined is_client_resumption_req 2'),
                ({'hbh_id': bytes(3)}, 'hbh_id takes 4 octets'),
                ({'client_address': TLMSPAddress(type=5, primary=b'', secondary=None)}, 'undefined Address type 5'),
                ({'client_address': TLMSPAddress(type=2, primary=bytes(3), secondary=b'\x01\xbb')},
                 'Address type 2 takes a 4-octet primary'),
                ({'client_address': TLMSPAddress(type=2, primary=bytes(4), secondary=None)},
                 'Address type 2 takes a 2-octet secondary'),
                ({'client_address': TLMSPAddress(type=4, primary=bytes(6), secondary=b'\x01\xbb')},
                 'Address type 4 takes no secondary'),
                ({'is_client_resumption_req': 1, 'resumption_hs_id': bytes(4), 'context_list': None},
                 'a MiddleboxInfo of a resumption takes no contexts, cipher_suite_options or alt_cs'),
                ({'ml_i': (type(middlebox)(**resumed),)}, 'a MiddleboxInfo takes contexts and cipher_suite_options'),
                ({'ml_i': (type(middlebox)(**dict(fields(middlebox), cipher_suite_options=1)),)},
                 'cipher_suite_options 1 takes an alt_cs'),
                ({'is_client_resumption_req': 1}, 'a resumption takes a resumption_hs_id and no context_list'),
                ({'resumption_hs_id': bytes(4)},
                 'a TLMSP that resumes no session takes a context_list and no resumption_hs_id'),
                ({'discovery_ack': 1}, 'a discovery_ack of true takes an hs_id, a pre_discovery and an ml_d'),
                ({'hs_id': bytes(4)}, 'a discovery_ack of false takes no hs_id, pre_discovery or ml_d')):
            with self.subTest(error), self.assertRaisesRegex(ProtocolError, rf'\[Extension 36\] {error}$'):
                layer._make_tls_extensions([(36, dict(client, **change))], msg_type=CH)  # pylint: disable=protected-access


class DnssecChainTests(unittest.TestCase):
    """A server's ``AuthenticationChain`` is led by its length (RFC 9102 section 2.3), but the vector of
    RFC 9102 appendix A.1 is not; the decoding records which it read, and rebuilds either."""

    def test_the_appendix_vector_reads_bare_and_rebuilds(self) -> None:
        from pcapkit.protocols.application.ssl.data import DnssecChainServer

        layer = proto(False)
        wire = ext(59, A1)
        for msg_type in (SH, CT):
            with self.subTest(message=msg_type), reported() as messages:
                parsed, = layer._read_tls_extensions(wire, msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(parsed.data, DnssecChainServer(ext_support_lifetime=0, prefixed=False,
                                                                authentication_chain=A1[2:]))
                self.assertEqual(layer._make_tls_extensions([parsed], msg_type=msg_type).hex(), wire.hex())  # pylint: disable=protected-access
                made = layer._make_tls_extensions([(59, fields(parsed.data))], msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(made.hex(), wire.hex())
            self.assertEqual(messages, [])

    def test_a_chain_is_led_by_its_length_unless_built_bare(self) -> None:
        layer = proto(False)
        chain = {'ext_support_lifetime': 24, 'authentication_chain': b'\xab'}
        made = layer._make_tls_extensions([(59, chain)], msg_type=SH)  # pylint: disable=protected-access
        self.assertEqual(made.hex(), ext(59, b'\x00\x18' + vec(b'\xab')).hex())
        made = layer._make_tls_extensions([(59, dict(chain, prefixed=False))], msg_type=SH)  # pylint: disable=protected-access
        self.assertEqual(made.hex(), ext(59, b'\x00\x18\xab').hex())

    def test_a_bare_chain_read_back_as_led_by_its_length_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        layer = proto(False)
        chain = {'ext_support_lifetime': 24, 'authentication_chain': b'\x00\x01\xab', 'prefixed': False}
        with self.assertRaisesRegex(ProtocolError, r'\[Extension 59\] a bare AuthenticationChain opening with'):
            layer._make_tls_extensions([(59, chain)], msg_type=SH)  # pylint: disable=protected-access


class TrustedAuthorityTests(unittest.TestCase):
    """A ``TrustedAuthority``'s identifier is as its ``IdentifierType`` says (RFC 6066 section 6)."""

    def test_an_unknown_type_is_read_as_wireshark_reads_it(self) -> None:
        """``ssl_dissect_hnd_hello_ext_trusted_ca_keys`` reads no identifier for a type it does not
        know, and unset keeps the octets, as the RFC lays out none."""
        from pcapkit.protocols.application.ssl.data import TrustedAuthorities, TrustedAuthority
        from pcapkit.utilities.exceptions import ProtocolError

        layer = proto(False)
        wire = ext(3, vec(b'\x04'))
        unknown = {'trusted_authorities_list': (TrustedAuthority(identifier_type=4, identifier=None),)}
        with reported() as messages:
            parsed, = layer._read_tls_extensions(wire, msg_type=CH)  # pylint: disable=protected-access
            self.assertEqual(parsed.data, vec(b'\x04'))
            with mimic('wireshark'):
                parsed, = layer._read_tls_extensions(wire, msg_type=CH)  # pylint: disable=protected-access
                self.assertEqual(parsed.data, TrustedAuthorities(**unknown))
                self.assertEqual(layer._make_tls_extensions([(3, unknown)], msg_type=CH).hex(), wire.hex())  # pylint: disable=protected-access
        self.assertEqual(messages, [])
        for value in (None, 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value), \
                    self.assertRaisesRegex(ProtocolError, r'\[Extension 3\] unknown identifier_type 4$'):
                layer._make_tls_extensions([(3, unknown)], msg_type=CH)  # pylint: disable=protected-access

    def test_an_identifier_that_does_not_fit_is_refused(self) -> None:
        from pcapkit.protocols.application.ssl.data import TrustedAuthority
        from pcapkit.utilities.exceptions import ProtocolError

        layer = proto(False)
        for kind, identifier, error in ((1, bytes(19), 'identifier_type 1 takes a 20-octet SHA1Hash'),
                                        (3, None, 'identifier_type 3 takes a 20-octet SHA1Hash'),
                                        (2, None, 'identifier_type 2 takes a DistinguishedName'),
                                        (0, b'\x01', 'identifier_type 0 takes no identifier')):
            authority = TrustedAuthority(identifier_type=kind, identifier=identifier)
            with self.subTest(identifier_type=kind), \
                    self.assertRaisesRegex(ProtocolError, rf'\[Extension 3\] {error}$'):
                layer._make_tls_extensions([(3, {'trusted_authorities_list': (authority,)})], msg_type=CH)  # pylint: disable=protected-access


if __name__ == '__main__':
    unittest.main()
