# -*- coding: utf-8 -*-
"""The ``tls-extension`` family: TLS handshake extensions.

Each case is one extension in a ``ClientHello``, built from keyword arguments
by the extension's ``_make_ext_*``: a DTLS one for a DTLS-only type, which a
TLS record has no structure for (#2853), a TLS one otherwise. A type only a
``HelloRetryRequest`` carries a structure for is one in such a request instead
(#2966). A type only Wireshark decodes in a ``ClientHello`` builds, parses and
rebuilds with ``PCAPKIT_MIMIC=wireshark`` (#3309). No capture is written: the ``tcp`` envelope is addressed to port 80,
which dispatches to HTTP rather than TLS.

A family module of :file:`examples/generators/options.py`, which loads it by
path and binds ``generator`` to itself before this body runs (#2615).

"""
# Deferring these is the design, as in options.py -- see its module docstring.
# pylint: disable=import-outside-toplevel

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any, Iterator

#: :file:`examples/generators/options.py`, which its loader binds here
#: before this body runs.
generator = globals()['generator']  # type: Any


def _tls_extension_registry() -> 'Any':
    from pcapkit.protocols.application.tls.protocol import TLS
    return TLS.__extension__


def _tls_extension_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.tls.extension_type import ExtensionType as Enum_ExtensionType
    from pcapkit.protocols.application.ssl.data import (CachedObject,
                                                        CertificateStatusRequestItemV2,
                                                        HpkeSymmetricCipherSuite, KeyShareEntry,
                                                        OCSPStatusRequest, OIDFilter, PskIdentity,
                                                        ServerName, TLMSPAddress,
                                                        TLMSPContextDescription, TrustedAuthority)
    trust_anchors = Enum_ExtensionType.trust_anchors_TEMPORARY_registered_2026_11_18_expires_2027_11_18
    return {
        # Each of these defaults to an empty list or empty octets.
        Enum_ExtensionType.server_name: {
            'server_name_list': (ServerName(name_type=0, name=b'example.com'),)},
        Enum_ExtensionType.status_request: {'responder_id_list': (b'\x30\x00',), 'request_extensions': b'\x30\x00'},
        Enum_ExtensionType.supported_groups: {'named_group_list': (0x001D, 0x0017)},
        Enum_ExtensionType.ec_point_formats: {'ec_point_format_list': (0, 1, 2)},
        Enum_ExtensionType.signature_algorithms: {'supported_signature_algorithms': (0x0403, 0x0804)},
        Enum_ExtensionType.application_layer_protocol_negotiation: {
            'protocol_name_list': (b'h2', b'http/1.1')},
        Enum_ExtensionType.status_request_v2: {'certificate_status_req_list': (CertificateStatusRequestItemV2(
            status_type=2, request_length=10,
            request=OCSPStatusRequest(responder_id_list=(b'\x30\x00',), request_extensions=b'\x30\x00')),)},
        Enum_ExtensionType.padding: {'padding': bytes(5)},
        Enum_ExtensionType.compress_certificate: {'algorithms': (2, 1)},
        Enum_ExtensionType.session_ticket: {'ticket': bytes(range(16))},
        Enum_ExtensionType.pre_shared_key: {
            'identities': (PskIdentity(identity=b'ticket', obfuscated_ticket_age=0x01020304),),
            'binders': (bytes(range(32)),)},
        Enum_ExtensionType.supported_versions: {'versions': (0x0304, 0x0303)},
        Enum_ExtensionType.cookie: {'cookie': b'cookie'},
        Enum_ExtensionType.psk_key_exchange_modes: {'ke_modes': (1, 0)},
        Enum_ExtensionType.key_share: {
            'client_shares': (KeyShareEntry(group=0x001D, key_exchange=bytes(range(32))),)},
        Enum_ExtensionType.renegotiation_info: {'renegotiated_connection': bytes(12)},
        Enum_ExtensionType.trusted_ca_keys: {'trusted_authorities_list': (
            TrustedAuthority(identifier_type=0, identifier=None),
            TrustedAuthority(identifier_type=1, identifier=bytes(range(20))),
            TrustedAuthority(identifier_type=2, identifier=b'\x30\x00'),
            TrustedAuthority(identifier_type=3, identifier=bytes(range(20, 40))))},
        Enum_ExtensionType.user_mapping: {'user_mapping_types': (64,)},
        Enum_ExtensionType.client_authz: {'authz_format_list': (0, 2)},
        Enum_ExtensionType.server_authz: {'authz_format_list': (1, 3)},
        Enum_ExtensionType.cert_type: {'certificate_types': (0, 1)},
        Enum_ExtensionType.srp: {'identity': b'user'},
        Enum_ExtensionType.use_srtp: {'protection_profiles': (0x0001, 0x0007), 'srtp_mki': b'\x01\x02'},
        Enum_ExtensionType.client_certificate_type: {'client_certificate_types': (2, 0)},
        Enum_ExtensionType.server_certificate_type: {'server_certificate_types': (2, 0)},
        Enum_ExtensionType.token_binding: {'key_parameters_list': (2, 0)},
        Enum_ExtensionType.cached_info: {'cached_info': (CachedObject(type=1, hash_value=bytes(range(32))),)},
        Enum_ExtensionType.pwd_protect: {'pwd_name': bytes(range(32))},
        Enum_ExtensionType.pwd_clear: {'pwd_name': b'fred'},
        Enum_ExtensionType.password_salt: {'pwd_salt': bytes(range(16))},
        Enum_ExtensionType.ticket_pinning: {'ticket': (bytes(range(16)),)},
        Enum_ExtensionType.delegated_credential: {'supported_signature_algorithms': (0x0804, 0x0403)},
        Enum_ExtensionType.supported_ekt_ciphers: {'supported_ciphers': (1, 2)},
        Enum_ExtensionType.certificate_authorities: {'authorities': (b'\x30\x00', b'\x30\x02\x31\x00')},
        Enum_ExtensionType.oid_filters: {'filters': (OIDFilter(
            certificate_extension_oid=b'\x55\x1d\x25',
            certificate_extension_values=b'\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01'),)},
        Enum_ExtensionType.signature_algorithms_cert: {'supported_signature_algorithms': (0x0403, 0x0804)},
        Enum_ExtensionType.external_id_hash: {'binding_hash': bytes(range(32))},
        Enum_ExtensionType.external_session_id: {'session_id': bytes(range(20))},
        Enum_ExtensionType.ech_outer_extensions: {'outer_extensions': (10, 13)},
        Enum_ExtensionType.sequence_number_encryption_algorithms: {'supported_algs': (1, 0)},
        trust_anchors: {'trust_anchors': (b'\x82\x37\x01', b'\x82\x37\x02')},
        # These have no default to build from.
        Enum_ExtensionType.record_size_limit: {'record_size_limit': 0x4001},
        Enum_ExtensionType.max_fragment_length: {'max_fragment_length': 4},
        Enum_ExtensionType.heartbeat: {'mode': 1},
        Enum_ExtensionType.ticket_request: {'new_session_count': 2, 'resumption_count': 1},
        Enum_ExtensionType.dnssec_chain: {'port_number': 443},
        Enum_ExtensionType.TLMSP: {
            'tlmsp_cipher_suites': (0x1301,),
            'client_address': TLMSPAddress(type=2, primary=bytes((192, 0, 2, 1)), secondary=b'\xc0\x00'),
            'server_address': TLMSPAddress(type=1, primary=b'example.com', secondary=b'\x01\xbb'),
            'context_list': (TLMSPContextDescription(context_id=1, audit=0, purpose=b'web'),)},
        Enum_ExtensionType.TLMSP_delegate: {'token_value': bytes(range(32))},
        Enum_ExtensionType.tls_flags: {'flags': b'\x05'},
        Enum_ExtensionType.encrypted_client_hello: {
            'cipher_suite': HpkeSymmetricCipherSuite(kdf_id=0x0001, aead_id=0x0001), 'config_id': 0x2A,
            'enc': bytes(32), 'payload': bytes(range(16))},
    }


def _dtls_only() -> 'frozenset[Any]':
    """The types the IANA registry marks DTLS-only (RFC 9146 section 10.2), and ``use_srtp`` and
    ``sequence_number_encryption_algorithms``, which RFC 5764 section 9 and
    draft-pismenny-tls-dtls-plaintext-sequence-number-02 section 5 restrict to DTLS."""
    from pcapkit.const.tls.extension_type import ExtensionType as Enum_ExtensionType
    return frozenset({Enum_ExtensionType.use_srtp, Enum_ExtensionType.connection_id, Enum_ExtensionType.rrc,
                      Enum_ExtensionType.sequence_number_encryption_algorithms})


def _hello_retry_only() -> 'frozenset[Any]':
    """The types only a ``HelloRetryRequest`` carries a structure for (RFC 8492 section 4.5.2.4)."""
    from pcapkit.const.tls.extension_type import ExtensionType as Enum_ExtensionType
    return frozenset({Enum_ExtensionType.password_salt})


def _wireshark_only() -> 'frozenset[Any]':
    """The types only ``PCAPKIT_MIMIC=wireshark`` decodes in a ``ClientHello``: ``status_request_v2``,
    which RFC 9846 section 4.5.1.1 deprecates, and ``oid_filters``, which RFC 9846 section 4.2.5
    sends in a ``CertificateRequest`` alone."""
    from pcapkit.const.tls.extension_type import ExtensionType as Enum_ExtensionType
    return frozenset({Enum_ExtensionType.status_request_v2, Enum_ExtensionType.oid_filters})


@contextlib.contextmanager
def _mimic(codes: 'set[Any]') -> 'Iterator[None]':
    """Set ``PCAPKIT_MIMIC`` to ``wireshark`` while ``codes`` holds a type of :func:`_wireshark_only`."""
    from pcapkit.utilities import config

    saved = config.MIMIC
    if codes & _wireshark_only():
        config.MIMIC = 'wireshark'
    try:
        yield
    finally:
        config.MIMIC = saved


def _tls_hello(extensions: 'Any') -> 'Any':
    """A record carrying one hello with ``extensions``: a TLS ``HelloRetryRequest``
    if one of them is :func:`_hello_retry_only`, else a ``ClientHello``, DTLS's if
    one of them is DTLS-only, TLS's otherwise."""
    from pcapkit.const.tls.content_type import ContentType as Enum_ContentType
    from pcapkit.const.tls.handshake_type import HandshakeType as Enum_HandshakeType
    from pcapkit.protocols.application.dtls.data import DTLSHandshake
    from pcapkit.protocols.application.dtls.protocol import DTLS
    from pcapkit.protocols.application.ssl.const import _HRR_RANDOM
    from pcapkit.protocols.application.ssl.data import ClientHello, Handshake, ServerHello
    from pcapkit.protocols.application.tls.protocol import TLS

    msg_type = Enum_HandshakeType.client_hello
    codes = {extension[0] if isinstance(extension, tuple) else extension.type for extension in extensions}
    if codes & _hello_retry_only():
        retry = ServerHello(version=0x0303, random=_HRR_RANDOM, session_id=b'', cipher_suite=0x1301,
                            compression_method=0, extensions=extensions)
        return TLS.from_fields(content_type=Enum_ContentType.handshake, version=0x0303, content=(Handshake(
            msg_type=Enum_HandshakeType.server_hello, length=0, body=retry),))
    if codes & _dtls_only():
        hello = ClientHello(version=0xFEFD, random=bytes(32), session_id=b'', cookie=b'',
                            cipher_suites=(0x1301,), compression_methods=(0,), extensions=extensions)
        return DTLS.from_fields(content_type=Enum_ContentType.handshake, version=0xFEFD, content=(DTLSHandshake(
            msg_type=msg_type, length=0, body=hello, message_seq=0, fragment_offset=0, fragment_length=0,
            is_fragmented=False),))
    hello = ClientHello(version=0x0303, random=bytes(32), session_id=b'', cookie=None,
                        cipher_suites=(0x1301,), compression_methods=(0,), extensions=extensions)
    with _mimic(codes):
        return TLS.from_fields(content_type=Enum_ContentType.handshake, version=0x0303,
                               content=(Handshake(msg_type=msg_type, length=0, body=hello),))


def _tls_extension_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    return _tls_hello(((code, dict(kwargs)),))


def _tls_parse(octets: 'bytes') -> 'Any':
    from pcapkit.protocols.application.dtls.protocol import DTLS
    from pcapkit.protocols.application.tls.protocol import TLS

    # NOTE: a DTLS record version's major octet is 0xFE (RFC 9147 section 4).
    klass = DTLS if octets[1] == 0xFE else TLS
    parsed = klass(octets, len(octets))
    codes = {extension.type for extension in _tls_extension_extract(parsed)}
    if not codes & _wireshark_only():
        return parsed
    with _mimic(codes):
        return klass(octets, len(octets))


def _tls_extension_extract(parsed: 'Any') -> 'Any':
    return parsed.info.content[0].body.extensions


#: Codes of :data:`FAMILIES` left out of the case list, with the reason; see
#: :data:`examples.generators.options.SKIP`. A ``dane_clientid`` decodes in a
#: ``CertificateRequest`` or ``Certificate`` alone, neither of which a record decodes (#2969).
SKIP = {
    ('tls-extension', 'dane_clientid'): 'no ClientHello structure (draft-ietf-dance-client-auth-18 section 7)',
}

#: The families this module adds.
FAMILIES = (
    # No capture -- see the comment at the top of this module.
    generator.Family('tls-extension', _tls_extension_registry, _tls_extension_overrides,
                     _tls_extension_build, _tls_parse, _tls_extension_extract,
                     _tls_hello, capture=None, envelope=None),
)
