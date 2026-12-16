# -*- coding: utf-8 -*-
"""constants the SSL family shares

.. versionadded:: 1.7.0

"""

from pcapkit.const.tls.certificate_status_type import \
    CertificateStatusType as Enum_CertificateStatusType
from pcapkit.const.tls.content_type import ContentType as Enum_ContentType
from pcapkit.const.tls.extension_type import ExtensionType as Enum_ExtensionType
from pcapkit.const.tls.handshake_type import HandshakeType as Enum_HandshakeType

__all__ = ['TLS13_VERSION', 'DTLS13_VERSION']

#: Legacy record-version major octet TLS records carry (SSLv3 through the
#: TLS 1.3 wire value, all ``0x03xx``).
_TLS_VERSION_MAJOR = 0x03
#: Legacy record-version major octet DTLS records carry (``0xFExx`` --
#: DTLS encodes its legacy version as the one's complement of TLS's).
_DTLS_VERSION_MAJOR = 0xFE

#: The longest fragment a legacy record header may declare, that of a TLSCiphertext
#: of SSLv3 to TLS 1.2 (:rfc:`6101#section-5.2.3`, :rfc:`5246#section-6.2.3`), which
#: DTLS 1.0 and 1.2 keep (:rfc:`4347#section-4`, :rfc:`6347#section-4`). Every other
#: bound is within it, so a header sniffed for a record opens none past it. A peer
#: that receives a longer record sends ``record_overflow``.
_RECORD_MAX_LENGTH = 2 ** 14 + 2048
#: The longest fragment of a TLS 1.3 record (:rfc:`9846#section-5.2`), which DTLS 1.3
#: keeps for its legacy-format and unified-header records (:rfc:`9147#section-4`).
_TLS13_RECORD_MAX_LENGTH = 2 ** 14 + 256
#: The longest ``legacy_session_id`` (:rfc:`9846#section-4.2.2`, :rfc:`5246#section-7.4.1.2`).
_SESSION_ID_MAX_LENGTH = 32
#: DTLS 1.0's version, ``{254, 255}`` (:rfc:`4347#section-4.1`), which its records and a
#: ``ClientHello``'s ``client_version`` carry.
_DTLSV1_0_VERSION = 0xFEFF
#: The longest ``cookie`` of a DTLS 1.0 ``ClientHello`` (:rfc:`4347#section-4.2.1`). DTLS 1.2
#: and 1.3 widen it to 255 octets (:rfc:`6347#section-4.2.1`, :rfc:`9147#section-5.3`).
_DTLS10_COOKIE_MAX_LENGTH = 32
#: The GREASE values a ``supported_versions`` list may carry, which are no TLS or DTLS
#: version numbers (:rfc:`8701#section-2`).
_GREASE_VERSIONS = frozenset({0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
                              0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA})
#: The smallest ``record_size_limit`` (:rfc:`8449#section-4`).
_RECORD_SIZE_LIMIT_MIN = 64
#: The ``NamedGroup`` codes whose ``key_exchange`` Scapy imports as a curve point,
#: ``_tls_named_curves`` in :file:`scapy/layers/tls/crypto/groups.py`, by the name it
#: gives each, by which ``_tls_named_groups_import`` looks up the curve |cryptography|_
#: imports the key on.
_SCAPY_CURVE_NAMES = {
    1: 'sect163k1', 2: 'sect163r1', 3: 'sect163r2', 4: 'sect193r1', 5: 'sect193r2', 6: 'sect233k1',
    7: 'sect233r1', 8: 'sect239k1', 9: 'sect283k1', 10: 'sect283r1', 11: 'sect409k1', 12: 'sect409r1',
    13: 'sect571k1', 14: 'sect571r1', 15: 'secp160k1', 16: 'secp160r1', 17: 'secp160r2', 18: 'secp192k1',
    19: 'secp192r1', 20: 'secp224k1', 21: 'secp224r1', 22: 'secp256k1', 23: 'secp256r1', 24: 'secp384r1',
    25: 'secp521r1', 26: 'brainpoolP256r1', 27: 'brainpoolP384r1', 28: 'brainpoolP512r1', 29: 'x25519',
    30: 'x448', 0xFF01: 'arbitrary_explicit_prime_curves', 0xFF02: 'arbitrary_explicit_char2_curves',
}
#: The codes of :data:`_SCAPY_CURVE_NAMES`, so that an empty ``key_exchange`` of one
#: fails ``KeyShareEntry.post_dissection`` and Scapy keeps its hello as ``Raw``.
_SCAPY_CURVES = frozenset(_SCAPY_CURVE_NAMES)
#: Wireshark alone, as a rule's ``refused_by`` or ``flagged_by`` names it for
#: :meth:`SSL._mimic <pcapkit.protocols.application.ssl.protocol.SSL._mimic>`.
_WIRESHARK = ('wireshark',)
#: The extension types whose dissector in Wireshark's ``ssl_dissect_hnd_extension``
#: returns on a body of no octets, reading it silently:
#: ``ssl_dissect_hnd_hello_ext_server_name`` and ``ssl_dissect_hnd_hello_ext_key_share``
#: (:file:`epan/dissectors/packet-tls-utils.c`).
_WIRESHARK_EMPTY_READ = frozenset({Enum_ExtensionType.server_name, Enum_ExtensionType.key_share})
#: The extension types whose dissector in Wireshark's ``ssl_dissect_hnd_extension``
#: reads a one-octet length and the vector after it unbounded by the body, on into
#: the octets after it: ``ssl_dissect_hnd_hello_ext_ec_point_formats`` and
#: ``ssl_dissect_hnd_hello_ext_connection_id`` (:file:`epan/dissectors/packet-tls-utils.c`).
_WIRESHARK_UNBOUNDED = frozenset({Enum_ExtensionType.ec_point_formats, Enum_ExtensionType.connection_id})
#: The extension types Wireshark's ``ssl_dissect_hnd_extension`` has no ``case`` for, whose
#: ``default`` reads the body as its octets, silently in any message
#: (:file:`epan/dissectors/packet-tls-utils.c`).
_WIRESHARK_DEFAULT = frozenset({
    Enum_ExtensionType.client_certificate_url, Enum_ExtensionType.truncated_hmac, Enum_ExtensionType.user_mapping,
    Enum_ExtensionType.client_authz, Enum_ExtensionType.server_authz, Enum_ExtensionType.cached_info,
    Enum_ExtensionType.tls_lts, Enum_ExtensionType.pwd_protect, Enum_ExtensionType.pwd_clear,
    Enum_ExtensionType.password_salt, Enum_ExtensionType.ticket_pinning, Enum_ExtensionType.tls_cert_with_extern_psk,
    Enum_ExtensionType.TLMSP, Enum_ExtensionType.TLMSP_proxying, Enum_ExtensionType.TLMSP_delegate,
    Enum_ExtensionType.supported_ekt_ciphers, Enum_ExtensionType.transparency_info,
    Enum_ExtensionType.external_id_hash, Enum_ExtensionType.external_session_id, Enum_ExtensionType.ticket_request,
    Enum_ExtensionType.dnssec_chain, Enum_ExtensionType.sequence_number_encryption_algorithms, Enum_ExtensionType.rrc,
    Enum_ExtensionType.tls_flags, Enum_ExtensionType.dane_clientid,
    Enum_ExtensionType.trust_anchors_TEMPORARY_registered_2026_11_18_expires_2027_11_18,
})

#: The content types a genuine record may carry. An allowlist rather than
#: every :class:`~pcapkit.const.tls.content_type.ContentType` member: 0 is
#: never assigned, a value :rfc:`9846#section-5.1` rejects outright, and the
#: enum mints an ``Unassigned``/``Reserved`` member for any value IANA has
#: not named.
#:
#: ``tls12_cid`` (25, :rfc:`9146#section-4`) is left out: its connection ID
#: precedes ``length`` and has a negotiated length the record does not carry,
#: so reading ``length`` at the fixed offset would fabricate a fragment.
_WIRE_CONTENT_TYPES = frozenset({
    Enum_ContentType.change_cipher_spec,
    Enum_ContentType.alert,
    Enum_ContentType.handshake,
    Enum_ContentType.application_data,
    Enum_ContentType.heartbeat,
    Enum_ContentType.ack,
    Enum_ContentType.return_routability_check,
})

#: The ``supported_versions`` value for TLS 1.3 (:rfc:`9846#section-4.3.1`).
TLS13_VERSION = 0x0304
#: The ``supported_versions`` value for DTLS 1.3 (:rfc:`9147#section-5.3`).
DTLS13_VERSION = 0xFEFC

#: The versions of TLS 1.0 (:rfc:`2246#section-6.2.1`) and TLS 1.2 (:rfc:`5246#section-6.2.1`),
#: which bound the structures of the handshake messages whose structure differs by version.
_TLSV1_0_VERSION, _TLSV1_2_VERSION = 0x0301, 0x0303
#: The TLS version each DTLS version is defined from, DTLS 1.0 from TLS 1.1
#: (:rfc:`4347#section-1`), DTLS 1.2 from TLS 1.2 (:rfc:`6347#section-1`) and DTLS 1.3 from
#: TLS 1.3 (:rfc:`9147#section-1`), whose structures their handshake messages keep.
_DTLS_TLS_VERSIONS = {_DTLSV1_0_VERSION: 0x0302, 0xFEFD: _TLSV1_2_VERSION, DTLS13_VERSION: TLS13_VERSION}
#: The handshake messages whose malformed body fails the record, rather than staying its
#: octets: the hellos, which the record's version is read from, and ``EncryptedExtensions``.
_STRICT_MESSAGES = frozenset({Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello,
                              Enum_HandshakeType.encrypted_extensions})
#: The longest ``ticket_lifetime`` of a TLS 1.3 ``NewSessionTicket``, 7 days
#: (:rfc:`9846#section-4.7.1`).
_TICKET_LIFETIME_MAX = 604800
#: The ``KeyUpdateRequest`` values, ``update_not_requested`` (0) and ``update_requested`` (1)
#: (:rfc:`9846#section-4.7.3`).
_KEY_UPDATE_REQUESTS = frozenset({0, 1})
#: The handshake messages only TLS 1.3 and DTLS 1.3 define, whose records carry the legacy
#: version of TLS 1.2 or DTLS 1.2 (:rfc:`9846#section-5.1`, :rfc:`9147#section-4`), so
#: one after a ``ServerHello`` selecting an earlier version stays its octets.
_TLS13_ONLY_MESSAGES = frozenset({
    Enum_HandshakeType.end_of_early_data, Enum_HandshakeType.encrypted_extensions,
    Enum_HandshakeType.request_connection_id, Enum_HandshakeType.new_connection_id,
    Enum_HandshakeType.key_update, Enum_HandshakeType.compressed_certificate,
})
#: The cipher suites of each key exchange whose ``ServerKeyExchange`` and
#: ``ClientKeyExchange`` decode, by the name the TLS Cipher Suites registry gives the
#: suite, an ``_EXPORT`` suite's under the exchange it names: those of
#: :rfc:`5246#section-7.4.3`, :rfc:`8422#section-5.4`, :rfc:`4279#section-2` and
#: :rfc:`5489#section-2`, ``PSK_DHE`` naming ``DHE_PSK`` (:rfc:`6655#section-4`).
#: :rfc:`8422#appendix-B` removes ``ECDH_ECDSA`` and ``ECDH_RSA``, and no structure
#: here is ``KRB5``'s, ``SRP``'s, ``ECCPWD``'s, ``GOSTR341112_256``'s or TLS 1.3's.
_KEY_EXCHANGE_SUITES = {
    'rsa': frozenset({
        0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008, 0x0009, 0x000A, 0x002F, 0x0035,
        0x003B, 0x003C, 0x003D, 0x0041, 0x0084, 0x0096, 0x009C, 0x009D, 0x00BA, 0x00C0, 0xC03C, 0xC03D,
        0xC050, 0xC051, 0xC07A, 0xC07B, 0xC09C, 0xC09D, 0xC0A0, 0xC0A1,
    }),
    'dh_dss': frozenset({
        0x000B, 0x000C, 0x000D, 0x0030, 0x0036, 0x003E, 0x0042, 0x0068, 0x0085, 0x0097, 0x00A4, 0x00A5,
        0x00BB, 0x00C1, 0xC03E, 0xC03F, 0xC058, 0xC059, 0xC082, 0xC083,
    }),
    'dh_rsa': frozenset({
        0x000E, 0x000F, 0x0010, 0x0031, 0x0037, 0x003F, 0x0043, 0x0069, 0x0086, 0x0098, 0x00A0, 0x00A1,
        0x00BC, 0x00C2, 0xC040, 0xC041, 0xC054, 0xC055, 0xC07E, 0xC07F,
    }),
    'dhe_dss': frozenset({
        0x0011, 0x0012, 0x0013, 0x0032, 0x0038, 0x0040, 0x0044, 0x006A, 0x0087, 0x0099, 0x00A2, 0x00A3,
        0x00BD, 0x00C3, 0xC042, 0xC043, 0xC056, 0xC057, 0xC080, 0xC081,
    }),
    'dhe_rsa': frozenset({
        0x0014, 0x0015, 0x0016, 0x0033, 0x0039, 0x0045, 0x0067, 0x006B, 0x0088, 0x009A, 0x009E, 0x009F,
        0x00BE, 0x00C4, 0xC044, 0xC045, 0xC052, 0xC053, 0xC07C, 0xC07D, 0xC09E, 0xC09F, 0xC0A2, 0xC0A3,
        0xCCAA,
    }),
    'dh_anon': frozenset({
        0x0017, 0x0018, 0x0019, 0x001A, 0x001B, 0x0034, 0x003A, 0x0046, 0x006C, 0x006D, 0x0089, 0x009B,
        0x00A6, 0x00A7, 0x00BF, 0x00C5, 0xC046, 0xC047, 0xC05A, 0xC05B, 0xC084, 0xC085,
    }),
    'ecdhe_ecdsa': frozenset({
        0xC006, 0xC007, 0xC008, 0xC009, 0xC00A, 0xC023, 0xC024, 0xC02B, 0xC02C, 0xC048, 0xC049, 0xC05C,
        0xC05D, 0xC072, 0xC073, 0xC086, 0xC087, 0xC0AC, 0xC0AD, 0xC0AE, 0xC0AF, 0xCCA9,
    }),
    'ecdhe_rsa': frozenset({
        0xC010, 0xC011, 0xC012, 0xC013, 0xC014, 0xC027, 0xC028, 0xC02F, 0xC030, 0xC04C, 0xC04D, 0xC060,
        0xC061, 0xC076, 0xC077, 0xC08A, 0xC08B, 0xCCA8,
    }),
    'ecdh_anon': frozenset({0xC015, 0xC016, 0xC017, 0xC018, 0xC019}),
    'psk': frozenset({
        0x002C, 0x008A, 0x008B, 0x008C, 0x008D, 0x00A8, 0x00A9, 0x00AE, 0x00AF, 0x00B0, 0x00B1, 0xC064,
        0xC065, 0xC06A, 0xC06B, 0xC08E, 0xC08F, 0xC094, 0xC095, 0xC0A4, 0xC0A5, 0xC0A8, 0xC0A9, 0xCCAB,
    }),
    'dhe_psk': frozenset({
        0x002D, 0x008E, 0x008F, 0x0090, 0x0091, 0x00AA, 0x00AB, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0xC066,
        0xC067, 0xC06C, 0xC06D, 0xC090, 0xC091, 0xC096, 0xC097, 0xC0A6, 0xC0A7, 0xC0AA, 0xC0AB, 0xCCAD,
    }),
    'rsa_psk': frozenset({
        0x002E, 0x0092, 0x0093, 0x0094, 0x0095, 0x00AC, 0x00AD, 0x00B6, 0x00B7, 0x00B8, 0x00B9, 0xC068,
        0xC069, 0xC06E, 0xC06F, 0xC092, 0xC093, 0xC098, 0xC099, 0xCCAE,
    }),
    'ecdhe_psk': frozenset({
        0xC033, 0xC034, 0xC035, 0xC036, 0xC037, 0xC038, 0xC039, 0xC03A, 0xC03B, 0xC070, 0xC071, 0xC09A,
        0xC09B, 0xCCAC, 0xD001, 0xD002, 0xD003, 0xD005,
    }),
}
#: The key exchange of each cipher suite :data:`_KEY_EXCHANGE_SUITES` holds.
_KEY_EXCHANGES = {suite: name for name, suites in _KEY_EXCHANGE_SUITES.items() for suite in suites}
#: The ARIA suites of :data:`_KEY_EXCHANGES` (:rfc:`6209`), which neither Wireshark's
#: ``cipher_suites`` (:file:`dissectors/packet-tls-utils.c`) nor Scapy's
#: ``_tls_cipher_suites_cls`` (:file:`scapy/layers/tls/crypto/suites.py`) lists.
_ARIA_SUITES = frozenset(suite for suite in _KEY_EXCHANGES if 0xC03C <= suite <= 0xC071)
#: The suites of :data:`_KEY_EXCHANGES` whose ``ServerKeyExchange`` and
#: ``ClientKeyExchange`` Scapy reads: those ``_tls_cipher_suites_cls`` makes usable
#: with a ``KX_DHE_RSA``, ``KX_DH_anon``, ``KX_ECDHE_ECDSA``, ``KX_ECDHE_RSA`` or
#: ``KX_ECDH_anon`` (:file:`scapy/layers/tls/crypto/kx_algs.py`), which leaves out the
#: ARIA suites and the Camellia GCM ones of :rfc:`6367`.
_SCAPY_KEY_EXCHANGE_SUITES = frozenset(
    suite for suite, kind in _KEY_EXCHANGES.items()
    if kind in ('dhe_rsa', 'dh_anon', 'ecdhe_ecdsa', 'ecdhe_rsa', 'ecdh_anon')
    and suite not in _ARIA_SUITES and not 0xC07A <= suite <= 0xC093
)
#: The key exchanges SSL 3.0 defines (:rfc:`6101#section-5.6.3`); the others extend
#: TLS from TLS 1.0 on (:rfc:`8422#section-1`, :rfc:`4279#section-1`,
#: :rfc:`5489#section-1`).
_SSL30_KEY_EXCHANGES = frozenset({'rsa', 'dh_dss', 'dh_rsa', 'dhe_dss', 'dhe_rsa', 'dh_anon'})
#: The key exchanges that send no ``ServerKeyExchange`` (:rfc:`5246#section-7.4.3`).
_STATIC_KEY_EXCHANGES = frozenset({'rsa', 'dh_dss', 'dh_rsa'})
#: The key exchanges whose messages lead with a PSK identity hint and identity
#: (:rfc:`4279#section-2`, :rfc:`5489#section-2`).
_PSK_KEY_EXCHANGES = frozenset({'psk', 'dhe_psk', 'rsa_psk', 'ecdhe_psk'})
#: The key exchanges whose ``ServerKeyExchange`` signs its ``params``
#: (:rfc:`5246#section-7.4.3`, :rfc:`8422#section-5.4`).
_SIGNED_KEY_EXCHANGES = frozenset({'dhe_dss', 'dhe_rsa', 'ecdhe_ecdsa', 'ecdhe_rsa'})
#: The finite-field Diffie-Hellman key exchanges, whose client sends a
#: ``ClientDiffieHellmanPublic`` (:rfc:`5246#section-7.4.7.2`, :rfc:`4279#section-3`).
_DH_KEY_EXCHANGES = frozenset({'dh_dss', 'dh_rsa', 'dhe_dss', 'dhe_rsa', 'dh_anon', 'dhe_psk'})
#: The elliptic-curve Diffie-Hellman key exchanges, whose client sends a
#: ``ClientECDiffieHellmanPublic`` (:rfc:`8422#section-5.7`, :rfc:`5489#section-2`).
_ECDH_KEY_EXCHANGES = frozenset({'ecdhe_ecdsa', 'ecdhe_rsa', 'ecdh_anon', 'ecdhe_psk'})
#: The key exchanges whose client sends an ``EncryptedPreMasterSecret``
#: (:rfc:`5246#section-7.4.7.1`, :rfc:`4279#section-4`).
_RSA_KEY_EXCHANGES = frozenset({'rsa', 'rsa_psk'})
#: The ``named_curve`` ``ECCurveType``, the only one :rfc:`8422#section-5.4` keeps.
_NAMED_CURVE = 3
#: The ``padding`` of a ``URLAndHash`` (:rfc:`6066#section-5`).
_URL_AND_HASH_PADDING = 1
#: The longest ``ekt_key_value`` and ``srtp_master_salt`` of an ``EKTKey``
#: (:rfc:`8870#section-5.2.2`).
_EKT_KEY_MAX = 256
#: The ``HeartbeatMessageType`` values, ``heartbeat_request`` (1) and ``heartbeat_response`` (2)
#: (:rfc:`6520#section-3`).
_HEARTBEAT_TYPES = frozenset({1, 2})
#: The octets of a ``HeartbeatMessage`` before its ``payload``, and the shortest
#: ``padding`` after it (:rfc:`6520#section-4`).
_HEARTBEAT_HEADER_LENGTH, _HEARTBEAT_PADDING_MIN = 3, 16
#: Length of a ``RecordNumber`` of a DTLS ``ACK``, two ``uint64`` (:rfc:`9147#section-4`).
_RECORD_NUMBER_LENGTH = 16

#: The ``random`` that makes a ``ServerHello`` a ``HelloRetryRequest`` -- the
#: SHA-256 of ``"HelloRetryRequest"`` (:rfc:`9846#section-4.2.3`).
_HRR_RANDOM = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')

#: The ``host_name`` ``NameType`` of ``server_name``, the only one defined
#: (:rfc:`6066#section-3`).
_HOST_NAME = 0

#: The ``CertificateStatusType`` values whose ``request`` is an ``OCSPStatusRequest`` in a
#: ``CertificateStatusRequestItemV2`` (:rfc:`6961#section-2.2`): ``ocsp`` and ``ocsp_multi``.
_OCSP_REQUEST_TYPES = frozenset({Enum_CertificateStatusType.ocsp, Enum_CertificateStatusType.ocsp_multi_RESERVED})

#: The ``IdentifierType`` values of a ``TrustedAuthority`` whose identifier is a ``SHA1Hash``,
#: ``key_sha1_hash`` and ``cert_sha1_hash``, and the one whose identifier is a
#: ``DistinguishedName``, ``x509_name`` (:rfc:`6066#section-6`).
_SHA1_HASH_TYPES, _X509_NAME = frozenset({1, 3}), 2
#: The ``IdentifierType`` values :rfc:`6066#section-6` defines, ``pre_agreed``,
#: ``key_sha1_hash``, ``x509_name`` and ``cert_sha1_hash``.
_IDENTIFIER_TYPES = frozenset({0, 1, 2, 3})
#: Length of a ``SHA1Hash`` (:rfc:`6066#section-6`).
_SHA1_HASH_LENGTH = 20
#: The ``MaxFragmentLength`` values :rfc:`6066#section-4` defines, ``2^9`` (1) to ``2^12`` (4).
_MAX_FRAGMENT_LENGTHS = range(1, 5)
#: The ``HeartbeatMode`` values :rfc:`6520#section-2` defines, ``peer_allowed_to_send`` (1)
#: and ``peer_not_allowed_to_send`` (2).
_HEARTBEAT_MODES = frozenset({1, 2})
#: The lengths of an ``external_id_hash``'s ``binding_hash``, empty or a SHA-256 hash
#: (:rfc:`8844#section-3.2`).
_BINDING_HASH_LENGTHS = frozenset({0, 32})
#: The shortest ``session_id`` of an ``external_session_id`` (:rfc:`8844#section-4.3`).
_EXTERNAL_SESSION_ID_MIN = 20
#: The ``cert`` (1) and ``cert_req`` (2) ``CachedInformationType`` values, whose
#: ``hash_value`` is a SHA-256 fingerprint (:rfc:`7924#section-5`), and its length.
_CACHED_INFO_SHA256_TYPES, _CACHED_INFO_HASH_LENGTH = frozenset({1, 2}), 32
#: The ``rsa_pss_rsae_sha256``, ``rsa_pss_rsae_sha384`` and ``rsa_pss_rsae_sha512``
#: ``SignatureScheme`` values, which no delegated credential's ``dc_cert_verify_algorithm``
#: is (:rfc:`9345#section-4`).
_RSAE_SCHEMES = frozenset({0x0804, 0x0805, 0x0806})
#: The shortest ``authorities`` vector of a ``certificate_authorities`` (:rfc:`9846#section-4.3.4`),
#: and ``certificate_authorities`` of an SSL 3.0 or TLS 1.0 ``CertificateRequest``
#: (:rfc:`6101#section-5.6.4`, :rfc:`2246#section-7.4.4`).
_AUTHORITIES_MIN = 3

#: The ``uri`` and ``fqdn`` types of a TLMSP ``Address``, whose ``primary`` has a length
#: of its own, and the types ETSI TS 103 523-2 V1.2.1 clause 4.3.5 defines, ``uri`` (0) to
#: ``mac_adr`` (4).
_TLMSP_URI, _TLMSP_FQDN, _TLMSP_ADDRESS_TYPES = 0, 1, range(5)
#: The lengths of a TLMSP ``Address``'s ``primary`` by its type, ``ipv4_adr``, ``ipv6_adr``
#: and ``mac_adr``.
_TLMSP_ADDRESS_LENGTHS = {2: 4, 3: 16, 4: 6}
#: The TLMSP ``Address`` types with a TCP port as their ``secondary``, ``fqdn``, ``ipv4_adr``
#: and ``ipv6_adr``, and its length.
_TLMSP_PORT_TYPES, _TLMSP_PORT_LENGTH = frozenset({1, 2, 3}), 2
#: The octets of a TLMSP ``Address`` that size it, its type and a ``uri``'s two-octet length.
_TLMSP_ADDRESS_PROBE = 3
#: The shortest ``primary`` of a TLMSP ``uri`` ``Address``, and the lengths of an ``fqdn`` one's.
_TLMSP_URI_MIN, _TLMSP_FQDN_LENGTHS = 5, range(3, 254)
#: The ``false`` and ``true`` of a TLMSP boolean enum, and the ``alternative``
#: ``cipher_suite_options`` of a ``MiddleboxInfo``.
_TLMSP_FALSE, _TLMSP_TRUE, _TLMSP_ALTERNATIVE = 0, 1, 1
#: Length of a TLMSP ``HopID`` and ``HandshakeID`` (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).
_TLMSP_ID_LENGTH = 4
#: The ``tlmsp_version`` ETSI TS 103 523-2 V1.2.1 clause 4.3.5 defines, ``{1, 1}``.
_TLMSP_VERSION = 0x0101
#: The ``entity_id`` of the client, as a ``ClientHello``'s ``previous_entity_id`` names it
#: (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).
_TLMSP_CLIENT = 0x01
#: The ``entity_id`` values TLMSP reserves, which no middlebox is assigned, 0x01 for the
#: client, 0xFE for the server, and 0x00 and 0xFF (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).
_TLMSP_RESERVED_ENTITY_IDS = frozenset({0x00, 0x01, 0xFE, 0xFF})
#: The ``delete`` ``authorization`` of a TLMSP ``ContextAccess``, which no middlebox is
#: assigned for context 0 (ETSI TS 103 523-2 V1.2.1 clause 4.3.5).
_TLMSP_DELETE = 2
#: The values ETSI TS 103 523-2 V1.2.1 clause 4.3.5 defines for each TLMSP enum that selects no
#: structure, by field: ``false`` and ``true``, ``inserted``'s ``static`` to ``forbidden``,
#: ``authorization``'s ``none`` to ``write``, ``method_id``'s ``anon`` to ``gba`` and ``audit``'s
#: ``unconfirmed`` to ``audit_trail``.
_TLMSP_ENUMS = {
    'server_anon': range(2), 'transparency': range(2), 'use_certificate': range(2), 'inserted': range(3),
    'authorization': range(4), 'method_id': range(3), 'audit': range(3),
}
#: The ``token_length`` of a TLMSP ``DelegateToken`` (ETSI TS 103 523-2 V1.2.1 clause C.2.3.2).
_DELEGATE_TOKEN_LENGTH = 32
#: The longest ``TrustAnchorID`` (draft-ietf-tls-trust-anchor-ids-08 section 4).
_TRUST_ANCHOR_ID_MAX = 32
#: The longest ``ClientName`` of a ``dane_clientid``, and the longest label in it
#: (draft-ietf-dance-client-auth-18 section 7).
_CLIENT_NAME_MAX, _CLIENT_NAME_LABEL_MAX = 253, 63
#: The octets of a label of a ``dane_clientid``'s ``ClientName``, ASCII letters, digits,
#: hyphens and underscores (draft-ietf-dance-client-auth-18 section 7).
_CLIENT_NAME_OCTETS = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

#: The ``outer`` and ``inner`` ``ECHClientHelloType`` of ``encrypted_client_hello``
#: (:rfc:`9849#section-5`).
_ECH_OUTER, _ECH_INNER = 0, 1
#: Length of an ``ECHHelloRetryRequest``'s ``confirmation`` (:rfc:`9849#section-5`).
_ECH_CONFIRMATION_LENGTH = 8
#: The ``ECHConfig`` version whose ``contents`` :rfc:`9849#section-4` defines, which
#: is the ``encrypted_client_hello`` code point.
_ECH_CONFIG_VERSION = int(Enum_ExtensionType.encrypted_client_hello)

#: The handshake messages whose extension list Wireshark's ``ssl_dissect_hnd_extension``
#: reads (:file:`epan/dissectors/packet-tls-utils.c`), as its callers pass ``hnd_type``.
_WIRESHARK_MESSAGES = (
    Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, Enum_HandshakeType.hello_retry_request,
    Enum_HandshakeType.new_session_ticket, Enum_HandshakeType.encrypted_extensions,
    Enum_HandshakeType.certificate, Enum_HandshakeType.certificate_request,
)
#: The messages the table of :rfc:`9846#section-4.3` names, by its notation, which the
#: ``TLS 1.3`` column of the IANA ExtensionType registry lists for each type.
_TLS13_MESSAGES = {
    'CH': Enum_HandshakeType.client_hello, 'SH': Enum_HandshakeType.server_hello,
    'EE': Enum_HandshakeType.encrypted_extensions, 'CT': Enum_HandshakeType.certificate,
    'CR': Enum_HandshakeType.certificate_request, 'NST': Enum_HandshakeType.new_session_ticket,
    'HRR': Enum_HandshakeType.hello_retry_request,
}
#: The extension types whose class Scapy's ``_ExtensionsField.m2i`` picks by the
#: ``msgtype`` of the message carrying them, which a ``Certificate``'s entry lacks, and
#: ``key_share``'s by its ``random_bytes`` too, which only a hello has
#: (:file:`scapy/layers/tls/extensions.py`).
_SCAPY_BY_MESSAGE = frozenset({Enum_ExtensionType.key_share, Enum_ExtensionType.pre_shared_key,
                               Enum_ExtensionType.supported_versions, Enum_ExtensionType.early_data})
#: The handshake messages whose Scapy class reads an extension list through
#: ``_ExtensionsField`` (:file:`scapy/layers/tls/handshake.py`): ``TLSClientHello``,
#: ``TLSServerHello``, ``TLS13HelloRetryRequest``, ``TLS13NewSessionTicket``,
#: ``TLSEncryptedExtensions``, ``TLS13Certificate`` by certificate entry, and
#: ``TLS13CertificateRequest``.
_SCAPY_MESSAGES = (
    Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, Enum_HandshakeType.hello_retry_request,
    Enum_HandshakeType.new_session_ticket, Enum_HandshakeType.encrypted_extensions,
    Enum_HandshakeType.certificate, Enum_HandshakeType.certificate_request,
)
