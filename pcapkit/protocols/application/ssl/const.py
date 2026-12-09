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

#: The ``random`` that makes a ``ServerHello`` a ``HelloRetryRequest`` -- the
#: SHA-256 of ``"HelloRetryRequest"`` (:rfc:`9846#section-4.2.3`).
_HRR_RANDOM = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')

#: The ``host_name`` ``NameType`` of ``server_name``, the only one defined
#: (:rfc:`6066#section-3`).
_HOST_NAME = 0

#: The ``CertificateStatusType`` values whose ``request`` is an ``OCSPStatusRequest`` in a
#: ``CertificateStatusRequestItemV2`` (:rfc:`6961#section-2.2`): ``ocsp`` and ``ocsp_multi``.
_OCSP_REQUEST_TYPES = frozenset({Enum_CertificateStatusType.ocsp, Enum_CertificateStatusType.ocsp_multi_RESERVED})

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
