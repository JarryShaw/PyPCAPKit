# -*- coding: utf-8 -*-
"""Mimic Mode Tables for SSL
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for SSL, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
import types
from typing import TYPE_CHECKING, cast

from pcapkit.const.tls.extension_type import ExtensionType as Enum_ExtensionType
from pcapkit.const.tls.handshake_type import HandshakeType as Enum_HandshakeType
from pcapkit.corekit.schema.declared_length import replay_declared
from pcapkit.protocols.application.ssl.const import (_DTLS10_COOKIE_MAX_LENGTH, _KEY_EXCHANGES,
                                                     _RECORD_MAX_LENGTH)
from pcapkit.protocols.application.ssl.const import TLS13_VERSION as _TLS13_VERSION
from pcapkit.protocols.application.ssl.data import Extension as Data_Extension
from pcapkit.protocols.application.ssl.data import Handshake as Data_Handshake
from pcapkit.protocols.application.ssl.data import KeyShareClientHello as Data_KeyShareClientHello
from pcapkit.protocols.application.ssl.data import KeyShareServerHello as Data_KeyShareServerHello
from pcapkit.protocols.application.ssl.data import ServerDHParams as Data_ServerDHParams
from pcapkit.protocols.application.ssl.data import ServerECDHParams as Data_ServerECDHParams
from pcapkit.protocols.application.ssl.data import ServerHello as Data_ServerHello
from pcapkit.protocols.application.ssl.data import ServerShareTail as Data_ServerShareTail
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

if TYPE_CHECKING:
    from typing import Any, Iterable, Optional

    from pcapkit.protocols.application.ssl.data import ExtensionData as Data_ExtensionData
    from pcapkit.protocols.application.ssl.protocol import SSL

__all__ = ['MIMIC_RULES']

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

#: The ARIA suites of :data:`~pcapkit.protocols.application.ssl.const._KEY_EXCHANGES`
#: (:rfc:`6209`), which neither Wireshark's ``cipher_suites``
#: (:file:`dissectors/packet-tls-utils.c`) nor Scapy's
#: ``_tls_cipher_suites_cls`` (:file:`scapy/layers/tls/crypto/suites.py`) lists.
_ARIA_SUITES = frozenset(suite for suite in _KEY_EXCHANGES if 0xC03C <= suite <= 0xC071)
#: The suites of :data:`~pcapkit.protocols.application.ssl.const._KEY_EXCHANGES` whose
#: ``ServerKeyExchange`` and ``ClientKeyExchange`` Scapy reads: those ``_tls_cipher_suites_cls`` makes usable
#: with a ``KX_DHE_RSA``, ``KX_DH_anon``, ``KX_ECDHE_ECDSA``, ``KX_ECDHE_RSA`` or
#: ``KX_ECDH_anon`` (:file:`scapy/layers/tls/crypto/kx_algs.py`), which leaves out the
#: ARIA suites and the Camellia GCM ones of :rfc:`6367`.
_SCAPY_KEY_EXCHANGE_SUITES = frozenset(
    suite for suite, kind in _KEY_EXCHANGES.items()
    if kind in ('dhe_rsa', 'dh_anon', 'ecdhe_ecdsa', 'ecdhe_rsa', 'ecdh_anon')
    and suite not in _ARIA_SUITES and not 0xC07A <= suite <= 0xC093
)

#: The handshake messages whose extension list Wireshark's ``ssl_dissect_hnd_extension``
#: reads (:file:`epan/dissectors/packet-tls-utils.c`), as its callers pass ``hnd_type``.
_WIRESHARK_MESSAGES = (
    Enum_HandshakeType.client_hello, Enum_HandshakeType.server_hello, Enum_HandshakeType.hello_retry_request,
    Enum_HandshakeType.new_session_ticket, Enum_HandshakeType.encrypted_extensions,
    Enum_HandshakeType.certificate, Enum_HandshakeType.certificate_request,
)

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

    It imports a key of a curve :data:`_SCAPY_CURVE_NAMES`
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
    empty one of a curve :data:`_SCAPY_CURVES`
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


def _server_share_index(hello: 'Any') -> 'Optional[int]':
    """The index of the first ``key_share`` of ``hello``, where it is a TLS ``ServerHello``
    that is no ``HelloRetryRequest``, for :func:`_scapy_split` and :func:`_scapy_rejoin`."""
    from pcapkit.protocols.application.ssl.protocol import \
        _hello_type  # pylint: disable=import-outside-toplevel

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
    The entry is read, and checked by :meth:`SSL._check_extension
    <pcapkit.protocols.application.ssl.protocol.SSL._check_extension>`, as under any value
    (:func:`~pcapkit.protocols.application.ssl.protocol._read_server_share`).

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


def _tls(dtls: 'bool', *_: 'Any') -> 'bool':
    """Whether the record is TLS's, the only one DPKT and Scapy dissect."""
    return not dtls


def _tls_before_tls13(dtls: 'bool', version: 'int') -> 'bool':
    """Whether a TLS record's handshake message is read under a version before TLS 1.3, where
    Scapy 2.8.0's ``_tls_handshake_cls`` reads it and has no class for a TLS 1.3-only one,
    which ``_tls13_handshake_cls`` alone reads."""
    return not dtls and version < _TLS13_VERSION


def _aria(suite: 'int') -> 'bool':
    """Whether a cipher suite is one of :data:`_ARIA_SUITES`."""
    return suite in _ARIA_SUITES


def _scapy_unlisted(dtls: 'bool', suite: 'int') -> 'bool':
    """Whether a TLS record's cipher suite is none of :data:`_SCAPY_KEY_EXCHANGE_SUITES`."""
    return not dtls and suite not in _SCAPY_KEY_EXCHANGE_SUITES


def _alone(dtls: 'bool', alone: 'bool') -> 'bool':  # pylint: disable=unused-argument
    """Whether an empty ``ProtocolName`` is the lone one ending a ``ClientHello``."""
    return alone


def _scapy_curve_empty(dtls: 'bool', empty: 'set[int]') -> 'bool':
    """Whether a TLS record's empty ``key_exchange`` is of a group in :data:`_SCAPY_CURVES`."""
    return not dtls and bool(empty & _SCAPY_CURVES)


def _server(dtls: 'bool', server: 'bool') -> 'bool':  # pylint: disable=unused-argument
    """Whether a server sends the extension."""
    return server


def _wireshark_reads(dtls: 'bool', ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                     data: 'bytes', *_: 'Any') -> 'bool':
    """Whether Wireshark reads a structure from the body: but from an empty one of a type in
    :data:`_WIRESHARK_EMPTY_READ`."""
    return bool(data) or ext_type not in _WIRESHARK_EMPTY_READ


def _wireshark_reads_past(dtls: 'bool', ext_type: 'Enum_ExtensionType', data: 'bytes', past: 'bool') -> 'bool':
    """Whether Wireshark reads the field opening the body past the extension list."""
    return past and _wireshark_reads(dtls, ext_type, data)


def _scapy_cut(dtls: 'bool', ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
               data: 'bytes', *_: 'Any') -> 'bool':
    """Whether a TLS record's body cuts the field Scapy's class reads, as an empty one does not."""
    return not dtls and bool(data)


def _wireshark_unbounded(dtls: 'bool', ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                         octets: 'bytes', *_: 'Any') -> 'bool':
    """Whether Wireshark reads a vector's length and octets past the extension list, as for a
    type in :data:`_WIRESHARK_UNBOUNDED`, given the list's octets from the length on."""
    return ext_type in _WIRESHARK_UNBOUNDED and (not octets or 1 + octets[0] > len(octets))


def _scapy_half_item(dtls: 'bool', ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                     octets: 'bytes', odd: 'int', structures: 'Any', msg_type: 'Enum_HandshakeType') -> 'bool':
    """Whether Scapy's class for the type in the message, in a TLS record, reads half an item."""
    return not dtls and bool(odd) and structures is not None and structures.scapy.get(int(msg_type)) is not None


def _wireshark_long_cookie(dtls: 'bool', cookie: 'bytes') -> 'bool':  # pylint: disable=unused-argument
    """Whether a ``cookie`` is past the 32 octets Wireshark bounds every version's by."""
    return len(cookie) > _DTLS10_COOKIE_MAX_LENGTH


def _wireshark_overflow(dtls: 'bool', length: 'int') -> 'bool':  # pylint: disable=unused-argument
    """Whether a record's length is past the ``2 ** 14 + 2048`` ``ssl_check_record_length`` bounds."""
    return length > _RECORD_MAX_LENGTH


def _ends(dtls: 'bool', trailing: 'bool') -> 'bool':  # pylint: disable=unused-argument
    """Whether a record ends the octets read."""
    return not trailing


def _wireshark_cased(dtls: 'bool', ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                     *_: 'Any') -> 'bool':
    """Whether Wireshark reads the type by a ``case`` of its own, not in :data:`_WIRESHARK_DEFAULT`."""
    return ext_type not in _WIRESHARK_DEFAULT


def _scapy_lone(dtls: 'bool', ext_type: 'Enum_ExtensionType', data: 'bytes') -> 'bool':
    """Whether a TLS record's body is a lone octet of a type whose Scapy class reads two."""
    return not dtls and ext_type in (Enum_ExtensionType.server_name, Enum_ExtensionType.trusted_ca_keys) \
        and len(data) == 1


def _wireshark_placed_past(dtls: 'bool', ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                           msg_type: 'Enum_HandshakeType', unread: 'bool', octets: 'bytes | None',
                           after: 'bytes') -> 'bool':
    """Whether a misplaced extension Wireshark's ``case`` reads nothing of is an empty one of a
    type in :data:`_WIRESHARK_UNBOUNDED` ending its list."""
    return unread and ext_type in _WIRESHARK_UNBOUNDED and octets == b'' and not after


def _wireshark_placed_flags(dtls: 'bool', ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                            msg_type: 'Enum_HandshakeType', unread: 'bool', octets: 'bytes | None',
                            after: 'bytes') -> 'bool':
    """Whether a misplaced extension Wireshark's ``case`` reads nothing of holds octets that
    ``ssl_end_vector`` flags, as the ``default`` case reads none."""
    return unread and bool(octets) and ext_type not in _WIRESHARK_DEFAULT


def _scapy_placed(dtls: 'bool', ext_type: 'Enum_ExtensionType',  # pylint: disable=unused-argument
                  msg_type: 'Enum_HandshakeType', *_: 'Any') -> 'bool':
    """Whether Scapy's ``_ExtensionsField.m2i`` fails a misplaced extension in a TLS record."""
    certificate = msg_type == Enum_HandshakeType.certificate and ext_type in _SCAPY_BY_MESSAGE
    return not dtls and (certificate or ext_type == Enum_ExtensionType.key_share)


def _scapy_unloaded_params(dtls: 'bool',  # pylint: disable=unused-argument
                           params: 'Data_ServerDHParams | Data_ServerECDHParams') -> 'bool':
    """Whether Scapy refuses a ``ServerKeyExchange``'s ``params``: where
    :func:`_scapy_unloaded` finds it loads no key from them."""
    return _scapy_unloaded(params)


#: Each site's verdicts, as :class:`~pcapkit.utilities.conformance.Rule` records
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads (:ref:`mimic-mode-ssl`).
MIMIC_RULES = RuleSet(
    # A value SSL._conform reports at no site of its own. Wireshark's dissectors, in packet-tls.c,
    # packet-dtls.c and packet-tls-utils.c, read it on silently, and so do DPKT's and Scapy's TLS ones;
    # neither dissects DTLS, which every site below leaves unset under them.
    Rule('conform', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('conform', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # Octets after a structure of fixed-width fields alone, which ssl_end_vector flags and Scapy's class
    # reads as its payload (#3518, #3526).
    Rule('fixed_trailing', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('fixed_trailing', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # A vector or value Wireshark's dissector for it bounds, through ssl_add_vector, ssl_end_vector or
    # its own check, flagging it as expert info and reading it on, as DPKT and Scapy do (#3316).
    Rule('server_name_list_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('server_name_list_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('host_name_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('host_name_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('cipher_suites_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('cipher_suites_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('compression_methods_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('compression_methods_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('verify_cookie_long', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('verify_cookie_long', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('ticket_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('ticket_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('cert_data_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('cert_data_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('request_types_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('request_types_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('request_algorithms_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('request_algorithms_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('request_authority_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('request_authority_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('ocsp_responses_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('ocsp_responses_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('compressed_message_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('compressed_message_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('uncompressed_length_zero', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('uncompressed_length_zero', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('ack_numbers_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('ack_numbers_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('client_cookie_long', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('client_cookie_long', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('certificate_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('certificate_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('status_response_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('status_response_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('ocsp_response_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('ocsp_response_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('ech_cipher_suites_short', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('ech_cipher_suites_short', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('ocsp_response_list_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('ocsp_response_list_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('protocol_name_list_short', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('protocol_name_list_short', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('ech_cipher_suites_partial', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('ech_cipher_suites_partial', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('status_request_list_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('status_request_list_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('sct_list_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('sct_list_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('serialized_sct_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('serialized_sct_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('identities_short', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('identities_short', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('identity_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('identity_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('psk_binder_short', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('psk_binder_short', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('binders_short', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('binders_short', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('server_share_trailing', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('server_share_trailing', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('ech_config_list_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('ech_config_list_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('trusted_authority_name_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('trusted_authority_name_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('srp_identity_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('srp_identity_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('srtp_profiles_many', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('srtp_profiles_many', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('key_parameters_list_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('key_parameters_list_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('credential_key_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('credential_key_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('credential_signature_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('credential_signature_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('authority_name_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('authority_name_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('extension_oid_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('extension_oid_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('outer_extensions_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('outer_extensions_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('named_group_list_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('named_group_list_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('signature_scheme_list_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('signature_scheme_list_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('compression_algorithms_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('compression_algorithms_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('supported_versions_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('supported_versions_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('cookie_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('cookie_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('ke_modes_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('ke_modes_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # A ClientHello's cipher_suites of an odd number of octets, which DPKT and Scapy refuse.
    Rule('cipher_suites_odd', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('cipher_suites_odd', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.REFUSE, when=_tls),
    # An extension_data Scapy 2.8.0's class for the type fails on, keeping the hello Raw (#3408).
    Rule('scapy_unread', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('scapy_unread', MimicEngine.DPKT, Verdict.ACCEPT, when=_tls),
    Rule('scapy_unread', MimicEngine.SCAPY, Verdict.REFUSE, when=_tls),
    # An empty ProtocolName, refused where it ends a ClientHello alone: ssl_dissect_hnd_hello_ext_alpn
    # reads the first name's first octet for JA4, past its end, which throws (#3316).
    Rule('protocol_name_empty', MimicEngine.WIRESHARK, Verdict.REFUSE, when=_alone),
    Rule('protocol_name_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('protocol_name_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # An empty key_exchange, given the groups holding one, which Scapy fails to import a curve point from.
    Rule('key_exchange_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('key_exchange_empty', MimicEngine.SCAPY, Verdict.REFUSE, when=_scapy_curve_empty),
    Rule('key_exchange_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # An empty SRTPProtectionProfiles, given whether a server sends it: dtls_dissect_hnd_hello_ext_use_srtp
    # flags a server's list of other than one profile.
    Rule('srtp_profiles_empty', MimicEngine.WIRESHARK, Verdict.FLAG, when=_server),
    Rule('srtp_profiles_empty', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('srtp_profiles_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # A body shorter than the field opening it, given its type, octets and whether the field runs past
    # the list: ssl_add_vector flags it but where Wireshark reads none, and a field read past the list,
    # which Wireshark bounds, throws (#3447, #3509, #3518); Scapy's class fails on a body that cuts a
    # field, and its MayEnd length ends an empty one.
    Rule('field_short', MimicEngine.WIRESHARK, Verdict.REFUSE, when=_wireshark_reads_past),
    Rule('field_short', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_reads),
    Rule('field_short', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('field_short', MimicEngine.SCAPY, Verdict.REFUSE, when=_scapy_cut),
    Rule('field_short', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # A body cutting the length of the vector opening it, given its type and octets, as for field_short.
    Rule('vector_short', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_reads),
    Rule('vector_short', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('vector_short', MimicEngine.SCAPY, Verdict.REFUSE, when=_scapy_cut),
    Rule('vector_short', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # A body cutting a later vector's length, given its type and the list's octets from it on: Wireshark
    # reads a type's length and vector on past the body, throwing past its list, where
    # _wireshark_unbounded holds, and ssl_add_vector and ssl_end_vector flag the others' (#3490).
    Rule('length_cut', MimicEngine.WIRESHARK, Verdict.REFUSE, when=_wireshark_unbounded),
    Rule('length_cut', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('length_cut', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # A vector's length past the body, octets after a vector ending it, and a list of two-octet items
    # with an odd number of octets, given the facts _short_rules passes: Scapy's class reads as many of
    # the length's octets as the body holds, failing on half an item (#3490); a type it has no class
    # for it keeps raw.
    Rule('length_past', MimicEngine.WIRESHARK, Verdict.REFUSE, when=_wireshark_unbounded),
    Rule('length_past', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('length_past', MimicEngine.SCAPY, Verdict.REFUSE, when=_scapy_half_item),
    Rule('length_past', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('vector_trailing', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('vector_trailing', MimicEngine.SCAPY, Verdict.REFUSE, when=_scapy_half_item),
    Rule('vector_trailing', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    Rule('odd_octets', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('odd_octets', MimicEngine.SCAPY, Verdict.REFUSE, when=_scapy_half_item),
    Rule('odd_octets', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # A cookie in a ClientHello offering DTLS 1.3 alone, given the cookie.
    Rule('dtls13_cookie', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_long_cookie),
    Rule('dtls13_cookie', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('dtls13_cookie', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # A record past its bound, given its length.
    Rule('record_overflow', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_overflow),
    Rule('record_overflow', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('record_overflow', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # An empty handshake, alert or change_cipher_spec record, given whether octets follow it:
    # ssl_check_record_length flags it, and dissect_ssl3_record and dissect_dtls_record read the octet
    # after the header of one ending the octets read.
    Rule('record_empty', MimicEngine.WIRESHARK, Verdict.REFUSE, when=_ends),
    Rule('record_empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('record_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # An extension_data its RFC defines empty holding octets, given its type and octets: Wireshark
    # flags them but where its default case reads them; TLS_Ext_ServerName and TLS_Ext_TrustedCAInd
    # read two for their list's length, failing on a lone one (#3395, #2966).
    Rule('extension_not_empty', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_cased),
    Rule('extension_not_empty', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('extension_not_empty', MimicEngine.SCAPY, Verdict.REFUSE, when=_scapy_lone),
    Rule('extension_not_empty', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # An extension a TLS 1.3 or DTLS 1.3 message does not carry, given its type, the message, whether
    # the type's case reads nothing in it, its octets and the list's after it (SSL._check_placement).
    Rule('placement', MimicEngine.WIRESHARK, Verdict.REFUSE, when=_wireshark_placed_past),
    Rule('placement', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_placed_flags),
    Rule('placement', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('placement', MimicEngine.SCAPY, Verdict.REFUSE, when=_scapy_placed),
    Rule('placement', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT, when=_tls),
    # A TrustedAuthority of an IdentifierType RFC 6066 does not define, for which
    # ssl_dissect_hnd_hello_ext_trusted_ca_keys reads no identifier.
    Rule('identifier_type', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # A ServerKeyExchange's params Scapy's register_pubkey loads no key from, keeping the message Raw.
    Rule('server_key_exchange', MimicEngine.SCAPY, None, when=_dtls),
    Rule('server_key_exchange', MimicEngine.SCAPY, Verdict.REFUSE, when=_scapy_unloaded_params),
    Rule('server_key_exchange', MimicEngine.SCAPY, Verdict.ACCEPT),
    # The rest are single branches: each picks a layout or gives a report's verdict, as its comment
    # says, given the record's DTLS-ness where Scapy's choice depends on it.
    # The structure of an extension_data, which ssl_dissect_hnd_extension reads by its case for each
    # message, and Scapy's _ExtensionsField by its class for each.
    Rule('extension_structure', MimicEngine.WIRESHARK, Verdict.CASE),
    Rule('extension_structure', MimicEngine.SCAPY, Verdict.CLASS, when=_tls),
    # The server_name, key_share or pre_shared_key body of a TLS hello that Scapy's class fails on,
    # keeping the hello Raw (_scapy_unread).
    Rule('extension_class', MimicEngine.SCAPY, Verdict.CHECKED, when=_tls),
    # An implicit dh_Yc, which dissect_ssl3_hnd_cli_keyex_dhe does not read, reading an explicit one alone.
    Rule('dh_yc_implicit', (MimicEngine.DPKT, MimicEngine.SCAPY), None, when=_dtls),
    Rule('dh_yc_implicit', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('dh_yc_implicit', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A client_certificate_request, for which neither Wireshark nor Scapy has a dissector.
    Rule('client_certificate_request', MimicEngine.WIRESHARK, Verdict.OCTETS),
    Rule('client_certificate_request', MimicEngine.SCAPY, Verdict.OCTETS, when=_tls),
    # A DTLS certificate_url, which dissect_dtls_handshake reads as a KeyUpdate.
    Rule('dtls_certificate_url', MimicEngine.WIRESHARK, Verdict.OCTETS),
    # A certificate_url padding other than 1, which Scapy's URLAndOptionalHash reads as RFC 4366's
    # hash_present, a count of hashes.
    Rule('url_padding', (MimicEngine.DPKT, MimicEngine.SCAPY), None, when=_dtls),
    Rule('url_padding', MimicEngine.SCAPY, Verdict.REFUSE),
    Rule('url_padding', (MimicEngine.WIRESHARK, MimicEngine.DPKT), Verdict.ACCEPT),
    # An ocsp_multi certificate_status, which tls_dissect_hnd_certificate_status reads as an
    # OCSPResponseList.
    Rule('ocsp_multi_status', MimicEngine.WIRESHARK, Verdict.LIST),
    # A supplemental_data, which dissect_tls_handshake_full reads none of and dissect_dtls_handshake
    # reads as a KeyUpdate.
    Rule('supplemental_data', MimicEngine.WIRESHARK, Verdict.OCTETS),
    # A DTLS compressed_certificate, which dissect_dtls_handshake reads none of.
    Rule('dtls_compressed_certificate', MimicEngine.WIRESHARK, Verdict.OCTETS),
    # A TLS compressed_certificate, for which Scapy has no class.
    Rule('compressed_certificate', MimicEngine.SCAPY, Verdict.OCTETS, when=_tls),
    # An ekt_key, for which dissect_dtls_handshake has no case.
    Rule('ekt_key', MimicEngine.WIRESHARK, Verdict.OCTETS),
    # A TLS 1.3-only handshake message read under an earlier version, which Scapy reads as octets.
    Rule('tls13_message', MimicEngine.SCAPY, Verdict.OCTETS, when=_tls_before_tls13),
    # A message DTLS 1.3 alone defines, for which dissect_dtls_handshake has no case.
    Rule('dtls13_message', MimicEngine.WIRESHARK, Verdict.OCTETS),
    # A suite's key exchange, given the suite: Wireshark's cipher_suites lists no ARIA suite.
    Rule('aria_suite', MimicEngine.WIRESHARK, Verdict.UNLISTED, when=_aria),
    # A suite's key exchange in a TLS record, given the suite: Scapy reads only those
    # _SCAPY_KEY_EXCHANGE_SUITES holds.
    Rule('key_exchange_suite', MimicEngine.SCAPY, Verdict.UNLISTED, when=_scapy_unlisted),
    # A TLS heartbeat, for which Scapy 2.8.0 has no class, reading it as Raw.
    Rule('heartbeat', MimicEngine.SCAPY, Verdict.OCTETS, when=_tls),
    # A DTLS heartbeat padding under 16 octets, which dissect_dtls_heartbeat reads as an encrypted message.
    Rule('heartbeat_padding', MimicEngine.WIRESHARK, Verdict.OCTETS),
    # A ServerHello's key_share with octets after its KeyShareEntry, which Scapy reads as the record's
    # next message (_scapy_split).
    Rule('server_share_tail', MimicEngine.SCAPY, Verdict.SPLIT, when=_tls),
)
