# -*- coding: utf-8 -*-
"""With ``PCAPKIT_MIMIC=scapy``, a TLS extension decodes and builds in the handshake messages
Scapy reads it in, as the class Scapy picks for it reads it (#3264).

:data:`SCAPY` is read from Scapy 2.8.0, whose :file:`scapy/layers/tls/extensions.py` is the same
at master ``9013d7c566da2d2f714eedc4fbacf8133b8f29a6``. Its ``_ExtensionsField.m2i`` picks a class
by type alone through ``_tls_ext_cls``, ``TLS_Ext_Unknown`` for a type it has none for, in each
message of :data:`READ`. It redirects ``key_share``, ``pre_shared_key``, ``supported_versions`` and
``early_data`` by ``pkt.msgtype``, through the tables of :file:`scapy/layers/tls/keyexchange_tls13.py`
and ``extensions.py``; ``key_share`` reads ``pkt.random_bytes`` first, for a
``TLS13HelloRetryRequest``, whose ``msgtype`` is 2. A message or ``TLS13Certificate`` entry lacking
either field fails the lookup, and Scapy keeps it as ``Raw``. Each is a placement TLS 1.3 does not
list (RFC 9846 section 4.3), which pcapkit refuses (#3528).

``server_name``'s, ``trusted_ca_keys``'s and ``status_request``'s ``MayEnd`` length reads a body of
no octets as empty in every message. ``cert_type``'s ``_TLS_Ext_CertTypeDispatcher`` picks
``TLS_Ext_ServerCertType`` for a body of one octet and ``TLS_Ext_ClientCertType`` otherwise
(#2966). A DTLS record keeps #2853's RFC gating, as Scapy dissects no DTLS. Each case
builds its octets in memory and reads no capture; :class:`ScapySourceTests` checks the table
against an installed Scapy.

"""
from __future__ import annotations

import importlib.util
import itertools
import types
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
#: The messages whose Scapy class reads an extension list through ``_ExtensionsField``
#: (``scapy/layers/tls/handshake.py``): ``TLSClientHello``, ``TLSServerHello``,
#: ``TLS13HelloRetryRequest``, ``TLS13NewSessionTicket``, ``TLSEncryptedExtensions``,
#: ``TLS13Certificate`` by entry (``_ASN1CertAndExt``) and ``TLS13CertificateRequest``.
READ = (CH, SH, HRR, NST, EE, CT, CR)
#: Messages Scapy reads no extension list in.
UNREAD = (16, 20, 15)  # client_key_exchange, finished, certificate_verify

#: The class ``_ExtensionsField.m2i`` picks for each type: ``other`` in every message of
#: :data:`READ` that ``by`` leaves out, by ``by`` where it names one; :data:`None` for
#: ``TLS_Ext_Unknown`` or a failed lookup.
SCAPY = {
    0: ('TLS_Ext_ServerName', {}),
    1: ('TLS_Ext_MaxFragLen', {}),
    2: ('TLS_Ext_ClientCertURL', {}),
    3: ('TLS_Ext_TrustedCAInd', {}),
    4: ('TLS_Ext_TruncatedHMAC', {}),
    5: ('TLS_Ext_CSR', {}),
    6: ('TLS_Ext_UserMapping', {}),
    7: ('TLS_Ext_ClientAuthz', {}),
    8: ('TLS_Ext_ServerAuthz', {}),
    # _TLS_Ext_CertTypeDispatcher, for a body of other than one octet.
    9: ('TLS_Ext_ClientCertType', {}),
    10: ('TLS_Ext_SupportedGroups', {}),
    11: ('TLS_Ext_SupportedPointFormat', {}),
    12: (None, {}),  # srp: no class
    13: ('TLS_Ext_SignatureAlgorithms', {}),
    14: (None, {}),  # use_srtp: no class
    15: ('TLS_Ext_Heartbeat', {}),
    16: ('TLS_Ext_ALPN', {}),
    17: (None, {}),  # status_request_v2: no class
    18: (None, {}),  # signed_certificate_timestamp: no class
    19: (None, {}),  # client_certificate_type: no class
    20: (None, {}),  # server_certificate_type: no class
    21: ('TLS_Ext_Padding', {}),
    22: ('TLS_Ext_EncryptThenMAC', {}),
    23: ('TLS_Ext_ExtendedMasterSecret', {}),
    24: (None, {}),  # token_binding: no class
    25: (None, {}),  # cached_info: no class
    26: (None, {}),  # tls_lts: no class
    27: (None, {}),  # compress_certificate: no class
    28: ('TLS_Ext_RecordSizeLimit', {}),
    29: (None, {}),  # pwd_protect: no class
    30: (None, {}),  # pwd_clear: no class
    31: (None, {}),  # password_salt: no class
    32: (None, {}),  # ticket_pinning: no class
    33: (None, {}),  # tls_cert_with_extern_psk: no class
    34: (None, {}),  # delegated_credential: no class
    35: ('TLS_Ext_SessionTicket', {}),
    36: (None, {}),  # TLMSP: no class
    37: (None, {}),  # TLMSP_proxying: no class
    38: (None, {}),  # TLMSP_delegate: no class
    39: (None, {}),  # supported_ekt_ciphers: no class
    # _tls_ext_presharedkey_cls, by msgtype 1 and 2.
    41: (None, {CH: 'TLS_Ext_PreSharedKey_CH', SH: 'TLS_Ext_PreSharedKey_SH', HRR: 'TLS_Ext_PreSharedKey_SH'}),
    # _tls_ext_early_data_cls, by msgtype 1, 4 and 8.
    42: (None, {CH: 'TLS_Ext_EarlyDataIndication', NST: 'TLS_Ext_EarlyDataIndicationTicket',
                EE: 'TLS_Ext_EarlyDataIndication'}),
    # _tls_ext_supported_version_cls, by msgtype 1 and 2.
    43: (None, {CH: 'TLS_Ext_SupportedVersion_CH', SH: 'TLS_Ext_SupportedVersion_SH',
                HRR: 'TLS_Ext_SupportedVersion_SH'}),
    44: ('TLS_Ext_Cookie', {}),
    45: ('TLS_Ext_PSKKeyExchangeModes', {}),
    47: (None, {}),  # certificate_authorities: no class
    48: (None, {}),  # oid_filters: no class
    49: ('TLS_Ext_PostHandshakeAuth', {}),
    50: ('TLS_Ext_SignatureAlgorithmsCert', {}),
    # _tls_ext_keyshare_cls by msgtype 1 and 2, _tls_ext_keyshare_hrr_cls for the HRR random.
    51: (None, {CH: 'TLS_Ext_KeyShare_CH', SH: 'TLS_Ext_KeyShare_SH', HRR: 'TLS_Ext_KeyShare_HRR'}),
    52: (None, {}),  # transparency_info: no class
    54: (None, {}),  # connection_id: no class
    55: (None, {}),  # external_id_hash: no class
    56: (None, {}),  # external_session_id: no class
    58: (None, {}),  # ticket_request: no class
    59: (None, {}),  # dnssec_chain: no class
    60: (None, {}),  # sequence_number_encryption_algorithms: no class
    61: (None, {}),  # rrc: no class
    62: (None, {}),  # tls_flags: no class
    63: (None, {}),  # dane_clientid: no class
    51764: (None, {}),  # trust_anchors: no class
    0xFD00: (None, {}),  # ech_outer_extensions: no class
    0xFE0D: (None, {}),  # encrypted_client_hello: no class
    0xFF01: ('TLS_Ext_RenegotiationInfo', {}),
}
#: The structure pcapkit reads for each class of :data:`SCAPY`.
STRUCTURE = {
    'TLS_Ext_ServerName': 'ServerNameList',
    'TLS_Ext_MaxFragLen': 'MaxFragmentLength',
    'TLS_Ext_ClientCertURL': 'Empty',
    'TLS_Ext_TrustedCAInd': 'TrustedAuthorities',
    'TLS_Ext_TruncatedHMAC': 'Empty',
    'TLS_Ext_CSR': 'CertificateStatusRequest',
    'TLS_Ext_UserMapping': 'UserMappingTypeList',
    'TLS_Ext_ClientAuthz': 'Empty',
    'TLS_Ext_ServerAuthz': 'Empty',
    'TLS_Ext_ClientCertType': 'ScapyCertificateTypeList',
    'TLS_Ext_ServerCertType': 'CertificateTypeSelection',
    'TLS_Ext_SupportedGroups': 'NamedGroupList',
    'TLS_Ext_SupportedPointFormat': 'ECPointFormatList',
    'TLS_Ext_SignatureAlgorithms': 'SignatureSchemeList',
    'TLS_Ext_Heartbeat': 'HeartbeatMode',
    'TLS_Ext_ALPN': 'ProtocolNameList',
    'TLS_Ext_Padding': 'Padding',
    'TLS_Ext_EncryptThenMAC': 'Empty',
    'TLS_Ext_ExtendedMasterSecret': 'Empty',
    'TLS_Ext_RecordSizeLimit': 'RecordSizeLimit',
    'TLS_Ext_SessionTicket': 'SessionTicket',
    'TLS_Ext_PreSharedKey_CH': 'OfferedPsks',
    'TLS_Ext_PreSharedKey_SH': 'PreSharedKeyServerHello',
    'TLS_Ext_EarlyDataIndication': 'Empty',
    'TLS_Ext_EarlyDataIndicationTicket': 'EarlyDataNewSessionTicket',
    'TLS_Ext_SupportedVersion_CH': 'SupportedVersionsClientHello',
    'TLS_Ext_SupportedVersion_SH': 'SupportedVersionsServerHello',
    'TLS_Ext_Cookie': 'Cookie',
    'TLS_Ext_PSKKeyExchangeModes': 'PskKeyExchangeModes',
    'TLS_Ext_PostHandshakeAuth': 'Empty',
    'TLS_Ext_SignatureAlgorithmsCert': 'SignatureSchemeList',
    'TLS_Ext_KeyShare_CH': 'KeyShareClientHello',
    'TLS_Ext_KeyShare_SH': 'KeyShareServerHello',
    'TLS_Ext_KeyShare_HRR': 'KeyShareHelloRetryRequest',
    'TLS_Ext_RenegotiationInfo': 'RenegotiationInfo',
}
#: The ``(type, message)`` pairs whose lookup fails: a ``key_share`` outside a hello, and a
#: ``Certificate``'s ``pre_shared_key``, ``early_data`` or ``supported_versions``.
LOOKUP_FAILS = {(51, NST), (51, EE), (51, CT), (51, CR), (41, CT), (42, CT), (43, CT)}
#: The types whose class reads a body of no octets as empty in every message, and pcapkit so.
EMPTY = (0, 3, 5)


#: A ``key_exchange`` for X25519 (RFC 7748 section 6.1), 32 octets.
SHARE = b'\x00\x1d' + _vec(bytes(range(32)))

#: A body of each structure, as its RFC lays it out.
BODIES = {
    'Empty': b'',
    'ServerNameList': _vec(b'\x00' + _vec(b'example.com')),
    'MaxFragmentLength': b'\x04',
    'TrustedAuthorities': _vec(b'\x00'),
    'CertificateStatusRequest': b'\x01' + _vec(b'') + _vec(b''),
    'UserMappingTypeList': _vec(b'\x40', 1),
    'ScapyCertificateTypeList': _vec(b'\x00\x01'),
    'CertificateTypeSelection': b'\x01',
    'NamedGroupList': _vec(b'\x00\x17'),
    'ECPointFormatList': _vec(b'\x00', 1),
    'SignatureSchemeList': _vec(b'\x04\x03'),
    'HeartbeatMode': b'\x01',
    'ProtocolNameList': _vec(_vec(b'h2', 1)),
    'Padding': bytes(3),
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
    'RenegotiationInfo': _vec(b'', 1),
}
#: A body the RFC reads, for each type Scapy has no class for.
RAW = {
    12: _vec(b'user', 1),  # SRPExtension
    14: _vec(b'\x00\x01') + _vec(b'', 1),  # UseSRTPData
    17: _vec(b'\x02' + _vec(_vec(b'') + _vec(b''))),  # CertificateStatusRequestListV2
    18: _vec(_vec(b'\xab')),  # SignedCertificateTimestampList
    19: _vec(b'\x02\x00', 1),  # ClientCertTypeExtension
    20: _vec(b'\x02\x00', 1),  # ServerCertTypeExtension
    24: b'\x01\x00' + _vec(b'\x02', 1),  # TokenBindingParameters
    25: _vec(b'\x01' + _vec(bytes(32), 1)),  # CachedObject list
    26: b'',  # empty
    27: _vec(b'\x00\x01', 1),  # CertificateCompressionAlgorithms
    29: _vec(bytes(32), 1),  # pwd_name, protected
    30: _vec(b'fred', 1),  # pwd_name, clear
    31: _vec(bytes(16)),  # pwd_salt
    32: _vec(_vec(bytes(16))),  # PinningTicketClient
    33: b'',  # empty
    34: _vec(b'\x08\x04'),  # SignatureSchemeList
    # TLMSP, a client's of IPv4 addresses and one context
    36: b'\x01\x01' + _vec(b'\x13\x01') + bytes(5) + b'\x01\x00' + 2 * (b'\x02' + bytes(4) + b'\x01\xbb')
        + b'\x00' + _vec(b'\x01\x00' + _vec(b'web', 1)) + _vec(b''),
    37: bytes(4),  # HandshakeID
    38: bytes(4) + _vec(bytes(32), 1),  # DelegateToken
    39: _vec(b'\x01', 1),  # SupportedEKTCiphers
    47: _vec(_vec(b'\x30\x00')),  # CertificateAuthoritiesExtension
    48: _vec(_vec(b'\x55\x1d\x25', 1) + _vec(b'\x30\x00')),  # OIDFilterExtension
    52: b'',  # empty, a client's
    54: _vec(b'\x01\x02', 1),  # ConnectionId
    55: _vec(bytes(32), 1),  # ExternalIdentityHash
    56: _vec(bytes(20), 1),  # ExternalSessionId
    58: b'\x02\x01',  # ClientTicketRequest
    59: b'\x01\xbb',  # DnssecChainExtension, a client's
    60: _vec(b'\x00\x00\x01', 1),  # SupportedSeqNumEncAlgs
    61: b'',  # empty
    62: _vec(b'\x01', 1),  # FlagExtensions
    63: _vec(b'', 1),  # ClientName, a CertificateRequest's
    51764: _vec(_vec(b'\x01', 1)),  # RequestedTrustAnchorList
    0xFD00: _vec(b'\x00\x0a', 1),  # OuterExtensions
    0xFE0D: b'\x01',  # ECHClientHello, inner
}


def kwargs(name: str) -> 'dict[str, Any]':
    """The keyword arguments that build :data:`BODIES`'s ``name``."""
    from pcapkit.protocols.application.ssl import data as D

    entry = D.KeyShareEntry(group=0x1D, key_exchange=bytes(range(32)))
    return {
        'Empty': {},
        'ServerNameList': {'server_name_list': (D.ServerName(name_type=0, name=b'example.com'),)},
        'MaxFragmentLength': {'max_fragment_length': 4},
        'TrustedAuthorities': {'trusted_authorities_list': (D.TrustedAuthority(identifier_type=0, identifier=None),)},
        'CertificateStatusRequest': {},
        'UserMappingTypeList': {'user_mapping_types': (0x40,)},
        'ScapyCertificateTypeList': {'certificate_types': (0, 1)},
        'CertificateTypeSelection': {'certificate_type': 1},
        'NamedGroupList': {'named_group_list': (0x17,)},
        'ECPointFormatList': {'ec_point_format_list': (0,)},
        'SignatureSchemeList': {'supported_signature_algorithms': (0x0403,)},
        'HeartbeatMode': {'mode': 1},
        'ProtocolNameList': {'protocol_name_list': (b'h2',)},
        'Padding': {'padding': bytes(3)},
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
        'RenegotiationInfo': {'renegotiated_connection': b''},
    }[name]


def scapy_class(code: int, msg_type: int) -> 'Optional[str]':
    """The class :data:`SCAPY` names for ``code`` in ``msg_type``."""
    if msg_type not in READ:
        return None
    other, by = SCAPY[code]
    return by.get(msg_type, other)


def expected(code: int, msg_type: int) -> 'Optional[str]':
    """The structure pcapkit reads ``code`` as in ``msg_type`` under ``scapy``, or :data:`None` for its octets."""
    klass = scapy_class(code, msg_type)
    return None if klass is None else STRUCTURE[klass]


def body(code: int, msg_type: int) -> bytes:
    """A body of ``code`` for ``msg_type``: its structure's, or one another message reads where the octets stay."""
    name = expected(code, msg_type)
    if name is not None:
        return BODIES[name]
    return RAW[code] if code in RAW else BODIES[expected(code, CH)]  # type: ignore[index]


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


def _dtls_hello(msg_type: int, *extensions: bytes) -> bytes:
    """A DTLS 1.2 record of a ``ClientHello`` or ``ServerHello`` carrying ``extensions``."""
    if msg_type == CH:
        payload = (b'\xfe\xfd' + bytes(range(32)) + b'\x00' + b'\x00' + _vec(b'\x13\x01') + _vec(b'\x00', 1)
                   + _vec(b''.join(extensions)))
    else:
        payload = b'\xfe\xfd' + bytes(range(32, 64)) + b'\x00' + b'\x13\x01' + b'\x00' + _vec(b''.join(extensions))
    message = bytes([msg_type]) + len(payload).to_bytes(3, 'big') + bytes(5) + len(payload).to_bytes(3, 'big')
    return b'\x16\xfe\xfd' + bytes(2) + (1).to_bytes(6, 'big') + _vec(message + payload)


def _proto() -> 'Any':
    """A parsed TLS layer, whose extension helpers the tests call."""
    from pcapkit.protocols.application.tls.protocol import TLS

    wire = _record(_handshake(EE, _vec(b'')))
    return TLS(wire, len(wire))


class ScapyReadTests(unittest.TestCase):
    """Each type decodes in the messages :data:`SCAPY` names, and keeps its octets elsewhere."""

    def test_every_decoded_type_has_a_row(self) -> None:
        from pcapkit.protocols.application.ssl.protocol import SSL

        self.assertEqual(sorted(int(code) for code in SSL.__extension__), sorted(SCAPY))

    def test_each_structure_decodes_where_scapy_reads_it(self) -> None:
        """A failed lookup refuses the placement (#3528)."""
        from pcapkit.utilities.exceptions import ProtocolError

        proto = _proto()
        with mimic('scapy'):
            for code, msg_type in itertools.product(SCAPY, READ + UNREAD):
                name = expected(code, msg_type)
                wire = _ext(code, body(code, msg_type))
                with self.subTest(code=code, message=msg_type, structure=name):
                    if (code, msg_type) in LOOKUP_FAILS:
                        with self.assertRaisesRegex(ProtocolError, rf'\[Extension {code}\] invalid placement'):
                            proto._read_tls_extensions(wire, msg_type=msg_type)  # pylint: disable=protected-access
                        continue
                    ext, = proto._read_tls_extensions(wire, msg_type=msg_type)  # pylint: disable=protected-access
                    if name is None:
                        self.assertEqual(ext.data, body(code, msg_type))
                    else:
                        # NOTE: each data model is named as the structure it decodes.
                        self.assertEqual(type(ext.data).__name__, name)
                    made = proto._make_tls_extensions([ext], msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(made.hex(), wire.hex())

    def test_supported_groups_decodes_in_a_tls_12_server_hello(self) -> None:
        """The case #3264 measured: Scapy reads ``TLS_Ext_SupportedGroups`` there, and unset keeps it raw."""
        from pcapkit.protocols.application.ssl.data import NamedGroupList
        from pcapkit.protocols.application.tls.protocol import TLS

        wire = _message(SH, _ext(10, BODIES['NamedGroupList']))
        for value, data in ((None, BODIES['NamedGroupList']), ('scapy', NamedGroupList(named_group_list=(0x17,)))):
            with self.subTest(mimic=value), mimic(value):
                parsed = TLS(wire, len(wire))
                ext, = parsed.info.content[0].body.extensions
                self.assertEqual(ext.data, data)
                self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())

    def test_server_name_trusted_ca_keys_and_status_request_read_no_octets_as_empty(self) -> None:
        """Their ``MayEnd`` length ends the class at an empty body, in every message."""
        from pcapkit.protocols.application.ssl.data import Empty

        proto = _proto()
        for code, msg_type in itertools.product(EMPTY, READ):
            with self.subTest(code=code, message=msg_type), mimic('scapy'):
                ext, = proto._read_tls_extensions(_ext(code, b''), msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(ext.data, Empty())
                self.assertEqual(proto._make_tls_extensions([ext], msg_type=msg_type), _ext(code, b''))  # pylint: disable=protected-access
        for code in EMPTY:
            with self.subTest(code=code, mimic=None):
                ext, = proto._read_tls_extensions(_ext(code, b''), msg_type=CH)  # pylint: disable=protected-access
                self.assertEqual(ext.data, b'')

    def test_cert_type_of_one_octet_is_a_selection(self) -> None:
        """``_TLS_Ext_CertTypeDispatcher`` reads one octet as ``TLS_Ext_ServerCertType``'s ``ctype``, in
        every message; the RFC's client list, whose length is one octet, overruns ``ctypeslen``'s two."""
        from pcapkit.protocols.application.ssl.data import CertificateTypeSelection

        proto = _proto()
        wire = _ext(9, BODIES['CertificateTypeSelection'])
        rfc = _ext(9, _vec(b'\x00\x01', 1))
        for msg_type in READ:
            with self.subTest(message=msg_type), mimic('scapy'):
                ext, = proto._read_tls_extensions(wire, msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(ext.data, CertificateTypeSelection(certificate_type=1))
                self.assertEqual(proto._make_tls_extensions([ext], msg_type=msg_type), wire)  # pylint: disable=protected-access
                made = proto._make_tls_extensions([(9, kwargs('CertificateTypeSelection'))], msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(made, wire)
                ext, = proto._read_tls_extensions(rfc, msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(ext.data, rfc[4:])

    def test_status_request_is_a_request_in_a_certificate(self) -> None:
        """``TLS_Ext_CSR`` reads a request in a ``Certificate`` too, so a ``CertificateStatus`` reads as
        one: ``00 00 02`` is an empty ``respid`` and a ``reqextlen`` of 560, ``reqext`` the octet left
        (#3351)."""
        from pcapkit.const.tls.certificate_status_type import CertificateStatusType
        from pcapkit.protocols.application.ssl.data import CertificateStatus, CertificateStatusRequest

        proto = _proto()
        status = b'\x01' + _vec(b'\x30\x00', 3)
        with mimic('scapy'):
            ext, = proto._read_tls_extensions(_ext(5, BODIES['CertificateStatusRequest']), msg_type=CT)  # pylint: disable=protected-access
            self.assertIsInstance(ext.data, CertificateStatusRequest)
            self.assertIs(ext.data.status_type, CertificateStatusType.ocsp)
            ext, = proto._read_tls_extensions(_ext(5, status), msg_type=CT)  # pylint: disable=protected-access
            self.assertIsInstance(ext.data, CertificateStatusRequest)
            self.assertEqual((ext.data.request.responder_id_list, ext.data.request.request_extensions), ((), b'\x00'))
            self.assertEqual(proto._make_tls_extensions([ext], msg_type=CT).hex(), _ext(5, status).hex())  # pylint: disable=protected-access
        ext, = proto._read_tls_extensions(_ext(5, status), msg_type=CT)  # pylint: disable=protected-access
        self.assertIsInstance(ext.data, CertificateStatus)

    def test_a_record_rebuilds_byte_for_byte_whatever_the_value(self) -> None:
        """A layer read with ``scapy`` rebuilds the same with the switch unset, as the decoded body
        decides its structure, and an unset read keeps some octets."""
        from pcapkit.const.tls.content_type import ContentType
        from pcapkit.protocols.application.ssl.data import ExtensionData
        from pcapkit.protocols.application.tls.protocol import TLS

        for msg_type in (CH, SH, HRR, EE):
            codes = [code for code in SCAPY if (code, msg_type) not in LOOKUP_FAILS]
            wire = _message(msg_type, *(_ext(code, body(code, msg_type)) for code in codes))
            with self.subTest(message=msg_type):
                with mimic('scapy'):
                    parsed = TLS(wire, len(wire))
                    exts = parsed.info.content[0].body.extensions
                    self.assertEqual([isinstance(ext.data, ExtensionData) for ext in exts],
                                     [expected(code, msg_type) is not None for code in codes])
                    self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
                    made = object.__new__(TLS).make(content_type=ContentType.handshake, version=0x0303,
                                                    content=parsed.info.content)
                    self.assertEqual(bytes(made).hex(), wire.hex())
                self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
                unset = TLS(wire, len(wire))
                self.assertEqual(bytes(TLS.from_data(unset.info)).hex(), wire.hex())
                self.assertNotEqual([type(ext.data) for ext in unset.info.content[0].body.extensions],
                                    [type(ext.data) for ext in exts])

    def test_dtls_keeps_the_rfc_gating(self) -> None:
        """Scapy dissects no DTLS: a DTLS record reads, and reports, as unset."""
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.ssl.data import NamedGroupList
        from pcapkit.utilities.warnings import ProtocolWarning

        groups = _dtls_hello(SH, _ext(10, BODIES['NamedGroupList']))
        names = _dtls_hello(CH, _ext(0, b''))
        for value in (None, 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                for wire, data in ((groups, BODIES['NamedGroupList']), (names, b'')):
                    parsed = DTLS(wire, len(wire))
                    ext, = parsed.info.content[0].body.extensions
                    self.assertEqual(ext.data, data)
                    self.assertEqual(bytes(DTLS.from_data(parsed.info)).hex(), wire.hex())
                empty = _dtls_hello(CH, _ext(10, _vec(b'')))
                with self.assertWarnsRegex(ProtocolWarning, 'named_group_list: empty'):
                    parsed = DTLS(empty, len(empty))
                ext, = parsed.info.content[0].body.extensions
                self.assertEqual(ext.data, NamedGroupList(named_group_list=()))


class ScapyMakeTests(unittest.TestCase):
    """Keyword arguments build what Scapy reads, and nothing it does not."""

    def test_keyword_arguments_build_each_structure_scapy_reads(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        proto = _proto()
        with mimic('scapy'):
            for code, msg_type in itertools.product(SCAPY, READ + UNREAD):
                name = expected(code, msg_type)
                with self.subTest(code=code, message=msg_type, structure=name):
                    if name is None:
                        with self.assertRaises(ProtocolError):
                            proto._make_tls_extensions([(code, {})], msg_type=msg_type)  # pylint: disable=protected-access
                        continue
                    made = proto._make_tls_extensions([(code, kwargs(name))], msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(made.hex(), _ext(code, BODIES[name]).hex())
                    ext, = proto._read_tls_extensions(made, msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(proto._make_tls_extensions([ext], msg_type=msg_type), made)  # pylint: disable=protected-access

    def test_no_server_names_build_it_empty(self) -> None:
        """``ServerLenField`` writes no list length for no names, so the body is empty in every message."""
        proto = _proto()
        with mimic('scapy'):
            for msg_type in READ:
                with self.subTest(message=msg_type):
                    self.assertEqual(proto._make_tls_extensions([(0, {})], msg_type=msg_type).hex(), '00000000')  # pylint: disable=protected-access
        self.assertEqual(proto._make_tls_extensions([(0, {})], msg_type=CH).hex(), '000000020000')  # pylint: disable=protected-access

    def test_a_made_record_reads_back(self) -> None:
        """``make`` -> parse with the switch set: a ``ServerHello`` of what only Scapy reads there."""
        from pcapkit.const.tls.content_type import ContentType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import Handshake, NamedGroupList, ServerHello, SignatureSchemeList
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        extensions = ((10, kwargs('NamedGroupList')), (13, kwargs('SignatureSchemeList')))
        hello = ServerHello(version=0x0303, random=bytes(range(32, 64)), session_id=b'', cipher_suite=0x1301,
                            compression_method=0, extensions=extensions)
        content = (Handshake(msg_type=HandshakeType.server_hello, length=0, body=hello),)
        wire = _message(SH, _ext(10, BODIES['NamedGroupList']), _ext(13, BODIES['SignatureSchemeList']))
        with mimic('scapy'):
            made = bytes(object.__new__(TLS).make(content_type=ContentType.handshake, version=0x0303, content=content))
            self.assertEqual(made.hex(), wire.hex())
            groups, schemes = TLS(made, len(made)).info.content[0].body.extensions
        self.assertEqual(groups.data, NamedGroupList(named_group_list=(0x17,)))
        self.assertEqual(schemes.data, SignatureSchemeList(supported_signature_algorithms=(0x0403,)))
        with self.assertRaises(ProtocolError):
            object.__new__(TLS).make(content_type=ContentType.handshake, version=0x0303, content=content)


@unittest.skipUnless(importlib.util.find_spec('scapy'), 'Scapy is not installed')
class ScapySourceTests(unittest.TestCase):
    """:data:`SCAPY` and :data:`READ` are what an installed Scapy does."""

    def test_the_messages_are_those_with_an_extension_list(self) -> None:
        from scapy.layers.tls import handshake
        from scapy.layers.tls.extensions import _ExtensionsField

        from pcapkit.protocols.application.ssl.const import _SCAPY_MESSAGES

        def reads(cls: 'Any') -> bool:
            return any(isinstance(field, _ExtensionsField) or reads(getattr(field, 'cls', None) or type(None))
                       for field in getattr(cls, 'fields_desc', ()))

        classes = {*handshake._tls_handshake_cls.values(), *handshake._tls13_handshake_cls.values(),  # pylint: disable=protected-access
                   handshake.TLS13HelloRetryRequest}
        codes = {cls.fields_desc[0].default for cls in classes if reads(cls)}
        self.assertTrue(reads(handshake.TLS13HelloRetryRequest))
        self.assertEqual(codes, set(READ) - {HRR})
        self.assertEqual(tuple(int(code) for code in _SCAPY_MESSAGES), READ)

    def test_the_table_is_what_m2i_picks(self) -> None:
        from scapy.layers.tls.extensions import TLS_Ext_Unknown, _ExtensionsField, _tls_hello_retry_magic

        field = _ExtensionsField('ext', None)
        random = {CH: bytes(32), SH: bytes(32), HRR: _tls_hello_retry_magic}
        msgtype = {CH: 1, SH: 2, HRR: 2, NST: 4, EE: 8, CR: 13}
        for code, msg_type in itertools.product(SCAPY, READ):
            # NOTE: a TLS13Certificate entry, _ASN1CertAndExt, has neither field.
            fields = {'msgtype': msgtype[msg_type]} if msg_type in msgtype else {}
            if msg_type in random:
                fields['random_bytes'] = random[msg_type]
            pkt = types.SimpleNamespace(tls_session=None, **fields)
            with self.subTest(code=code, message=msg_type):
                try:
                    picked, = field.m2i(pkt, _ext(code, body(code, msg_type)))
                except AttributeError:
                    klass = None
                else:
                    klass = None if type(picked) is TLS_Ext_Unknown else type(picked).__name__
                self.assertEqual(klass, scapy_class(code, msg_type))

    def test_cert_type_dispatches_by_length(self) -> None:
        from scapy.layers.tls.extensions import _ExtensionsField

        field = _ExtensionsField('ext', None)
        pkt = types.SimpleNamespace(tls_session=None, msgtype=1, random_bytes=bytes(32))
        for octets, klass in ((BODIES['CertificateTypeSelection'], 'TLS_Ext_ServerCertType'),
                              (BODIES['ScapyCertificateTypeList'], 'TLS_Ext_ClientCertType')):
            with self.subTest(klass=klass):
                picked, = field.m2i(pkt, _ext(9, octets))
                self.assertEqual(type(picked).__name__, klass)


if __name__ == '__main__':
    unittest.main()
