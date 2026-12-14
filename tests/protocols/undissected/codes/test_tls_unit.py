# -*- coding: utf-8 -*-
"""The TLS extensions and handshake messages with no per-entry handler (#3008).

The ``tls-extension`` and ``tls-handshake`` families of
:file:`examples/generators/option_families/tls.py`. Each code reaches the generic
reader: :meth:`SSL._read_ext_unknown
<pcapkit.protocols.application.ssl.protocol.SSL._read_ext_unknown>` or
:meth:`SSL._read_hnd_unknown
<pcapkit.protocols.application.ssl.protocol.SSL._read_hnd_unknown>`.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class TLSCodesTests(_ledger.CodesLedger):
    """TLS extension types and handshake message types."""

    FAMILY_MODULE = 'tls'

    UNDISSECTED = {
        'tls-extension': (
            'connection_id_deprecated',
            'quic_transport_parameters',
        ),
        'tls-handshake': (
            'hello_retry_request',
            'server_key_exchange',
            'client_key_exchange',
            'message_hash',
        ),
    }
    FORMATLESS = {
        'tls-extension': {
            'Reserved_40': 'IANA TLS/DTLS ExtensionType Values: Reserved',
            'Reserved_46': 'IANA TLS/DTLS ExtensionType Values: Reserved',
            'Reserved_2570': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_6682': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_10794': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_14906': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_19018': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_23130': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_27242': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_31354': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_35466': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_39578': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_43690': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_47802': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_51914': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_56026': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_60138': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_64250': 'RFC 8701 section 2: Reserved as a GREASE value',
            'Reserved_for_Private_Use': 'IANA TLS/DTLS ExtensionType Values: Reserved for Private Use',
        },
        'tls-handshake': {
            'unassigned_7': 'IANA TLS HandshakeType: Unassigned',
            'unassigned_255': 'IANA TLS HandshakeType: Unassigned',
        },
    }
