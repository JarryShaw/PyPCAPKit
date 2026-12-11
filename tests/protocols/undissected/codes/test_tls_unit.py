# -*- coding: utf-8 -*-
"""The TLS extensions with no per-entry handler (#3008).

The ``tls-extension`` family of :file:`examples/generators/option_families/tls.py`. Each
code reaches the generic reader, :meth:`SSL._read_ext_unknown
<pcapkit.protocols.application.ssl.protocol.SSL._read_ext_unknown>`.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class TLSCodesTests(_ledger.CodesLedger):
    """TLS extension types."""

    FAMILY_MODULE = 'tls'

    UNDISSECTED = {
        'tls-extension': (
            'connection_id_deprecated',
            'quic_transport_parameters',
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
    }
