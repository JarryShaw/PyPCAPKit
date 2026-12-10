# -*- coding: utf-8 -*-
"""The HTTP/2 frame types with no per-entry handler (#3008).

The ``httpv2-frame`` family of :file:`examples/generators/option_families/httpv2.py`. Each
code reaches the generic reader, :meth:`HTTPv2._read_http_none
<pcapkit.protocols.application.httpv2.protocol.HTTPv2._read_http_none>`.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class HTTPv2CodesTests(_ledger.CodesLedger):
    """HTTP/2 frame types."""

    FAMILY_MODULE = 'httpv2'

    UNDISSECTED = {
        'httpv2-frame': (
            'ALTSVC',
            'ORIGIN',
            'PRIORITY_UPDATE',
        ),
    }
    FORMATLESS = {
        'httpv2-frame': {
            'Unassigned_0x0B': 'IANA HTTP/2 Frame Type: Unassigned',
        },
    }
