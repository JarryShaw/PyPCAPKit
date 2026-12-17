# -*- coding: utf-8 -*-
"""The RSVP Message Types with no per-entry handler (#2985).

The ``rsvp-message`` family of :file:`examples/generators/option_families/rsvp.py`.
Each code reaches the generic reader, :meth:`RSVP._read_msg_unknown
<pcapkit.protocols.application.rsvp.protocol.RSVP._read_msg_unknown>`, which keeps the
body as octets.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class RSVPCodesTests(_ledger.CodesLedger):
    """RSVP Message Types."""

    FAMILY_MODULE = 'rsvp'

    UNDISSECTED = {
        'rsvp-message': (
            'DREQ', 'DREP', 'ResvTearConfirm', 'Bundle', 'ACK', 'Srefresh', 'Hello', 'Notify_Message',
            'Integrity_Challenge', 'Integrity_Response', 'RecoveryPath', 'DSBM_willing', 'I_AM_DSBM',
        ),
    }
    FORMATLESS = {
        'rsvp-message': {
            'Reserved_0': 'IANA Message Types: Reserved',
            'Unassigned_11': 'IANA Message Types: Unassigned',
            'Reserved_14': 'IANA Message Types: Reserved',
        },
    }
