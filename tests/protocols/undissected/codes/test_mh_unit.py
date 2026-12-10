# -*- coding: utf-8 -*-
"""The Mobility Header codes with no per-entry handler (#3008).

The families of :file:`examples/generators/option_families/mh.py`. A traffic selector
code with no entry reaches :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as the
registered ones do.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class MHCodesTests(_ledger.CodesLedger):
    """Mobility Header message, option, extension and selector types."""

    FAMILY_MODULE = 'mh'

    UNENUMERATED = {
        'mh-multicast': 'keyed by the pair of a multicast option and the record type it carries',
    }

    UNDISSECTED = {
        'mh-message': (),
        'mh-option': (),
        'mh-extension': (),
        'mh-selector': (),
        'mh-qos-selector': (),
    }
    FORMATLESS = {
        'mh-selector': {
            'Reserved_0': 'IANA Traffic Selector Format: Reserved',
        },
        'mh-qos-selector': {
            'Reserved_0': 'IANA Traffic Selector Format: Reserved',
        },
    }
