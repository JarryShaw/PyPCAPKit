# -*- coding: utf-8 -*-
"""The RADIUS attribute types with no data type (#3123).

The ``radius-attribute`` family of :file:`examples/generators/option_families/radius.py`.
An attribute type with no data type keeps its value as raw octets.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from tests.protocols.undissected import _ledger

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class RADIUSCodesTests(_ledger.CodesLedger):
    """RADIUS attribute types."""

    FAMILY_MODULE = 'radius'

    UNDISSECTED = {
        'radius-attribute': (),
    }
    FORMATLESS = {
        'radius-attribute': {
            'Unassigned_17': 'IANA RADIUS Attribute Types: Unassigned',
            'Unassigned_21': 'IANA RADIUS Attribute Types: Unassigned',
            'Unassigned_54': 'IANA RADIUS Attribute Types: Unassigned',
            'Unassigned_93': 'IANA RADIUS Attribute Types: Unassigned',
            'Unassigned_191': 'IANA RADIUS Attribute Types: Unassigned',
        },
    }

    def codes(self, label: 'str') -> 'dict[str, Any]':
        """Attribute types as the registry keys them: those of the standard space and of the extended ones."""
        from pcapkit.const.radius.attribute import Attribute
        from pcapkit.const.radius.extended_attribute import ExtendedAttribute

        return {member.name: member for enum in (Attribute, ExtendedAttribute) for member in enum}
