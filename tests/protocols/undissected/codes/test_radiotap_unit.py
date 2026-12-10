# -*- coding: utf-8 -*-
"""The radiotap fields with no per-entry handler (#3008).

The ``radiotap-field`` family of :file:`examples/generators/option_families/radiotap.py`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from tests.protocols.undissected import _ledger

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class RadiotapCodesTests(_ledger.CodesLedger):
    """Radiotap field types."""

    FAMILY_MODULE = 'radiotap'

    UNDISSECTED = {
        'radiotap-field': (),
    }

    def handled(self, label: 'str') -> 'set[Any]':
        """The TLV and namespace bits as well, which the presence word's own walk reads."""
        from pcapkit.const.radiotap.field_type import FieldType

        return super().handled(label) | {FieldType.TLV_fields_in_radiotap, FieldType.Radiotap_Namespace,
                                         FieldType.Vendor_Namespace}
