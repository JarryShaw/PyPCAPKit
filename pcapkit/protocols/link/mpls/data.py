# -*- coding: utf-8 -*-
"""data models for the MPLS label stack"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from pcapkit.const.mpls.extended_label import ExtendedLabel
    from pcapkit.const.mpls.label import Label

__all__ = ['MPLS', 'LabelEntry']


@info_final
class LabelEntry(Data):
    """Data model for an MPLS label stack entry."""

    #: Label, a member of the base special-purpose labels for 0 to 15, of the
    #: extended ones right after an Extension Label, and the value otherwise.
    label: 'Label | ExtendedLabel | int'
    #: Traffic Class.
    tc: 'int'
    #: Bottom of Stack.
    s: 'bool'
    #: Time to Live.
    ttl: 'int'

    if TYPE_CHECKING:
        def __init__(self, label: 'Label | ExtendedLabel | int', tc: 'int', s: 'bool', ttl: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class MPLS(Protocol):
    """Data model for an MPLS label stack."""

    #: Label stack entries, top first.
    stack: 'tuple[LabelEntry, ...]'

    if TYPE_CHECKING:
        def __init__(self, stack: 'tuple[LabelEntry, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
