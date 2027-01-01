# -*- coding: utf-8 -*-
"""data models for the MPLS label stack

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from pcapkit.const.mpls.extended_label import ExtendedLabel
    from pcapkit.const.mpls.label import Label

__all__ = ['MPLS', 'LabelEntry', 'InitialOpcode', 'SubsequentOpcode', 'AdditionalData']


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
class InitialOpcode(Data):
    """Data model for the Format B entry of an MPLS network action sub-stack,
    its initial opcode [:rfc:`9994#section-4.2`]."""

    #: Opcode.
    opcode: 'int'
    #: Ancillary data, 13 bits.
    data: 'int'
    #: Reserved bit, ``R``.
    reserved: 'int'
    #: Scope of the sub-stack's network actions, ``IHS``.
    ihs: 'int'
    #: Bottom of Stack.
    s: 'bool'
    #: Format C and D entries in the sub-stack, ``NASL``.
    nasl: 'int'
    #: Unknown Network Action Handling, set to drop the packet.
    u: 'bool'
    #: Format D entries after this one, ``NAL``.
    nal: 'int'

    if TYPE_CHECKING:
        def __init__(self, opcode: 'int', data: 'int', reserved: 'int', ihs: 'int', s: 'bool', nasl: 'int', u: 'bool', nal: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class SubsequentOpcode(Data):
    """Data model for a Format C entry of an MPLS network action sub-stack,
    a subsequent opcode [:rfc:`9994#section-4.3`]."""

    #: Opcode.
    opcode: 'int'
    #: Ancillary data, 20 bits. The 16 before the S bit are its high bits.
    data: 'int'
    #: Bottom of Stack.
    s: 'bool'
    #: Unknown Network Action Handling, set to drop the packet.
    u: 'bool'
    #: Format D entries after this one, ``NAL``.
    nal: 'int'

    if TYPE_CHECKING:
        def __init__(self, opcode: 'int', data: 'int', s: 'bool', u: 'bool', nal: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class AdditionalData(Data):
    """Data model for a Format D entry of an MPLS network action sub-stack,
    additional data of the opcode before it [:rfc:`9994#section-4.4`]."""

    #: Most significant bit, set in a conforming entry.
    msb: 'bool'
    #: Ancillary data, 30 bits. The 22 before the S bit are its high bits.
    data: 'int'
    #: Bottom of Stack.
    s: 'bool'

    if TYPE_CHECKING:
        def __init__(self, msb: 'bool', data: 'int', s: 'bool') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class MPLS(Protocol):
    """Data model for an MPLS label stack."""

    #: Label stack entries, top first; those of a network action sub-stack
    #: after its first are of their formats.
    stack: 'tuple[LabelEntry | InitialOpcode | SubsequentOpcode | AdditionalData, ...]'

    if TYPE_CHECKING:
        def __init__(self, stack: 'tuple[LabelEntry | InitialOpcode | SubsequentOpcode | AdditionalData, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long
