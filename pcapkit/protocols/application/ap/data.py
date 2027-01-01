# -*- coding: utf-8 -*-
"""data models shared by the 3GPP application protocols

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from typing import Any, Optional

    from pcapkit.corekit.enum import EnumRegistry
    from pcapkit.protocols.application.ap.protocol import Criticality
    from pcapkit.utilities.compat import StrEnum

__all__ = [
    'AP',
    'IE', 'Choice', 'BitString', 'Sequence',
]


@info_final
class Sequence(Data):
    """Data model for an ASN.1 ``SEQUENCE``, ``SET`` or ``SEQUENCE OF`` member.

    Fields are whatever the specification names them, so this model carries no
    fixed annotations: it is populated from the decoded value tree. ASN.1
    identifiers are hyphenated where Python identifiers cannot be, e.g.
    ``gNB-ID``, so such fields are reachable by subscription
    (``seq['gNB-ID']``) rather than by attribute access.

    """


@info_final
class BitString(Data):
    """Data model for an ASN.1 ``BIT STRING``.

    A bit string is not a whole number of octets, so its length is carried
    alongside its value rather than being implied by it -- ``gNB-ID`` is a
    22-to-32-bit field, and ``(0x000102, 24)`` and ``(0x000102, 32)`` are
    different identifiers.

    """

    #: Bits, as a big-endian unsigned integer.
    value: 'int'
    #: Number of significant bits in :attr:`value`.
    length: 'int'

    if TYPE_CHECKING:
        def __init__(self, value: 'int', length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Choice(Data):
    """Data model for an ASN.1 ``CHOICE`` alternative or open type.

    Both the selected alternative's name and its value are kept, since the name
    is the only thing that says *which* of the alternatives was sent -- an
    ``NGAP-PDU`` carrying ``('globalGNB-ID', ...)`` and one carrying
    ``('globalNgENB-ID', ...)`` are otherwise indistinguishable once the value
    has been converted.

    """

    #: Name of the selected alternative, as the specification spells it.
    name: 'str'
    #: Value of the selected alternative.
    value: 'Any'

    if TYPE_CHECKING:
        def __init__(self, name: 'str', value: 'Any') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class IE(Data):
    """Data model for one protocol information element."""

    #: Protocol IE ID, a member of the protocol's own enumeration.
    id: 'EnumRegistry'
    #: Criticality, i.e. what a receiver must do when it does not understand
    #: :attr:`id`.
    criticality: 'Criticality'
    #: Name of the IE's open type, as the specification spells it. This is not
    #: always :attr:`id`'s own spelling -- NGAP's IE 21 is
    #: ``id-DefaultPagingDRX`` but its value is keyed ``PagingDRX``.
    type: 'str'
    #: Value of the IE.
    value: 'Any'

    if TYPE_CHECKING:
        def __init__(self, id: 'EnumRegistry', criticality: 'Criticality', type: 'str', value: 'Any') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin,line-too-long


@info_final
class AP(Protocol):
    """Data model for a 3GPP application protocol PDU.

    The ``initiatingMessage``, ``successfulOutcome`` and ``unsuccessfulOutcome``
    alternatives carry an identical field set and are distinguished by
    :attr:`kind` rather than by three near-identical models.

    """

    #: Which alternative of the protocol's PDU this is, a member of its PDU kind
    #: enumeration.
    kind: 'StrEnum'
    #: Procedure code, a member of the protocol's own enumeration; :data:`None`
    #: for an F1AP ``choice-extension``, which names no procedure.
    procedure: 'Optional[EnumRegistry]'
    #: Criticality of the procedure, or of an F1AP ``choice-extension``.
    criticality: 'Criticality'
    #: Name of the message type, e.g. ``NGSetupRequest``; :data:`None` for an
    #: F1AP ``choice-extension``.
    message: 'Optional[str]'
    #: Protocol IEs of the message, in the order they were encoded. Empty for
    #: the few messages that carry no ``protocolIEs`` field.
    ies: 'tuple[IE, ...]'
    #: The message body, converted in full. :attr:`ies` is a flattened view of
    #: its ``protocolIEs`` field, so anything not surfaced above is reachable
    #: here.
    value: 'Sequence'

    if TYPE_CHECKING:
        def __init__(self, kind: 'StrEnum', procedure: 'Optional[EnumRegistry]', criticality: 'Criticality', message: 'Optional[str]', ies: 'tuple[IE, ...]', value: 'Sequence') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long
