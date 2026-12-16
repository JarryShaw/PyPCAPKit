# -*- coding: utf-8 -*-
"""data model for NBAP

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from pcapkit.const.nbap.procedure_code import ProcedureCode
    from pcapkit.protocols.application.ap.data import IE, Sequence
    from pcapkit.protocols.application.ap.protocol import Criticality
    from pcapkit.protocols.application.nbap.protocol import DDMode, MessageDiscriminator, PDUKind

__all__ = ['NBAP']


@info_final
class NBAP(Protocol):
    """Data model for an ``NBAP-PDU``.

    Its four alternatives carry an identical field set, as the
    :class:`~pcapkit.protocols.application.ap.data.AP` model's do, plus the
    procedure's DD mode, the message discriminator and the transaction ID that
    3GPP TS 25.433 adds to each.

    """

    #: Which alternative of the ``NBAP-PDU`` this is.
    kind: 'PDUKind'
    #: Procedure code.
    procedure: 'ProcedureCode'
    #: DD mode of the procedure, a member for a root value and, for an extension
    #: addition a later TS 25.433 may define, the :class:`int` ``3 + N`` of its
    #: index ``N``.
    ddmode: 'DDMode | int'
    #: Criticality of the procedure.
    criticality: 'Criticality'
    #: Whether the message is a common or a dedicated NBAP message.
    discriminator: 'MessageDiscriminator'
    #: Transaction ID.
    transaction: 'int'
    #: Whether :attr:`transaction` is the 15-bit ``longTransActionId`` rather
    #: than the 7-bit ``shortTransActionId``.
    long_transaction: 'bool'
    #: Name of the message type, e.g. ``AuditRequiredIndication``.
    message: 'str'
    #: Protocol IEs of the message, in the order they were encoded.
    ies: 'tuple[IE, ...]'
    #: The message body, converted in full.
    value: 'Sequence'

    if TYPE_CHECKING:
        def __init__(self, kind: 'PDUKind', procedure: 'ProcedureCode', ddmode: 'DDMode | int', criticality: 'Criticality', discriminator: 'MessageDiscriminator', transaction: 'int', long_transaction: 'bool', message: 'str', ies: 'tuple[IE, ...]', value: 'Sequence') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long
