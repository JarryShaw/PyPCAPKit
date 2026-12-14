# -*- coding: utf-8 -*-
"""data models for ForCES protocol

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from typing import Union

    from pcapkit.const.forces.message_type import MessageType as Enum_MessageType
    from pcapkit.const.forces.oper_tlv_type import OperTLVType as Enum_OperTLVType
    from pcapkit.const.forces.tlv_type import TLVType as Enum_TLVType

__all__ = ['ForCES', 'Flags', 'TLV', 'LFBSelectTLV', 'OperTLV']


@info_final
class ForCES(Protocol):
    """Data model for a ForCES protocol layer message (:rfc:`5810#section-6.1`).

    .. versionadded:: 1.12.0

    """

    #: Version.
    version: 'int'
    #: rsvd, the four bits after the Version.
    rsvd: 'int'
    #: Message Type.
    type: 'Enum_MessageType'
    #: Length, of the message in 32-bit words.
    length: 'int'
    #: Source ID.
    source: 'int'
    #: Destination ID.
    destination: 'int'
    #: Correlator.
    correlator: 'int'
    #: Flags.
    flags: 'Flags'
    #: TLVs, in order.
    tlvs: 'tuple[Union[TLV, LFBSelectTLV], ...]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', rsvd: 'int', type: 'Enum_MessageType', length: 'int', source: 'int', destination: 'int', correlator: 'int', flags: 'Flags', tlvs: 'tuple[Union[TLV, LFBSelectTLV], ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Flags(Data):
    """Data model for the Flags of the common header (:rfc:`5810#section-6.1`).

    .. versionadded:: 1.12.0

    """

    #: ACK indicator, ``0`` NoACK, ``1`` SuccessACK, ``2`` FailureACK and ``3``
    #: AlwaysACK.
    ack: 'int'
    #: Priority, ``0`` to ``7``.
    priority: 'int'
    #: Rsrvd., the three bits after the Priority.
    rsvd: 'int'
    #: Execution Mode, ``1`` execute-all-or-none, ``2`` execute-until-failure and
    #: ``3`` continue-execute-on-failure; ``0`` is reserved.
    execution_mode: 'int'
    #: Atomic Transaction, ``0`` for a stand-alone message and ``1`` for one of a
    #: 2PC transaction.
    atomic: 'int'
    #: Transaction Phase, ``0`` SOT, ``1`` MOT, ``2`` EOT and ``3`` ABT.
    phase: 'int'
    #: Reserved, the last 19 bits.
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, ack: 'int', priority: 'int', rsvd: 'int', execution_mode: 'int', atomic: 'int', phase: 'int', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class TLV(Data):
    """Data model for a TLV of a message, but an LFBselect-TLV
    (:rfc:`5810#section-6.2`).

    .. versionadded:: 1.12.0

    """

    #: TLV Type.
    type: 'Enum_TLVType'
    #: TLV Length, of the TLV without its padding.
    length: 'int'
    #: TLV Value.
    value: 'bytes'
    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_TLVType', length: 'int', value: 'bytes', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class LFBSelectTLV(Data):
    """Data model for an LFBselect-TLV (:rfc:`5810#section-7.1.5`).

    .. versionadded:: 1.12.0

    """

    #: TLV Type, LFBselect-TLV.
    type: 'Enum_TLVType'
    #: TLV Length, of the TLV without its padding.
    length: 'int'
    #: LFB Class ID.
    class_id: 'int'
    #: LFB Instance ID.
    instance_id: 'int'
    #: OPER-TLVs, in order.
    operations: 'tuple[OperTLV, ...]'
    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_TLVType', length: 'int', class_id: 'int', instance_id: 'int', operations: 'tuple[OperTLV, ...]', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class OperTLV(Data):
    """Data model for an OPER-TLV of an LFBselect-TLV (:rfc:`5810#section-7.1.6`).

    .. versionadded:: 1.12.0

    """

    #: OPER-TLV Type.
    type: 'Enum_OperTLVType'
    #: TLV Length, of the TLV without its padding.
    length: 'int'
    #: TLV Value, the PATH-DATA-TLVs of the operation.
    value: 'bytes'
    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OperTLVType', length: 'int', value: 'bytes', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
