# -*- coding: utf-8 -*-
"""data models for the PDUs SNMPv2c and SNMPv3 share

The PDUs of :rfc:`3416#section-3`, which
:class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c` and
:class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3` both carry.

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import Optional

    from pcapkit.const.snmpv2.error_status import ErrorStatus as Enum_ErrorStatus
    from pcapkit.const.snmpv2.pdu_type import PDUType as Enum_PDUType
    from pcapkit.protocols.application.snmp.protocol import ValueType

__all__ = [
    'PDU', 'BulkPDU', 'VarBind', 'Value',
]


@info_final
class Value(Data):
    """Data model for a variable binding's value (:rfc:`3416#section-3`)."""

    #: The alternative it takes, one of ``ObjectSyntax``, or ``unSpecified`` or an
    #: exception.
    syntax: 'ValueType'
    #: An :class:`int` for an Integer32, Counter32, TimeTicks, Counter64 or
    #: Unsigned32; :class:`bytes` for a string or Opaque; a :class:`tuple` of arcs
    #: for an object identifier; :obj:`None` for ``unSpecified`` and an exception;
    #: an IpAddress, as :class:`bytes` where it is not four octets.
    value: 'Optional[int | bytes | tuple[int, ...] | IPv4Address]'

    if TYPE_CHECKING:
        def __init__(self, syntax: 'ValueType', value: 'Optional[int | bytes | tuple[int, ...] | IPv4Address]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class VarBind(Data):
    """Data model for a ``VarBind`` (:rfc:`3416#section-3`)."""

    #: ObjectName, as its arcs.
    name: 'tuple[int, ...]'
    #: Its value.
    value: 'Value'

    if TYPE_CHECKING:
        def __init__(self, name: 'tuple[int, ...]', value: 'Value') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class PDU(Data):
    """Data model for a ``PDU``, every PDU type but GetBulkRequest-PDU
    (:rfc:`3416#section-3`)."""

    #: PDU type, its context-specific tag.
    type: 'Enum_PDUType'
    #: request-id.
    request_id: 'int'
    #: error-status, an :class:`int` outside
    #: :class:`~pcapkit.const.snmpv2.error_status.ErrorStatus`, as a negative one.
    error_status: 'Enum_ErrorStatus | int'
    #: error-index.
    error_index: 'int'
    #: variable-bindings.
    variable_bindings: 'tuple[VarBind, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_PDUType', request_id: 'int', error_status: 'Enum_ErrorStatus | int', error_index: 'int', variable_bindings: 'tuple[VarBind, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class BulkPDU(Data):
    """Data model for a ``BulkPDU``, a GetBulkRequest-PDU (:rfc:`3416#section-3`)."""

    #: PDU type, :attr:`~pcapkit.const.snmpv2.pdu_type.PDUType.GetBulkRequest_PDU`.
    type: 'Enum_PDUType'
    #: request-id.
    request_id: 'int'
    #: non-repeaters.
    non_repeaters: 'int'
    #: max-repetitions.
    max_repetitions: 'int'
    #: variable-bindings.
    variable_bindings: 'tuple[VarBind, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_PDUType', request_id: 'int', non_repeaters: 'int', max_repetitions: 'int', variable_bindings: 'tuple[VarBind, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
