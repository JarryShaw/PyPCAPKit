# -*- coding: utf-8 -*-
"""data models for SNMPv1

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import Optional

    from pcapkit.const.snmpv1.error_status import ErrorStatus as Enum_ErrorStatus
    from pcapkit.const.snmpv1.generic_trap import GenericTrap as Enum_GenericTrap
    from pcapkit.const.snmpv1.pdu_type import PDUType as Enum_PDUType
    from pcapkit.protocols.application.snmpv1.protocol import Syntax

__all__ = [
    'SNMPv1',
    'PDU', 'Trap', 'VarBind', 'Value',
]


@info_final
class Value(Data):
    """Data model for an ``ObjectSyntax`` value (:rfc:`1155#section-6`)."""

    #: The alternative it takes, of ``SimpleSyntax`` or ``ApplicationSyntax``.
    syntax: 'Syntax'
    #: An :class:`int` for a number, Counter, Gauge or TimeTicks; :class:`bytes` for
    #: a string or Opaque; a :class:`tuple` of arcs for an object identifier;
    #: :obj:`None` for ``NULL``; an IpAddress, as :class:`bytes` where it is not four
    #: octets.
    value: 'Optional[int | bytes | tuple[int, ...] | IPv4Address]'

    if TYPE_CHECKING:
        def __init__(self, syntax: 'Syntax', value: 'Optional[int | bytes | tuple[int, ...] | IPv4Address]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class VarBind(Data):
    """Data model for a ``VarBind`` (:rfc:`1157#section-4.1.1`)."""

    #: ObjectName, as its arcs.
    name: 'tuple[int, ...]'
    #: Its value.
    value: 'Value'

    if TYPE_CHECKING:
        def __init__(self, name: 'tuple[int, ...]', value: 'Value') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class PDU(Data):
    """Data model for a GetRequest-, GetNextRequest-, GetResponse- or SetRequest-PDU
    (:rfc:`1157#section-4.1.1`)."""

    #: PDU type, its context-specific tag.
    type: 'Enum_PDUType'
    #: request-id.
    request_id: 'int'
    #: error-status, an :class:`int` outside
    #: :class:`~pcapkit.const.snmpv1.error_status.ErrorStatus`, as a negative one.
    error_status: 'Enum_ErrorStatus | int'
    #: error-index.
    error_index: 'int'
    #: variable-bindings.
    variable_bindings: 'tuple[VarBind, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_PDUType', request_id: 'int', error_status: 'Enum_ErrorStatus | int', error_index: 'int', variable_bindings: 'tuple[VarBind, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Trap(Data):
    """Data model for a Trap-PDU (:rfc:`1157#section-4.1.6`)."""

    #: PDU type, :attr:`~pcapkit.const.snmpv1.pdu_type.PDUType.Trap_PDU`.
    type: 'Enum_PDUType'
    #: enterprise, as its arcs.
    enterprise: 'tuple[int, ...]'
    #: agent-addr, as :class:`bytes` where it is not four octets.
    agent_addr: 'IPv4Address | bytes'
    #: generic-trap, an :class:`int` outside
    #: :class:`~pcapkit.const.snmpv1.generic_trap.GenericTrap`, as a negative one.
    generic_trap: 'Enum_GenericTrap | int'
    #: specific-trap.
    specific_trap: 'int'
    #: time-stamp, in hundredths of a second.
    time_stamp: 'int'
    #: variable-bindings.
    variable_bindings: 'tuple[VarBind, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_PDUType', enterprise: 'tuple[int, ...]', agent_addr: 'IPv4Address | bytes', generic_trap: 'Enum_GenericTrap | int', specific_trap: 'int', time_stamp: 'int', variable_bindings: 'tuple[VarBind, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SNMPv1(Protocol):
    """Data model for an SNMPv1 ``Message`` (:rfc:`1157#section-4`)."""

    #: version, ``0``.
    version: 'int'
    #: community.
    community: 'bytes'
    #: The PDU its ``data`` carries.
    pdu: 'PDU | Trap'

    if TYPE_CHECKING:
        #: The message as captured, present only where its BER encoding is not the
        #: one :meth:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1.make`
        #: writes from the fields above.
        raw: 'bytes'

        def __init__(self, version: 'int', community: 'bytes', pdu: 'PDU | Trap') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
