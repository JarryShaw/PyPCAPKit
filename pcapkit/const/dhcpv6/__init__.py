# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6` Constant Enumerations
==========================================================================================

.. module:: pcapkit.const.dhcpv6

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6` implementations.
Available enumerations include:

.. list-table::

   * - :class:`DHCPv6_MessageType <pcapkit.const.dhcpv6.message_type.MessageType>`
     - DHCPv6 Message Types
   * - :class:`DHCPv6_Option <pcapkit.const.dhcpv6.option.Option>`
     - DHCPv6 Option Codes
   * - :class:`DHCPv6_StatusCode <pcapkit.const.dhcpv6.status_code.StatusCode>`
     - DHCPv6 Status Codes
   * - :class:`DHCPv6_DUIDType <pcapkit.const.dhcpv6.duid_type.DUIDType>`
     - DHCPv6 DUIDs
   * - :class:`DHCPv6_AuthProtocol <pcapkit.const.dhcpv6.auth_protocol.AuthProtocol>`
     - DHCP Authentication Protocol Name Space Values
   * - :class:`DHCPv6_QueryType <pcapkit.const.dhcpv6.query_type.QueryType>`
     - DHCPv6 Leasequery Query Types
   * - :class:`DHCPv6_NTPSuboption <pcapkit.const.dhcpv6.ntp_suboption.NTPSuboption>`
     - DHCPv6 NTP Time Source Suboptions
   * - :class:`DHCPv6_BindingStatus <pcapkit.const.dhcpv6.binding_status.BindingStatus>`
     - DHCPv6 Failover Binding Status
   * - :class:`DHCPv6_ServerState <pcapkit.const.dhcpv6.server_state.ServerState>`
     - DHCPv6 Failover Server State

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.dhcpv6.auth_protocol import AuthProtocol as DHCPv6_AuthProtocol
    from pcapkit.const.dhcpv6.binding_status import BindingStatus as DHCPv6_BindingStatus
    from pcapkit.const.dhcpv6.duid_type import DUIDType as DHCPv6_DUIDType
    from pcapkit.const.dhcpv6.message_type import MessageType as DHCPv6_MessageType
    from pcapkit.const.dhcpv6.ntp_suboption import NTPSuboption as DHCPv6_NTPSuboption
    from pcapkit.const.dhcpv6.option import Option as DHCPv6_Option
    from pcapkit.const.dhcpv6.query_type import QueryType as DHCPv6_QueryType
    from pcapkit.const.dhcpv6.server_state import ServerState as DHCPv6_ServerState
    from pcapkit.const.dhcpv6.status_code import StatusCode as DHCPv6_StatusCode

__all__ = ['DHCPv6_MessageType', 'DHCPv6_Option', 'DHCPv6_StatusCode', 'DHCPv6_DUIDType',
           'DHCPv6_AuthProtocol', 'DHCPv6_QueryType', 'DHCPv6_NTPSuboption', 'DHCPv6_BindingStatus',
           'DHCPv6_ServerState']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'DHCPv6_MessageType': ('message_type', 'MessageType'),
    'DHCPv6_Option': ('option', 'Option'),
    'DHCPv6_StatusCode': ('status_code', 'StatusCode'),
    'DHCPv6_DUIDType': ('duid_type', 'DUIDType'),
    'DHCPv6_AuthProtocol': ('auth_protocol', 'AuthProtocol'),
    'DHCPv6_QueryType': ('query_type', 'QueryType'),
    'DHCPv6_NTPSuboption': ('ntp_suboption', 'NTPSuboption'),
    'DHCPv6_BindingStatus': ('binding_status', 'BindingStatus'),
    'DHCPv6_ServerState': ('server_state', 'ServerState'),
})
