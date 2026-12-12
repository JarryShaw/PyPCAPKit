# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6` Vendor Crawlers
====================================================================================

.. module:: pcapkit.vendor.dhcpv6

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6` implementations.
Available enumerations include:

.. list-table::

   * - :class:`DHCPv6_MessageType <pcapkit.vendor.dhcpv6.message_type.MessageType>`
     - DHCPv6 Message Types [*]_
   * - :class:`DHCPv6_Option <pcapkit.vendor.dhcpv6.option.Option>`
     - DHCPv6 Option Codes [*]_
   * - :class:`DHCPv6_StatusCode <pcapkit.vendor.dhcpv6.status_code.StatusCode>`
     - DHCPv6 Status Codes [*]_
   * - :class:`DHCPv6_DUIDType <pcapkit.vendor.dhcpv6.duid_type.DUIDType>`
     - DHCPv6 DUIDs [*]_
   * - :class:`DHCPv6_AuthProtocol <pcapkit.vendor.dhcpv6.auth_protocol.AuthProtocol>`
     - DHCP Authentication Protocol Name Space Values [*]_
   * - :class:`DHCPv6_QueryType <pcapkit.vendor.dhcpv6.query_type.QueryType>`
     - DHCPv6 Leasequery Query Types [*]_
   * - :class:`DHCPv6_NTPSuboption <pcapkit.vendor.dhcpv6.ntp_suboption.NTPSuboption>`
     - DHCPv6 NTP Time Source Suboptions [*]_
   * - :class:`DHCPv6_BindingStatus <pcapkit.vendor.dhcpv6.binding_status.BindingStatus>`
     - DHCPv6 Failover Binding Status [*]_
   * - :class:`DHCPv6_ServerState <pcapkit.vendor.dhcpv6.server_state.ServerState>`
     - DHCPv6 Failover Server State [*]_

.. [*] https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml#dhcpv6-parameters-1
.. [*] https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml#dhcpv6-parameters-2
.. [*] https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml#dhcpv6-parameters-5
.. [*] https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml#dhcpv6-parameters-6
.. [*] https://www.iana.org/assignments/auth-namespaces/auth-namespaces.xhtml#auth-namespaces-1
.. [*] https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml#dhcpv6-parameters-7
.. [*] https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml#ntp-time-source
.. [*] https://www.rfc-editor.org/rfc/rfc8156#section-5.5.1
.. [*] https://www.rfc-editor.org/rfc/rfc8156#section-5.5.16

"""

from pcapkit.vendor.dhcpv6.auth_protocol import AuthProtocol as DHCPv6_AuthProtocol
from pcapkit.vendor.dhcpv6.binding_status import BindingStatus as DHCPv6_BindingStatus
from pcapkit.vendor.dhcpv6.duid_type import DUIDType as DHCPv6_DUIDType
from pcapkit.vendor.dhcpv6.message_type import MessageType as DHCPv6_MessageType
from pcapkit.vendor.dhcpv6.ntp_suboption import NTPSuboption as DHCPv6_NTPSuboption
from pcapkit.vendor.dhcpv6.option import Option as DHCPv6_Option
from pcapkit.vendor.dhcpv6.query_type import QueryType as DHCPv6_QueryType
from pcapkit.vendor.dhcpv6.server_state import ServerState as DHCPv6_ServerState
from pcapkit.vendor.dhcpv6.status_code import StatusCode as DHCPv6_StatusCode

__all__ = ['DHCPv6_MessageType', 'DHCPv6_Option', 'DHCPv6_StatusCode', 'DHCPv6_DUIDType',
           'DHCPv6_AuthProtocol', 'DHCPv6_QueryType', 'DHCPv6_NTPSuboption', 'DHCPv6_BindingStatus',
           'DHCPv6_ServerState']
