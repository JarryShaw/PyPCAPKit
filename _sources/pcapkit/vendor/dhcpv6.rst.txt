==============================================================================
:class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6` Vendor Crawlers
==============================================================================

.. module:: pcapkit.vendor.dhcpv6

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

.. versionadded:: 1.11.0

DHCPv6 Message Types
====================

.. module:: pcapkit.vendor.dhcpv6.message_type

Generates :class:`pcapkit.const.dhcpv6.message_type.MessageType`.

.. autoclass:: pcapkit.vendor.dhcpv6.message_type.MessageType
   :members: FLAG, LINK
   :show-inheritance:

DHCPv6 Option Codes
===================

.. module:: pcapkit.vendor.dhcpv6.option

Generates :class:`pcapkit.const.dhcpv6.option.Option`.

.. autoclass:: pcapkit.vendor.dhcpv6.option.Option
   :members: FLAG, LINK
   :show-inheritance:

DHCPv6 Status Codes
===================

.. module:: pcapkit.vendor.dhcpv6.status_code

Generates :class:`pcapkit.const.dhcpv6.status_code.StatusCode`.

.. autoclass:: pcapkit.vendor.dhcpv6.status_code.StatusCode
   :members: FLAG, LINK
   :show-inheritance:

DHCPv6 DUIDs
============

.. module:: pcapkit.vendor.dhcpv6.duid_type

Generates :class:`pcapkit.const.dhcpv6.duid_type.DUIDType`.

.. autoclass:: pcapkit.vendor.dhcpv6.duid_type.DUIDType
   :members: FLAG, LINK
   :show-inheritance:

DHCP Authentication Protocol Name Space Values
==============================================

.. module:: pcapkit.vendor.dhcpv6.auth_protocol

Generates :class:`pcapkit.const.dhcpv6.auth_protocol.AuthProtocol`.

.. autoclass:: pcapkit.vendor.dhcpv6.auth_protocol.AuthProtocol
   :members: FLAG, LINK
   :show-inheritance:

DHCPv6 Leasequery Query Types
=============================

.. module:: pcapkit.vendor.dhcpv6.query_type

Generates :class:`pcapkit.const.dhcpv6.query_type.QueryType`.

.. autoclass:: pcapkit.vendor.dhcpv6.query_type.QueryType
   :members: LINK
   :show-inheritance:

DHCPv6 NTP Time Source Suboptions
=================================

.. module:: pcapkit.vendor.dhcpv6.ntp_suboption

Generates :class:`pcapkit.const.dhcpv6.ntp_suboption.NTPSuboption`.

.. autoclass:: pcapkit.vendor.dhcpv6.ntp_suboption.NTPSuboption
   :members: FLAG, LINK
   :show-inheritance:

DHCPv6 Failover Binding Status
==============================

.. module:: pcapkit.vendor.dhcpv6.binding_status

Generates :class:`pcapkit.const.dhcpv6.binding_status.BindingStatus`.

.. autoclass:: pcapkit.vendor.dhcpv6.binding_status.BindingStatus
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.dhcpv6.binding_status.DATA
   :no-value:

DHCPv6 Failover Server State
============================

.. module:: pcapkit.vendor.dhcpv6.server_state

Generates :class:`pcapkit.const.dhcpv6.server_state.ServerState`.

.. autoclass:: pcapkit.vendor.dhcpv6.server_state.ServerState
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.dhcpv6.server_state.DATA
   :no-value:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml#dhcpv6-parameters-1
.. [*] https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml#dhcpv6-parameters-2
.. [*] https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml#dhcpv6-parameters-5
.. [*] https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml#dhcpv6-parameters-6
.. [*] https://www.iana.org/assignments/auth-namespaces/auth-namespaces.xhtml#auth-namespaces-1
.. [*] https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml#dhcpv6-parameters-7
.. [*] https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml#ntp-time-source
.. [*] https://www.rfc-editor.org/rfc/rfc8156#section-5.5.1
.. [*] https://www.rfc-editor.org/rfc/rfc8156#section-5.5.16
