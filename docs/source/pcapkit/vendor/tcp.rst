============================================================================
:class:`~pcapkit.protocols.transport.tcp.protocol.TCP` Vendor Crawlers
============================================================================

.. module:: pcapkit.vendor.tcp

.. list-table::

   * - :class:`TCP_Checksum <pcapkit.vendor.tcp.checksum.Checksum>`
     - TCP Checksum [*]_
   * - :class:`TCP_MPTCPOption <pcapkit.vendor.tcp.mp_tcp_option.MPTCPOption>`
     - Multipath TCP options [*]_
   * - :class:`TCP_Option <pcapkit.vendor.tcp.option.Option>`
     - TCP Option Kind Numbers [*]_
   * - :class:`TCP_Flags <pcapkit.vendor.tcp.flags.Flags>`
     - TCP Header Flags [*]_
   * - :class:`TCP_EncryptionProtocol <pcapkit.vendor.tcp.encryption_protocol.EncryptionProtocol>`
     - TCP Encryption Protocol Identifiers [*]_
   * - :class:`TCP_MPTCPRSTReason <pcapkit.vendor.tcp.mp_tcprst_reason.MPTCPRSTReason>`
     - MPTCP MP_TCPRST Reason Codes [*]_
   * - :class:`TCP_ExID <pcapkit.vendor.tcp.exid.ExID>`
     - TCP Experimental Option Experiment Identifiers [*]_

TCP Checksum
============

.. module:: pcapkit.vendor.tcp.checksum

Generates :class:`pcapkit.const.tcp.checksum.Checksum`.

.. autoclass:: pcapkit.vendor.tcp.checksum.Checksum
   :members: FLAG
   :show-inheritance:

Multipath TCP Options
=====================

.. module:: pcapkit.vendor.tcp.mp_tcp_option

Generates :class:`pcapkit.const.tcp.mp_tcp_option.MPTCPOption`.

.. autoclass:: pcapkit.vendor.tcp.mp_tcp_option.MPTCPOption
   :members: FLAG, LINK
   :show-inheritance:

TCP Option Kind Numbers
=======================

.. module:: pcapkit.vendor.tcp.option

Generates :class:`pcapkit.const.tcp.option.Option`.

.. autoclass:: pcapkit.vendor.tcp.option.Option
   :members: FLAG, LINK
   :show-inheritance:

TCP Header Flags
================

.. module:: pcapkit.vendor.tcp.flags

Generates :class:`pcapkit.const.tcp.flags.Flags`.

.. autoclass:: pcapkit.vendor.tcp.flags.Flags
   :members: FLAG, LINK
   :show-inheritance:

TCP Encryption Protocol Identifiers
===================================

.. module:: pcapkit.vendor.tcp.encryption_protocol

Generates :class:`pcapkit.const.tcp.encryption_protocol.EncryptionProtocol`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.tcp.encryption_protocol.EncryptionProtocol
   :members: FLAG, LINK
   :show-inheritance:

MPTCP MP_TCPRST Reason Codes
============================

.. module:: pcapkit.vendor.tcp.mp_tcprst_reason

Generates :class:`pcapkit.const.tcp.mp_tcprst_reason.MPTCPRSTReason`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.tcp.mp_tcprst_reason.MPTCPRSTReason
   :members: FLAG, LINK
   :show-inheritance:

TCP Experimental Option Experiment Identifiers
==============================================

.. module:: pcapkit.vendor.tcp.exid

Generates :class:`pcapkit.const.tcp.exid.ExID`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.tcp.exid.ExID
   :members: FLAG, LINK
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-parameters-2
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#mptcp-option-subtypes
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-parameters-1
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-header-flags
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-encryption
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#mptcp-mp-tcprst-reason-codes
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-udp-exids
