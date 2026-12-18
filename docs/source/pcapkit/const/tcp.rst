============================================================================
:class:`~pcapkit.protocols.transport.tcp.protocol.TCP` Constant Enumerations
============================================================================

.. module:: pcapkit.const.tcp

.. list-table::

   * - :class:`TCP_Checksum <pcapkit.const.tcp.checksum.Checksum>`
     - TCP Checksum [*]_
   * - :class:`TCP_MPTCPOption <pcapkit.const.tcp.mp_tcp_option.MPTCPOption>`
     - Multipath TCP options [*]_
   * - :class:`TCP_Option <pcapkit.const.tcp.option.Option>`
     - TCP Option Kind Numbers [*]_
   * - :class:`TCP_Flags <pcapkit.const.tcp.flags.Flags>`
     - TCP Header Flags [*]_
   * - :class:`TCP_EncryptionProtocol <pcapkit.const.tcp.encryption_protocol.EncryptionProtocol>`
     - TCP Encryption Protocol Identifiers [*]_
   * - :class:`TCP_MPTCPRSTReason <pcapkit.const.tcp.mp_tcprst_reason.MPTCPRSTReason>`
     - MPTCP MP_TCPRST Reason Codes [*]_
   * - :class:`TCP_ExID <pcapkit.const.tcp.exid.ExID>`
     - TCP Experimental Option Experiment Identifiers [*]_

TCP Checksum
============

.. module:: pcapkit.const.tcp.checksum

Generated from :class:`pcapkit.vendor.tcp.checksum.Checksum`.

.. autoclass:: pcapkit.const.tcp.checksum.Checksum
   :members:
   :undoc-members:
   :show-inheritance:

Multipath TCP Options
=====================

.. module:: pcapkit.const.tcp.mp_tcp_option

Generated from :class:`pcapkit.vendor.tcp.mp_tcp_option.MPTCPOption`.

.. autoclass:: pcapkit.const.tcp.mp_tcp_option.MPTCPOption
   :members:
   :undoc-members:
   :show-inheritance:

TCP Option Kind Numbers
=======================

.. module:: pcapkit.const.tcp.option

Generated from :class:`pcapkit.vendor.tcp.option.Option`.

.. autoclass:: pcapkit.const.tcp.option.Option
   :members:
   :undoc-members:
   :show-inheritance:

TCP Header Flags
================

.. module:: pcapkit.const.tcp.flags

Generated from :class:`pcapkit.vendor.tcp.flags.Flags`.

.. versionchanged:: 1.5.0

   A value outside ``0``-``0xFFF``, the flag bits of their 16-bit header word,
   raises :exc:`ValueError`, where
   |aenum|_ composed a pseudo-member for any integer.

.. autoclass:: pcapkit.const.tcp.flags.Flags
   :members:
   :undoc-members:
   :show-inheritance:

TCP Encryption Protocol Identifiers
===================================

.. module:: pcapkit.const.tcp.encryption_protocol

Generated from :class:`pcapkit.vendor.tcp.encryption_protocol.EncryptionProtocol`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.const.tcp.encryption_protocol.EncryptionProtocol
   :members:
   :undoc-members:
   :show-inheritance:

MPTCP MP_TCPRST Reason Codes
============================

.. module:: pcapkit.const.tcp.mp_tcprst_reason

Generated from :class:`pcapkit.vendor.tcp.mp_tcprst_reason.MPTCPRSTReason`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.const.tcp.mp_tcprst_reason.MPTCPRSTReason
   :members:
   :undoc-members:
   :show-inheritance:

TCP Experimental Option Experiment Identifiers
==============================================

.. module:: pcapkit.const.tcp.exid

Generated from :class:`pcapkit.vendor.tcp.exid.ExID`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.const.tcp.exid.ExID
   :members:
   :undoc-members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-parameters-2
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#mptcp-option-subtypes
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-parameters-1
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-header-flags
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-encryption
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#mptcp-mp-tcprst-reason-codes
.. [*] https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-udp-exids
