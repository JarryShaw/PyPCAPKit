==================================================================================
:class:`~pcapkit.protocols.application.rserpool.protocol.RSerPool` Vendor Crawlers
==================================================================================

.. module:: pcapkit.vendor.rserpool

.. list-table::

   * - :class:`RSerPool_ASAPMessageType <pcapkit.vendor.rserpool.asap_message_type.ASAPMessageType>`
     - ASAP Message Types [*]_
   * - :class:`RSerPool_ENRPMessageType <pcapkit.vendor.rserpool.enrp_message_type.ENRPMessageType>`
     - ENRP Message Types [*]_
   * - :class:`RSerPool_UpdateAction <pcapkit.vendor.rserpool.update_action.UpdateAction>`
     - RSerPool Update Action Types [*]_
   * - :class:`RSerPool_ParameterType <pcapkit.vendor.rserpool.parameter_type.ParameterType>`
     - RSerPool Parameter Types [*]_
   * - :class:`RSerPool_ErrorCause <pcapkit.vendor.rserpool.error_cause.ErrorCause>`
     - RSerPool Error Causes [*]_
   * - :class:`RSerPool_PolicyType <pcapkit.vendor.rserpool.policy_type.PolicyType>`
     - RSerPool Policy Types [*]_

.. versionadded:: 1.12.0

.. note::

   The ENRP Message Type crawler moves ``ENRP_ERROR`` to the ``0x0a`` of
   :rfc:`5353#section-2.10`, from IANA's ``0x10``, and the Parameter Type
   crawler cuts the registry's last two rows to the 16-bit field of
   :rfc:`5354#section-2`.

ASAP Message Type
=================

.. module:: pcapkit.vendor.rserpool.asap_message_type

Generates :class:`pcapkit.const.rserpool.asap_message_type.ASAPMessageType`.

.. autoclass:: pcapkit.vendor.rserpool.asap_message_type.ASAPMessageType
   :members: FLAG, LINK, DIGITS, hexlify, process
   :show-inheritance:

ENRP Message Type
=================

.. module:: pcapkit.vendor.rserpool.enrp_message_type

Generates :class:`pcapkit.const.rserpool.enrp_message_type.ENRPMessageType`.

.. autoclass:: pcapkit.vendor.rserpool.enrp_message_type.ENRPMessageType
   :members: FLAG, LINK, process
   :show-inheritance:

RSerPool Update Action Type
===========================

.. module:: pcapkit.vendor.rserpool.update_action

Generates :class:`pcapkit.const.rserpool.update_action.UpdateAction`.

.. autoclass:: pcapkit.vendor.rserpool.update_action.UpdateAction
   :members: FLAG, LINK, DIGITS
   :show-inheritance:

RSerPool Parameter Type
=======================

.. module:: pcapkit.vendor.rserpool.parameter_type

Generates :class:`pcapkit.const.rserpool.parameter_type.ParameterType`.

.. autoclass:: pcapkit.vendor.rserpool.parameter_type.ParameterType
   :members: FLAG, LINK, DIGITS, process
   :show-inheritance:

RSerPool Error Cause
====================

.. module:: pcapkit.vendor.rserpool.error_cause

Generates :class:`pcapkit.const.rserpool.error_cause.ErrorCause`.

.. autoclass:: pcapkit.vendor.rserpool.error_cause.ErrorCause
   :members: FLAG, LINK, DIGITS
   :show-inheritance:

RSerPool Policy Type
====================

.. module:: pcapkit.vendor.rserpool.policy_type

Generates :class:`pcapkit.const.rserpool.policy_type.PolicyType`.

.. autoclass:: pcapkit.vendor.rserpool.policy_type.PolicyType
   :members: FLAG, LINK, DIGITS
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters.xhtml#rserpool-parameters-1
.. [*] https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters.xhtml#rserpool-parameters-2
.. [*] https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters.xhtml#rserpool-parameters-3
.. [*] https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters.xhtml#rserpool-parameters-4
.. [*] https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters.xhtml#rserpool-parameters-5
.. [*] https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters.xhtml#rserpool-parameters-6
