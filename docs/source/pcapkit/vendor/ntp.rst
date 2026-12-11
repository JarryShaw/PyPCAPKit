================================================================================
:class:`~pcapkit.protocols.application.ntp.protocol.NTP` Vendor Crawlers
================================================================================

.. module:: pcapkit.vendor.ntp

.. list-table::

   * - :class:`NTP_LeapIndicator <pcapkit.vendor.ntp.leap_indicator.LeapIndicator>`
     - NTP Leap Indicator [*]_
   * - :class:`NTP_Mode <pcapkit.vendor.ntp.mode.Mode>`
     - NTP Association Modes [*]_
   * - :class:`NTP_ReferenceID <pcapkit.vendor.ntp.reference_id.ReferenceID>`
     - NTP Reference Identifier Codes [*]_
   * - :class:`NTP_KissCode <pcapkit.vendor.ntp.kiss_code.KissCode>`
     - NTP Kiss-o'-Death Codes [*]_
   * - :class:`NTP_ExtensionField <pcapkit.vendor.ntp.extension_field.ExtensionField>`
     - NTP Extension Field Types [*]_
   * - :class:`NTP_ControlOpcode <pcapkit.vendor.ntp.control_opcode.ControlOpcode>`
     - NTP Control Message Operation Codes [*]_

.. versionadded:: 1.11.0

.. note::

   The Leap Indicator, Mode and control message Opcode crawlers do not crawl: they
   read a ``DATA`` literal and define no ``LINK`` (:ref:`const-vendor-pairing`),
   since IANA publishes no registry for the codes :rfc:`5905#section-7.3` and
   :rfc:`9327#section-2` define.

NTP Leap Indicator
==================

.. module:: pcapkit.vendor.ntp.leap_indicator

Generates :class:`pcapkit.const.ntp.leap_indicator.LeapIndicator`.

.. autoclass:: pcapkit.vendor.ntp.leap_indicator.LeapIndicator
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.ntp.leap_indicator.DATA
   :no-value:

NTP Association Modes
=====================

.. module:: pcapkit.vendor.ntp.mode

Generates :class:`pcapkit.const.ntp.mode.Mode`.

.. autoclass:: pcapkit.vendor.ntp.mode.Mode
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.ntp.mode.DATA
   :no-value:

NTP Reference Identifier Codes
==============================

.. module:: pcapkit.vendor.ntp.reference_id

Generates :class:`pcapkit.const.ntp.reference_id.ReferenceID`.

.. autoclass:: pcapkit.vendor.ntp.reference_id.ReferenceID
   :members: LINK
   :show-inheritance:

NTP Kiss-o'-Death Codes
=======================

.. module:: pcapkit.vendor.ntp.kiss_code

Generates :class:`pcapkit.const.ntp.kiss_code.KissCode`.

.. autoclass:: pcapkit.vendor.ntp.kiss_code.KissCode
   :members: LINK
   :show-inheritance:

NTP Extension Field Types
=========================

.. module:: pcapkit.vendor.ntp.extension_field

Generates :class:`pcapkit.const.ntp.extension_field.ExtensionField`.

.. autoclass:: pcapkit.vendor.ntp.extension_field.ExtensionField
   :members: FLAG, LINK
   :show-inheritance:

NTP Control Message Operation Codes
===================================

.. module:: pcapkit.vendor.ntp.control_opcode

Generates :class:`pcapkit.const.ntp.control_opcode.ControlOpcode`.

.. autoclass:: pcapkit.vendor.ntp.control_opcode.ControlOpcode
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.ntp.control_opcode.DATA
   :no-value:

.. rubric:: Footnotes

.. [*] https://www.rfc-editor.org/rfc/rfc5905#section-7.3
.. [*] https://www.rfc-editor.org/rfc/rfc5905#section-7.3
.. [*] https://www.iana.org/assignments/ntp-parameters/ntp-parameters.xhtml#ntp-parameters-1
.. [*] https://www.iana.org/assignments/ntp-parameters/ntp-parameters.xhtml#ntp-parameters-2
.. [*] https://www.iana.org/assignments/ntp-parameters/ntp-parameters.xhtml#ntp-parameters-3
.. [*] https://www.rfc-editor.org/rfc/rfc9327#section-2
