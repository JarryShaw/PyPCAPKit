==========================================================================
:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.rsvp

.. list-table::

   * - :class:`RSVP_MessageType <pcapkit.vendor.rsvp.message_type.MessageType>`
     - RSVP Message Types [*]_
   * - :class:`RSVP_ClassNum <pcapkit.vendor.rsvp.class_num.ClassNum>`
     - RSVP Class Names, Class Numbers, and Class Types [*]_
   * - :class:`RSVP_SessionCType <pcapkit.vendor.rsvp.session_c_type.SessionCType>`
     - RSVP Class Types or C-Types - 1 SESSION [*]_
   * - :class:`RSVP_RSVPHopCType <pcapkit.vendor.rsvp.rsvp_hop_c_type.RSVPHopCType>`
     - RSVP Class Types or C-Types - 3 RSVP_HOP [*]_
   * - :class:`RSVP_IntegrityCType <pcapkit.vendor.rsvp.integrity_c_type.IntegrityCType>`
     - RSVP Class Types or C-Types - 4 INTEGRITY [*]_
   * - :class:`RSVP_TimeValuesCType <pcapkit.vendor.rsvp.time_values_c_type.TimeValuesCType>`
     - RSVP Class Types or C-Types - 5 TIME_VALUES [*]_
   * - :class:`RSVP_ErrorSpecCType <pcapkit.vendor.rsvp.error_spec_c_type.ErrorSpecCType>`
     - RSVP Class Types or C-Types - 6 ERROR_SPEC [*]_
   * - :class:`RSVP_ScopeCType <pcapkit.vendor.rsvp.scope_c_type.ScopeCType>`
     - RSVP Class Types or C-Types - 7 SCOPE [*]_
   * - :class:`RSVP_StyleCType <pcapkit.vendor.rsvp.style_c_type.StyleCType>`
     - RSVP Class Types or C-Types - 8 STYLE [*]_
   * - :class:`RSVP_FlowspecCType <pcapkit.vendor.rsvp.flowspec_c_type.FlowspecCType>`
     - RSVP Class Types or C-Types - 9 FLOWSPEC [*]_
   * - :class:`RSVP_FilterSpecCType <pcapkit.vendor.rsvp.filter_spec_c_type.FilterSpecCType>`
     - RSVP Class Types or C-Types - 10 FILTER_SPEC [*]_
   * - :class:`RSVP_SenderTemplateCType <pcapkit.vendor.rsvp.sender_template_c_type.SenderTemplateCType>`
     - RSVP Class Types or C-Types - 11 SENDER_TEMPLATE [*]_
   * - :class:`RSVP_SenderTspecCType <pcapkit.vendor.rsvp.sender_tspec_c_type.SenderTspecCType>`
     - RSVP Class Types or C-Types - 12 SENDER_TSPEC [*]_
   * - :class:`RSVP_AdspecCType <pcapkit.vendor.rsvp.adspec_c_type.AdspecCType>`
     - RSVP Class Types or C-Types - 13 ADSPEC [*]_
   * - :class:`RSVP_PolicyDataCType <pcapkit.vendor.rsvp.policy_data_c_type.PolicyDataCType>`
     - RSVP Class Types or C-Types - 14 POLICY_DATA [*]_
   * - :class:`RSVP_ResvConfirmCType <pcapkit.vendor.rsvp.resv_confirm_c_type.ResvConfirmCType>`
     - RSVP Class Types or C-Types - 15 RESV_CONFIRM [*]_

.. versionadded:: 1.13.0

RSVP Message Types
==================

.. module:: pcapkit.vendor.rsvp.message_type

Generates :class:`pcapkit.const.rsvp.message_type.MessageType`.

.. autoclass:: pcapkit.vendor.rsvp.message_type.MessageType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Names, Class Numbers, and Class Types
================================================

.. module:: pcapkit.vendor.rsvp.class_num

Generates :class:`pcapkit.const.rsvp.class_num.ClassNum`.

.. autoclass:: pcapkit.vendor.rsvp.class_num.ClassNum
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 1 SESSION
=======================================

.. module:: pcapkit.vendor.rsvp.session_c_type

Generates :class:`pcapkit.const.rsvp.session_c_type.SessionCType`.

.. autoclass:: pcapkit.vendor.rsvp.session_c_type.SessionCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 3 RSVP_HOP
========================================

.. module:: pcapkit.vendor.rsvp.rsvp_hop_c_type

Generates :class:`pcapkit.const.rsvp.rsvp_hop_c_type.RSVPHopCType`.

.. autoclass:: pcapkit.vendor.rsvp.rsvp_hop_c_type.RSVPHopCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 4 INTEGRITY
=========================================

.. module:: pcapkit.vendor.rsvp.integrity_c_type

Generates :class:`pcapkit.const.rsvp.integrity_c_type.IntegrityCType`.

.. autoclass:: pcapkit.vendor.rsvp.integrity_c_type.IntegrityCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 5 TIME_VALUES
===========================================

.. module:: pcapkit.vendor.rsvp.time_values_c_type

Generates :class:`pcapkit.const.rsvp.time_values_c_type.TimeValuesCType`.

.. autoclass:: pcapkit.vendor.rsvp.time_values_c_type.TimeValuesCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 6 ERROR_SPEC
==========================================

.. module:: pcapkit.vendor.rsvp.error_spec_c_type

Generates :class:`pcapkit.const.rsvp.error_spec_c_type.ErrorSpecCType`.

.. autoclass:: pcapkit.vendor.rsvp.error_spec_c_type.ErrorSpecCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 7 SCOPE
=====================================

.. module:: pcapkit.vendor.rsvp.scope_c_type

Generates :class:`pcapkit.const.rsvp.scope_c_type.ScopeCType`.

.. autoclass:: pcapkit.vendor.rsvp.scope_c_type.ScopeCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 8 STYLE
=====================================

.. module:: pcapkit.vendor.rsvp.style_c_type

Generates :class:`pcapkit.const.rsvp.style_c_type.StyleCType`.

.. autoclass:: pcapkit.vendor.rsvp.style_c_type.StyleCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 9 FLOWSPEC
========================================

.. module:: pcapkit.vendor.rsvp.flowspec_c_type

Generates :class:`pcapkit.const.rsvp.flowspec_c_type.FlowspecCType`.

.. autoclass:: pcapkit.vendor.rsvp.flowspec_c_type.FlowspecCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 10 FILTER_SPEC
============================================

.. module:: pcapkit.vendor.rsvp.filter_spec_c_type

Generates :class:`pcapkit.const.rsvp.filter_spec_c_type.FilterSpecCType`.

.. autoclass:: pcapkit.vendor.rsvp.filter_spec_c_type.FilterSpecCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 11 SENDER_TEMPLATE
================================================

.. module:: pcapkit.vendor.rsvp.sender_template_c_type

Generates :class:`pcapkit.const.rsvp.sender_template_c_type.SenderTemplateCType`.

.. autoclass:: pcapkit.vendor.rsvp.sender_template_c_type.SenderTemplateCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 12 SENDER_TSPEC
=============================================

.. module:: pcapkit.vendor.rsvp.sender_tspec_c_type

Generates :class:`pcapkit.const.rsvp.sender_tspec_c_type.SenderTspecCType`.

.. autoclass:: pcapkit.vendor.rsvp.sender_tspec_c_type.SenderTspecCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 13 ADSPEC
=======================================

.. module:: pcapkit.vendor.rsvp.adspec_c_type

Generates :class:`pcapkit.const.rsvp.adspec_c_type.AdspecCType`.

.. autoclass:: pcapkit.vendor.rsvp.adspec_c_type.AdspecCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 14 POLICY_DATA
============================================

.. module:: pcapkit.vendor.rsvp.policy_data_c_type

Generates :class:`pcapkit.const.rsvp.policy_data_c_type.PolicyDataCType`.

.. autoclass:: pcapkit.vendor.rsvp.policy_data_c_type.PolicyDataCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Class Types or C-Types - 15 RESV_CONFIRM
=============================================

.. module:: pcapkit.vendor.rsvp.resv_confirm_c_type

Generates :class:`pcapkit.const.rsvp.resv_confirm_c_type.ResvConfirmCType`.

.. autoclass:: pcapkit.vendor.rsvp.resv_confirm_c_type.ResvConfirmCType
   :members: FLAG, LINK
   :show-inheritance:

.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-2
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-4
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-6
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-7
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-8
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-9
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-10
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-11
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-12
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-13
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-14
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-15
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-16
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-17
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-18
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-19
