====================
RSVP Vendor Crawlers
====================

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
   * - :class:`RSVP_ChallengeCType <pcapkit.vendor.rsvp.challenge_c_type.ChallengeCType>`
     - RSVP Class Types or C-Types - 64 CHALLENGE [*]_
   * - :class:`RSVP_ErrorCode <pcapkit.vendor.rsvp.error_code.ErrorCode>`
     - RSVP Error Codes and Globally-Defined Error Value Sub-Codes [*]_
   * - :class:`RSVP_AdmissionControlFailureSubCode <pcapkit.vendor.rsvp.admission_control_failure_sub_code.AdmissionControlFailureSubCode>`
     - RSVP Sub-Codes - 1 Admission Control Failure [*]_
   * - :class:`RSVP_PolicyControlFailureSubCode <pcapkit.vendor.rsvp.policy_control_failure_sub_code.PolicyControlFailureSubCode>`
     - RSVP Sub-Codes - 2 Policy Control Failure [*]_
   * - :class:`RSVP_TrafficControlErrorSubCode <pcapkit.vendor.rsvp.traffic_control_error_sub_code.TrafficControlErrorSubCode>`
     - RSVP Sub-Codes - 21 Traffic Control Error [*]_
   * - :class:`RSVP_RoutingProblemSubCode <pcapkit.vendor.rsvp.routing_problem_sub_code.RoutingProblemSubCode>`
     - RSVP Sub-Codes - 24 Routing Problem [*]_
   * - :class:`RSVP_NotifyErrorSubCode <pcapkit.vendor.rsvp.notify_error_sub_code.NotifyErrorSubCode>`
     - RSVP Sub-Codes - 25 Notify Error [*]_
   * - :class:`RSVP_DiffservErrorSubCode <pcapkit.vendor.rsvp.diffserv_error_sub_code.DiffservErrorSubCode>`
     - RSVP Sub-Codes - 27 Diffserv Error [*]_
   * - :class:`RSVP_DiffServAwareTEErrorSubCode <pcapkit.vendor.rsvp.diff_serv_aware_te_error_sub_code.DiffServAwareTEErrorSubCode>`
     - RSVP Sub-Codes - 28 Diff-Serv-aware TE Error [*]_
   * - :class:`RSVP_AlarmsSubCode <pcapkit.vendor.rsvp.alarms_sub_code.AlarmsSubCode>`
     - RSVP Sub-Codes - 31 Alarms [*]_
   * - :class:`RSVP_CallManagementSubCode <pcapkit.vendor.rsvp.call_management_sub_code.CallManagementSubCode>`
     - RSVP Sub-Codes - 32 Call Management [*]_
   * - :class:`RSVP_UserErrorSpecSubCode <pcapkit.vendor.rsvp.user_error_spec_sub_code.UserErrorSpecSubCode>`
     - RSVP Sub-Codes - 33 User Error Spec [*]_
   * - :class:`RSVP_RerouteSubCode <pcapkit.vendor.rsvp.reroute_sub_code.RerouteSubCode>`
     - RSVP Sub-Codes - 34 Reroute [*]_
   * - :class:`RSVP_HandoverProcedureFailureSubCode <pcapkit.vendor.rsvp.handover_procedure_failure_sub_code.HandoverProcedureFailureSubCode>`
     - RSVP Sub-Codes - 35 Handover Procedure Failure [*]_
   * - :class:`RSVP_RSVPOverMPLSProblemSubCode <pcapkit.vendor.rsvp.rsvp_over_mpls_problem_sub_code.RSVPOverMPLSProblemSubCode>`
     - RSVP Sub-Codes - 37 RSVP over MPLS Problem [*]_
   * - :class:`RSVP_LSPHierarchyIssueSubCode <pcapkit.vendor.rsvp.lsp_hierarchy_issue_sub_code.LSPHierarchyIssueSubCode>`
     - RSVP Sub-Codes - 38 LSP Hierarchy Issue [*]_
   * - :class:`RSVP_VCATCallManagementSubCode <pcapkit.vendor.rsvp.vcat_call_management_sub_code.VCATCallManagementSubCode>`
     - RSVP Sub-Codes - 39 VCAT Call Management [*]_
   * - :class:`RSVP_OAMProblemSubCode <pcapkit.vendor.rsvp.oam_problem_sub_code.OAMProblemSubCode>`
     - RSVP Sub-Codes - 40 OAM Problem [*]_
   * - :class:`RSVP_FRRBypassAssignmentErrorSubCode <pcapkit.vendor.rsvp.frr_bypass_assignment_error_sub_code.FRRBypassAssignmentErrorSubCode>`
     - RSVP Sub-Codes - 44 FRR Bypass Assignment Error [*]_
   * - :class:`RSVP_IntServService <pcapkit.vendor.rsvp.intserv_service.IntServService>`
     - Integrated Services Service Names [*]_
   * - :class:`RSVP_IntServParameter <pcapkit.vendor.rsvp.intserv_parameter.IntServParameter>`
     - Integrated Services Parameter Names [*]_
   * - :class:`RSVP_PType <pcapkit.vendor.rsvp.p_type.PType>`
     - RSVP Policy Elements (P-Types) [*]_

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

RSVP Class Types or C-Types - 64 CHALLENGE
==========================================

.. module:: pcapkit.vendor.rsvp.challenge_c_type

Generates :class:`pcapkit.const.rsvp.challenge_c_type.ChallengeCType`.

.. autoclass:: pcapkit.vendor.rsvp.challenge_c_type.ChallengeCType
   :members: FLAG, LINK
   :show-inheritance:

RSVP Error Codes and Globally-Defined Error Value Sub-Codes
===========================================================

.. module:: pcapkit.vendor.rsvp.error_code

Generates :class:`pcapkit.const.rsvp.error_code.ErrorCode`.

.. autoclass:: pcapkit.vendor.rsvp.error_code.ErrorCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 1 Admission Control Failure
============================================

.. module:: pcapkit.vendor.rsvp.admission_control_failure_sub_code

Generates :class:`pcapkit.const.rsvp.admission_control_failure_sub_code.AdmissionControlFailureSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.admission_control_failure_sub_code.AdmissionControlFailureSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 2 Policy Control Failure
=========================================

.. module:: pcapkit.vendor.rsvp.policy_control_failure_sub_code

Generates :class:`pcapkit.const.rsvp.policy_control_failure_sub_code.PolicyControlFailureSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.policy_control_failure_sub_code.PolicyControlFailureSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 21 Traffic Control Error
=========================================

.. module:: pcapkit.vendor.rsvp.traffic_control_error_sub_code

Generates :class:`pcapkit.const.rsvp.traffic_control_error_sub_code.TrafficControlErrorSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.traffic_control_error_sub_code.TrafficControlErrorSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 24 Routing Problem
===================================

.. module:: pcapkit.vendor.rsvp.routing_problem_sub_code

Generates :class:`pcapkit.const.rsvp.routing_problem_sub_code.RoutingProblemSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.routing_problem_sub_code.RoutingProblemSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 25 Notify Error
================================

.. module:: pcapkit.vendor.rsvp.notify_error_sub_code

Generates :class:`pcapkit.const.rsvp.notify_error_sub_code.NotifyErrorSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.notify_error_sub_code.NotifyErrorSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 27 Diffserv Error
==================================

.. module:: pcapkit.vendor.rsvp.diffserv_error_sub_code

Generates :class:`pcapkit.const.rsvp.diffserv_error_sub_code.DiffservErrorSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.diffserv_error_sub_code.DiffservErrorSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 28 Diff-Serv-aware TE Error
============================================

.. module:: pcapkit.vendor.rsvp.diff_serv_aware_te_error_sub_code

Generates :class:`pcapkit.const.rsvp.diff_serv_aware_te_error_sub_code.DiffServAwareTEErrorSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.diff_serv_aware_te_error_sub_code.DiffServAwareTEErrorSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 31 Alarms
==========================

.. module:: pcapkit.vendor.rsvp.alarms_sub_code

Generates :class:`pcapkit.const.rsvp.alarms_sub_code.AlarmsSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.alarms_sub_code.AlarmsSubCode
   :members: LINK, request, count, process
   :show-inheritance:

RSVP Sub-Codes - 32 Call Management
===================================

.. module:: pcapkit.vendor.rsvp.call_management_sub_code

Generates :class:`pcapkit.const.rsvp.call_management_sub_code.CallManagementSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.call_management_sub_code.CallManagementSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 33 User Error Spec
===================================

.. module:: pcapkit.vendor.rsvp.user_error_spec_sub_code

Generates :class:`pcapkit.const.rsvp.user_error_spec_sub_code.UserErrorSpecSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.user_error_spec_sub_code.UserErrorSpecSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 34 Reroute
===========================

.. module:: pcapkit.vendor.rsvp.reroute_sub_code

Generates :class:`pcapkit.const.rsvp.reroute_sub_code.RerouteSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.reroute_sub_code.RerouteSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 35 Handover Procedure Failure
==============================================

.. module:: pcapkit.vendor.rsvp.handover_procedure_failure_sub_code

Generates :class:`pcapkit.const.rsvp.handover_procedure_failure_sub_code.HandoverProcedureFailureSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.handover_procedure_failure_sub_code.HandoverProcedureFailureSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 37 RSVP over MPLS Problem
==========================================

.. module:: pcapkit.vendor.rsvp.rsvp_over_mpls_problem_sub_code

Generates :class:`pcapkit.const.rsvp.rsvp_over_mpls_problem_sub_code.RSVPOverMPLSProblemSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.rsvp_over_mpls_problem_sub_code.RSVPOverMPLSProblemSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 38 LSP Hierarchy Issue
=======================================

.. module:: pcapkit.vendor.rsvp.lsp_hierarchy_issue_sub_code

Generates :class:`pcapkit.const.rsvp.lsp_hierarchy_issue_sub_code.LSPHierarchyIssueSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.lsp_hierarchy_issue_sub_code.LSPHierarchyIssueSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 39 VCAT Call Management
========================================

.. module:: pcapkit.vendor.rsvp.vcat_call_management_sub_code

Generates :class:`pcapkit.const.rsvp.vcat_call_management_sub_code.VCATCallManagementSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.vcat_call_management_sub_code.VCATCallManagementSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 40 OAM Problem
===============================

.. module:: pcapkit.vendor.rsvp.oam_problem_sub_code

Generates :class:`pcapkit.const.rsvp.oam_problem_sub_code.OAMProblemSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.oam_problem_sub_code.OAMProblemSubCode
   :members: FLAG, LINK
   :show-inheritance:

RSVP Sub-Codes - 44 FRR Bypass Assignment Error
===============================================

.. module:: pcapkit.vendor.rsvp.frr_bypass_assignment_error_sub_code

Generates :class:`pcapkit.const.rsvp.frr_bypass_assignment_error_sub_code.FRRBypassAssignmentErrorSubCode`.

.. autoclass:: pcapkit.vendor.rsvp.frr_bypass_assignment_error_sub_code.FRRBypassAssignmentErrorSubCode
   :members: FLAG, LINK
   :show-inheritance:

Integrated Services Service Names
=================================

.. module:: pcapkit.vendor.rsvp.intserv_service

Generates :class:`pcapkit.const.rsvp.intserv_service.IntServService`.

.. autoclass:: pcapkit.vendor.rsvp.intserv_service.IntServService
   :members: FLAG, LINK
   :show-inheritance:

Integrated Services Parameter Names
===================================

.. module:: pcapkit.vendor.rsvp.intserv_parameter

Generates :class:`pcapkit.const.rsvp.intserv_parameter.IntServParameter`.

.. autoclass:: pcapkit.vendor.rsvp.intserv_parameter.IntServParameter
   :members: FLAG, LINK
   :show-inheritance:

RSVP Policy Elements (P-Types)
==============================

.. module:: pcapkit.vendor.rsvp.p_type

Generates :class:`pcapkit.const.rsvp.p_type.PType`.

.. autoclass:: pcapkit.vendor.rsvp.p_type.PType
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
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-47
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-99
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-100
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-101
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-103
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-104
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-105
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-106
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-107
.. [*] https://www.iana.org/assignments/ianaitualarmtc-mib/ianaitualarmtc-mib
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-109
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-110
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-111
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-112
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-114
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-115
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#errorsubcode39
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#error-code-40
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#error-code-44
.. [*] https://www.iana.org/assignments/integ-serv/integ-serv.xhtml#integ-serv-2
.. [*] https://www.iana.org/assignments/integ-serv/integ-serv.xhtml#integ-serv-4
.. [*] https://www.iana.org/assignments/cops-parameters/cops-parameters.xhtml#cops-parameters-19
