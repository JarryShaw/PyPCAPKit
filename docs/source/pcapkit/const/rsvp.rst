==========================
RSVP Constant Enumerations
==========================

.. module:: pcapkit.const.rsvp

.. list-table::

   * - :class:`RSVP_MessageType <pcapkit.const.rsvp.message_type.MessageType>`
     - RSVP Message Types [*]_
   * - :class:`RSVP_ClassNum <pcapkit.const.rsvp.class_num.ClassNum>`
     - RSVP Class Names, Class Numbers, and Class Types [*]_
   * - :class:`RSVP_SessionCType <pcapkit.const.rsvp.session_c_type.SessionCType>`
     - RSVP Class Types or C-Types - 1 SESSION [*]_
   * - :class:`RSVP_RSVPHopCType <pcapkit.const.rsvp.rsvp_hop_c_type.RSVPHopCType>`
     - RSVP Class Types or C-Types - 3 RSVP_HOP [*]_
   * - :class:`RSVP_IntegrityCType <pcapkit.const.rsvp.integrity_c_type.IntegrityCType>`
     - RSVP Class Types or C-Types - 4 INTEGRITY [*]_
   * - :class:`RSVP_TimeValuesCType <pcapkit.const.rsvp.time_values_c_type.TimeValuesCType>`
     - RSVP Class Types or C-Types - 5 TIME_VALUES [*]_
   * - :class:`RSVP_ErrorSpecCType <pcapkit.const.rsvp.error_spec_c_type.ErrorSpecCType>`
     - RSVP Class Types or C-Types - 6 ERROR_SPEC [*]_
   * - :class:`RSVP_ScopeCType <pcapkit.const.rsvp.scope_c_type.ScopeCType>`
     - RSVP Class Types or C-Types - 7 SCOPE [*]_
   * - :class:`RSVP_StyleCType <pcapkit.const.rsvp.style_c_type.StyleCType>`
     - RSVP Class Types or C-Types - 8 STYLE [*]_
   * - :class:`RSVP_FlowspecCType <pcapkit.const.rsvp.flowspec_c_type.FlowspecCType>`
     - RSVP Class Types or C-Types - 9 FLOWSPEC [*]_
   * - :class:`RSVP_FilterSpecCType <pcapkit.const.rsvp.filter_spec_c_type.FilterSpecCType>`
     - RSVP Class Types or C-Types - 10 FILTER_SPEC [*]_
   * - :class:`RSVP_SenderTemplateCType <pcapkit.const.rsvp.sender_template_c_type.SenderTemplateCType>`
     - RSVP Class Types or C-Types - 11 SENDER_TEMPLATE [*]_
   * - :class:`RSVP_SenderTspecCType <pcapkit.const.rsvp.sender_tspec_c_type.SenderTspecCType>`
     - RSVP Class Types or C-Types - 12 SENDER_TSPEC [*]_
   * - :class:`RSVP_AdspecCType <pcapkit.const.rsvp.adspec_c_type.AdspecCType>`
     - RSVP Class Types or C-Types - 13 ADSPEC [*]_
   * - :class:`RSVP_PolicyDataCType <pcapkit.const.rsvp.policy_data_c_type.PolicyDataCType>`
     - RSVP Class Types or C-Types - 14 POLICY_DATA [*]_
   * - :class:`RSVP_ResvConfirmCType <pcapkit.const.rsvp.resv_confirm_c_type.ResvConfirmCType>`
     - RSVP Class Types or C-Types - 15 RESV_CONFIRM [*]_
   * - :class:`RSVP_ChallengeCType <pcapkit.const.rsvp.challenge_c_type.ChallengeCType>`
     - RSVP Class Types or C-Types - 64 CHALLENGE [*]_
   * - :class:`RSVP_ErrorCode <pcapkit.const.rsvp.error_code.ErrorCode>`
     - RSVP Error Codes and Globally-Defined Error Value Sub-Codes [*]_
   * - :class:`RSVP_AdmissionControlFailureSubCode <pcapkit.const.rsvp.admission_control_failure_sub_code.AdmissionControlFailureSubCode>`
     - RSVP Sub-Codes - 1 Admission Control Failure [*]_
   * - :class:`RSVP_PolicyControlFailureSubCode <pcapkit.const.rsvp.policy_control_failure_sub_code.PolicyControlFailureSubCode>`
     - RSVP Sub-Codes - 2 Policy Control Failure [*]_
   * - :class:`RSVP_TrafficControlErrorSubCode <pcapkit.const.rsvp.traffic_control_error_sub_code.TrafficControlErrorSubCode>`
     - RSVP Sub-Codes - 21 Traffic Control Error [*]_
   * - :class:`RSVP_RoutingProblemSubCode <pcapkit.const.rsvp.routing_problem_sub_code.RoutingProblemSubCode>`
     - RSVP Sub-Codes - 24 Routing Problem [*]_
   * - :class:`RSVP_NotifyErrorSubCode <pcapkit.const.rsvp.notify_error_sub_code.NotifyErrorSubCode>`
     - RSVP Sub-Codes - 25 Notify Error [*]_
   * - :class:`RSVP_DiffservErrorSubCode <pcapkit.const.rsvp.diffserv_error_sub_code.DiffservErrorSubCode>`
     - RSVP Sub-Codes - 27 Diffserv Error [*]_
   * - :class:`RSVP_DiffServAwareTEErrorSubCode <pcapkit.const.rsvp.diff_serv_aware_te_error_sub_code.DiffServAwareTEErrorSubCode>`
     - RSVP Sub-Codes - 28 Diff-Serv-aware TE Error [*]_
   * - :class:`RSVP_AlarmsSubCode <pcapkit.const.rsvp.alarms_sub_code.AlarmsSubCode>`
     - RSVP Sub-Codes - 31 Alarms [*]_
   * - :class:`RSVP_CallManagementSubCode <pcapkit.const.rsvp.call_management_sub_code.CallManagementSubCode>`
     - RSVP Sub-Codes - 32 Call Management [*]_
   * - :class:`RSVP_UserErrorSpecSubCode <pcapkit.const.rsvp.user_error_spec_sub_code.UserErrorSpecSubCode>`
     - RSVP Sub-Codes - 33 User Error Spec [*]_
   * - :class:`RSVP_RerouteSubCode <pcapkit.const.rsvp.reroute_sub_code.RerouteSubCode>`
     - RSVP Sub-Codes - 34 Reroute [*]_
   * - :class:`RSVP_HandoverProcedureFailureSubCode <pcapkit.const.rsvp.handover_procedure_failure_sub_code.HandoverProcedureFailureSubCode>`
     - RSVP Sub-Codes - 35 Handover Procedure Failure [*]_
   * - :class:`RSVP_RSVPOverMPLSProblemSubCode <pcapkit.const.rsvp.rsvp_over_mpls_problem_sub_code.RSVPOverMPLSProblemSubCode>`
     - RSVP Sub-Codes - 37 RSVP over MPLS Problem [*]_
   * - :class:`RSVP_LSPHierarchyIssueSubCode <pcapkit.const.rsvp.lsp_hierarchy_issue_sub_code.LSPHierarchyIssueSubCode>`
     - RSVP Sub-Codes - 38 LSP Hierarchy Issue [*]_
   * - :class:`RSVP_VCATCallManagementSubCode <pcapkit.const.rsvp.vcat_call_management_sub_code.VCATCallManagementSubCode>`
     - RSVP Sub-Codes - 39 VCAT Call Management [*]_
   * - :class:`RSVP_OAMProblemSubCode <pcapkit.const.rsvp.oam_problem_sub_code.OAMProblemSubCode>`
     - RSVP Sub-Codes - 40 OAM Problem [*]_
   * - :class:`RSVP_FRRBypassAssignmentErrorSubCode <pcapkit.const.rsvp.frr_bypass_assignment_error_sub_code.FRRBypassAssignmentErrorSubCode>`
     - RSVP Sub-Codes - 44 FRR Bypass Assignment Error [*]_
   * - :class:`RSVP_IntServService <pcapkit.const.rsvp.intserv_service.IntServService>`
     - Integrated Services Service Names [*]_
   * - :class:`RSVP_IntServParameter <pcapkit.const.rsvp.intserv_parameter.IntServParameter>`
     - Integrated Services Parameter Names [*]_
   * - :class:`RSVP_PType <pcapkit.const.rsvp.p_type.PType>`
     - RSVP Policy Elements (P-Types) [*]_

.. versionadded:: 1.13.0

RSVP Message Types
==================

.. module:: pcapkit.const.rsvp.message_type

Generated from :class:`pcapkit.vendor.rsvp.message_type.MessageType`.

.. autoclass:: pcapkit.const.rsvp.message_type.MessageType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Names, Class Numbers, and Class Types
================================================

.. module:: pcapkit.const.rsvp.class_num

Generated from :class:`pcapkit.vendor.rsvp.class_num.ClassNum`.

.. autoclass:: pcapkit.const.rsvp.class_num.ClassNum
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 1 SESSION
=======================================

.. module:: pcapkit.const.rsvp.session_c_type

Generated from :class:`pcapkit.vendor.rsvp.session_c_type.SessionCType`.

.. autoclass:: pcapkit.const.rsvp.session_c_type.SessionCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 3 RSVP_HOP
========================================

.. module:: pcapkit.const.rsvp.rsvp_hop_c_type

Generated from :class:`pcapkit.vendor.rsvp.rsvp_hop_c_type.RSVPHopCType`.

.. autoclass:: pcapkit.const.rsvp.rsvp_hop_c_type.RSVPHopCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 4 INTEGRITY
=========================================

.. module:: pcapkit.const.rsvp.integrity_c_type

Generated from :class:`pcapkit.vendor.rsvp.integrity_c_type.IntegrityCType`.

.. autoclass:: pcapkit.const.rsvp.integrity_c_type.IntegrityCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 5 TIME_VALUES
===========================================

.. module:: pcapkit.const.rsvp.time_values_c_type

Generated from :class:`pcapkit.vendor.rsvp.time_values_c_type.TimeValuesCType`.

.. autoclass:: pcapkit.const.rsvp.time_values_c_type.TimeValuesCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 6 ERROR_SPEC
==========================================

.. module:: pcapkit.const.rsvp.error_spec_c_type

Generated from :class:`pcapkit.vendor.rsvp.error_spec_c_type.ErrorSpecCType`.

.. autoclass:: pcapkit.const.rsvp.error_spec_c_type.ErrorSpecCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 7 SCOPE
=====================================

.. module:: pcapkit.const.rsvp.scope_c_type

Generated from :class:`pcapkit.vendor.rsvp.scope_c_type.ScopeCType`.

.. autoclass:: pcapkit.const.rsvp.scope_c_type.ScopeCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 8 STYLE
=====================================

.. module:: pcapkit.const.rsvp.style_c_type

Generated from :class:`pcapkit.vendor.rsvp.style_c_type.StyleCType`.

.. autoclass:: pcapkit.const.rsvp.style_c_type.StyleCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 9 FLOWSPEC
========================================

.. module:: pcapkit.const.rsvp.flowspec_c_type

Generated from :class:`pcapkit.vendor.rsvp.flowspec_c_type.FlowspecCType`.

.. autoclass:: pcapkit.const.rsvp.flowspec_c_type.FlowspecCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 10 FILTER_SPEC
============================================

.. module:: pcapkit.const.rsvp.filter_spec_c_type

Generated from :class:`pcapkit.vendor.rsvp.filter_spec_c_type.FilterSpecCType`.

.. autoclass:: pcapkit.const.rsvp.filter_spec_c_type.FilterSpecCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 11 SENDER_TEMPLATE
================================================

.. module:: pcapkit.const.rsvp.sender_template_c_type

Generated from :class:`pcapkit.vendor.rsvp.sender_template_c_type.SenderTemplateCType`.

.. autoclass:: pcapkit.const.rsvp.sender_template_c_type.SenderTemplateCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 12 SENDER_TSPEC
=============================================

.. module:: pcapkit.const.rsvp.sender_tspec_c_type

Generated from :class:`pcapkit.vendor.rsvp.sender_tspec_c_type.SenderTspecCType`.

.. autoclass:: pcapkit.const.rsvp.sender_tspec_c_type.SenderTspecCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 13 ADSPEC
=======================================

.. module:: pcapkit.const.rsvp.adspec_c_type

Generated from :class:`pcapkit.vendor.rsvp.adspec_c_type.AdspecCType`.

.. autoclass:: pcapkit.const.rsvp.adspec_c_type.AdspecCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 14 POLICY_DATA
============================================

.. module:: pcapkit.const.rsvp.policy_data_c_type

Generated from :class:`pcapkit.vendor.rsvp.policy_data_c_type.PolicyDataCType`.

.. autoclass:: pcapkit.const.rsvp.policy_data_c_type.PolicyDataCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 15 RESV_CONFIRM
=============================================

.. module:: pcapkit.const.rsvp.resv_confirm_c_type

Generated from :class:`pcapkit.vendor.rsvp.resv_confirm_c_type.ResvConfirmCType`.

.. autoclass:: pcapkit.const.rsvp.resv_confirm_c_type.ResvConfirmCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Class Types or C-Types - 64 CHALLENGE
==========================================

.. module:: pcapkit.const.rsvp.challenge_c_type

Generated from :class:`pcapkit.vendor.rsvp.challenge_c_type.ChallengeCType`.

.. autoclass:: pcapkit.const.rsvp.challenge_c_type.ChallengeCType
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Error Codes and Globally-Defined Error Value Sub-Codes
===========================================================

.. module:: pcapkit.const.rsvp.error_code

Generated from :class:`pcapkit.vendor.rsvp.error_code.ErrorCode`.

.. autoclass:: pcapkit.const.rsvp.error_code.ErrorCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 1 Admission Control Failure
============================================

.. module:: pcapkit.const.rsvp.admission_control_failure_sub_code

Generated from :class:`pcapkit.vendor.rsvp.admission_control_failure_sub_code.AdmissionControlFailureSubCode`.

.. autoclass:: pcapkit.const.rsvp.admission_control_failure_sub_code.AdmissionControlFailureSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 2 Policy Control Failure
=========================================

.. module:: pcapkit.const.rsvp.policy_control_failure_sub_code

Generated from :class:`pcapkit.vendor.rsvp.policy_control_failure_sub_code.PolicyControlFailureSubCode`.

.. autoclass:: pcapkit.const.rsvp.policy_control_failure_sub_code.PolicyControlFailureSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 21 Traffic Control Error
=========================================

.. module:: pcapkit.const.rsvp.traffic_control_error_sub_code

Generated from :class:`pcapkit.vendor.rsvp.traffic_control_error_sub_code.TrafficControlErrorSubCode`.

.. autoclass:: pcapkit.const.rsvp.traffic_control_error_sub_code.TrafficControlErrorSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 24 Routing Problem
===================================

.. module:: pcapkit.const.rsvp.routing_problem_sub_code

Generated from :class:`pcapkit.vendor.rsvp.routing_problem_sub_code.RoutingProblemSubCode`.

.. autoclass:: pcapkit.const.rsvp.routing_problem_sub_code.RoutingProblemSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 25 Notify Error
================================

.. module:: pcapkit.const.rsvp.notify_error_sub_code

Generated from :class:`pcapkit.vendor.rsvp.notify_error_sub_code.NotifyErrorSubCode`.

.. autoclass:: pcapkit.const.rsvp.notify_error_sub_code.NotifyErrorSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 27 Diffserv Error
==================================

.. module:: pcapkit.const.rsvp.diffserv_error_sub_code

Generated from :class:`pcapkit.vendor.rsvp.diffserv_error_sub_code.DiffservErrorSubCode`.

.. autoclass:: pcapkit.const.rsvp.diffserv_error_sub_code.DiffservErrorSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 28 Diff-Serv-aware TE Error
============================================

.. module:: pcapkit.const.rsvp.diff_serv_aware_te_error_sub_code

Generated from :class:`pcapkit.vendor.rsvp.diff_serv_aware_te_error_sub_code.DiffServAwareTEErrorSubCode`.

.. autoclass:: pcapkit.const.rsvp.diff_serv_aware_te_error_sub_code.DiffServAwareTEErrorSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 31 Alarms
==========================

.. module:: pcapkit.const.rsvp.alarms_sub_code

Generated from :class:`pcapkit.vendor.rsvp.alarms_sub_code.AlarmsSubCode`.

.. autoclass:: pcapkit.const.rsvp.alarms_sub_code.AlarmsSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 32 Call Management
===================================

.. module:: pcapkit.const.rsvp.call_management_sub_code

Generated from :class:`pcapkit.vendor.rsvp.call_management_sub_code.CallManagementSubCode`.

.. autoclass:: pcapkit.const.rsvp.call_management_sub_code.CallManagementSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 33 User Error Spec
===================================

.. module:: pcapkit.const.rsvp.user_error_spec_sub_code

Generated from :class:`pcapkit.vendor.rsvp.user_error_spec_sub_code.UserErrorSpecSubCode`.

.. autoclass:: pcapkit.const.rsvp.user_error_spec_sub_code.UserErrorSpecSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 34 Reroute
===========================

.. module:: pcapkit.const.rsvp.reroute_sub_code

Generated from :class:`pcapkit.vendor.rsvp.reroute_sub_code.RerouteSubCode`.

.. autoclass:: pcapkit.const.rsvp.reroute_sub_code.RerouteSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 35 Handover Procedure Failure
==============================================

.. module:: pcapkit.const.rsvp.handover_procedure_failure_sub_code

Generated from :class:`pcapkit.vendor.rsvp.handover_procedure_failure_sub_code.HandoverProcedureFailureSubCode`.

.. autoclass:: pcapkit.const.rsvp.handover_procedure_failure_sub_code.HandoverProcedureFailureSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 37 RSVP over MPLS Problem
==========================================

.. module:: pcapkit.const.rsvp.rsvp_over_mpls_problem_sub_code

Generated from :class:`pcapkit.vendor.rsvp.rsvp_over_mpls_problem_sub_code.RSVPOverMPLSProblemSubCode`.

.. autoclass:: pcapkit.const.rsvp.rsvp_over_mpls_problem_sub_code.RSVPOverMPLSProblemSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 38 LSP Hierarchy Issue
=======================================

.. module:: pcapkit.const.rsvp.lsp_hierarchy_issue_sub_code

Generated from :class:`pcapkit.vendor.rsvp.lsp_hierarchy_issue_sub_code.LSPHierarchyIssueSubCode`.

.. autoclass:: pcapkit.const.rsvp.lsp_hierarchy_issue_sub_code.LSPHierarchyIssueSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 39 VCAT Call Management
========================================

.. module:: pcapkit.const.rsvp.vcat_call_management_sub_code

Generated from :class:`pcapkit.vendor.rsvp.vcat_call_management_sub_code.VCATCallManagementSubCode`.

.. autoclass:: pcapkit.const.rsvp.vcat_call_management_sub_code.VCATCallManagementSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 40 OAM Problem
===============================

.. module:: pcapkit.const.rsvp.oam_problem_sub_code

Generated from :class:`pcapkit.vendor.rsvp.oam_problem_sub_code.OAMProblemSubCode`.

.. autoclass:: pcapkit.const.rsvp.oam_problem_sub_code.OAMProblemSubCode
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Sub-Codes - 44 FRR Bypass Assignment Error
===============================================

.. module:: pcapkit.const.rsvp.frr_bypass_assignment_error_sub_code

Generated from :class:`pcapkit.vendor.rsvp.frr_bypass_assignment_error_sub_code.FRRBypassAssignmentErrorSubCode`.

.. autoclass:: pcapkit.const.rsvp.frr_bypass_assignment_error_sub_code.FRRBypassAssignmentErrorSubCode
   :members:
   :undoc-members:
   :show-inheritance:

Integrated Services Service Names
=================================

.. module:: pcapkit.const.rsvp.intserv_service

Generated from :class:`pcapkit.vendor.rsvp.intserv_service.IntServService`.

.. autoclass:: pcapkit.const.rsvp.intserv_service.IntServService
   :members:
   :undoc-members:
   :show-inheritance:

Integrated Services Parameter Names
===================================

.. module:: pcapkit.const.rsvp.intserv_parameter

Generated from :class:`pcapkit.vendor.rsvp.intserv_parameter.IntServParameter`.

.. autoclass:: pcapkit.const.rsvp.intserv_parameter.IntServParameter
   :members:
   :undoc-members:
   :show-inheritance:

RSVP Policy Elements (P-Types)
==============================

.. module:: pcapkit.const.rsvp.p_type

Generated from :class:`pcapkit.vendor.rsvp.p_type.PType`.

.. autoclass:: pcapkit.const.rsvp.p_type.PType
   :members:
   :undoc-members:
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
