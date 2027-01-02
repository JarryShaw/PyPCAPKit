# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 38 LSP Hierarchy Issue
=============================================

.. module:: pcapkit.vendor.rsvp.lsp_hierarchy_issue_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 38 LSP Hierarchy
Issue**, which is automatically generating
:class:`pcapkit.const.rsvp.lsp_hierarchy_issue_sub_code.LSPHierarchyIssueSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['LSPHierarchyIssueSubCode']


class LSPHierarchyIssueSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 38 LSP Hierarchy Issue"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-115.csv'


if __name__ == '__main__':
    LSPHierarchyIssueSubCode()
