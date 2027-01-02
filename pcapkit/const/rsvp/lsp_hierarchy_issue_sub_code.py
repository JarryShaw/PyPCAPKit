# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Sub-Codes - 38 LSP Hierarchy Issue
=============================================

.. module:: pcapkit.const.rsvp.lsp_hierarchy_issue_sub_code

This module contains the constant enumeration for **RSVP Sub-Codes - 38 LSP Hierarchy Issue**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.lsp_hierarchy_issue_sub_code.LSPHierarchyIssueSubCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['LSPHierarchyIssueSubCode']


class LSPHierarchyIssueSubCode(EnumRegistry, IntEnum):
    """[LSPHierarchyIssueSubCode] RSVP Sub-Codes - 38 LSP Hierarchy Issue"""

    #: Link advertisement not supported [:rfc:`6107`]
    Link_advertisement_not_supported = 1

    #: Link advertisement not allowed by policy [:rfc:`6107`]
    Link_advertisement_not_allowed_by_policy = 2

    #: TE link creation not supported [:rfc:`6107`]
    TE_link_creation_not_supported = 3

    #: TE link creation not allowed by policy [:rfc:`6107`]
    TE_link_creation_not_allowed_by_policy = 4

    #: Routing adjacency creation not supported [:rfc:`6107`]
    Routing_adjacency_creation_not_supported = 5

    #: Routing adjacency creation not allowed by policy [:rfc:`6107`]
    Routing_adjacency_creation_not_allowed_by_policy = 6

    #: Bundle creation not supported [:rfc:`6107`]
    Bundle_creation_not_supported = 7

    #: Bundle creation not allowed by policy [:rfc:`6107`]
    Bundle_creation_not_allowed_by_policy = 8

    #: Hierarchical LSP not supported [:rfc:`6107`]
    Hierarchical_LSP_not_supported = 9

    #: LSP stitching not supported [:rfc:`6107`]
    LSP_stitching_not_supported = 10

    #: Link address type or family not supported [:rfc:`6107`]
    Link_address_type_or_family_not_supported = 11

    #: IGP instance unknown [:rfc:`6107`]
    IGP_instance_unknown = 12

    #: IGP instance advertisement not allowed by policy [:rfc:`6107`]
    IGP_instance_advertisement_not_allowed_by_policy = 13

    #: Component link identifier not valid [:rfc:`6107`]
    Component_link_identifier_not_valid = 14

    #: Unsupported component link identifier address      family [:rfc:`6107`]
    Unsupported_component_link_identifier_address_family = 15

    #: Component link identifier missing [:rfc:`6107`]
    Component_link_identifier_missing = 16

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`). Where :meth:`_missing_` leaves an
        in-range value unresolved, ``register`` may still mint one ``get``
        cannot find.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` fails that check. A
                :exc:`ValueError`, so an ``except ValueError`` caller is
                unaffected.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> LSPHierarchyIssueSubCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
