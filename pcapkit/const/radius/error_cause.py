# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Values for RADIUS Attribute 101, Error-Cause Attribute
============================================================

.. module:: pcapkit.const.radius.error_cause

This module contains the constant enumeration for **Values for RADIUS Attribute 101, Error-Cause Attribute**,
which is automatically generated from :class:`pcapkit.vendor.radius.error_cause.ErrorCause`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ErrorCause']


class ErrorCause(EnumRegistry, IntEnum):
    """[ErrorCause] Values for RADIUS Attribute 101, Error-Cause Attribute"""

    #: Residual Session Context Removed [:rfc:`5176`]
    Residual_Session_Context_Removed = 201

    #: Invalid EAP Packet (Ignored) [:rfc:`5176`]
    Invalid_EAP_Packet = 202

    #: Unsupported Attribute [:rfc:`5176`]
    Unsupported_Attribute = 401

    #: Missing Attribute [:rfc:`5176`]
    Missing_Attribute = 402

    #: NAS Identification Mismatch [:rfc:`5176`]
    NAS_Identification_Mismatch = 403

    #: Invalid Request [:rfc:`5176`]
    Invalid_Request = 404

    #: Unsupported Service [:rfc:`5176`]
    Unsupported_Service = 405

    #: Unsupported Extension [:rfc:`5176`]
    Unsupported_Extension = 406

    #: Invalid Attribute Value [:rfc:`5176`]
    Invalid_Attribute_Value = 407

    #: Administratively Prohibited [:rfc:`5176`]
    Administratively_Prohibited = 501

    #: Request Not Routable (Proxy) [:rfc:`5176`]
    Request_Not_Routable = 502

    #: Session Context Not Found [:rfc:`5176`]
    Session_Context_Not_Found = 503

    #: Session Context Not Removable [:rfc:`5176`]
    Session_Context_Not_Removable = 504

    #: Other Proxy Processing Error [:rfc:`5176`]
    Other_Proxy_Processing_Error = 505

    #: Resources Unavailable [:rfc:`5176`]
    Resources_Unavailable = 506

    #: Request Initiated [:rfc:`5176`]
    Request_Initiated = 507

    #: Multiple Session Selection Unsupported [:rfc:`5176`]
    Multiple_Session_Selection_Unsupported = 508

    #: Location-Info-Required [:rfc:`5580`]
    Location_Info_Required = 509

    #: Response Too Big [:rfc:`7930`]
    Response_Too_Big = 601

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
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ErrorCause:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
