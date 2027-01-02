# -*- coding: utf-8 -*-
"""constants for Extensible Authentication Protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from pcapkit.const.eap.code import Code as Enum_Code
from pcapkit.const.eap.method_type import MethodType as Enum_MethodType

__all__ = ['EXPANDED_NAK', 'TEXT_RULES']

#: Vendor-Id and Vendor-Type of the Expanded Nak, which open its Type-Data
#: (:rfc:`3748#section-5.3.2`).
EXPANDED_NAK = b'\x00\x00\x00\x00\x00\x00\x03'

#: Rules of the text Types' Type-Data (:rfc:`3748#section-5`), by Type and Code:
#: ``message``, a displayable message, which is UTF-8 (:rfc:`3748#section-1.2`), or
#: ``prefix``, one up to its first null; ``unterminated``, ending in no null;
#: ``nonempty``, of an octet or more; and ``empty``, of none.
TEXT_RULES = {
    (Enum_MethodType.Identity, Enum_Code.Request): frozenset({'prefix'}),
    (Enum_MethodType.Identity, Enum_Code.Response): frozenset({'unterminated'}),
    (Enum_MethodType.Notification, Enum_Code.Request): frozenset({'message', 'unterminated', 'nonempty'}),
    (Enum_MethodType.Notification, Enum_Code.Response): frozenset({'empty'}),
    (Enum_MethodType.One_Time_Password, Enum_Code.Request): frozenset({'message', 'unterminated'}),
    (Enum_MethodType.One_Time_Password, Enum_Code.Response): frozenset({'unterminated'}),
    (Enum_MethodType.Generic_Token_Card, Enum_Code.Request): frozenset({'message', 'unterminated', 'nonempty'}),
}  # type: dict[tuple[Enum_MethodType | int, Enum_Code | int], frozenset[str]]
