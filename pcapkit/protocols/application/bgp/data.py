# -*- coding: utf-8 -*-
"""data models for BGP protocol family

The messages past the header of BGP-2 (:rfc:`1163`) but the OPEN, which
:rfc:`1267` lays out alike; fields are named as section 4 names them.

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data

if TYPE_CHECKING:
    from pcapkit.const.bgpv2.error_code import ErrorCode as Enum_ErrorCode

__all__ = ['Message', 'Notification']


class Message(Data):
    """Data model for the message past a BGP-2 header."""


@info_final
class Notification(Message):
    """Data model for a NOTIFICATION message (:rfc:`1163#section-4.5`)."""

    #: Error code.
    code: 'Enum_ErrorCode'
    #: Error subcode, the member of the table of :attr:`code`'s subcodes where the
    #: RFC gives one, else an integer.
    subcode: 'int'
    #: Data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_ErrorCode', subcode: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
