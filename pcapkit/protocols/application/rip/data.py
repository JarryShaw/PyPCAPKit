# -*- coding: utf-8 -*-
"""data models shared by the RIP protocol family

The headers below extend the header of RIPv1 and RIPv2 alike, so
:class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1` and
:class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2` share them.

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data

__all__ = ['Trigger', 'UpdateRequest', 'Update']


@info_final
class Trigger(Data):
    """Data model for the octets a Triggered Response or Triggered Acknowledgement
    adds to the header (:rfc:`1582` Section 3)."""

    #: Sequence Number.
    sequence: 'int'
    #: Fragment Number.
    fragment: 'int'
    #: Number of Fragments.
    fragments: 'int'

    if TYPE_CHECKING:
        def __init__(self, sequence: 'int', fragment: 'int', fragments: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class UpdateRequest(Data):
    """Data model for the octets an Update Request adds to the header
    (:rfc:`2091` Section 5.1)."""

    #: Version of the update header.
    version: 'int'
    #: Must be zero, three octets.
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Update(Data):
    """Data model for the octets an Update Response or Update Acknowledge adds to
    the header (:rfc:`2091` Section 5.1)."""

    #: Version of the update header.
    version: 'int'
    #: Flush flag, ``1`` for a full update and ``0`` otherwise.
    flush: 'int'
    #: Sequence Number.
    sequence: 'int'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', flush: 'int', sequence: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
