# -*- coding: utf-8 -*-
"""data models for RIPng protocol

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv6Address

    from pcapkit.const.rip.ripng_command import RIPngCommand

__all__ = ['RIPng', 'RTE']


@info_final
class RTE(Data):
    """Data model for a RIPng route table entry (:rfc:`2080#section-2.1`); a next
    hop one, its metric ``0xFF``, gives the next hop of the entries after it
    (:rfc:`2080#section-2.1.1`)."""

    #: IPv6 prefix, or next hop address.
    prefix: 'IPv6Address'
    #: Route Tag.
    route_tag: 'int'
    #: Prefix Length.
    prefix_len: 'int'
    #: Metric.
    metric: 'int'

    if TYPE_CHECKING:
        def __init__(self, prefix: 'IPv6Address', route_tag: 'int', prefix_len: 'int', metric: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class RIPng(Protocol):
    """Data model for a RIPng message (:rfc:`2080#section-2.1`)."""

    #: Command.
    command: 'RIPngCommand'
    #: Version, ``1``.
    version: 'int'
    #: Must be zero, the two octets after the Version.
    reserved: 'int'
    #: Route table entries.
    entries: 'tuple[RTE, ...]'

    if TYPE_CHECKING:
        def __init__(self, command: 'RIPngCommand', version: 'int', reserved: 'int',
                     entries: 'tuple[RTE, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
