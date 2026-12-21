# -*- coding: utf-8 -*-
"""CGA Parameters Data Models
================================

.. module:: pcapkit.corekit.cga.data

:mod:`pcapkit.corekit.cga.data` contains the data models of the CGA Parameters
data structure [:rfc:`3972#section-3`] and of its extension fields
[:rfc:`4581`].

.. versionadded:: 1.13.0

   Moved here from :mod:`pcapkit.protocols.internet.mh.data` (:issue:`4111`).

"""
from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data

if TYPE_CHECKING:
    from pcapkit.const.mh.cga_extension import CGAExtension as Enum_CGAExtension
    from pcapkit.corekit.infoclass import OrderedMultiInfo
    from pcapkit.corekit.multidict import OrderedMultiDict

__all__ = [
    'CGAParameter',

    'CGAExtension',
    'UnknownExtension', 'MultiPrefixExtension', 'ExperimentalExtension',
]


class CGAExtension(Data):
    """Data model for CGA extension."""

    #: Extension type.
    type: 'Enum_CGAExtension'
    #: Extension length.
    length: 'int'


@info_final
class UnknownExtension(CGAExtension):
    """Data model for unknown CGA extensions."""

    #: Extension data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CGAExtension', length: 'int', data: 'bytes') -> 'None': ...


@info_final
class ExperimentalExtension(CGAExtension):
    """Data model for experimental CGA extensions.

    :rfc:`4581#section-3` assigns the three experimental extension types but
    gives their extension data no structure at all, so :attr:`data` is opaque by
    specification rather than merely undecoded.
    """

    #: Extension data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CGAExtension', length: 'int', data: 'bytes') -> 'None': ...


@info_final
class MultiPrefixExtension(CGAExtension):
    """Data model for Multi-Prefix CGA extension.

    .. versionchanged:: 1.5.0

       New required field ``reserved`` (:issue:`1418`).

    """

    #: P flag. Set if a public key is included in the Public Key field of
    #: the CGA Parameter Data Structure, reset otherwise.
    flag: 'bool'
    #: Reserved bits, i.e. the 31 bits after the ``P`` flag.
    reserved: 'int'
    #: Prefixes.
    prefixes: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CGAExtension', length: 'int', flag: 'bool', reserved: 'int',
                     prefixes: 'tuple[int, ...]') -> 'None': ...


@info_final
class CGAParameter(Data):
    """Data model for CGA parameter.

    .. versionchanged:: 1.5.0

       ``extensions`` is an immutable
       :class:`~pcapkit.corekit.infoclass.OrderedMultiInfo` rather than an
       :class:`~pcapkit.corekit.multidict.OrderedMultiDict` (:issue:`1484`).

    .. versionchanged:: 1.13.0

       ``modifier`` is an :class:`int` rather than a
       :class:`~pcapkit.const.mh.cga_type.CGAType` member (:issue:`4112`).

    """

    #: Modifier, a 128-bit unsigned integer.
    modifier: 'int'
    #: Subnet prefix.
    prefix: 'int'
    #: Collision count.
    collision_count: 'int'
    #: Public key (ASN.1 encoded).
    public_key: 'bytes'
    #: Extension fields.
    extensions: 'OrderedMultiInfo[Enum_CGAExtension, CGAExtension]'

    if TYPE_CHECKING:
        def __init__(self, modifier: 'int', prefix: 'int', collision_count: 'int', public_key: 'bytes',
                     extensions: 'OrderedMultiDict[Enum_CGAExtension, CGAExtension]') -> 'None': ...
