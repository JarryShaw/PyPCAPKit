# -*- coding: utf-8 -*-
"""data models for Shim6 protocol

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from typing import Optional

    from pcapkit.const.reg.transtype import TransType

__all__ = ['Shim6', 'Option']


@info_final
class Option(Data):
    """Data model for a Shim6 option (:rfc:`5533#section-5.15`)."""

    #: Option Type, 15 bits.
    type: 'int'
    #: Critical (``C``) bit.
    critical: 'bool'
    #: Length of the contents, in octets.
    length: 'int'
    #: Contents.
    data: 'bytes'
    #: Padding to an 8-octet boundary, as on the wire.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', critical: 'bool', length: 'int', data: 'bytes', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin,line-too-long


@info_final
class Shim6(Protocol):
    """Data model for Shim6 headers (:rfc:`5533#section-5`).

    A payload extension header, with :attr:`p` set, holds :attr:`context_tag`
    alone. A control message holds :attr:`type`, :attr:`specific`, :attr:`s`,
    :attr:`checksum`, :attr:`fields` and :attr:`options`, and the context tag
    where its type carries one.

    """

    #: Next header. :data:`None` where the declared length overran what remained
    #: and the walk stopped.
    next: 'Optional[TransType]'
    #: Next header as declared on the wire.
    declared_next: 'TransType'
    #: Hdr Ext Len, as on the wire.
    len: 'int'
    #: Length of this header, in octets, as consumed.
    length: 'int'
    #: Octets after the two fixed ones, as consumed.
    data: 'bytes'
    #: Whether the P bit is set, making a payload extension header rather than a control message.
    p: 'bool'
    #: Receiver Context Tag of a payload extension header, or the context tag a
    #: control message's fixed part opens with; :data:`None` where there is none.
    context_tag: 'Optional[int]'
    #: R bit ahead of a control message's context tag; :data:`None` where there is none.
    r: 'Optional[bool]'
    #: Control message Type, 7 bits; :data:`None` for a payload extension header.
    type: 'Optional[int]'
    #: Type-specific bits of a control message's fourth octet.
    specific: 'Optional[int]'
    #: S bit, which tells a Shim6 control message from a HIP one.
    s: 'Optional[bool]'
    #: Checksum of a control message.
    checksum: 'Optional[bytes]'
    #: Octets of the fixed part past the context tag, or past the Checksum where
    #: there is none, or the rest of a header with no options.
    fields: 'bytes'
    #: Options of a control message.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, next: 'Optional[TransType]', declared_next: 'TransType', len: 'int', length: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin,line-too-long
                     data: 'bytes', p: 'bool', context_tag: 'Optional[int]', r: 'Optional[bool]',
                     type: 'Optional[int]', specific: 'Optional[int]', s: 'Optional[bool]',
                     checksum: 'Optional[bytes]', fields: 'bytes', options: 'tuple[Option, ...]') -> 'None': ...
