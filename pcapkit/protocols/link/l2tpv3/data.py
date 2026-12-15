# -*- coding: utf-8 -*-
"""data models for L2TPv3 protocol

.. versionadded:: 1.12.0

"""

# NOTE: ``Optional`` is imported at run time so that ``from_dict`` can resolve the
# nested annotation below and rebuild it as its own class.
from typing import TYPE_CHECKING, Optional  # pylint: disable=unused-import

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from pcapkit.const.l2tp.type import Type

__all__ = ['L2TPv3', 'Flags', 'Sublayer']


@info_final
class Flags(Data):
    """Data model for the flags of an L2TPv3 control message (:rfc:`3931#section-3.2.1`).

    :rfc:`3931` has all three set; a clear one is read by what it says.

    """

    #: Type (``T``). Over UDP it makes the message a control message; over IP the
    #: zero Session ID does, whatever ``T`` says (:rfc:`3931#section-4.1.1.2`).
    type: 'Type'
    #: Length bit (``L``), whether :attr:`L2TPv3.length` is present.
    len: 'bool'
    #: Sequence bit (``S``), whether :attr:`L2TPv3.ns` and :attr:`L2TPv3.nr` are
    #: present.
    seq: 'bool'

    if TYPE_CHECKING:
        def __init__(self, type: 'Type', len: 'bool', seq: 'bool') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,redefined-builtin,multiple-statements


@info_final
class Sublayer(Data):
    """Data model for the Default L2-Specific Sublayer (:rfc:`3931#section-4.6`)."""

    #: Sequence bit (``S``), whether :attr:`number` holds a valid sequence number.
    seq: 'bool'
    #: Sequence Number, a 24-bit counter; undefined, and to be ignored, without
    #: :attr:`seq`.
    number: 'int'
    #: Bits 0 and 2 to 7, in their on-wire positions within the first octet (i.e.
    #: masked by ``0xBF``), undecoded. :rfc:`3931` reserves them; IANA's Default
    #: L2-Specific Sublayer Bits registry has since assigned bit 0 to VCCV
    #: (:rfc:`5085`) and bits 2 and 3 to fragmentation (:rfc:`4623`).
    flags: 'int'

    if TYPE_CHECKING:
        def __init__(self, seq: 'bool', number: 'int', flags: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class L2TPv3(Protocol):
    """Data model for L2TPv3 message."""

    #: Whether the message is over UDP (:rfc:`3931#section-4.1.2`), rather than
    #: directly over IP (:rfc:`3931#section-4.1.1`).
    udp: 'bool'
    #: Type. Over IP, control where the Session ID is zero
    #: (:rfc:`3931#section-4.1.1.2`); over UDP, as the ``T`` bit says.
    type: 'Type'
    #: Flags of a control message; :data:`None` for a data message.
    flags: 'Optional[Flags]'
    #: Version, ``3``. A data message over IP carries no ``Ver`` field.
    version: 'int'
    #: Reserved bits of the first word, in their on-wire positions. Of a control
    #: message, bits 2, 3 and 5 to 11 (i.e. masked by ``0x37F0``); of a data message
    #: over UDP, bits 1 to 11 (``0x7FF0``). :rfc:`3931` has them "set to 0 on
    #: outgoing messages and ignored on incoming messages"; they are carried
    #: verbatim so that a rebuild reproduces the word. :data:`None` for a data
    #: message over IP, which has no such word.
    reserved_bits: 'Optional[int]'
    #: Length of a control message, counted from the ``T`` bit; :data:`None`
    #: where its ``L`` bit is clear.
    length: 'Optional[int]'
    #: Control Connection ID of a control message.
    ccid: 'Optional[int]'
    #: Sequence Number of a control message; :data:`None` where its ``S`` bit is
    #: clear.
    ns: 'Optional[int]'
    #: Next Sequence Number of a control message; :data:`None` where its ``S``
    #: bit is clear.
    nr: 'Optional[int]'
    #: Reserved field of a data message over UDP, carried verbatim as
    #: :attr:`reserved_bits` is.
    reserved: 'Optional[int]'
    #: Session ID of a data message; ``0`` for a control message over IP, which
    #: the zero Session ID marks; :data:`None` for one over UDP.
    session_id: 'Optional[int]'
    #: Cookie of a data message, empty where its session has none.
    cookie: 'Optional[bytes]'
    #: Default L2-Specific Sublayer of a data message whose session has one.
    sublayer: 'Optional[Sublayer]'

    if TYPE_CHECKING:
        #: Header length.
        hdr_len: 'int'
        #: Octets captured past a control message's Length, present only when
        #: there are any.
        trailer: 'bytes'

        def __init__(self, udp: 'bool', type: 'Type', flags: 'Optional[Flags]',  # pylint: disable=redefined-builtin
                     version: 'int', reserved_bits: 'Optional[int]',
                     length: 'Optional[int]', ccid: 'Optional[int]', ns: 'Optional[int]', nr: 'Optional[int]',
                     reserved: 'Optional[int]', session_id: 'Optional[int]', cookie: 'Optional[bytes]',
                     sublayer: 'Optional[Sublayer]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
