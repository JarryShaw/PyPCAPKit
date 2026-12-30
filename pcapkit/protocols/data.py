# -*- coding: utf-8 -*-
"""base class for data models"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import Info, info_final

__all__ = [
    'Data', 'Packet'
]

if TYPE_CHECKING:
    from typing import Type

    from pcapkit.protocols.protocol import ProtocolBase


class Data(Info):
    """Base class for data models.

    The ``__next_name__``, ``__next_type__``, ``__short_read__``,
    ``__short_width__``, ``__short_missing__``, ``__framing__``,
    ``__declared__`` and ``__padded_to__`` keys are metadata, listed in
    :attr:`~pcapkit.corekit.infoclass.Info.__included__` and
    :attr:`~pcapkit.corekit.infoclass.Info.__excluded__`.
    :meth:`Protocol.from_data <pcapkit.protocols.protocol.Protocol.from_data>`
    dispatches the payload on the first two alone, cuts a short read back on
    the third, reads it at the width the fourth records, counts the octets
    the fifth records on the wire, and checks a layer's lengths on its own
    against the octets the sixth records. An option's data
    holds the seventh where its Length disagrees with its fields, and another
    structure's where a length in it does; a rebuild writes those octets
    (:mod:`pcapkit.corekit.schema.declared_length`). A layer rebuilt on its own
    reads its trailer against the link-layer pad the eighth records, as its parse
    inside the frame did (:func:`~pcapkit.corekit.schema.extent.keep_trailer`).

    :meth:`to_dict` carries them, so ``from_data(info.to_dict())`` rebuilds as
    ``from_data(info)`` does; the dumpers and ``repr`` leave them out. A capture
    cut behind a C-Tag or an S-Tag records the third to fifth on the tag's data
    under every :envvar:`PCAPKIT_MIMIC` value, its payload running to the
    frame's end (:issue:`4124`), so :meth:`to_dict` of a cut tagged frame
    carries them outside ``'wireshark'`` too, and the dumpers and ``repr``
    still leave them out. A
    hand-written :obj:`dict` needs them too, and for IPv6 the extension header
    chain under ``__exthdr__``: without the first two no payload layer is
    dispatched, and without ``__exthdr__`` no IPv6 extension header is rebuilt
    (:issue:`2003`).

    """

    #: Metadata keys that :meth:`to_dict` carries, for a rebuild to read.
    __included__ = ['__next_name__', '__next_type__', '__short_read__', '__short_width__', '__short_missing__',
                    '__framing__', '__declared__', '__padded_to__']
    #: Metadata keys that ``repr``, ``str`` and the dumps leave out.
    __excluded__ = ['__next_name__', '__next_type__', '__short_read__', '__short_width__', '__short_missing__',
                    '__framing__', '__declared__', '__padded_to__']

    if TYPE_CHECKING:
        #: Next field name, i.e., the name of the payload field.
        __next_name__: 'str'
        #: Next field type, i.e., the type of the payload field.
        __next_type__: 'Type[ProtocolBase]'
        #: Name of the header field the data ended inside, and how many of its
        #: octets were there; present only then. See
        #: :func:`~pcapkit.corekit.schema.short_read.keep_short_read`.
        __short_read__: 'tuple[str, int]'
        #: Length of data the parse read the header at, where it recorded
        #: ``__short_read__``; present only then. ``from_data`` reads the
        #: rebuild at it, so it holds the values its parse read (:issue:`2761`).
        __short_width__: 'int'
        #: Octets the capture cut off the frame, where a layer running to its
        #: end records ``__short_read__`` and they were missing; present only
        #: then. A rebuild counts them on the wire, as its parse did (:issue:`4101`).
        __short_missing__: 'int'
        #: Octets on the wire past its data an IP layer's parse counted inside a
        #: frame, or as the payload of a construction, where it checked its
        #: lengths against them; present only then, so never on a construction
        #: on its own. A rebuild on its own checks them as its parse did (:issue:`4133`).
        __framing__: 'int'
        #: Octets an option's Length, or a length in another structure,
        #: declared, where they disagree with its fields; present only then. See
        #: :func:`~pcapkit.corekit.schema.declared_length.keep_declared`. A
        #: construction refuses ones that read as other fields, under every
        #: :envvar:`PCAPKIT_MIMIC` value; see
        #: :func:`~pcapkit.corekit.schema.declared_length.check_declared`.
        __declared__: 'bytes'
        #: Octets, from the layer's start, a link layer padded its payload to, where
        #: the layer kept a trailer behind it; present only then. A rebuild on its
        #: own counts its trailer's zero octets within them as pad (:issue:`4323`).
        __padded_to__: 'int'


class Protocol(Data):
    """Root protocol."""

    if TYPE_CHECKING:
        #: Packet payload.
        packet: 'bytes'


@info_final
class Packet(Data):
    """Header and payload data."""

    #: packet header
    header: 'bytes'
    #: packet payload
    payload: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, header: 'bytes', payload: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
