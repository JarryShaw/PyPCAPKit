# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
"""MPLS - Multiprotocol Label Switching
==========================================

.. module:: pcapkit.protocols.link.mpls.protocol

:mod:`pcapkit.protocols.link.mpls.protocol` contains
:class:`~pcapkit.protocols.link.mpls.protocol.MPLS` only,
which implements the extractor for the Multiprotocol Label Switching (MPLS)
label stack [*]_ of :rfc:`3032`, a run of label stack entries whose structure
is described as below:

.. table::

   ====== ===== ======================= ===================================
   Octets Bits  Name                    Description
   ====== ===== ======================= ===================================
   0          0 ``mpls.stack``          Label Stack Entries
   0          0 ``mpls.stack.label``    Label
   2         20 ``mpls.stack.tc``       Traffic Class
   2         23 ``mpls.stack.s``        Bottom of Stack
   3         24 ``mpls.stack.ttl``      Time to Live
   ====== ===== ======================= ===================================

.. [*] https://en.wikipedia.org/wiki/Multiprotocol_Label_Switching

"""
import collections
from collections.abc import Mapping
from typing import TYPE_CHECKING

from pcapkit.const.mpls.extended_label import ExtendedLabel as Enum_ExtendedLabel
from pcapkit.const.mpls.label import Label as Enum_Label
from pcapkit.const.reg.ethertype import EtherType as Enum_EtherType
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.short_read import cut_on_its_own
from pcapkit.protocols.link.link import Link
from pcapkit.protocols.link.mpls.data import MPLS as Data_MPLS
from pcapkit.protocols.link.mpls.data import LabelEntry as Data_LabelEntry
from pcapkit.protocols.link.mpls.schema import MPLS as Schema_MPLS
from pcapkit.protocols.link.mpls.schema import LabelEntry as Schema_LabelEntry
from pcapkit.utilities import config
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.contextvars import constructing
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, ClassVar, DefaultDict, Optional, Sequence, Type

    from typing_extensions import Literal

    from pcapkit.corekit.enum import EnumRegistry
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['MPLS']


class MPLS(Link[Data_MPLS, Schema_MPLS],
           schema=Schema_MPLS, data=Data_MPLS):
    """This class implements the Multiprotocol Label Switching label stack.

    One layer holds the whole stack, top first, through the entry whose Bottom
    of Stack (S) bit is set, which the network layer packet follows
    [:rfc:`3032#section-2.1`]. The label of an entry right after an Extension
    Label is an extended special-purpose label [:rfc:`7274#section-3.1`].

    The stack names no protocol for its payload, which is inferable only from
    the binding of the label at its bottom [:rfc:`3032#section-2.2`]. So only an
    IPv4 or IPv6 Explicit NULL Label there hands the payload on, as IPv4 or
    IPv6 [:rfc:`3032#section-2.1`, :rfc:`4182#section-2`]; the payload under any
    other label, or under an extended special-purpose label, is kept as
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, unless a binding is
    registered with :func:`~pcapkit.foundation.registry.protocols.link.register_mpls`.
    These are registered in the
    :attr:`self.__proto__ <pcapkit.protocols.link.mpls.protocol.MPLS.__proto__>`
    attribute:

    .. list-table::
       :header-rows: 1

       * - Index
         - Protocol
       * - 0
         - :class:`pcapkit.protocols.internet.ipv4.protocol.IPv4`
       * - 2
         - :class:`pcapkit.protocols.internet.ipv6.protocol.IPv6`

    A stack breaking one of these value rules warns on a parse and is refused on
    a construction, as :ref:`rfc-conformance` has it:

    * a Router Alert Label at the bottom of the stack, where it cannot occur
      [:rfc:`3032#section-2.1`];
    * an Extension Label at the bottom of the stack [:rfc:`7274#section-3.1`];
    * a label 0 to 15 right after an Extension Label [:rfc:`9017#section-4`].

    So does an Implicit NULL Label anywhere in the stack: an LSR pops the stack
    rather than swap one in, so one never appears in the encapsulation
    [:rfc:`3032#section-2.1`].

    Under :envvar:`PCAPKIT_MIMIC`, each follows the engine it names, as
    :ref:`mimic-mode-mpls` tabulates. A stack the data ends inside is refused,
    so the layer before it keeps its octets, but parsed on its own, where it is
    the short read the cut left (:issue:`2880`).

    .. versionadded:: 1.13.0

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Protocol index mapping for decoding next layer, see
    #: :meth:`self._decode_next_layer
    #: <pcapkit.protocols.protocol.Protocol._decode_next_layer>` &
    #: :meth:`self._import_next_layer
    #: <pcapkit.protocols.protocol.Protocol._import_next_layer>`. Keyed by the
    #: label at the bottom of the stack rather than by EtherType, so this class
    #: keeps a registry of its own instead of sharing :attr:`Link.__proto__
    #: <pcapkit.protocols.link.link.Link.__proto__>`; an entry is registered with
    #: :func:`~pcapkit.foundation.registry.protocols.link.register_mpls`.
    __proto__ = collections.defaultdict(
        lambda: ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'),
        {
            Enum_Label.IPv4_Explicit_NULL_Label: ModuleDescriptor('pcapkit.protocols.internet.ipv4.protocol', 'IPv4'),
            Enum_Label.IPv6_Explicit_NULL_Label: ModuleDescriptor('pcapkit.protocols.internet.ipv6.protocol', 'IPv6'),
        },
    )  # type: DefaultDict[int, ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]]

    #: What :attr:`__proto__` is keyed by, declared as
    #: :attr:`Link.__proto_key__ <pcapkit.protocols.link.link.Link.__proto_key__>`
    #: is. A bare :class:`int` is a valid key too, for a label no registry names.
    __proto_key__: 'ClassVar[tuple[Type[EnumRegistry], bool]]' = (Enum_Label, True)

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Multiprotocol Label Switching"]':
        """Name of current protocol."""
        return 'Multiprotocol Label Switching'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, four octets per label stack entry."""
        return 4 * len(self._info.stack)

    @property
    def protocol(self) -> 'Optional[Enum_Label | int]':  # type: ignore[override]
        """Label the payload is dispatched on, the one at the bottom of the stack;
        :data:`None` where that is an extended special-purpose label, or the data
        ends before it."""
        return self._read_bottom(self._info.stack)

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_MPLS':  # pylint: disable=unused-argument
        """Read the MPLS label stack.

        Structure of an MPLS label stack entry [:rfc:`3032#section-2.1`], whose
        Experimental Use field :rfc:`5462` renamed Traffic Class:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                Label                  | TC  |S|      TTL      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the label stack runs past the end of the data,
                unless parsed on its own from an octet at least, which is a cut
                (:issue:`2880`); or, on a construction, if the stack breaks a
                value rule the class names, or holds an Implicit NULL Label, but
                as :ref:`mimic-mode-mpls` has it.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the stack breaks a
                value rule the class names, or holds an Implicit NULL Label, but
                as :ref:`mimic-mode-mpls` has it.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        stack = []  # type: list[Data_LabelEntry]
        extended = False
        for item in schema.stack:
            fields = item.entry
            value = int(fields['label'])
            stack.append(Data_LabelEntry(
                label=self._read_label(value, extended=extended),
                tc=int(fields['tc']),
                s=bool(fields['s']),
                ttl=int(fields['ttl']),
            ))
            # NOTE: An XL makes the next label an eSPL, after which labels read as usual (RFC 7274 s3.1).
            extended = not extended and value == Enum_Label.Extension_Label
        mpls = Data_MPLS(stack=tuple(stack))

        # NOTE: A stack past the data reads zeros ``from_data`` would rebuild, so it is refused,
        # as IPv4's header length is, and the parent keeps the octets (#1404).
        if (len(self) < 4 * len(stack) or not (stack and stack[-1].s)) and not cut_on_its_own(schema, 'stack'):
            raise ProtocolError(f'{self.alias}: the label stack runs past the end of the data '
                                f'({len(self)} octets)')

        mimic = 'accept' if config.MIMIC else None  # type: Optional[Literal["accept"]]
        for index, entry in enumerate(stack):
            # NOTE: On its own, a label or S bit the data ends before is a zero the cut left (#2880).
            if cut_on_its_own(schema, 'stack', 4 * index + 3):
                break
            label = entry.label
            if isinstance(label, Enum_ExtendedLabel):
                if label <= 15:
                    nonconforming(f'{self.alias}: label {int(label)} follows an Extension Label', mimic=mimic)
            elif label == Enum_Label.Implicit_NULL_Label:
                nonconforming(f'{self.alias}: an Implicit NULL Label is in the stack', mimic=mimic)
            elif entry.s and label == Enum_Label.Router_Alert_Label:
                nonconforming(f'{self.alias}: a Router Alert Label is at the bottom of the stack', mimic=mimic)
            elif entry.s and label == Enum_Label.Extension_Label:
                nonconforming(f'{self.alias}: an Extension Label is at the bottom of the stack', mimic=mimic)
        bottom = self._read_bottom(stack)
        return self._decode_next_layer(mpls, bottom, length - 4 * len(stack))  # type: ignore[arg-type]

    def make(self, *,
             stack: 'Optional[Sequence[Data_LabelEntry | Mapping[str, Any]]]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_MPLS':
        """Make (construct) packet data.

        Args:
            stack: Label stack entries, top first, each a mapping of ``label``,
                ``tc``, ``s`` and ``ttl``, as the data model's entries are. The
                ``label`` takes a member or an :class:`int` code; it, ``tc`` and
                ``ttl`` default to zero, and ``s`` to set on the last entry only.
                :data:`None` makes one entry of those defaults.
            payload: Payload data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``stack`` holds no entry, an entry is not a
                mapping, its ``label`` is a name, a :obj:`bool`, or a code its
                field cannot carry, its ``tc``, ``s`` or ``ttl`` does not fit its
                field, or an entry other than the last has its ``s`` set, which
                would end the stack there. So is a last entry with its ``s``
                clear, but on a rebuild, which keeps a stack the data ended inside.

        """
        if stack is None:
            stack = ({'label': Enum_Label.IPv4_Explicit_NULL_Label},)
        if not stack:
            raise ProtocolError(f'{self.alias}: the label stack has no entry')

        entries = []  # type: list[Schema_LabelEntry]
        extended = False
        for index, entry in enumerate(stack):
            if not isinstance(entry, Mapping):
                raise ProtocolError(f'{self.alias}: label stack entry {index} is not a mapping: {entry!r}')
            last = index == len(stack) - 1
            namespace = Enum_ExtendedLabel if extended else Enum_Label  # type: Type[Enum_ExtendedLabel | Enum_Label]
            label = int(self._make_index(entry.get('label', Enum_Label.IPv4_Explicit_NULL_Label), namespace,
                                         bits=20, name='label'))
            bottom = self._make_uint(entry.get('s', last), bits=1, name='S')
            if bottom and not last:
                raise ProtocolError(f'{self.alias}: label stack entry {index} has its S bit set, '
                                    'but is not the bottom of the stack')
            if last and not bottom and constructing.get() != 'data':
                raise ProtocolError(f'{self.alias}: label stack entry {index} is the bottom of the stack, '
                                    'but has its S bit clear')
            entries.append(Schema_LabelEntry(entry={
                'label': label,
                'tc': self._make_uint(entry.get('tc', 0), bits=3, name='TC'),
                's': bottom,
                'ttl': self._make_uint(entry.get('ttl', 0), bits=8, name='TTL'),
            }))
            extended = not extended and label == Enum_Label.Extension_Label

        return Schema_MPLS(
            stack=entries,
            payload=payload,
        )

    @classmethod
    def register(cls, code: 'Enum_Label | int',
                 protocol: 'ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]') -> 'None':
        r"""Register a new protocol class for a label at the bottom of the stack.

        Notes:
            The fully qualified class name of the new protocol class
            should be ``{protocol.module}.{protocol.name}``.

        Arguments:
            code: label, as in :class:`~pcapkit.const.mpls.label.Label`
            protocol: module descriptor or a
                :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass

        Important:
            This overrides :meth:`Link.register
            <pcapkit.protocols.link.link.Link.register>` because
            :attr:`self.__proto__ <MPLS.__proto__>` is keyed by the label at the
            bottom of the stack rather than by EtherType (:issue:`2511`).

        Raises:
            pcapkit.utilities.exceptions.RegistryError: If ``protocol`` is not a
                class, or not a :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass.

        Warns:
            pcapkit.utilities.warnings.RegistryWarning: If this label is already
                registered and the incumbent differs from the replacement; the
                message names both. See :meth:`Protocol.register
                <pcapkit.protocols.protocol.Protocol.register>` for the guard,
                and for the shipped descriptor a restore puts back (:issue:`1504`).

        """
        incumbent = cls.__proto__.get(code)
        entry = cls._next_layer_entry(code, protocol)
        if entry is None:
            return
        if incumbent is not None and incumbent is not entry:
            warn(f'label {code} already registered, overwriting '
                 f'{incumbent!r} with {entry!r}', RegistryWarning)
        cls.__proto__[code] = entry

    @classmethod
    def index_member(cls) -> 'Enum_EtherType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_. EtherType ``0x8848``,
            and PPP protocol numbers ``0x0281`` and ``0x0283``, are dispatched
            here as well.

        .. _IANA: https://www.iana.org/assignments/ieee-802-numbers/ieee-802-numbers.xhtml

        """
        return Enum_EtherType.MPLS  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[4]':
        """Return an estimated length for the object."""
        return 4

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_MPLS') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'stack': list(data.stack),
            'payload': cls._make_payload(data),
        }

    @staticmethod
    def _read_label(value: 'int', *, extended: 'bool') -> 'Enum_Label | Enum_ExtendedLabel | int':
        """Resolve a label value.

        Args:
            value: Label value.
            extended: Whether the entry is right after an Extension Label.

        Returns:
            The extended special-purpose label of ``value`` if ``extended``, else
            the base one for 0 to 15, else ``value`` itself.

        """
        if extended:
            return Enum_ExtendedLabel.get(value)
        if value <= 15:
            return Enum_Label.get(value)
        return value

    @staticmethod
    def _read_bottom(stack: 'Sequence[Data_LabelEntry]') -> 'Optional[Enum_Label | int]':
        """Find the label the payload is dispatched on.

        Args:
            stack: Label stack entries.

        Returns:
            The label of the last entry, where its S bit is set and it is not an
            extended special-purpose label; otherwise :data:`None`, which no
            registered label matches.

        """
        if not stack or not stack[-1].s or isinstance(stack[-1].label, Enum_ExtendedLabel):
            return None
        return stack[-1].label
