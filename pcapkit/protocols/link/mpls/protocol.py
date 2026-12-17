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
from pcapkit.protocols.link.mpls.data import AdditionalData as Data_AdditionalData
from pcapkit.protocols.link.mpls.data import InitialOpcode as Data_InitialOpcode
from pcapkit.protocols.link.mpls.data import LabelEntry as Data_LabelEntry
from pcapkit.protocols.link.mpls.data import SubsequentOpcode as Data_SubsequentOpcode
from pcapkit.protocols.link.mpls.schema import MPLS as Schema_MPLS
from pcapkit.protocols.link.mpls.schema import LabelEntry as Schema_LabelEntry
from pcapkit.utilities import config
from pcapkit.utilities.conformance import anomalous, nonconforming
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
    Label is an extended special-purpose label [:rfc:`7274#section-3.1`], and that
    of one right after an Entropy Label Indicator an Entropy Label
    [:rfc:`6790#section-3`]. An MPLS Network Actions label opens a network action
    sub-stack, whose entries after it take the formats :rfc:`9994#section-4` lays
    out, each read as its data model: a Format B entry as
    :class:`~pcapkit.protocols.link.mpls.data.InitialOpcode`, then as many Format C
    and D entries as its ``NASL`` counts, as
    :class:`~pcapkit.protocols.link.mpls.data.SubsequentOpcode` and
    :class:`~pcapkit.protocols.link.mpls.data.AdditionalData`, the latter as many
    after an opcode as its ``NAL`` counts [:rfc:`9994#section-5`].

    The stack names no protocol for its payload, which is inferable only from
    the binding of the label at its bottom [:rfc:`3032#section-2.2`]. So only an
    IPv4 or IPv6 Explicit NULL Label there hands the payload on, as IPv4 or
    IPv6 [:rfc:`3032#section-2.1`, :rfc:`4182#section-2`]; the payload under any
    other label, or under an extended special-purpose label, an Entropy Label,
    which no binding names [:rfc:`6790#section-3`], or an entry of a network
    action sub-stack, is kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`,
    unless a binding is registered with
    :func:`~pcapkit.foundation.registry.protocols.link.register_mpls`.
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
    * a label 0 to 15 right after an Extension Label [:rfc:`9017#section-4`];
    * an Entropy Label Indicator at the bottom of the stack, and an Entropy
      Label of 0 to 15 or with its TTL set [:rfc:`6790#section-3`,
      :rfc:`6790#section-4.2`];
    * a Generic Associated Channel Label more than once in the stack, or with a
      TTL of zero [:rfc:`5586#section-4.2`, :rfc:`5586#section-4.2.1.1`,
      :rfc:`5586#section-4.2.1.2`];
    * the stack ending inside a network action sub-stack
      [:rfc:`9994#section-4.1` to :rfc:`9994#section-4.4`], a Format B entry with
      its ``R`` bit set [:rfc:`9994#section-4.2`], a Format B or C entry of opcode
      0 [:rfc:`9994#section-6.1`] or whose ``NAL`` runs past the end of the
      sub-stack [:rfc:`9994#section-4.2`, :rfc:`9994#section-5`], a Format D entry
      with its most significant bit clear [:rfc:`9994#section-4.4`], and a
      sub-stack of ingress-to-egress scope before one of hop-by-hop or select
      scope [:rfc:`9994#section-5.3`], each holding an opcode other than the
      No-Operation Opcode 2, whose scope is ignored [:rfc:`9994#section-6.3`].

    So does an Implicit NULL Label anywhere in the stack: an LSR pops the stack
    rather than swap one in, so one never appears in the encapsulation
    [:rfc:`3032#section-2.1`].

    Under :envvar:`PCAPKIT_MIMIC`, each follows the engine it names, as
    :ref:`mimic-mode-mpls` tabulates, as does a Generic Associated Channel Label
    off the bottom of the stack, which Wireshark flags. A stack the data ends
    inside is refused, so the layer before it keeps its octets, but parsed on its
    own, where it is the short read the cut left (:issue:`2880`).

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

    #: Width in bits of the Label a bare :class:`int` key of :attr:`__proto__` is
    #: read from (:rfc:`3032#section-2.1`), against which a registrar checks one
    #: (:issue:`3788`).
    __proto_bits__: 'ClassVar[int]' = 20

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
        :data:`None` where that is an extended special-purpose label, an Entropy
        Label or an entry of a network action sub-stack, or the data ends before
        it."""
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

        In a network action sub-stack, the entries after its first take Formats
        B, C and D, in the same 32 bits [:rfc:`9994#section-4.2`,
        :rfc:`9994#section-4.3`, :rfc:`9994#section-4.4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Opcode    |        13-bit Data      |R|IHS|S|  NASL |U| NAL |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Opcode    |        16-bit Data            |S|4b Data|U| NAL |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |1|                    22-bit Data            |S|  8-bit Data   |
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
                as :ref:`mimic-mode-mpls` has it; or, mimicking Wireshark, if it
                holds a Generic Associated Channel Label off its bottom, which a
                construction warns of too.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        stack = []  # type: list[Data_LabelEntry | Data_InitialOpcode | Data_SubsequentOpcode | Data_AdditionalData]
        slots = [('label', 0, 0)]  # type: list[tuple[str, int, int]]
        for item in schema.stack:
            fields = item.entry
            value = int(fields['label'])
            kind = slots[-1][0]
            if kind not in ('initial', 'subsequent', 'additional'):
                stack.append(Data_LabelEntry(
                    label=self._read_label(value, extended=kind == 'extended'),
                    tc=int(fields['tc']),
                    s=bool(fields['s']),
                    ttl=int(fields['ttl']),
                ))
            else:
                stack.append(self._read_action(kind, fields))
            slots.append(self._next_slot(slots[-1], value, int(fields['ttl'])))
        mpls = Data_MPLS(stack=tuple(stack))

        # NOTE: A stack past the data reads zeros ``from_data`` would rebuild, so it is refused,
        # as IPv4's header length is, and the parent keeps the octets (#1404).
        if (len(self) < 4 * len(stack) or not (stack and stack[-1].s)) and not cut_on_its_own(schema, 'stack'):
            raise ProtocolError(f'{self.alias}: the label stack runs past the end of the data '
                                f'({len(self)} octets)')

        accept = 'accept' if config.MIMIC else None  # type: Optional[Literal["accept"]]
        # NOTE: Wireshark flags label 13 wherever S is clear, so a value there is as unset (#3316).
        flagged = None if config.MIMIC == 'wireshark' else accept  # type: Optional[Literal["accept"]]
        gal = i2e = False
        # NOTE: A sub-stack takes its Format B entry's scope at its first opcode but 2, the no-op whose
        # scope RFC 9994 s6.3 ignores; held here until then, with that entry's mimic.
        scope = None  # type: Optional[tuple[int, Optional[Literal["accept"]]]]
        for index, entry in enumerate(stack):
            # NOTE: On its own, a label or S bit the data ends before is a zero the cut left (#2880),
            # and so is a TTL octet.
            if cut_on_its_own(schema, 'stack', 4 * index + 3):
                break
            whole = not cut_on_its_own(schema, 'stack', 4 * index + 4)
            fields = schema.stack[index].entry
            mimic = flagged if int(fields['label']) == 13 and not fields['s'] else accept
            (kind, left, _), following = slots[index], slots[index + 1][0]
            if isinstance(entry, (Data_InitialOpcode, Data_SubsequentOpcode)):
                # NOTE: A Format B entry's NAL counts against its NASL, a Format C one's against the entries left.
                if isinstance(entry, Data_InitialOpcode):
                    name, room = 'B', entry.nasl
                    if entry.reserved:
                        nonconforming(f'{self.alias}: a Format B entry has its R bit set', mimic=mimic)
                    scope = (entry.ihs, mimic)
                else:
                    name, room = 'C', left - 1
                if scope is not None and entry.opcode != 2:
                    ihs, owner = scope
                    if ihs in (1, 2) and i2e:
                        nonconforming(f'{self.alias}: a network action sub-stack of ingress-to-egress scope '
                                      'is before one of hop-by-hop or select scope', mimic=owner)
                    i2e, scope = i2e or not ihs, None
                if not entry.opcode:
                    nonconforming(f'{self.alias}: a Format {name} entry has opcode 0, which is reserved', mimic=mimic)
                if whole and entry.nal > room:
                    nonconforming(f'{self.alias}: a Format {name} entry has a NAL of {entry.nal}, '
                                  'past the end of its network action sub-stack', mimic=mimic)
            elif isinstance(entry, Data_AdditionalData):
                if not entry.msb:
                    nonconforming(f'{self.alias}: a Format D entry has its most significant bit clear', mimic=mimic)
            elif kind == 'extended':
                if entry.label <= 15:
                    nonconforming(f'{self.alias}: label {int(entry.label)} follows an Extension Label', mimic=mimic)
            elif kind == 'entropy':
                if entry.label <= 15:
                    nonconforming(f'{self.alias}: Entropy Label {int(entry.label)} is in the special-purpose range',
                                  mimic=mimic)
                if whole and entry.ttl:
                    nonconforming(f'{self.alias}: an Entropy Label has a TTL of {entry.ttl}, not 0', mimic=mimic)
            elif entry.label == Enum_Label.Implicit_NULL_Label:
                nonconforming(f'{self.alias}: an Implicit NULL Label is in the stack', mimic=mimic)
            elif entry.s and entry.label == Enum_Label.Router_Alert_Label:
                nonconforming(f'{self.alias}: a Router Alert Label is at the bottom of the stack', mimic=mimic)
            elif entry.s and entry.label == Enum_Label.Extension_Label:
                nonconforming(f'{self.alias}: an Extension Label is at the bottom of the stack', mimic=mimic)
            elif entry.s and entry.label == Enum_Label.Entropy_Label_Indicator:
                nonconforming(f'{self.alias}: an Entropy Label Indicator is at the bottom of the stack', mimic=mimic)
            elif entry.label == Enum_Label.Generic_Associated_Channel_Label:
                # NOTE: Of two GALs one is off the bottom, which Wireshark flags, so the second is as unset too.
                if gal:
                    nonconforming(f'{self.alias}: a Generic Associated Channel Label is in the stack more than once',
                                  mimic=flagged)
                if whole and not entry.ttl:
                    nonconforming(f'{self.alias}: a Generic Associated Channel Label has a TTL of 0', mimic=mimic)
                # NOTE: RFC 6423 s3 lifts the bottom-only rule; Wireshark still flags it, so it warns (#3359).
                if not entry.s and config.MIMIC == 'wireshark':
                    anomalous(f'{self.alias}: a Generic Associated Channel Label is off the bottom of the stack, '
                              'which Wireshark flags')
                gal = True
            if entry.s and following in ('initial', 'subsequent', 'additional'):
                nonconforming(f'{self.alias}: the stack ends inside a network action sub-stack', mimic=mimic)
        bottom = self._read_bottom(stack)
        return self._decode_next_layer(mpls, bottom, length - 4 * len(stack))  # type: ignore[arg-type]

    def make(self, *,
             stack: 'Optional[Sequence[Data_LabelEntry | Data_InitialOpcode | Data_SubsequentOpcode | Data_AdditionalData | Mapping[str, Any]]]' = None,  # pylint: disable=line-too-long
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_MPLS':
        """Make (construct) packet data.

        Args:
            stack: Label stack entries, top first, each a mapping of ``label``,
                ``tc``, ``s`` and ``ttl``, as the data model's entries are. The
                ``label`` takes a member or an :class:`int` code; it, ``tc`` and
                ``ttl`` default to zero, and ``s`` to set on the last entry only.
                :data:`None` makes one entry of those defaults. Where the entries
                before one put it inside a network action sub-stack, after its
                first, as a read has it, it maps the fields of its format's data
                model instead, each defaulting to zero, but ``msb``, to set, and
                ``s`` as above.
            payload: Payload data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``stack`` holds no entry, an entry is not a
                mapping, its ``label`` is a name, a :obj:`bool`, or a code its
                field cannot carry, its ``tc``, ``s`` or ``ttl`` does not fit its
                field, or an entry other than the last has its ``s`` set, which
                would end the stack there; or if an entry of a network action
                sub-stack after its first has a ``label``, which its format has
                not, or a field that does not fit its format. So is a last entry
                with its ``s`` clear, but on a rebuild, which keeps a stack the
                data ended inside.

        """
        if stack is None:
            stack = ({'label': Enum_Label.IPv4_Explicit_NULL_Label},)
        if not stack:
            raise ProtocolError(f'{self.alias}: the label stack has no entry')

        entries = []  # type: list[Schema_LabelEntry]
        slot = ('label', 0, 0)  # type: tuple[str, int, int]
        for index, entry in enumerate(stack):
            if not isinstance(entry, Mapping):
                raise ProtocolError(f'{self.alias}: label stack entry {index} is not a mapping: {entry!r}')
            last = index == len(stack) - 1
            kind = slot[0]
            if kind not in ('initial', 'subsequent', 'additional'):
                namespace = (Enum_ExtendedLabel if kind == 'extended'
                             else Enum_Label)  # type: Type[Enum_ExtendedLabel | Enum_Label]
                label = int(self._make_index(entry.get('label', Enum_Label.IPv4_Explicit_NULL_Label), namespace,
                                             bits=20, name='label'))
                tc = self._make_uint(entry.get('tc', 0), bits=3, name='TC')
                ttl = self._make_uint(entry.get('ttl', 0), bits=8, name='TTL')
            elif 'label' in entry:
                raise ProtocolError(f'{self.alias}: label stack entry {index} is in a network action sub-stack, '
                                    'whose format has no label')
            else:
                label, tc, ttl = self._make_action(kind, entry)
            bottom = self._make_uint(entry.get('s', last), bits=1, name='S')
            if bottom and not last:
                raise ProtocolError(f'{self.alias}: label stack entry {index} has its S bit set, '
                                    'but is not the bottom of the stack')
            if last and not bottom and constructing.get() != 'data':
                raise ProtocolError(f'{self.alias}: label stack entry {index} is the bottom of the stack, '
                                    'but has its S bit clear')
            entries.append(Schema_LabelEntry(entry={
                'label': label,
                'tc': tc,
                's': bottom,
                'ttl': ttl,
            }))
            slot = self._next_slot(slot, label, ttl)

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
            PPP protocol numbers ``0x0281`` and ``0x0283``, LinkType ``219``, IP
            protocol ``137`` and UDP destination port ``6635`` are dispatched here
            as well.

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
    def _read_action(kind: 'str', fields: 'Mapping[str, Any]') -> 'Data_InitialOpcode | Data_SubsequentOpcode | Data_AdditionalData':  # pylint: disable=line-too-long
        """Read an entry of a network action sub-stack after its first.

        Args:
            kind: ``'initial'``, ``'subsequent'`` or ``'additional'``, for its
                Format B, C or D [:rfc:`9994#section-4`].
            fields: Its label, TC, S and TTL bits, as a label stack entry lays
                them out.

        Returns:
            The entry, as its format's data model.

        """
        label, tc, ttl, bottom = int(fields['label']), int(fields['tc']), int(fields['ttl']), bool(fields['s'])
        if kind == 'initial':
            return Data_InitialOpcode(opcode=label >> 13, data=label & 0x1FFF, reserved=tc >> 2, ihs=tc & 0x3,
                                      s=bottom, nasl=ttl >> 4, u=bool(ttl & 0x8), nal=ttl & 0x7)
        if kind == 'subsequent':
            return Data_SubsequentOpcode(opcode=label >> 13, data=(label & 0x1FFF) << 7 | tc << 4 | ttl >> 4,
                                         s=bottom, u=bool(ttl & 0x8), nal=ttl & 0x7)
        return Data_AdditionalData(msb=bool(label >> 19), data=(label & 0x7FFFF) << 11 | tc << 8 | ttl, s=bottom)

    def _make_action(self, kind: 'str', entry: 'Mapping[str, Any]') -> 'tuple[int, int, int]':
        """Pack an entry of a network action sub-stack after its first.

        Args:
            kind: As for :meth:`_read_action`.
            entry: Its fields, as its format's data model has them, each
                defaulting to zero, but ``msb``, to set.

        Returns:
            Its label, TC and TTL bits, as a label stack entry lays them out.

        Raises:
            ProtocolError: If a field does not fit its format.

        """
        if kind == 'additional':
            msb = self._make_uint(entry.get('msb', True), bits=1, name='most significant bit')
            data = self._make_uint(entry.get('data', 0), bits=30, name='data')
            return msb << 19 | data >> 11, data >> 8 & 0x7, data & 0xFF
        opcode = self._make_uint(entry.get('opcode', 0), bits=7, name='opcode')
        unknown = self._make_uint(entry.get('u', False), bits=1, name='U')
        nal = self._make_uint(entry.get('nal', 0), bits=3, name='NAL')
        if kind == 'initial':
            data = self._make_uint(entry.get('data', 0), bits=13, name='data')
            reserved = self._make_uint(entry.get('reserved', 0), bits=1, name='R')
            ihs = self._make_uint(entry.get('ihs', 0), bits=2, name='IHS')
            nasl = self._make_uint(entry.get('nasl', 0), bits=4, name='NASL')
            return opcode << 13 | data, reserved << 2 | ihs, nasl << 4 | unknown << 3 | nal
        data = self._make_uint(entry.get('data', 0), bits=20, name='data')
        return opcode << 13 | data >> 7, data >> 4 & 0x7, (data & 0xF) << 4 | unknown << 3 | nal

    @staticmethod
    def _next_slot(slot: 'tuple[str, int, int]', label: 'int', ttl: 'int') -> 'tuple[str, int, int]':
        """Tell what the entry after one is, from that one's.

        Args:
            slot: What the entry is: ``'label'``, ``'extended'`` or ``'entropy'``
                for a label, an extended special-purpose one or an Entropy Label,
                and as for :meth:`_read_action` in a network action sub-stack;
                then the entries of the sub-stack left, and of the additional
                data its opcode is owed, from this one on.
            label: Its 20 high bits, a label outside a sub-stack.
            ttl: Its 8 low bits, a NASL and NAL in a Format B entry, a NAL in a
                Format C one.

        Returns:
            What the entry after it is, as ``slot`` has it.

        """
        kind, left, owed = slot
        # NOTE: RFC 7274 s3.1, RFC 6790 s3 and RFC 9994 s5 say what follows each label.
        if kind == 'label':
            if label == Enum_Label.Extension_Label:
                return ('extended', 0, 0)
            if label == Enum_Label.Entropy_Label_Indicator:
                return ('entropy', 0, 0)
            if label == Enum_Label.MPLS_Network_Actions:
                return ('initial', 0, 0)
            return ('label', 0, 0)
        if kind == 'initial':
            left, owed = ttl >> 4, min(ttl & 0x7, ttl >> 4)
        elif kind == 'subsequent':
            left -= 1
            owed = min(ttl & 0x7, left)
        elif kind == 'additional':
            left, owed = left - 1, owed - 1
        if not left:
            return ('label', 0, 0)
        return ('additional' if owed else 'subsequent', left, owed)

    @staticmethod
    def _read_bottom(stack: 'Sequence[Data_LabelEntry | Data_InitialOpcode | Data_SubsequentOpcode | Data_AdditionalData]') -> 'Optional[Enum_Label | int]':  # pylint: disable=line-too-long
        """Find the label the payload is dispatched on.

        Args:
            stack: Label stack entries.

        Returns:
            The label of the last entry, where its S bit is set and it is not an
            extended special-purpose label, an Entropy Label or an entry of a
            network action sub-stack; otherwise :data:`None`, which no registered
            label matches.

        """
        if not stack or not stack[-1].s:
            return None
        entropy = False
        for entry in stack[:-1]:
            entropy = (not entropy and isinstance(entry, Data_LabelEntry)
                       and not isinstance(entry.label, Enum_ExtendedLabel)
                       and entry.label == Enum_Label.Entropy_Label_Indicator)
        bottom = stack[-1]
        if entropy or not isinstance(bottom, Data_LabelEntry) or isinstance(bottom.label, Enum_ExtendedLabel):
            return None
        return bottom.label
