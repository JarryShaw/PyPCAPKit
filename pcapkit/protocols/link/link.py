# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
"""Base Protocol
===================

.. module:: pcapkit.protocols.link.link

:mod:`pcapkit.protocols.link.link` contains
:class:`~pcapkit.protocols.link.link.Link`,
which is a base class for link layer protocols, e.g.
:class:`~pcapkit.protocols.link.arp.protocol.ARP`/:class:`~pcapkit.protocols.link.inarp.protocol.InARP`,
:class:`~pcapkit.protocols.link.eap.protocol.EAP`,
:class:`~pcapkit.protocols.link.eapol.protocol.EAPOL`,
:class:`~pcapkit.protocols.link.ethernet.protocol.Ethernet`,
:class:`~pcapkit.protocols.link.frad.protocol.FRAD`,
:class:`~pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11`,
:class:`~pcapkit.protocols.link.l2tp.protocol.L2TP`,
:class:`~pcapkit.protocols.link.llc.protocol.LLC`,
:class:`~pcapkit.protocols.link.loopback.protocol.Loopback`,
:class:`~pcapkit.protocols.link.mpls.protocol.MPLS`,
:class:`~pcapkit.protocols.link.ppp.protocol.PPP`,
:class:`~pcapkit.protocols.link.pppoe.protocol.PPPoE`,
:class:`~pcapkit.protocols.link.radiotap.protocol.Radiotap`,
:class:`~pcapkit.protocols.link.snap.protocol.SNAP` and
:class:`~pcapkit.protocols.link.vlan.protocol.VLAN`.

"""
import collections
from typing import TYPE_CHECKING, Generic

from pcapkit.const.reg.ethertype import EtherType as Enum_EtherType
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.short_read import keep_short_read, replay_short_read
from pcapkit.protocols.protocol import _PT, _ST, Layer, ProtocolBase
from pcapkit.utilities.conformance import Verdict, engine_verdict
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import IO, Any, ClassVar, DefaultDict, Optional, Self, Type

    from pcapkit.corekit.enum import EnumRegistry
    from pcapkit.utilities.conformance import Site

__all__ = ['Link']


class Link(ProtocolBase[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """Abstract base class for link layer protocol family.

    This class supports parsing of the following protocols, which are
    registered in the :attr:`self.__proto__ <pcapkit.protocols.link.link.Link.__proto__>`
    attribute:

    .. list-table::
       :header-rows: 1

       * - Index
         - Protocol
       * - :attr:`~pcapkit.const.reg.ethertype.EtherType.Address_Resolution_Protocol`
         - :class:`pcapkit.protocols.link.arp.protocol.ARP`
       * - :attr:`~pcapkit.const.reg.ethertype.EtherType.Reverse_Address_Resolution_Protocol`
         - :class:`pcapkit.protocols.application.rarp.protocol.RARP`
       * - :attr:`~pcapkit.const.reg.ethertype.EtherType.Customer_VLAN_Tag_Type`
         - :class:`pcapkit.protocols.link.c_tag.protocol.C_Tag`
       * - :attr:`~pcapkit.const.reg.ethertype.EtherType.IEEE_Std_802_1Q_Service_VLAN_tag_identifier`
         - :class:`pcapkit.protocols.link.s_tag.protocol.S_Tag`
       * - :attr:`~pcapkit.const.reg.ethertype.EtherType.Internet_Protocol_version_4`
         - :class:`pcapkit.protocols.internet.ipv4.protocol.IPv4`
       * - :attr:`~pcapkit.const.reg.ethertype.EtherType.Internet_Protocol_version_6`
         - :class:`pcapkit.protocols.internet.ipv6.protocol.IPv6`
       * - 0x8137
         - :class:`pcapkit.protocols.internet.ipx.protocol.IPX`
       * - :attr:`~pcapkit.const.reg.ethertype.EtherType.Point_to_Point_Protocol`
         - :class:`pcapkit.protocols.link.ppp.protocol.PPP`
       * - :attr:`~pcapkit.const.reg.ethertype.EtherType.MPLS`
         - :class:`pcapkit.protocols.link.mpls.protocol.MPLS`
       * - :attr:`~pcapkit.const.reg.ethertype.EtherType.MPLS_with_upstream_assigned_label`
         - :class:`pcapkit.protocols.link.mpls.protocol.MPLS`
       * - :attr:`~pcapkit.const.reg.ethertype.EtherType.PPP_over_Ethernet_Discovery_Stage`
         - :class:`pcapkit.protocols.link.pppoe.protocol.PPPoE`
       * - :attr:`~pcapkit.const.reg.ethertype.EtherType.PPP_over_Ethernet_Session_Stage`
         - :class:`pcapkit.protocols.link.pppoe.protocol.PPPoE`
       * - :attr:`~pcapkit.const.reg.ethertype.EtherType.IEEE_Std_802_1X_Port_based_network_access_control`
         - :class:`pcapkit.protocols.link.eapol.protocol.EAPOL`

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Layer of protocol.
    __layer__ = Layer.LINK

    #: Protocol index mapping for decoding next layer, see
    #: :meth:`self._decode_next_layer
    #: <pcapkit.protocols.protocol.Protocol._decode_next_layer>` &
    #: :meth:`self._import_next_layer
    #: <pcapkit.protocols.protocol.Protocol._import_next_layer>`.
    __proto__ = collections.defaultdict(
        lambda: ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'),
        {
            Enum_EtherType.Internet_Protocol_version_4:         ModuleDescriptor('pcapkit.protocols.internet.ipv4.protocol', 'IPv4'),
            Enum_EtherType.Address_Resolution_Protocol:         ModuleDescriptor('pcapkit.protocols.link.arp.protocol',      'ARP'),
            Enum_EtherType.Reverse_Address_Resolution_Protocol:
                ModuleDescriptor('pcapkit.protocols.application.rarp.protocol', 'RARP'),

            # 802.1Q customer and 802.1ad service tags: Q-in-Q stacks them, so they are
            # separate classes to keep their ``info_name`` apart; both share VLAN's code.
            Enum_EtherType.Customer_VLAN_Tag_Type:
                ModuleDescriptor('pcapkit.protocols.link.c_tag.protocol', 'C_Tag'),

            # see https://en.wikipedia.org/wiki/EtherType#Values
            0x8137:                                             ModuleDescriptor('pcapkit.protocols.internet.ipx.protocol',  'IPX'),

            Enum_EtherType.Internet_Protocol_version_6:         ModuleDescriptor('pcapkit.protocols.internet.ipv6.protocol', 'IPv6'),
            Enum_EtherType.Point_to_Point_Protocol:             ModuleDescriptor('pcapkit.protocols.link.ppp.protocol',      'PPP'),
            Enum_EtherType.MPLS:                                ModuleDescriptor('pcapkit.protocols.link.mpls.protocol',     'MPLS'),
            Enum_EtherType.MPLS_with_upstream_assigned_label:   ModuleDescriptor('pcapkit.protocols.link.mpls.protocol',     'MPLS'),
            Enum_EtherType.PPP_over_Ethernet_Discovery_Stage:   ModuleDescriptor('pcapkit.protocols.link.pppoe.protocol',    'PPPoE'),
            Enum_EtherType.PPP_over_Ethernet_Session_Stage:     ModuleDescriptor('pcapkit.protocols.link.pppoe.protocol',    'PPPoE'),
            Enum_EtherType.IEEE_Std_802_1X_Port_based_network_access_control:
                ModuleDescriptor('pcapkit.protocols.link.eapol.protocol', 'EAPOL'),
            Enum_EtherType.IEEE_Std_802_1Q_Service_VLAN_tag_identifier:
                ModuleDescriptor('pcapkit.protocols.link.s_tag.protocol', 'S_Tag'),
        },
    )  # type: DefaultDict[int | Enum_EtherType, ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]]

    #: What :attr:`__proto__` is keyed by -- the enum a key must be a member of,
    #: and whether a bare :class:`int` is a valid key too. Declared by the class
    #: owning the registry and read by
    #: :func:`~pcapkit.foundation.registry.protocols.protocol.register_protocol_code`,
    #: so a ``code=`` key is checked as
    #: :func:`~pcapkit.foundation.registry.protocols.link.register_ethertype` checks
    #: its own. A class keeping its own registry, such as
    #: :class:`~pcapkit.protocols.link.loopback.protocol.Loopback`, declares its own
    #: pairing or none (:issue:`2268`).
    __proto_key__: 'ClassVar[tuple[Type[EnumRegistry], bool]]' = (Enum_EtherType, False)

    ##########################################################################
    # Properties.
    ##########################################################################

    # protocol layer
    @property
    def layer(self) -> 'Layer':
        """Protocol layer.

        .. versionchanged:: 1.13.0

           A :class:`~pcapkit.protocols.protocol.Layer` member, which equals the
           :class:`str` it was (:issue:`4456`).

        """
        return self.__layer__

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def register(cls, code: 'Enum_EtherType', protocol: 'ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]') -> 'None':  # type: ignore[override]
        r"""Register a new protocol class.

        Notes:
            The fully qualified class name of the new protocol class
            should be ``{protocol.module}.{protocol.name}``.

        Arguments:
            code: protocol code as in :class:`~pcapkit.const.reg.ethertype.EtherType`
            protocol: module descriptor or a
                :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass

        Raises:
            pcapkit.utilities.exceptions.RegistryError: If ``protocol`` is not a
                class, or not a :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass.

        Warns:
            pcapkit.utilities.warnings.RegistryWarning: If this EtherType is
                already registered, naming the displaced entry and its
                replacement so a caller can tell *what* was lost. Fires only
                when the incumbent differs from the replacement -- see
                :meth:`Protocol.register
                <pcapkit.protocols.protocol.Protocol.register>` for the
                guard this shares with ``register_protocol``, and for the
                shipped descriptor that a restore puts back (:issue:`1504`).

        .. versionchanged:: 1.3.0

           Takes the protocol as one ``protocol`` argument, a
           :class:`~pcapkit.corekit.module.ModuleDescriptor` or a
           :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass, in place of
           the ``module`` and ``class_`` names.

        """
        incumbent = cls.__proto__.get(code)
        entry = cls._next_layer_entry(code, protocol)
        if entry is None:
            return
        if incumbent is not None and incumbent is not entry:
            warn(f'protocol {code} already registered, overwriting '
                 f'{incumbent!r} with {entry!r}', RegistryWarning)
        cls.__proto__[code] = entry

    @classmethod
    def from_data(cls, data: '_PT | dict[str, Any]', /, **kwargs: 'Any') -> 'Self':
        """Create protocol instance from data.

        Args:
            data: Protocol data.
            **kwargs: Construction keywords, as for :meth:`Protocol.from_data
                <pcapkit.protocols.protocol.Protocol.from_data>`.

        Returns:
            Protocol instance, cut back to what was captured when the header
            it was parsed from was cut short (:issue:`1458`).

        """
        return replay_short_read(super().from_data(data, **kwargs), data)

    ##########################################################################
    # Data models.
    ##########################################################################

    def __post_init__(self, file: 'Optional[IO[bytes] | bytes]' = None,
                      length: 'Optional[int]' = None, **kwargs: 'Any') -> 'None':
        """Post initialisation hook.

        Args:
            file: Source packet stream.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Notes:
            A header the data ends inside keeps that in its
            :attr:`~pcapkit.protocols.protocol.Protocol.info`, so that
            :meth:`from_data` rebuilds only what was captured (:issue:`1458`).

        """
        super().__post_init__(file, length, **kwargs)  # type: ignore[arg-type]
        keep_short_read(self, length)

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _read_protos(self, size: int) -> 'Enum_EtherType':
        """Read next layer protocol type.

        Arguments:
            size: buffer size

        Returns:
            EtherType enumeration of the next layer protocol.

        """
        _byte = self._read_unpack(size)
        _prot = Enum_EtherType.get(_byte)
        return _prot

    def _import_llc(self, proto: 'Any', length: 'Optional[int]' = None, *,
                    packet: 'Optional[dict[str, Any]]' = None, padded_to: 'int | None' = None,
                    site: 'Site | None' = None, args: 'tuple[Any, ...]' = ()) -> 'ProtocolBase':
        """Import the next layer as :class:`~pcapkit.protocols.link.llc.protocol.LLC`.

        For a frame that carries an LLC PDU with no code naming it: an
        Ethernet frame or a VLAN tag whose Length/Type field is a length, and an 802.11
        data frame carrying an MSDU. Their ``_import_next_layer`` calls this
        under :func:`~pcapkit.corekit.decorators.beholder`, as
        :meth:`FRAD._import_next_layer
        <pcapkit.protocols.link.frad.protocol.FRAD._import_next_layer>` parses
        a SNAP EtherType.

        Arguments:
            proto: code the frame passed, which a
                :class:`~pcapkit.protocols.misc.raw.protocol.Raw` records
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack
                <pcapkit.protocols.protocol.Protocol.unpack>`)
            padded_to: octets the link layer pads its payload to, handed on
                as ``padded_to`` where given, as :meth:`_import_ethertype`
                hands it
            site: where the engine mimicked reads a Novell raw 802.3 frame's
                payload as :class:`~pcapkit.protocols.internet.ipx.protocol.IPX`
                instead, its ``when`` called with ``args`` and then the payload
                (:issue:`4432`); :data:`None` for none
            args: what ``site``'s ``when`` takes ahead of the payload

        Returns:
            Instance of next layer.

        """
        if TYPE_CHECKING:
            protocol: 'Type[ProtocolBase]'

        state = {} if padded_to is None else {'padded_to': padded_to}
        file_ = self._get_payload()
        if length is None:
            length = len(file_)

        empty = self._empty_next_layer(file_, length)
        if empty is not None:
            protocol = empty
        elif self._sigterm:
            from pcapkit.protocols.misc.raw.protocol import \
                Raw as protocol  # isort: skip # pylint: disable=import-outside-toplevel
        elif engine_verdict(site, *args, file_) == Verdict.IPX:
            protocol = ModuleDescriptor('pcapkit.protocols.internet.ipx.protocol', 'IPX').klass
        else:
            protocol = ModuleDescriptor('pcapkit.protocols.link.llc.protocol', 'LLC').klass

        return self._parse_next_layer(protocol, file_, length, alias=proto, packet=packet,
                                      layer=self._exlayer, protocol=self._exproto,
                                      context=self._exctx, **state)

    def _import_ethertype(self, proto: 'Any', length: 'Optional[int]' = None, *, site: 'Site',
                          packet: 'Optional[dict[str, Any]]' = None,
                          padded_to: 'Optional[int]' = None) -> 'ProtocolBase':
        """Import the next layer an EtherType names.

        The class :attr:`Link.__proto__` registers for ``proto``, but
        :class:`~pcapkit.protocols.application.cdp.protocol.CDP` for one the
        engine mimicked reads as CDP at ``site``, by
        :data:`~pcapkit.protocols.link.mimic.MIMIC_UNREGISTERED_ETHERTYPES`. It names
        :attr:`Link.__proto__` itself, so a class keeping a registry of its own,
        as :class:`~pcapkit.protocols.link.linux_sll.protocol.LinuxSLL` does,
        reads an EtherType through it too. The ``_import_next_layer`` of
        Ethernet, SNAP and LinuxSLL calls this under
        :func:`~pcapkit.corekit.decorators.beholder`, as Ethernet's calls
        :meth:`_import_llc`; VLAN's and GRE's import as it does, so that a layer
        a parse nests costs it no frame more (:issue:`3081`).

        Arguments:
            proto: the EtherType
            length: valid (*non-padding*) length
            site: where ``proto`` was read: ``'gre'`` for GRE's Protocol Type,
                ``'ethertype'`` for any other field
            packet: packet info (passed from :meth:`self.unpack
                <pcapkit.protocols.protocol.Protocol.unpack>`)
            padded_to: octets the link layer pads its payload to, handed on
                as ``padded_to`` where given

        Returns:
            Instance of next layer.

        """
        if TYPE_CHECKING:
            protocol: 'Type[ProtocolBase]'

        state = {} if padded_to is None else {'padded_to': padded_to}
        file_ = self._get_payload()
        if length is None:
            length = len(file_)

        empty = self._empty_next_layer(file_, length)
        if empty is not None:
            protocol = empty
        elif self._sigterm:
            from pcapkit.protocols.misc.raw.protocol import \
                Raw as protocol  # isort: skip # pylint: disable=import-outside-toplevel
        elif proto in (engine_verdict(site) or ()):
            protocol = ModuleDescriptor('pcapkit.protocols.application.cdp.protocol', 'CDP').klass
        else:
            protocol = self._lookup_next_layer(Link.__proto__, proto)

        return self._parse_next_layer(protocol, file_, length, alias=proto, packet=packet,
                                      layer=self._exlayer, protocol=self._exproto,
                                      context=self._exctx, **state)
