# -*- coding: utf-8 -*-
"""SNAP - Subnetwork Access Protocol
=======================================

.. module:: pcapkit.protocols.link.snap.protocol

:mod:`pcapkit.protocols.link.snap.protocol` contains
:class:`~pcapkit.protocols.link.snap.protocol.SNAP` only,
which implements the extractor for the IEEE 802 Subnetwork Access
Protocol (SNAP) [*]_ header, whose structure is described as below:

.. table::

   ====== ===== ================ =========================================
   Octets Bits  Name             Description
   ====== ===== ================ =========================================
   0          0 ``snap.oui``     Organizationally Unique Identifier
   ------ ----- ---------------- -----------------------------------------
   3         24 ``snap.pid``     Protocol identifier
   ====== ===== ================ =========================================

.. [*] https://en.wikipedia.org/wiki/Subnetwork_Access_Protocol

"""
import collections
from typing import TYPE_CHECKING

from pcapkit.const.llc.lsap import LSAP as Enum_LSAP
from pcapkit.const.reg.ethertype import EtherType as Enum_EtherType
from pcapkit.corekit.decorators import beholder
from pcapkit.corekit.fields.numbers import EnumField
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.protocols.link.link import Link
from pcapkit.protocols.link.mimic import MIMIC_UNREGISTERED_ETHERTYPES
from pcapkit.protocols.link.snap.data import SNAP as Data_SNAP
from pcapkit.protocols.link.snap.mimic import MIMIC_RULES
from pcapkit.protocols.link.snap.schema import SNAP as Schema_SNAP
from pcapkit.protocols.protocol import ProtocolBase
from pcapkit.utilities.conformance import engine_verdict
from pcapkit.utilities.exceptions import RegistryError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, DefaultDict, Literal, Optional, Type

    from pcapkit.protocols.schema import Schema

__all__ = ['SNAP']

#: Resolves a PID that is an EtherType exactly as
#: :class:`~pcapkit.protocols.link.ethernet.schema.Ethernet` resolves its
#: ``type``, so one no member names, such as CDP's ``0x2000``, is read on
#: (:issue:`4035`).
_ETHERTYPE_FIELD = EnumField(length=2, namespace=Enum_EtherType)


def _ethertype(oui: 'int') -> 'bool':
    """Tell whether the PID under an OUI is an EtherType.

    Args:
        oui: Organizationally Unique Identifier.

    Returns:
        Whether ``oui`` is ``00-00-00`` (:rfc:`9542#section-3`), or one under
        which the engine mimicked reads the PID as an EtherType, by
        ``MIMIC_RULES``.

    """
    return not oui or oui in (engine_verdict(MIMIC_RULES.pid) or ())


class SNAP(Link[Data_SNAP, Schema_SNAP],
           schema=Schema_SNAP, data=Data_SNAP):
    """This class implements IEEE 802 Subnetwork Access Protocol.

    The header is the information field of an
    :class:`~pcapkit.protocols.link.llc.protocol.LLC` PDU whose DSAP is
    :attr:`~pcapkit.const.llc.lsap.LSAP.SNAP`. Under the OUI ``00-00-00`` the
    protocol identifier is an EtherType (:rfc:`9542#section-3`), and the
    payload is dispatched through :attr:`Link.__proto__
    <pcapkit.protocols.link.link.Link.__proto__>` as Ethernet dispatches it, as
    under Cisco's ``00-00-F8`` with the ``wireshark`` mimic (:ref:`mimic-mode-snap`).
    Under any other OUI the protocol identifier is that organization's, and
    the payload is dispatched through :attr:`__pid__` by the OUI and the PID,
    or kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw` where it holds
    no entry for them.

    .. versionadded:: 1.9.0

    .. versionchanged:: 1.13.0

       A payload under a vendor OUI dispatches through :attr:`__pid__`, and a
       CDP packet under Cisco's OUI ``00-00-0C`` and PID ``0x2000`` is read as
       :class:`~pcapkit.protocols.application.cdp.protocol.CDP`. Under the
       ``wireshark`` mimic, a PID under Cisco's OUI ``00-00-F8`` is read as an
       EtherType, as Wireshark reads it. A PID that is an EtherType no member
       names is read on, where the header was refused, and under the DPKT
       mimic ``0x2000`` is read as CDP, as DPKT reads it (:ref:`mimic-mode-cdp`).

       Behind an 802.3 frame, the next layer is handed the pad, less the LLC
       and SNAP headers, as ``padded_to``, so it reads the zero octets of the
       pad past its own length as pad, with no
       :class:`~pcapkit.utilities.warnings.TrailerWarning` (:issue:`4358`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: OUI and PID to the protocol class a payload under a vendor OUI is parsed
    #: as, written by :meth:`register_pid`; a pair with no entry is
    #: :class:`~pcapkit.protocols.misc.raw.protocol.Raw`. Cisco's OUI
    #: ``00-00-0C`` carries CDP as PID ``0x2000``. OUI ``00-00-00`` keys
    #: nothing here, its PID being an EtherType.
    __pid__ = collections.defaultdict(
        lambda: ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'),
        {
            (0x00000C, 0x2000): ModuleDescriptor('pcapkit.protocols.application.cdp.protocol', 'CDP'),
        },
    )  # type: DefaultDict[tuple[int, int], ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]]

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Subnetwork Access Protocol"]':
        """Name of current protocol."""
        return 'Subnetwork Access Protocol'

    @property
    def length(self) -> 'Literal[5]':
        """Header length of current protocol."""
        return 5

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_SNAP':
        """Read IEEE 802 Subnetwork Access Protocol.

        Structure of SNAP header [IEEE Std 802]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |      Organizationally Unique Identifier       |  Protocol...  |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |...Identifier  |
           +-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        oui = int.from_bytes(schema.oui, 'big')
        ethertype = _ethertype(oui)
        pid = _ETHERTYPE_FIELD.post_process(schema.pid, {}) if ethertype else schema.pid
        snap = Data_SNAP(
            oui=oui,
            pid=pid,
        )
        # NOTE: The pad an LLC PDU hands on runs over this header too (#4358).
        padded_to = kwargs.get('padded_to')
        if padded_to is not None:
            padded_to -= self.length
        self._padded_to = padded_to  # pylint: disable=attribute-defined-outside-init
        return self._decode_next_layer(snap, pid if ethertype else -1, length - self.length)

    def make(self, *,
             oui: 'int' = 0x000000,
             pid: 'Enum_EtherType | int' = Enum_EtherType.Internet_Protocol_version_4,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_SNAP':
        """Make (construct) packet data.

        Args:
            oui: Organizationally Unique Identifier.
            pid: Protocol identifier, an EtherType where ``oui`` is
                ``00-00-00``.
            payload: Payload data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``oui`` does not fit in 24 bits, or ``pid`` is a
                name, a :obj:`bool`, or a code its field cannot carry.

        """
        oui_ = self._make_uint(oui, bits=24, name='OUI')
        if oui_:
            pid_ = self._make_uint(pid, bits=16, name='PID')
        else:
            pid_ = int(self._make_index(pid, Enum_EtherType, bits=16, name='PID'))

        return Schema_SNAP(
            oui=self._make_pack(oui_, size=3),
            pid=pid_,
            payload=payload,
        )

    @classmethod
    def register_pid(cls, code: 'int', protocol: 'ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]', *,
                     oui: 'int') -> 'None':
        """Register the protocol class a PID under a vendor OUI is parsed as, see :attr:`__pid__`.

        Arguments:
            code: PID, as ``oui`` assigns it
            protocol: module descriptor or a
                :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass
            oui: OUI the PID is assigned under

        Raises:
            pcapkit.utilities.exceptions.RegistryError: If ``oui`` is
                ``00-00-00``, whose PID is an EtherType that
                :func:`~pcapkit.foundation.registry.protocols.link.register_ethertype`
                registers, or ``protocol`` is not a
                :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass.

        Warns:
            pcapkit.utilities.warnings.RegistryWarning: If a different entry is
                already registered for ``oui`` and ``code``; it is overwritten.
                Handing back the entry already stored, or one equal to it, is a
                silent no-op.

        .. versionadded:: 1.13.0

        """
        if oui == 0:
            raise RegistryError(f'{cls.__name__}: OUI 00-00-00 carries an EtherType, '
                                f'registered with register_ethertype, not PID {code!r}')
        klass = protocol.klass if isinstance(protocol, ModuleDescriptor) else protocol
        if not (isinstance(klass, type) and issubclass(klass, ProtocolBase)):
            raise RegistryError(f'{cls.__name__}: protocol must be a Protocol subclass, not {protocol!r}')
        incumbent = cls.__pid__.get((oui, code))
        if incumbent is protocol or incumbent == protocol:
            return
        if incumbent is not None:
            warn(f'OUI {oui >> 16:02X}-{oui >> 8 & 0xFF:02X}-{oui & 0xFF:02X} PID {code:#06x} '
                 f'already registered, overwriting {incumbent!r} with {protocol!r}', RegistryWarning)
        cls.__pid__[(oui, code)] = protocol

    @classmethod
    def index_member(cls) -> 'Enum_LSAP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in the LLC address values,
            since no link type, EtherType, protocol number or port names it.

        """
        return Enum_LSAP.SNAP  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {}

    def __length_hint__(self) -> 'Literal[5]':
        """Return an estimated length for the object."""
        return 5

    ##########################################################################
    # Utilities.
    ##########################################################################

    @beholder  # type: ignore[arg-type]
    def _import_next_layer(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[misc]
                           packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import next layer extractor.

        Arguments:
            proto: next layer protocol index
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack
                <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of next layer: the class :attr:`__pid__` registers for a
            vendor OUI and its PID, and otherwise the one
            :meth:`Link._import_ethertype
            <pcapkit.protocols.link.link.Link._import_ethertype>` imports for
            ``proto``, as Ethernet imports one. Either is handed the pad
            :meth:`read` was, less this header, as ``padded_to``
            (:issue:`4358`).

        """
        oui = int.from_bytes(self.__header__.oui, 'big')
        key = (oui, self.__header__.pid)
        if _ethertype(oui) or key not in self.__pid__:
            return self._import_ethertype(proto, length,
                                          site=MIMIC_UNREGISTERED_ETHERTYPES.ethertype,
                                          packet=packet, padded_to=self._padded_to)

        state = {} if self._padded_to is None else {'padded_to': self._padded_to}
        file_ = self._get_payload()
        if length is None:
            length = len(file_)

        if TYPE_CHECKING:
            protocol: 'Type[ProtocolBase]'
        empty = self._empty_next_layer(file_, length)
        if empty is not None:
            protocol = empty
        elif self._sigterm:
            from pcapkit.protocols.misc.raw.protocol import \
                Raw as protocol  # isort: skip # pylint: disable=import-outside-toplevel
        else:
            protocol = self._lookup_next_layer(self.__pid__, key)

        return self._parse_next_layer(protocol, file_, length, alias=key[1], packet=packet,
                                      layer=self._exlayer, protocol=self._exproto,
                                      context=self._exctx, **state)
