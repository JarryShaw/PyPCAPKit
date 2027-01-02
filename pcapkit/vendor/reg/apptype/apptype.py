# -*- coding: utf-8 -*-
"""Application Layer Protocol Numbers
========================================

.. module:: pcapkit.vendor.reg.apptype.apptype

This module contains the vendor crawler for **Application Layer Protocol Numbers**,
which is automatically generating :class:`pcapkit.const.reg.apptype.apptype.AppType`.

It also carries the machinery the per-transport crawlers in this package
share -- the one pass over IANA's CSV that groups its rows, and the templates
that render them -- since they all read the same registry and differ only in
which rows they claim. See :class:`~pcapkit.vendor.reg.apptype.tcp.TCP` and its
siblings for those.

"""

import collections
import csv
import keyword
import re
import textwrap
from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import Info, info_final
from pcapkit.utilities.warnings import VendorRuntimeWarning, warn
from pcapkit.vendor.default import Vendor, render_missing

if TYPE_CHECKING:
    from collections import Counter, OrderedDict
    from typing import Callable, Iterable, Optional

__all__ = ['AppType']

#: Transport protocols the registry is partitioned over, in the order
#: :class:`~pcapkit.const.reg.apptype.apptype.TransportProtocol` declares them.
#: A registry row naming none of these -- IANA leaves the column empty -- is not
#: an assignment to anything, so it is documented rather than declared.
TRANSPORTS = ('tcp', 'udp', 'sctp', 'dccp')

#: Per-process cache of the parsed registry, keyed by :attr:`Vendor.LINK`.
#:
#: The crawlers in this package all read the same IANA CSV, and
#: :meth:`Vendor._request` is per-instance, so ``pcapkit-vendor`` would otherwise
#: fetch the same file from IANA once per crawler in a single run.
_CACHE = {}  # type: dict[str, list[str]]

#: The canonical service for each port IANA assigns more than one to, per
#: transport protocol, as ``{transport: {port: service name}}``.
#:
#: IANA genuinely registers more than one service on TCP/80 -- ``http``, ``www`` and
#: ``www-http`` -- and gives no precedence among them, so the registry cannot
#: derive which one a port lookup should answer with. Registry row order does not
#: supply it either: taken alone it answers many of these pairs differently
#: from the rest of the world, giving ``l2f`` for 1701 and ``shilp`` for 2049.
#:
#: So this follows the industry convention instead, taken from :file:`/etc/services`
#: -- the same answer :func:`socket.getservbyport` gives. Each entry is the first
#: name that file lists for the ``(port, transport)`` pair **that IANA also
#: registers there**: :file:`/etc/services` carries local names of its own, e.g.
#: ``jetdirect`` on 9100/tcp, and this registry is IANA's rather than the host's.
#:
#: Curated rather than read at crawl time on purpose: :file:`/etc/services` is not
#: present on every platform and differs between the ones that have it, so reading
#: it would make the generated modules depend on the machine that generated them.
#: A colliding port with no entry here warns and falls back to IANA's oldest row.
CANONICAL = {
    'tcp': {
        42: 'nameserver', 63: 'whois++', 80: 'http', 105: 'csnet-ns', 113: 'auth',
        351: 'matip-type-b', 352: 'dtag-ste-sb', 465: 'urd', 631: 'ipp', 666: 'mdqs',
        888: 'cddbp', 999: 'garcon', 1525: 'prospero-np', 1701: 'l2tp',
        1989: 'tr-rsrb-p3', 1992: 'stun-p3', 2049: 'nfs', 3000: 'hbci',
        3002: 'exlm-agent', 3478: 'stun', 4444: 'krb524', 5349: 'stuns',
        9100: 'hp-pdl-datastr',
    },
    'udp': {
        42: 'nameserver', 63: 'whois++', 80: 'http', 105: 'csnet-ns',
        351: 'matip-type-b', 352: 'dtag-ste-sb', 512: 'biff', 666: 'mdqs',
        750: 'kerberos-iv', 999: 'applix', 1525: 'prospero-np', 1701: 'l2tp',
        1989: 'tr-rsrb-p3', 1992: 'stun-p3', 2049: 'nfs', 3000: 'hbci',
        3002: 'exlm-agent', 3478: 'stun', 4444: 'krb524', 5349: 'stuns',
        9100: 'hp-pdl-datastr',
    },
    'sctp': {},
    'dccp': {},
}  # type: dict[str, dict[int, str]]

#: Template for the transport-agnostic base registry, i.e. the one module in this
#: package that carries :class:`~...TransportProtocol`, the member shape and the
#: lookup, and no members at all.
BASE = lambda NAME, DOCS, FLAG, TABLE, MISS, MODL: f'''\
# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""{(name := DOCS.split(' [', maxsplit=1)[0])}
{'=' * (len(name) + 6)}

.. module:: {MODL.replace('vendor', 'const')}

This module contains the constant enumeration for **{name}**,
which is automatically generated from :class:`{MODL}.{NAME}`.

"""
import keyword
import re
from typing import TYPE_CHECKING, cast

from aenum import IntEnum, StrEnum, auto, extend_enum

from pcapkit.corekit.enum import EnumLookup, EnumRegistry
from pcapkit.corekit.sentinels import NO_DEFAULT
from pcapkit.utilities.exceptions import CaughtByCaller, EnumValueError

__all__ = ['TransportProtocol', '{NAME}']

if TYPE_CHECKING:
    from typing import Any, Mapping, Optional, Type

    from pcapkit.corekit.multidict import MultiDict


class TransportProtocol(EnumLookup, IntEnum):
    """Transport layer protocol."""

    # mypy has no aenum plugin, so this class is a plain class to it: every
    # member below is cast rather than left as a bare auto()-valued one --
    # a bare auto() infers as Any, while the TransportProtocol annotations
    # that use each member (__transport__, and the proto default on
    # __new__, get and get_all) expect TransportProtocol. cast is the
    # identity function at run time, so this changes nothing that runs --
    # see GitHub issue #770. mypy.ini sets warn_redundant_casts, so if aenum
    # ever ships type stubs letting it infer TransportProtocol on its own,
    # these casts start erroring instead of lingering as dead scaffolding.
    #
    # Values are sequential from 0: ``undefined`` is declared explicitly as
    # ``0`` and every other member is ``auto()``, which continues from the
    # preceding explicit value rather than needing its own ``_start_ = 0`` to
    # begin there. A ruling given in review of the work for #860 is explicit
    # that ``undefined`` stays a direct ``0`` for that reason: the other, real
    # transports use ``auto()``, so no ``_start_`` has to be defined and the
    # declaration of ``undefined`` stays explicit. The class is an ``IntEnum``
    # rather than an ``IntFlag`` (GitHub issue #808), and a ruling given in
    # review of that work treats a ``|``-joined value as a whole rather than
    # parsing it as a composite. With no composite decoding to serve, the
    # owner's further ruling on GitHub issue #860 makes the values sequential
    # rather than powers of two: that spacing existed mainly for code that
    # composed values like ``tcp | udp``, which the whole-value lookup does not
    # accept. :meth:`AppType._dispatch` never decodes an ``int`` -- composed by
    # hand with ``|`` or passed bare -- into anything narrower than the whole
    # value it already is; a plain ``dict.get`` lookup cannot tell a composed
    # ``int`` from any other one that happens to equal it. So ``tcp | udp``
    # (``3``) resolves as ``sctp``'s own value, silently, with no exception.

    #: No transport protocol. ``TransportProtocol(0) is undefined`` and
    #: ``bool(undefined)`` is ``False``; it is the ``proto`` sentinel default
    #: for ``__transport__``, ``__new__``, ``get`` and ``get_all``. The base
    #: registry's ``_missing_`` does not answer with it: its unassigned and
    #: reserved spans answer with the asking registry's transport
    #: (:issue:`2048`).
    undefined = cast('TransportProtocol', 0)

    #: Transmission Control Protocol.
    tcp = cast('TransportProtocol', auto())
    #: User Datagram Protocol.
    udp = cast('TransportProtocol', auto())
    #: Stream Control Transmission Protocol.
    sctp = cast('TransportProtocol', auto())
    #: Datagram Congestion Control Protocol.
    dccp = cast('TransportProtocol', auto())

    @classmethod
    def get(cls, key: 'int | str', default: 'Any' = NO_DEFAULT) -> 'TransportProtocol':
        """Resolve ``key`` to a member, matching a name case-insensitively.

        Delegates to :meth:`~pcapkit.corekit.enum.EnumLookup.get` for
        :issue:`877`'s re-parenting, but keeps this override rather than dropping
        it, for one behaviour the base does not reproduce on its own: **case
        folding**. This class matches a name case-insensitively
        (``key.lower()``); the base's own ``str`` branch is case-sensitive.
        The basis is :rfc:`6335#section-8.1.1`, which writes the transport
        protocol upper case where IANA's registry writes it lower case: a
        spelling disagreement, which :issue:`903` ruled is
        enough for case-insensitivity.
        Lowering ``key`` before delegating reproduces that: every member name
        here is already lower-case, so a lowered ``key`` still hits the base's
        exact ``_member_map_`` lookup.

        Case folding is the *only* thing this override adds. It does not
        convert the base's name-miss exception: the ruling given in review of
        the work for :issue:`877`, implemented in :issue:`923`, is
        that the exception follows what stdlib's ``Enum`` would raise in the
        circumstances, :exc:`ValueError` or :exc:`KeyError` as the case may
        be, and comes from :mod:`pcapkit.utilities.exceptions` rather than
        being a builtin. A stdlib ``E['nosuch']`` raises :exc:`KeyError`, so a
        name miss reaches the caller as
        :exc:`~pcapkit.utilities.exceptions.EnumKeyError` from the base.
        :class:`AppType` and its per-transport registries raise
        :exc:`~pcapkit.utilities.exceptions.EnumValueError` from their own
        ``get()`` because it takes an :class:`int` port and never accepts a
        name; that is not a name-miss policy, so it sets none for this class
        to follow. The
        maintainer's ruling given in review of the work for :issue:`808`, that
        :class:`TransportProtocol` is not to be extended at all, holds either
        way: the refusal is a refusal and mints nothing, whichever exception
        class it raises.

        The base is a :class:`classmethod`
        (:meth:`~pcapkit.corekit.enum.EnumLookup.get`), so this override is
        one too, to delegate at all -- as
        :meth:`~pcapkit.const.http.method.Method.get` is
        (:issue:`908`). A caller invoking it by name cannot tell it from a
        :class:`staticmethod`; only code taking it as a bare callable or
        introspecting ``__func__`` could.

        ``default`` is accepted here because an override without it would be
        a genuine LSP violation, this class' ``get`` being a
        :class:`classmethod` override of one that has it: a caller holding a
        :class:`~pcapkit.corekit.enum.EnumLookup`-typed reference could pass ``default=`` and hit a :exc:`TypeError` at this
        subclass. Forwarded verbatim to
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` rather than
        reimplemented, so it behaves exactly as the base's own ``default``
        does: a fallback to an *already-registered* value, resolved through
        ``_value2member_map_`` and never through the constructor, so
        passing one cannot mint either. A call that omits it resolves as if
        the parameter did not exist.

        Args:
            key: Key to get enum item.
            default: An already-registered value to fall back to when
                ``key`` resolves to nothing.
                :data:`~pcapkit.corekit.sentinels.NO_DEFAULT`, the default, means *no default* -- see
                :meth:`~pcapkit.corekit.enum.EnumLookup.get`.

        Raises:
            EnumKeyError: If ``key`` names no member and there is no usable
                ``default``. A :exc:`KeyError`, from the base
                (:issue:`923`).
            EnumValueError: If ``key`` is a value no member carries and there
                is no usable ``default``. A :exc:`ValueError`, from the base.

        """
        if isinstance(key, str):
            return super().get(key.lower(), default)
        # NOTE: TransportProtocol is never extended (ruled for #808): minting would grow without bound.
        # A ``|``-joined name is taken whole (also #808), so it is refused like any non-member.
        # NOTE: delegating, as every ``EnumLookup`` does, raises a ValueError on a key it cannot
        # resolve (#923) and lets ``get(1.0)`` answer ``tcp``; :mod:`pcapkit` only passes a ``str``.
        return super().get(key, default)

    # NOTE: no ``_missing_``, as an ``aenum.IntEnum`` raises ValueError on an undeclared value;
    # only an ``IntFlag`` base (#808) composes pseudo-members such as ``tcp|udp`` (#647).


class {NAME}(EnumRegistry, StrEnum):
    """[{NAME}] {DOCS}

    This is the transport-agnostic base of the per-transport registries in
    :mod:`pcapkit.const.reg.apptype`, and it declares **no members of its own**.
    IANA keys every assignment on a ``(service, port, transport)`` triple, so a
    service belongs to the registry of the transport protocol that carries it --
    :class:`~pcapkit.const.reg.apptype.tcp.TCP`,
    :class:`~pcapkit.const.reg.apptype.udp.UDP`,
    :class:`~pcapkit.const.reg.apptype.sctp.SCTP` or
    :class:`~pcapkit.const.reg.apptype.dccp.DCCP`. Being memberless is also what
    makes it subclassable at all, since |aenum|_ refuses to extend an
    enumeration that already has members.

    Note:
        The rows below are the registry entries whose **transport protocol column
        is empty**. A blank transport is not an assignment to anything, so there
        is no registry they could be members of and they are documented here
        instead. Most are historic service or IP-protocol names with no port
        either; the rest are IANA's own reserved, unassigned and withdrawn
        markers.

    {TABLE}

    """

    if TYPE_CHECKING:
        #: Service name.
        svc: 'str'
        #: Port number.
        port: 'int'
        #: Transport protocol carrying the service, i.e. the single transport
        #: protocol of the registry this member lives in.
        proto: 'TransportProtocol'

    #: Transport protocol whose assignments this registry holds. The base
    #: registry holds none, so it names none.
    __transport__: 'TransportProtocol' = TransportProtocol.undefined

    #: Members of this registry, keyed on port number -- a
    #: :class:`~pcapkit.corekit.multidict.MultiDict` because IANA genuinely
    #: assigns several services to one port, and a plain mapping would keep only
    #: the last of them.
    #:
    #: Declared here as :obj:`None` and overridden in each subclass: a mutable
    #: class attribute declared on this class would be *shared* by every
    #: subclass, so every transport's ports would collide with each other in
    #: one mapping.
    __registry__: 'Optional[MultiDict[int, {NAME}]]' = None

    #: Registry class owning each transport protocol, i.e. what
    #: :meth:`get` delegates to when called on this class rather than on one of
    #: them. Populated by :mod:`pcapkit.const.reg.apptype`, which imports each
    #: of them on first use, since this module cannot import its own subclasses.
    __registries__: 'Mapping[TransportProtocol, Type[{NAME}]]' = {{}}

    #: Canonical service per port, for the ports carrying more than one. The base
    #: registry has no members and so no collisions.
    __canonical__: 'dict[int, str]' = {{}}

    def __new__(cls, value: 'int', name: 'str',
                proto: 'TransportProtocol' = TransportProtocol.undefined) -> 'Type[{NAME}]':
        """Create a member from a registry row and add it to :attr:`__registry__`.

        A member declares its port alone where its service name is its own name,
        as ``exp2 = 1022`` does, and adds the name only where the two differ, as
        in ``ltp_deepspace = 1113, 'ltp-deepspace'``; ``_generate_next_value_``
        supplies the name a bare port leaves out.

        Args:
            value: Port number.
            name: Service name.
            proto: Transport protocol carrying the service;
                :attr:`TransportProtocol.undefined`, the default, takes the
                registry's :attr:`__transport__`.

        Raises:
            ValueError: If called on the base registry, which holds no members
                of its own, rather than on a per-transport subclass.

        """
        if proto is TransportProtocol.undefined:
            proto = cls.__transport__
        temp = f'{{name}} [{{value}} - {{proto.name}}]'

        obj = str.__new__(cls, temp)
        obj._value_ = temp

        obj.svc = name
        obj.port = value
        obj.proto = proto

        # NOTE: the value is the formatted string, not the port, so services sharing a port stay
        # separate canonical members; an alias would answer to the other's name.
        if cls.__registry__ is None:
            raise ValueError(f'{{cls.__name__}} holds no members; they belong to its per-transport '
                             'subclasses')
        cls.__registry__.add(value, obj)

        return obj

    @staticmethod
    def _generate_next_value_(name: 'str', start: 'int', count: 'int', last_values: 'list[Any]',
                              *args: 'Any', **kwds: 'Any') -> 'tuple[Any, ...]':
        """Take the member's name as the service name of a member declaring its port alone.

        |aenum|_ calls this for a member declaring fewer values than
        :meth:`__new__` requires, passing the values it does declare as ``args``,
        and only when the signature takes ``*args`` and ``**kwds``.

        Args:
            name: Member name.
            start: Unused.
            count: Unused.
            last_values: Unused.
            *args: Values the member declares, i.e. its port.
            **kwds: Unused.

        Returns:
            The port and the member name, as :meth:`__new__` takes them.

        """
        return (*args, name)

    @property
    def aliases(self) -> 'tuple[{NAME}, ...]':
        """Other services sharing :attr:`port` in this member's own registry.

        :issue:`807`. No storage of its own: the registry already keeps every
        colliding service as its own member of :data:`__registry__`, keyed on
        the shared port -- :meth:`get_all` already walks that same bucket to
        answer with the aliases after the canonical member, so this is exactly
        that bucket, minus ``self``. Derived fresh on every access rather than
        cached once, since :meth:`register_alias` can add a new member to the
        bucket at any time and a cached tuple would go stale the moment one is
        -- the same reason the ``_value_`` :meth:`__new__` sets never grows an
        alias list of its own; see :meth:`__repr__` and :meth:`__str__`, which
        do.

        Returns:
            Every other member this registry holds at :attr:`port`, in
            :data:`__registry__`'s row order, or an empty :class:`tuple` when
            nothing else collides -- never :obj:`None`, so a caller never has
            to guard the read.

        """
        return tuple(member for member in self.__registry__.getlist(self.port)  # type: ignore[union-attr]
                     if member is not self)

    def __repr__(self) -> 'str':
        """Show the member as ``<Registry.service: port [transport]>``, listing its
        :attr:`aliases` before the closing bracket when it has any."""
        # NOTE: the suffix (#807) appears only when :attr:`aliases` is non-empty, else the #806 form;
        # :attr:`aliases` is derived per call, so :meth:`register_alias` re-renders the whole port.
        base = f'<{{self.__class__.__name__}}.{{self.svc}}: {{self.port}} [{{self.proto.name}}]'
        aliases = self.aliases
        if not aliases:
            return f'{{base}}>'
        return f'{{base}} (aliases: {{", ".join(alias.svc for alias in aliases)}})>'

    def __str__(self) -> 'str':
        """Show the member as ``service [port - transport]``, followed by its
        :attr:`aliases` when it has any."""
        # NOTE: the __repr__ suffix, never folded into ``_value_``: that is the ``_value2member_map_``
        # key fixed at class creation (#807), so ``str(member) != member.value`` on a shared port.
        base = f'{{self.svc}} [{{self.port}} - {{self.proto.name}}]'
        aliases = self.aliases
        if not aliases:
            return base
        return f'{{base}} (aliases: {{", ".join(alias.svc for alias in aliases)}})'

    def __int__(self) -> 'int':
        """Convert the member to its port number."""
        return self.port

    def __lt__(self, other: '{NAME}') -> 'bool':
        return self.port < other

    def __gt__(self, other: '{NAME}') -> 'bool':
        return self.port > other

    def __le__(self, other: '{NAME}') -> 'bool':
        return self.port <= other

    def __ge__(self, other: '{NAME}') -> 'bool':
        return self.port >= other

    def __eq__(self, other: 'Any') -> 'bool':
        """Compare the member's port number with ``other``."""
        return self.port == other

    def __ne__(self, other: 'Any') -> 'bool':
        return self.port != other

    def __hash__(self) -> 'int':
        """Hash the member by its port number, as :meth:`__eq__` compares it.

        Keeping the two consistent is what lets a member and the bare
        :obj:`int` port it carries be the same key of an :obj:`int`-keyed
        mapping -- which is how :meth:`Transport.analyze
        <pcapkit.protocols.transport.transport.Transport.analyze>` reads
        :attr:`Transport.__proto__
        <pcapkit.protocols.transport.transport.Transport.__proto__>` with
        either one.

        """
        return hash(self.port)

    @classmethod
    def _dispatch(cls, key: 'int', proto: 'TransportProtocol | str | int') -> 'Type[{NAME}]':
        """The registry that owns ``proto``, or ``cls`` where it is one already.

        Args:
            key: Port number the caller is looking up, validated here so that
                every entry point rejects a non-port identically.
            proto: Transport protocol, as a member, its name, or a bare
                :class:`int`. That last shape is not merely defensive:
                :class:`~pcapkit.const.reg.apptype.apptype.TransportProtocol`
                is an ``IntEnum``, not an ``IntFlag``
                (:issue:`808`), so
                ``TransportProtocol.a | TransportProtocol.b`` -- built by hand,
                the same as any caller passing a literal port-transport bitmask
                -- falls through to ``int.__or__`` and returns a bare
                :class:`int` rather than a member. Never split back into the
                transports its bits would each name -- a ruling given in review
                of the work for :issue:`808` -- so it is looked up as the one whole
                value it already is, exactly like any other bare int: refused
                when that whole value names no registry, resolved when it
                happens to equal one instead. With the sequential values of
                :issue:`860`, a hand-built composite
                is not guaranteed to be the former -- see
                :meth:`_dispatch`'s own body for a value that resolves.

        Returns:
            The registry class to search.

        Raises:
            ValueError: If ``key`` is not a port number, or if ``proto`` --
                member or bare int, composite or not -- names no registry to
                delegate to.

        """
        # NOTE: refuse a non-port before the miss path formats ``key``: a service name there would
        # mint junk with port -1 (#734).
        if not isinstance(key, int):
            raise ValueError(f'{{key!r}} is not a valid port number for {{cls.__name__}}')
        if cls.__registry__ is not None:
            return cls

        if isinstance(proto, str):
            proto = TransportProtocol.get(proto.lower())

        # NOTE: a member and its bare int hash alike, so this finds any single transport; the cast
        # is for mypy alone, as ``proto`` may be a bare int (#808), not a TransportProtocol key.
        subclass = cls.__registries__.get(cast('TransportProtocol', proto))
        if subclass is not None:
            return subclass

        # NOTE: only ``undefined`` or an int no member equals gets here. Bits are never decoded:
        # a ``|``-joined value is taken whole (#808, #759), so ``tcp | udp`` resolves as ``sctp``.
        raise ValueError(f'{{proto!r}} names no transport protocol registry of '
                         f'{{cls.__name__}}')

    @classmethod
    def get(cls, key: 'int', default: 'Any' = NO_DEFAULT, *,
            proto: 'TransportProtocol | str | int' = TransportProtocol.undefined) -> '{NAME}':
        """Resolve port ``key`` to the member for its canonical service.

        Takes the ``default`` :meth:`~pcapkit.corekit.enum.EnumLookup.get`
        advertises, since an override honours the base's signature rather than
        suppressing the mismatch (:issue:`935`), and answers a miss as the base
        does, from :mod:`pcapkit.utilities.exceptions` (:issue:`923`).

        Args:
            key: Port number to look up.
            default: An already-registered value to fall back to when ``key``
                resolves to nothing: a member's ``value``, such as
                ``'http [80 - tcp]'``, and not a port or a member, which hashes
                as its port. Resolved as
                :meth:`~pcapkit.corekit.enum.EnumLookup.get` resolves its own,
                through ``_value2member_map_`` and so never minting, in the
                registry ``key`` was dispatched to, or else in the class called
                on, which on :class:`{NAME}` itself holds no members.
                :data:`~pcapkit.corekit.sentinels.NO_DEFAULT`, the default, means
                *no default*.
            proto: Transport protocol carrying ``key``. Selects the registry to
                search when called on :class:`{NAME}` itself, which holds no
                members; ignored when called on one of those registries, each of
                which already knows its own transport. **One** transport protocol
                when it does select, since one registry is what a port lookup can
                answer from -- a member's own ``proto`` names exactly one, so
                passing it straight back in always resolves, while a composite
                built by hand is looked up as the whole value it is rather
                than decoded into a guess -- refused if that whole value
                names no registry, resolved to whichever real member it
                happens to equal otherwise (see :meth:`_dispatch`).

        Returns:
            The **canonical** service for ``key``. IANA assigns several services
            to some ports -- ``80`` carries ``http``, ``www`` and ``www-http`` --
            and names no precedence among them, so :data:`__canonical__` supplies
            the one the rest of the world answers with. The others remain real,
            named members and are reached through :meth:`get_all`. A port
            with no row of its own resolves to an unregistered member that is
            not added to the registry (:issue:`860`). Its name is the label of
            the IANA span holding the port, whatever that label is --
            ``reserved``, ``unassigned``, or a service name such as ``swx`` --
            or ``unknown`` when no span holds it, either way carrying this
            registry's own transport (:issue:`2048`).

        Raises:
            EnumValueError: If ``key`` resolves to nothing and there is no
                usable ``default``: a ``key`` that is not a port number, since
                this registry resolves ports and not service names, including
                one outside ``0..65535``, which :meth:`_missing_` rejects rather
                than minting over, so that ``get`` is never more permissive than
                ``{NAME}(...)``; or, on :class:`{NAME}` itself, a ``proto``
                naming no registry to delegate to, composite or not (see
                :meth:`_dispatch`). A :exc:`ValueError`, and quiet, as from the
                base.
            EnumKeyError: If, on :class:`{NAME}` itself, ``proto`` is a name no
                :class:`TransportProtocol` member carries, from
                :meth:`TransportProtocol.get`.

        """
        owner = cls
        try:
            owner = cls._dispatch(key, proto)

            matched = owner.__registry__.getlist(key)  # type: ignore[union-attr]
            if matched:
                canonical = owner.__canonical__.get(key)
                if canonical is not None:
                    for member in matched:
                        if member.svc == canonical:
                            return member
                # NOTE: IANA's oldest row, for a collision postdating :data:`__canonical__`, even one
                # ``aenum.extend_enum`` made, which must not displace the registry's earlier answer.
                return matched[0]

            # NOTE: minting on a ``None`` answer would name members such as ``PORT_-1_tcp`` (#758);
            # ``get`` never mints (#860). 8011, IANA's on TCP and UDP only, is ``unknown`` on SCTP (#2048).
            ret = owner._missing_(key)
        except ValueError as error:
            # NOTE: answered as EnumLookup.get answers a value miss (#923, #2545),
            # with ``default`` from the registry dispatched to, else from ``cls``.
            if default is NO_DEFAULT or default not in owner._value2member_map_:
                raise EnumValueError(str(error), quiet=True) from error
            return owner._value2member_map_[default]
        if ret is None:
            ret = owner._unregistered_member(key, 'unknown', owner.__transport__)
        return ret

    @classmethod
    def get_all(cls, key: 'int', *,
                proto: 'TransportProtocol | str | int' = TransportProtocol.undefined) -> 'tuple[{NAME}, ...]':
        """Every service IANA assigns to a port, canonical first.

        :meth:`get` answers with one member because that is what a port lookup
        means everywhere else -- :func:`socket.getservbyport` returns a single
        name -- but IANA really does register more than one service on some
        ports, TCP/80 among them, and discarding all but one would be inventing
        a registry it does not have.
        This is how the rest are reached.

        Args:
            key: Port number to look up.
            proto: Transport protocol carrying ``key``, as for :meth:`get`.

        Returns:
            The canonical member followed by its aliases, in registry row order.
            Never empty: a port with no assignment goes through :meth:`get`, so it
            is answered with an unregistered member rather than an empty result.

        Raises:
            ValueError: As :meth:`get`.

        """
        owner = cls._dispatch(key, proto)

        canonical = owner.get(key)
        matched = owner.__registry__.getlist(key)  # type: ignore[union-attr]
        return (canonical, *(member for member in matched if member is not canonical))

    @classmethod
    def _sanitize_identifier(cls, name: 'str') -> 'str':
        """Derive a valid Python attribute name from a raw service name.

        Shared by :meth:`register` and :meth:`register_alias`, both of which
        mint a name-carrying member at runtime and need the same sanitising
        steps :meth:`~pcapkit.vendor.default.Vendor.safe_name` applies to
        every statically declared member's name at generation time (minus its
        fallback; each caller raises instead -- see their own ``Raises``).
        Reproduced here rather than imported, since this module is generated
        *from* :mod:`pcapkit.vendor` and importing back would run a crawler
        built for one pass over IANA's CSV for what is otherwise a plain
        string transform.

        Args:
            name: Raw label, exactly as a caller would want it to read on
                :attr:`svc`.

        Returns:
            The sanitised identifier -- not guaranteed to be a valid Python
            identifier at all (empty, or leading with a digit); callers check
            :meth:`str.isidentifier` themselves and raise with the context
            appropriate to their own call.

        """
        stripped = re.sub(r'\\(.*\\)', '', name)
        collapsed = '_'.join(stripped.split())
        replaced = re.sub(r'\\W', '_', collapsed)
        identifier = '_'.join(filter(None, replaced.split('_')))
        # NOTE: the keyword guard ``AppType.process`` applies at generation time: a reserved word is
        # no attribute name, so it takes the same trailing underscore.
        if keyword.iskeyword(identifier):
            identifier = f'{{identifier}}_'
        return identifier

    @classmethod
    def _validate_value(cls, value: 'Any') -> 'None':
        """Reject ``value`` unless it is a port number in ``0``-``65535``.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with the check :meth:`_missing_` makes, and the message it raises, so
        :meth:`register` and :meth:`get` refuse a value failing it in the same
        words (:issue:`1792`).

        Args:
            value: Port number about to be minted.

        Raises:
            EnumValueError: If ``value`` is not an :class:`int` in
                ``0``-``65535``. A :exc:`ValueError`, so an ``except
                ValueError`` caller is unaffected.

        """
        if not ({FLAG}):
            raise EnumValueError(f'{{value!r}} is not a valid {{cls.__name__}}')

    @classmethod
    def register(cls, port: 'int', name: 'str') -> '{NAME}':  # pylint: disable=arguments-renamed
        """Mint the first, canonical member at ``port``, in this registry alone.

        The counterpart of :meth:`register_alias`: that method requires
        ``port`` to already carry a member and adds a further name for it;
        this requires the opposite -- ``port`` unclaimed in this registry --
        and mints the first. :meth:`get` does not do this itself, per
        :issue:`860` (the owner's ruling there: only IANA-registered values
        are legitimate, a new entry is properly created through :meth:`register`,
        and ``get`` lacks the information to create one), so this is the only
        way to add a service this registry does not already carry.

        Deliberately scoped like :meth:`register_alias` to **this**
        per-transport registry rather than dispatched through
        :meth:`_dispatch`: minting on one transport must never leak onto a
        transport IANA never assigned the service to, and a write is exactly
        the operation where guessing the right transport for the caller is
        the wrong default.

        Routes ``port`` through :meth:`_validate_value` after the duplicate
        check, as :meth:`~pcapkit.corekit.enum.EnumRegistry.register` does, so
        a port :meth:`get` refuses cannot be minted here either.

        Args:
            port: Port number to register under. Must not already carry a
                member of this registry -- see :meth:`register_alias` for
                that case.
            name: The service name, i.e. what :attr:`svc` reads on the new
                member.

        Returns:
            The newly minted member.

        Raises:
            ValueError: If called on a class that holds no members, i.e. on
                :class:`{NAME}` itself, which is not a
                per-transport registry; if ``port`` already carries a
                member of this registry; if ``name`` sanitises to text that
                is not a valid Python identifier at all; or if the identifier
                it does sanitise to already names an unrelated member of this
                registry.
            EnumValueError: If ``port`` is not an :class:`int` in
                ``0``-``65535``, from :meth:`_validate_value`. A
                :exc:`ValueError`, carrying the message :meth:`get` raises for
                the same port.

        """
        if cls.__registry__ is None:
            raise ValueError(f'{{cls.__name__}} holds no members; register on one of its '
                             'per-transport subclasses instead')

        existing = cls.__registry__.getlist(port)
        if existing:
            raise ValueError(f'{{port!r}} already has a member registered on {{cls.__name__}} '
                             f'({{", ".join(member.svc for member in existing)}}); use '
                             f'{{cls.__name__}}.register_alias() to add a further service name '
                             'for it')
        # NOTE: GitHub issue #1845. Declares that nothing is caught, so the
        # rejection stays loud even inside a ``get`` block that would quiet it.
        with CaughtByCaller():
            cls._validate_value(port)

        identifier = cls._sanitize_identifier(name)
        if not identifier.isidentifier():
            raise ValueError(f'{{name!r}} has no valid Python identifier to register '
                             f'{{cls.__name__}} with (sanitises to {{identifier!r}})')
        if identifier in cls.__members__:
            raise ValueError(f'{{identifier!r}} already names a member of {{cls.__name__}}; '
                             'choose a name whose identifier does not collide')

        return extend_enum(cls, identifier, port, name, cls.__transport__)

    @classmethod
    def register_alias(cls, port: 'int', name: 'str') -> '{NAME}':  # pylint: disable=arguments-renamed
        """Register ``name`` as a new alias on ``port``, in this registry alone.

        :issue:`807`'s third ask, deliberately scoped to **this**
        per-transport registry: ``TCP.register_alias(...)`` never touches
        :class:`~pcapkit.const.reg.apptype.udp.UDP`'s members, which is what
        keeps an alias registered on one transport from leaking onto a
        transport IANA never assigned it -- e.g. registering ``www`` as an alias
        of ``http`` on :class:`~pcapkit.const.reg.apptype.tcp.TCP` and
        :class:`~pcapkit.const.reg.apptype.udp.UDP` leaves it absent from
        :class:`~pcapkit.const.reg.apptype.sctp.SCTP`'s port 80, exactly as
        IANA itself never registered it there.

        No new storage: the new member simply joins :data:`__registry__` at
        ``port``, through the same ``aenum.extend_enum`` call
        :meth:`register` uses to mint the first one. It is then reachable
        through :attr:`aliases` on every other member already on ``port``, and
        vice versa, with nothing further to keep in sync.

        The Python attribute name is derived from ``name`` through
        :meth:`_sanitize_identifier`. It has to be ``name``, not ``port`` and
        a counter: an alias whose own name resolves through
        subscription is most of the point of registering one, and
        ``TCP['www_http']`` resolving is exactly what lets a caller reach an
        alias the same way every statically declared member already is.

        Args:
            port: Port number to register the alias under. Must already carry
                at least one member of this registry -- aliasing names a
                second service on a port that already has one, rather than
                declaring a fresh port out of nothing, which is :meth:`register`'s
                job.
            name: The alias's service name, i.e. what :attr:`svc` reads on the
                new member -- kept exactly as given, unlike the identifier
                sanitised from it below. Checked against every member already
                on ``port`` so the same name is never registered twice.

        Returns:
            The newly minted member.

        Raises:
            ValueError: If called on a class that holds no members, i.e. on
                :class:`{NAME}` itself, which is not a
                per-transport registry; if ``port`` carries no member of
                this registry yet; if ``name`` already names one of the
                members already there; if ``name`` sanitises to text that is
                not a valid Python identifier at all -- empty, or leading with
                a digit; or if the identifier it does sanitise to already
                names an unrelated member of this registry.

        """
        if cls.__registry__ is None:
            raise ValueError(f'{{cls.__name__}} holds no members; register the alias on one '
                             'of its per-transport subclasses instead')

        existing = cls.__registry__.getlist(port)
        if not existing:
            raise ValueError(f'{{port!r}} is not yet a member of {{cls.__name__}}; register the '
                             'canonical service before aliasing it')
        if any(member.svc == name for member in existing):
            raise ValueError(f'{{name!r}} is already registered on port {{port}} of {{cls.__name__}}')

        # NOTE: neither generator fallback is reproduced: :meth:`_sanitize_identifier` raises rather
        # than prefix the name, and a ``rename``-style port suffix is the silent rename refused above.
        identifier = cls._sanitize_identifier(name)

        if not identifier.isidentifier():
            raise ValueError(f'{{name!r}} has no valid Python identifier to register '
                             f'{{cls.__name__}} with (sanitises to {{identifier!r}})')
        if identifier in cls.__members__:
            raise ValueError(f'{{identifier!r}} already names a member of {{cls.__name__}}; '
                             'choose a name whose identifier does not collide')

        return extend_enum(cls, identifier, port, name, cls.__transport__)

    @classmethod
    def _unregistered_member(cls, value: 'int', name: 'str',
                              proto: 'TransportProtocol' = TransportProtocol.undefined) -> '{NAME}':
        """Build a member absent from this registry's own lookup tables and
        its :data:`__registry__` side table alike.

        Used by :meth:`_missing_` and :meth:`get` for a port neither resolves
        to a real, IANA-registered service, so that such a lookup grows
        neither table -- contrast :meth:`register`, the explicit,
        caller-named path that does.

        Reconstructs :attr:`svc`, :attr:`port` and :attr:`proto` the same way
        :meth:`__new__` would:
        :meth:`~pcapkit.corekit.enum.EnumRegistry._unregistered_member`
        bypasses :meth:`__new__` entirely
        (it builds through ``cls._member_type_.__new__`` directly), so this
        class's own attributes (``svc``, ``port``, ``proto``) would otherwise be missing and every
        method reading them (:meth:`__repr__`, :meth:`__str__`, :meth:`__int__`,
        the comparison operators, :attr:`aliases`) would raise on the result.
        Deliberately *not* added to :data:`__registry__` -- unlike
        :meth:`__new__`, which always does -- since an unregistered member is
        exactly the one this registry must not remember past the call that
        built it.

        The member is made reducible through
        :meth:`~pcapkit.corekit.enum.EnumRegistry._make_reducible` before it is
        returned, so that it survives :mod:`pickle` and :mod:`copy`. Without
        that, ``Enum.__reduce_ex__`` would reduce it to a lookup of its own
        crafted value -- ``TCP('unknown [54321 - tcp]')`` -- which
        :meth:`_missing_` rejects as not a port, so the member pickled fine and
        then raised :exc:`ValueError` on read-back. That bit reassembly, whose
        :class:`~pcapkit.foundation.reassembly.tcp.data.Datagram` holds these
        members in an unresolved
        :class:`~pcapkit.foundation.reassembly.data.Deferred`: measured
        before the fix, 59,413 of the 65,536 possible ports -- every
        ``unknown`` and every IANA-span label alike, not just the truly
        unregistered ones -- failed to round-trip. Rebuilding re-enters this
        method, so an unpickled member is unregistered exactly as the original
        was and neither lookup table nor :data:`__registry__` grows.

        Args:
            value: Port number.
            name: Bare label for the unregistered member -- what
                :meth:`__new__` calls ``name`` and stores as :attr:`svc`.
            proto: Transport protocol the label names, if any.

        """
        if cls.__registry__ is None:
            raise ValueError(f'{{cls.__name__}} holds no members; they belong to its '
                             'per-transport subclasses')
        temp = f'{{name}} [{{value}} - {{proto.name}}]'
        obj = super()._unregistered_member(temp, name)
        obj.svc = name
        obj.port = value
        obj.proto = proto
        # NOTE: reduce to this method's own (value, name, proto), not to the
        # crafted ``temp`` the base was handed -- see _make_reducible's note.
        return cls._make_reducible(obj, value, name, proto)

    @classmethod
    def _missing_(cls, value: 'int') -> 'Optional[{NAME}]':
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not ({FLAG}):
            raise ValueError(f'{{value!r}} is not a valid {{cls.__name__}}')
        # NOTE: extending this class gives it a member, and aenum then refuses every later subclass;
        # the spans below belong to whichever registry was asked, never to this one.
        if cls.__registry__ is None:
            raise ValueError(f'{{value!r}} is not a valid {{cls.__name__}}')
        # NOTE: a span naming a transport tests ``cls.__transport__`` (#760), and any other registry
        # falls to :meth:`_unregistered_member` (#860); the rest answer each registry's own (#2048).
        {MISS}
        {'' if ''.join(MISS.splitlines()[-1:]).startswith('return') else 'return super()._missing_(value)'}
'''.strip()  # type: Callable[[str, str, str, str, str, str], str]

#: Template for a per-transport registry, i.e. each module holding the
#: members of one transport protocol and nothing else.
TRANSPORT = lambda NAME, DOCS, PROTO, CANON, TABLE, ENUM, MODL: f'''\
# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""{(name := DOCS.split(' [', maxsplit=1)[0])}
{'=' * (len(name) + 6)}

.. module:: {MODL.replace('vendor', 'const')}

This module contains the constant enumeration for **{name}**,
which is automatically generated from :class:`{MODL}.{NAME}`.

"""
from pcapkit.const.reg.apptype.apptype import AppType, TransportProtocol
from pcapkit.corekit.multidict import MultiDict

__all__ = ['{NAME}']


class {NAME}(AppType):
    """[{NAME}] {DOCS}

    Every member's :attr:`~pcapkit.const.reg.apptype.apptype.AppType.proto` is
    ``{PROTO}`` and nothing else, so it labels the registry the member lives in
    rather than restating the whole set IANA assigned the service. A service
    registered on several transports is a separate member of each of their
    registries, which is where that set is read off.

    Note:
        The rows below are this transport's registry entries with **no port
        number assigned**. IANA leaves the port column empty for historic
        service names it never gave a port, so there is nothing for a member to
        be valued on and they are documented here instead.

    {TABLE}

    """

    #: Transport protocol whose assignments this registry holds.
    __transport__: 'TransportProtocol' = TransportProtocol.{PROTO}

    #: Members of this registry, keyed on port number. Declared per registry
    #: rather than inherited, since one mapping shared by every registry would put
    #: every transport's ports in the same key space.
    __registry__: 'MultiDict[int, {NAME}]' = MultiDict()

    #: The canonical service for each port IANA assigns more than one to, i.e.
    #: what :meth:`AppType.get() <pcapkit.const.reg.apptype.apptype.AppType.get>` answers with.
    #: Taken from :file:`/etc/services`, which is what
    #: :func:`socket.getservbyport` reads -- IANA names no precedence among the
    #: services it registers on one port, and registry row order does not supply
    #: one either. The rest stay reachable through
    #: :meth:`~pcapkit.const.reg.apptype.apptype.AppType.get_all`.
    __canonical__: 'dict[int, str]' = {CANON}

    {ENUM}
'''.strip()  # type: Callable[[str, str, str, str, str, str, str], str]


@info_final
class Record(Info):
    """One registry entry, as grouped by :meth:`AppType.records`.

    IANA's CSV carries one row per ``(service, port, transport)`` triple, so a
    service on both TCP and UDP is two rows that become one entry, which each of
    those transports' registries then renders as a member of its own. This is
    what they are merged into.

    Every field a merge has to grow is a container, appended to in place, because
    :class:`~pcapkit.corekit.infoclass.Info` refuses attribute assignment. That is
    the right shape here anyway: accumulating the comment by string surgery would
    have to re-derive, from its own output, whether it had been merged already.

    """

    #: Service name, lower-cased, or one derived from the description where
    #: IANA names none.
    svc: 'str'
    #: Port number as text, or ``'-1'`` where IANA assigned none.
    port: 'str'
    #: Transport protocol names carrying the service, normalised to a set. The
    #: registry repeats a transport across rows often enough that accumulating
    #: the expression as text would produce ``tcp | tcp | udp | udp``.
    protos: 'set[str]'
    #: Wrapped ``#:`` comment, one per merged registry row.
    parts: 'list[str]'
    #: Single-line description per merged row, for a ``list-table`` cell.
    cells: 'list[str]'


class AppType(Vendor):
    """Application Layer Protocol Numbers"""

    #: Transport protocol whose assignments this crawler renders; :obj:`None` for
    #: the base registry, which renders the rows belonging to no transport.
    TRANSPORT = None  # type: Optional[str]

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 65535'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv'

    def _request(self) -> 'list[str]':
        """Fetch the registry, at most once per process.

        See Also:
            :data:`_CACHE`

        """
        cached = _CACHE.get(self.LINK)
        if cached is None:
            cached = _CACHE[self.LINK] = super()._request()
        return cached

    def count(self, data: 'list[str]') -> 'Counter[str]':
        """Count field records."""
        reader = csv.reader(data)
        next(reader)  # header
        return collections.Counter(map(lambda item: '[%s] %s' % (item[2], item[0].strip() or self.safe_name(item[3].strip())),
                                       filter(lambda item: len(item[1].split('-')) != 2, reader)))

    @staticmethod
    def wrap_comment(text: 'str') -> 'str':
        """Wraps long-length text to shorter lines of comments.

        The lines are :meth:`Vendor.wrap_comment`'s, so the text is made safe
        for reST and never broken at a hyphen, the same way. Each continuation
        takes a hanging indent instead, which keeps it inside the bullet a
        merged entry renders it in.

        .. versionchanged:: 1.5.0

           Takes its lines from :meth:`Vendor.wrap_comment` rather than
           wrapping on its own, so it no longer breaks a line at a hyphen
           (:issue:`1847`) and escapes what that escapes (:issue:`1846`).

        Args:
            text: Source text.

        Returns:
            Wrapped comments.

        """
        # NOTE: textwrap turns every whitespace character into a space, so the
        # only newlines in the base's output are the ones it joins lines with.
        return Vendor.wrap_comment(text).replace('\n    #: ', '\n    #:   ')

    @staticmethod
    def flag(protos: 'Iterable[str]') -> 'str':
        """Render transport protocol names as a
        :class:`~pcapkit.const.reg.apptype.apptype.TransportProtocol` expression.

        Args:
            protos: Transport protocol names.

        Returns:
            Source text for the member's ``proto`` argument, with the protocols
            in the order the enumeration declares them so that the same set
            always renders the same way.

        """
        order = TRANSPORTS + ('undefined',)
        return ' | '.join(f'TransportProtocol.{proto}'
                          for proto in sorted(protos, key=order.index))

    @staticmethod
    def tabulate(title: 'str', widths: 'tuple[int, ...]', header: 'tuple[str, ...]',
                 rows: 'list[tuple[str, ...]]') -> 'str':
        """Render rows as a reST ``list-table`` for a class docstring.

        The entries this registry documents rather than declares are only
        reachable through the docs, so they are emitted as a table
        :mod:`sphinx.ext.autodoc` renders in place rather than as comments it
        drops.

        A cell breaks only at whitespace, never at a hyphen or inside a word:
        its continuation lines join it with a space, so a URL split at a hyphen
        would render as two words and lose the rest of its link.

        .. versionchanged:: 1.5.0

           No longer breaks a cell at a hyphen (:issue:`1847`).

        Args:
            title: Table caption.
            widths: Relative column widths.
            header: Column headings.
            rows: Table body, one tuple per row.

        Returns:
            Source text for the table, indented to sit inside a class docstring.
            Blank lines are emitted truly empty, since
            :meth:`Vendor.__init__` discards a whitespace-only one and reST needs
            the one between a directive's options and its body.

        """
        lines = [
            f'.. list-table:: {title}',
            '   :header-rows: 1',
            '   :widths: %s' % ' '.join(map(str, widths)),  # pylint: disable=consider-using-f-string
            '',
        ]
        for row in [header, *rows]:
            for index, cell in enumerate(row):
                wrapped = textwrap.wrap(cell, 68, break_long_words=False,
                                        break_on_hyphens=False) or ['N/A']
                bullet = '* - ' if not index else '  - '
                lines.append(f'   {bullet}{wrapped[0]}')
                lines.extend(f'       {part}' for part in wrapped[1:])

        return '\n'.join('' if not line else line if not index else f'    {line}'
                         for index, line in enumerate(lines))

    def records(self, data: 'list[str]') -> 'tuple[OrderedDict[str, Record], list[str]]':
        """Group registry data into one entry per member.

        This is the whole of the registry, before any transport protocol claims
        part of it -- the grouping is shared because a name's suffix depends on
        what else the registry holds, so partitioning first would give one
        service two names in two registries.

        Args:
            data: Registry data.

        Returns:
            Entries in registry row order, keyed by member name, and the
            ``_missing_`` branches for the rows that name a port *range* rather
            than a port.

        """
        reader = csv.reader(data)
        next(reader)  # header

        line = collections.OrderedDict()  # type: OrderedDict[str, Record]
        miss = []  # type: list[str]

        for item in reader:
            svc = item[0].strip().lower() or self.safe_name(item[3].strip()).lower()
            port = item[1].strip() or '-1'
            proto = item[2].strip().lower() or 'undefined'
            desc = item[3].strip()

            temp = []  # type: list[str]
            for rfc in map(str.strip, self.split_references(item[8])):
                if 'RFC' in rfc and re.match(r'\d+', rfc[3:]):
                    match = re.fullmatch(r'RFC(?P<rfc>\d+)(, Section (?P<sec>.*?))?', rfc)
                    if match is None:
                        temp.append(f'[{rfc}]')
                    else:
                        if match.group('sec') is not None:
                            temp.append(f'[:rfc:`{match.group("rfc")}#section-{match.group("sec")}`]')
                        else:
                            temp.append(f'[:rfc:`{match.group("rfc")}`]')
                else:
                    temp.append(f'[{rfc}]'.replace('_', ' '))
            text = re.sub(r'\s+', r' ',
                          '[%s] %s %s' % (item[2].strip().upper() or 'N/A',
                                          desc, ''.join(temp))).strip()  # pylint: disable=consider-using-f-string
            cmmt = self.wrap_comment(text)

            try:
                code, _ = port, int(port)
                if port == '-1':
                    code = 'null'
                renm = self.rename(svc, code)

                if f'{renm}_{code}' in line:
                    renm = f'{renm}_{code}'

                if renm in line:
                    if port == line[renm].port:
                        line[renm].protos.add(proto)
                        line[renm].parts.append(cmmt)
                        line[renm].cells.append(text)
                    else:
                        line[f'{renm}_{line[renm].port}'] = line[renm]
                        line[f'{renm}_{code}'] = Record(svc=svc, port=port, protos={proto},
                                                        parts=[cmmt], cells=[text])
                        del line[renm]
                else:
                    line[renm] = Record(svc=svc, port=port, protos={proto},
                                        parts=[cmmt], cells=[text])
            except ValueError:
                start, stop = port.split('-')

                # NOTE: an assigned span tests ``cls.__transport__``: by source order (#760) every registry
                # would answer a shared span's first row, e.g. 6665-6669; an unassigned span has no test.
                flag = self.flag([proto])
                claim = '' if proto == 'undefined' else f' and cls.__transport__ is {flag}'
                # NOTE: GitHub issue #2048. A span naming no transport protocol answers each registry
                # with that registry's own, not ``undefined``.
                answer = 'cls.__transport__' if proto == 'undefined' else flag

                # NOTE: The span answers an unregistered member (#860), never a class attribute, so
                # it takes no identifier, only the label IANA (or this span) gives the whole range.
                miss.append(f'if {start} <= value <= {stop}{claim}:')
                miss.append(f'    #: {cmmt}')
                miss.append(f'    return cls._unregistered_member(value, {svc!r}, {answer})')

        return line, miss

    def process(self, data: 'list[str]') -> 'tuple[list[str], list[str]]':
        """Process registry data.

        Args:
            data: Registry data.

        Returns:
            The member declarations this crawler's registry owns -- none, for the
            base registry -- and the ``_missing_`` branches, which only the base
            registry renders since it is where ``_missing_`` lives.

        """
        line, miss = self.records(data)
        if self.TRANSPORT is None:
            return [], miss

        enum = []  # type: list[str]
        for key, record in line.items():
            if self.TRANSPORT not in record.protos or record.port == '-1':
                continue
            if keyword.iskeyword(key):
                key = '%s_' % key

            # NOTE: ``__new__`` takes ``proto`` from ``__transport__`` and a missing name from the member's
            # own (#3055), so a member repeats neither and gives the name only where it differs.
            pres = f'{key} = {record.port}'
            if record.svc != key:
                pres = f'{pres}, {record.svc!r}'
            if len(record.parts) > 1:
                # NOTE: a merged entry gets one bullet per registry row; the bullet supplies the hanging
                # indent the single-row form re-indents its continuations for.
                sufs = '#: - %s' % '\n    #: - '.join(record.parts)
            else:
                sufs = '#: %s' % record.parts[0].replace('    #:   ', '    #: ')

            enum.append(f'{sufs}\n    {pres}')
        return enum, []

    def canonical(self, data: 'list[str]') -> 'str':
        """Render this registry's canonical-service mapping.

        Args:
            data: Registry data.

        Returns:
            Source text for the ``__canonical__`` dict literal, holding an entry
            for every port this registry assigns more than one service to.

        Warns:
            VendorRuntimeWarning: If IANA has begun assigning several services to
                a port :data:`CANONICAL` has no entry for. The lookup falls back
                to the oldest row, which is a guess, so the curated table needs
                the port adding from :file:`/etc/services`.

        """
        if self.TRANSPORT is None:
            return '{}'

        line, _ = self.records(data)
        ports = collections.Counter(
            int(record.port) for record in line.values()
            if self.TRANSPORT in record.protos and record.port != '-1')

        curated = CANONICAL[self.TRANSPORT]
        entries = {}  # type: dict[int, str]
        for port in sorted(port for port, count in ports.items() if count > 1):
            if port not in curated:
                warn(f'{self.NAME}: no canonical service curated for port {port}; '
                     f"falling back to IANA's oldest row", VendorRuntimeWarning, stacklevel=2)
                continue
            entries[port] = curated[port]

        if not entries:
            return '{}'
        body = ',\n        '.join(f'{port}: {svc!r}' for port, svc in entries.items())
        return f'{{\n        {body},\n    }}'

    def table(self, data: 'list[str]') -> 'str':
        """Render the entries this registry documents rather than declares.

        Args:
            data: Registry data.

        Returns:
            Source text for a reST ``list-table``.

        """
        line, _ = self.records(data)

        if self.TRANSPORT is None:
            return self.tabulate(
                'Service names assigned no transport protocol',
                (25, 10, 65), ('Service Name', 'Port', 'Description'),
                [(f'``{record.svc}``',
                  'N/A' if record.port == '-1' else record.port,
                  '; '.join(record.cells))
                 for record in line.values() if not record.protos.intersection(TRANSPORTS)],
            )

        return self.tabulate(
            'Service names assigned no port number',
            (30, 70), ('Service Name', 'Description'),
            [(f'``{record.svc}``', '; '.join(record.cells))
             for record in line.values()
             if self.TRANSPORT in record.protos and record.port == '-1'],
        )

    def context(self, data: 'list[str]') -> 'str':
        """Generate constant context.

        .. versionchanged:: 1.13.0

           Renders the ``_missing_`` body with
           :func:`~pcapkit.vendor.default.render_missing`, so a wrapped comment's
           continuation keeps its comment's indent there rather than a member's
           (:issue:`3741`).

        Args:
            data: CSV data.

        Returns:
            Constant context.

        """
        enum, miss = self.process(data)
        TABLE = self.table(data)

        if self.TRANSPORT is None:
            MISS = render_missing(miss)
            return BASE(self.NAME, self.DOCS, self.FLAG, TABLE, MISS, self.__module__)

        ENUM = '\n\n    '.join(map(lambda s: s.rstrip(), enum)).strip()
        return TRANSPORT(self.NAME, self.DOCS, self.TRANSPORT, self.canonical(data),
                         TABLE, ENUM, self.__module__)


if __name__ == '__main__':
    AppType()
