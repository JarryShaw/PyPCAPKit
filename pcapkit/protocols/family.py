# -*- coding: utf-8 -*-
"""Versioned Protocol Families
=================================

.. module:: pcapkit.protocols.family

:mod:`pcapkit.protocols.family` contains
:class:`~pcapkit.protocols.family.VersionedBase` only, the base of a protocol
family whose base picks its member (:ref:`protocol-family-dispatch`). A family
base derives from it and from its layer's base, and declares its members on the
class, rather than writing the dispatch out (:issue:`3945`).

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING, Generic, cast

from pcapkit.corekit.io import _read_stream
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.protocol import _PT, _ST, ProtocolBase, _nothing_to_parse, _read_ahead
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import IO, Any, ClassVar, Iterable, Literal, Optional, Self, Type

    from pcapkit.corekit.module import ModuleDescriptor
    from pcapkit.corekit.sentinels import NoValueType

__all__ = ['VersionedBase']


def _listing(items: 'Iterable[str]') -> 'str':
    """Join ``items`` as a refusal lists them, the last after ``or``."""
    *rest, last = items
    return f'{", ".join(rest)} or {last}' if rest else last


class VersionedBase(ProtocolBase[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """Base of a protocol family whose base picks its member.

    A family base declares :attr:`__members__`, and so dispatches on both paths
    (:issue:`2524`): octets parsed through it, fields built through it and its
    :meth:`from_data` give a member, never an instance of the base, and a class
    beneath the base, a member included, is constructed as itself. The member is
    the one ``version`` names, else the one the octets or the data carry, and
    never one a field picks (:issue:`2574`). Each refusal reads the same in every
    family (:issue:`3945`).

    """

    #: Every member of the family, in the order :meth:`from_data` tries their data
    #: models, each resolved on first use (:issue:`2771`). The class declaring it
    #: is the family base.
    __members__: 'ClassVar[tuple[ModuleDescriptor[Any], ...]]' = ()

    #: Each ``version`` and the member it names, as pairs, a fixed table rather
    #: than a registry map (:issue:`2511`). A family without one takes no
    #: ``version``, its octets naming the member as :meth:`_member_of_octets` reads
    #: them.
    __versions__: 'ClassVar[tuple[tuple[int, ModuleDescriptor[Any]], ...]]' = ()

    #: How many octets a parse naming no ``version`` reads its member from, as
    #: many as the version needs; :obj:`None` for the whole packet, or ``0`` where
    #: the octets carry no version, as the enclosing layer names it.
    __version_head__: 'ClassVar[Optional[int]]' = None

    #: Where :meth:`from_data` reads the member, ``'version'`` from the data's
    #: ``version`` and ``'model'`` from the class of its data model.
    __from_data__: 'ClassVar[Literal["version", "model"]]' = 'model'

    #: Whether ``version`` is a field each member's ``make`` writes, which stays in
    #: the fields, rather than a keyword naming the member alone.
    __version_field__: 'ClassVar[bool]' = False

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def from_data(cls, data: '_PT | dict[str, Any]', /, **kwargs: 'Any') -> 'Self':
        """Create protocol instance from data.

        Args:
            data: Protocol data.
            **kwargs: As :meth:`Protocol.from_data
                <pcapkit.protocols.protocol.Protocol.from_data>`.

        Returns:
            Protocol instance; on the family base, an instance of the member the
            ``version`` of ``data`` names, or whose data model ``data`` is, as
            :attr:`__from_data__` says.

        Raises:
            ProtocolError: On the family base, where :attr:`__from_data__` is
                ``'version'``, if the ``version`` of ``data`` names no member; where
                it is ``'model'``, if ``data`` is no member's data model, so a
                :obj:`dict` is refused, since no key picks a member (:issue:`2574`).

        """
        if cls is not cls._family_base():
            return super().from_data(data, **kwargs)
        if cls.__from_data__ == 'version':
            member = cls._member_of_version(data.get('version'))  # type: Type[VersionedBase]
        else:
            for descriptor in cls.__members__:
                member = descriptor.klass
                if isinstance(data, member.__data__):
                    break
            else:
                raise ProtocolError(f'{cls.__name__}: invalid data: must be a data model of '
                                    f'{cls._listing_members()}')
        return cast('Self', member.from_data(data, **kwargs))

    ##########################################################################
    # Data models.
    ##########################################################################

    @_read_ahead
    def __new__(cls, file: 'Optional[IO[bytes] | bytes] | NoValueType' = NO_VALUE,
                length: 'Optional[int]' = None, /, **kwargs: 'Any') -> 'Self':
        """Create the member a parse or a construction of the family base describes.

        ``version`` names the member, where the family takes one. Without it, the
        octets give the member :meth:`_member_of_octets` reads from them, and
        fields are refused. That member's ``__init__`` then runs with the same
        arguments. A class beneath the family base is created as itself.

        Args:
            file: Source packet stream, read here without being consumed where
                it can seek, else read once (:issue:`4072`); omitted to construct.
            length: Length of packet data, which bounds the octets read.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            An uninitialised instance of the member.

        Raises:
            TypeError: If ``file`` is :obj:`None`, on the family base.
            ProtocolError: On the family base, if ``version`` names no member; if,
                without it, the octets are empty, carry no version or name no
                member; or if fields name none.

        """
        if cls is not cls._family_base():
            return super().__new__(cls, file, length, **kwargs)
        if file is NO_VALUE:
            member = cls._construction_member(kwargs)  # type: Type[Self]
            return member.__new__(member)
        if file is None:
            raise _nothing_to_parse(cls)
        version = kwargs.get('version') if cls.__versions__ else None
        if version is not None:
            member = cast('Type[Self]', cls._member_of_version(version))
        elif cls.__version_head__ == 0:
            raise ProtocolError(f'{cls.__name__}: no version field; pass '
                                f'{cls._listing_versions()}, or parse with {cls._listing_members()}')
        else:
            head = cls._peek(cast('IO[bytes]', file), length)
            if not head:
                raise ProtocolError(f'{cls.__name__}: an empty packet names no member')
            if cls.__version_head__ is not None and len(head) < cls.__version_head__:
                raise ProtocolError(f'{cls.__name__}: no version in a packet shorter than '
                                    f'{cls.__version_head__} octets')
            member = cast('Type[Self]', cls._member_of_octets(head, kwargs.get('context')))
        return member.__new__(member, file, length, **kwargs)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _family_base(cls) -> 'Type[VersionedBase]':
        """The family base: the class declaring :attr:`__members__`, this one or one above."""
        return next(klass for klass in cls.__mro__ if '__members__' in vars(klass))

    @classmethod
    def _listing_members(cls) -> 'str':
        """The members a refusal names, as ``BOOTP, DHCPv4 or DHCPv6``."""
        return _listing(str(member.name) for member in cls.__members__)

    @classmethod
    def _listing_versions(cls) -> 'str':
        """The ``version`` keywords a refusal names, as ``version=1 or version=2 or version=3``."""
        return ' or '.join(f'version={version}' for version, _ in cls.__versions__)

    @classmethod
    def _peek(cls, file: 'IO[bytes]', length: 'Optional[int]') -> 'bytes':
        """Read the octets :attr:`__version_head__` names, leaving ``file`` where it was.

        Args:
            file: Source packet stream, :obj:`bytes` arriving as one through
                :func:`~pcapkit.protocols.protocol._read_ahead` (:issue:`4076`).
            length: Length of packet data, which bounds the octets read.

        Returns:
            Those octets, or as many as ``file`` holds.

        """
        size = cls.__version_head__
        if size is None or (length is not None and length < size):
            size = length
        offset = file.tell()
        head = _read_stream(file, size)
        file.seek(offset)
        return head

    @classmethod
    def _member_of_octets(cls, head: 'bytes', context: 'Any') -> 'Type[VersionedBase]':
        """The member that parses a packet opening with ``head``.

        Args:
            head: Its first octets, as :attr:`__version_head__` names them; never
                empty, nor shorter than that count.
            context: The ``context`` of the parse.

        Returns:
            The member :meth:`_version_of` reads from them; a family that picks its
            member by other means overrides this.

        Raises:
            ProtocolError: If the octets name no member.

        """
        return cls._member_of_version(cls._version_of(head, context))

    @classmethod
    def _version_of(cls, head: 'bytes', context: 'Any') -> 'int':  # pylint: disable=unused-argument
        """The version a packet opening with ``head`` carries.

        Args:
            head: Its first octets, as for :meth:`_member_of_octets`.
            context: The ``context`` of the parse.

        Returns:
            The version, which :meth:`_member_of_version` then checks.

        Raises:
            ProtocolError: Always; each family that reaches the default
                :meth:`_member_of_octets` overrides this.

        """
        raise ProtocolError(f'{cls._family_base().__name__}: no version in the octets')

    @classmethod
    def _member_of_version(cls, version: 'Any') -> 'Type[VersionedBase]':
        """The member a ``version`` names.

        Args:
            version: The version, as :attr:`__versions__` keys it.

        Returns:
            The member :attr:`__versions__` gives it.

        Raises:
            ProtocolError: If ``version`` names no member, or is no :obj:`int`: a
                :obj:`bool` or a :obj:`float` is refused even where it equals one.

        """
        if cls._is_version(version):
            return dict(cls.__versions__)[version].klass
        raise ProtocolError(f'{cls._family_base().__name__}: invalid version: {version!r}')

    @classmethod
    def _construction_member(cls, fields: 'dict[str, Any]') -> 'Type[Self]':
        """The member :meth:`from_fields`, :meth:`from_data` and a call given no file construct.

        On the family base, the member ``version`` names, as no field picks one; on
        another class, the class itself, which must be the member ``version`` names.
        ``version`` is taken out of ``fields`` where :attr:`__version_field__` says
        no ``make`` writes it. Where one does, only a ``version`` naming a member is
        checked: a cut header's rebuild carries one none reads, which ``make``
        writes as given.

        Args:
            fields: Construction keywords.

        Returns:
            The member, or the class itself.

        Raises:
            ProtocolError: If, on the family base, ``version`` is missing or names
                no member, or the family takes none; if, on another class,
                :meth:`_check_version` refuses it.

        """
        base = cls._family_base()
        if not cls.__versions__:
            if cls is base:
                raise ProtocolError(f'{cls.__name__}: no member to build with; build '
                                    f'{cls._listing_members()}')
            return cls
        version = fields.get('version') if cls.__version_field__ else fields.pop('version', None)
        if cls is base:
            if version is None:
                raise ProtocolError(f'{cls.__name__}: no version to build with; '
                                    f'pass {cls._listing_versions()}')
            return cast('Type[Self]', cls._member_of_version(version))
        if version is None:
            return cls
        if cls.__version_field__ and not (cls._is_member() and cls._is_version(version)):
            return cls
        cls._check_version(version)
        return cls

    @classmethod
    def _check_version(cls, version: 'Any') -> 'None':
        """Check that a ``version`` given to a class beneath the family base is its own.

        Args:
            version: The ``version`` keyword.

        Raises:
            ProtocolError: If ``version`` names no member; if it names another
                member; or if this class is outside the members, and so has no
                version of its own.

        """
        if issubclass(cls, cls._member_of_version(version)):
            return
        if not cls._is_member():
            raise ProtocolError(f'{cls.__name__}: no version of its own to match '
                                f'version={version!r}')
        raise ProtocolError(f'{cls.__name__}: version={version!r} names another member')

    @classmethod
    def _is_version(cls, version: 'Any') -> 'bool':
        """Whether ``version`` names a member: an :obj:`int`, never a :obj:`bool`, that
        :attr:`__versions__` pairs with one."""
        return (isinstance(version, int) and not isinstance(version, bool)
                and any(key == version for key, _ in cls.__versions__))

    @classmethod
    def _is_member(cls) -> 'bool':
        """Whether this class is, or derives from, a member a ``version`` names."""
        return issubclass(cls, tuple(member.klass for _, member in cls.__versions__))
