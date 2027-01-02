# -*- coding: utf-8 -*-
"""Common Utilities
======================

.. module:: pcapkit.dumpkit.common

:mod:`pcapkit.dumpkit.common` holds the customised hooks
:mod:`pcapkit.dumpkit` builds its :class:`dictdumper.dumper.Dumper`
classes with.

"""
import builtins
import collections
import copy
import datetime
import decimal
import enum
import inspect
import ipaddress
import types
from typing import TYPE_CHECKING, cast

import aenum
import dictdumper
import dictdumper.dumper
from dictdumper.utilities.io import Record

from pcapkit.corekit.infoclass import Info, _dump_excluded
from pcapkit.corekit.multidict import MultiDict, OrderedMultiDict
from pcapkit.corekit.registry import RegistryName
from pcapkit.corekit.sentinels import NO_VALUE, NULL
from pcapkit.protocols.protocol import ProtocolBase
from pcapkit.protocols.schema import Schema
from pcapkit.utilities import config
from pcapkit.utilities.compat import add_note
from pcapkit.utilities.exceptions import UnsupportedCall
from pcapkit.utilities.logging import get_logger

__all__ = ['make_dumper', 'DumpFormat']


if TYPE_CHECKING:
    from typing import Any, Callable, Collection, DefaultDict, Iterator, Optional, TextIO, Type

    from dictdumper.dumper import Dumper as ABCDumper


#: logging.Logger: Module-level logger, a child of the package-wide
#: :data:`pcapkit.utilities.logging.logger`.
logger = get_logger(__name__)


class DumpFormat(RegistryName):
    """An output format, as :attr:`Extractor.__output__
    <pcapkit.foundation.extraction.Extractor.__output__>` and :attr:`TraceFlow.__output__
    <pcapkit.foundation.traceflow.traceflow.TraceFlow.__output__>` key it.

    A member is the :class:`str` it stands for, and a :class:`str` given where a member
    is taken is read as the member it equals, in its case only, as the registries match
    it; one no member equals stays a :class:`str`, as a format no one registered.
    Registering a dumper under a new format adds a member for it (:issue:`4456`).

    .. versionadded:: 1.13.0

    """

    #: PCAP, by :class:`~pcapkit.dumpkit.pcap.PCAPIO`.
    PCAP = 'pcap'
    #: PCAP, as :attr:`PCAP`.
    CAP = 'cap'
    #: PCAP-NG, by :class:`~pcapkit.dumpkit.pcapng.PCAPNGIO`.
    PCAPNG = 'pcapng'
    #: Property list, by :class:`dictdumper.formats.plist.PLIST`.
    PLIST = 'plist'
    #: Property list, as :attr:`PLIST`.
    XML = 'xml'
    #: JSON, by :class:`dictdumper.formats.json.JSON`.
    JSON = 'json'
    #: Tree view text, by :class:`dictdumper.formats.tree.Tree`.
    TREE = 'tree'
    #: Tree view text, as :attr:`TREE`.
    TEXT = 'text'
    #: Tree view text, as :attr:`TREE`.
    TXT = 'txt'
    #: JSON Lines, by :class:`dictdumper.formats.jsonl.JSONL`.
    JSONL = 'jsonl'
    #: TOML, by :class:`dictdumper.formats.toml.TOML`. TOML has no null, so
    #: DictDumper leaves a :data:`None` value out: the one value a report in
    #: this format does not read back (:issue:`4472`, JarryShaw/DictDumper#623).
    TOML = 'toml'
    #: YAML, by :class:`dictdumper.formats.yaml.YAML`.
    YAML = 'yaml'


class DumperBase(dictdumper.dumper.Dumper):  # pylint: disable=abstract-method
    """Base :class:`~dictdumper.dumper.Dumper` object.

    Note:
        This class is for internal use only. For customisation, please use
        :class:`Dumper` instead.

    """

    def open(self) -> 'None':
        """Keep the output file open for the calls that follow, until :meth:`close`.

        A flow tracer calls the pair around a flow's frames, so that a dumper
        need not reopen its file per frame (:issue:`2815`). The base
        implementation keeps nothing open, so each call opens the file itself.

        .. versionadded:: 1.7.0

        """

    def close(self) -> 'None':
        """Close the file :meth:`open` kept open; later calls open it themselves.

        .. versionadded:: 1.7.0

        """


class Dumper(DumperBase):
    """Base :class:`~dictdumper.dumper.Dumper` object.

    A :class:`~dictdumper.dumper.Dumper` that registers itself, on request,
    in the :class:`~pcapkit.foundation.extraction.Extractor` and
    :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlow` output
    dumper registries.

    Example:

        Registration is opt-in. Pass keyword argument ``fmt`` at class
        definition to register the dumper under that output format:

        .. code-block:: python

           class MyDumper(Dumper, fmt='my_format', ext='.mine'):
               ...

        Omit it and the subclass is *not* registered:

        .. code-block:: python

           class MyMixin(Dumper):  # not registered
               ...

        Such a class can be registered later. The hook writes every output
        registry, so the manual equivalent is the module-level registrar, not
        one class' own method:

        .. code-block:: python

           from pcapkit.foundation.registry.foundation import register_dumper

           register_dumper('my_mixin', MyMixin, ext='.mine')

    .. versionchanged:: 1.5.0

       Registration is opt-in, under the ``fmt`` class keyword; 1.4.x
       registered every subclass, under its
       :attr:`~dictdumper.dumper.Dumper.kind` when the keyword was omitted
       (:issue:`514`).

    """

    def __init_subclass__(cls, /, fmt: 'Optional[str]' = None,
                          ext: 'Optional[str]' = None, *args: 'Any', **kwargs: 'Any') -> 'None':
        """Initialise subclass.

        Registers the subclass in the
        :class:`~pcapkit.foundation.extraction.Extractor` and
        :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlow`
        output dumper registries.

        Args:
            fmt: Output format to register the subclass under, lowercased.
                :data:`None` (the default) skips registration entirely.
            ext: Output file extension; :data:`None` infers it from ``fmt``.
                Only meaningful alongside ``fmt``.
            *args: Arbitrary positional arguments.
            **kwargs: Arbitrary keyword arguments.

        Raises:
            UnsupportedCall: If ``ext`` is given without ``fmt``, or if any
                unrecognised class keyword is given.

        Registration is **opt-in**: the subclass is registered if and only if
        ``fmt`` is given, so a subclass can decline it without inheriting
        :class:`DumperBase`, as :meth:`EnumSchema.__init_subclass__
        <pcapkit.protocols.schema.EnumSchema.__init_subclass__>` guards on its
        ``code`` keyword.

        Note:
            ``fmt`` is not inferred from :attr:`~dictdumper.dumper.Dumper.kind`,
            which needs an *instance*, hence a file created while the ``class``
            statement runs.

        See Also:
            - :func:`pcapkit.foundation.registry.foundation.register_dumper`
            - :func:`pcapkit.foundation.registry.foundation.register_extractor_dumper`
            - :func:`pcapkit.foundation.registry.foundation.register_traceflow_dumper`
            - :meth:`pcapkit.foundation.extraction.Extractor.register_dumper`
            - :meth:`pcapkit.foundation.traceflow.traceflow.TraceFlow.register_dumper`

        """
        # NOTE: an unrecognised class keyword would otherwise be dropped by the
        # bare ``super().__init_subclass__()`` below, skipping registration.
        if args or kwargs:
            unexpected = ', '.join([*map(repr, args), *sorted(kwargs)])
            raise UnsupportedCall(f'{cls.__name__}: unexpected class keyword(s): {unexpected}')

        # NOTE: ``ext`` alone has no format to register against.
        if fmt is None:
            if ext is not None:
                raise UnsupportedCall(f'{cls.__name__}: ext={ext!r} given without fmt')
            return super().__init_subclass__()

        fmt = fmt.lower()
        if ext is None:
            ext = f'.{fmt}'

        from pcapkit.foundation.extraction import \
            Extractor  # pylint: disable=import-outside-toplevel

        Extractor.register_dumper(fmt, cls, ext)

        from pcapkit.foundation.traceflow.traceflow import \
            TraceFlow  # pylint: disable=import-outside-toplevel

        TraceFlow.register_dumper(fmt, cls, ext=ext)

        return super().__init_subclass__()


def render_enum(o: 'enum.Enum | aenum.Enum') -> 'str':
    """Render an enumeration member as ``Type::name [value]``.

    This is the spelling of every dumped enumeration in the ``json``,
    ``jsonl``, ``toml``, ``yaml``, ``tree``, ``text``, ``txt``, ``plist`` and
    ``xml`` output of both :class:`~pcapkit.foundation.extraction.Extractor`
    and :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlow`.

    Args:
        o: Enumeration member to render.

    Returns:
        The member's ``Type::name [value]`` rendering.

    Note:
        A :class:`~enum.Flag` value made **entirely of undeclared bits**, at
        zero or not, has :attr:`~enum.Enum.name` :data:`None`, which would
        render :class:`~pcapkit.const.tcp.flags.Flags` ``(0)`` as
        ``'Flags::None [0]'``, indistinguishable from a member named ``None``
        (:issue:`648`). Its decimal value is used instead, as the enumeration
        libraries spell an undeclared residue
        (:class:`~pcapkit.const.mh.binding_update_flag.BindingUpdateFlag`
        ``(32777).name`` is ``'A|9'``), and no identifier begins with a digit:
        ``BindingUpdateFlag(9)`` renders as ``'BindingUpdateFlag::9 [9]'`` and
        ``Flags(0)`` as ``'Flags::0 [0]'``. A stdlib :class:`enum.IntFlag`
        answers ``name is None`` identically on CPython 3.14.7, so this is not
        an |aenum|_ quirk.

    """
    name = o.name
    if name is None:
        name = str(o.value)
    return f'{type(o).__name__}::{name} [{o.value}]'


def _iter_slots(value: 'Any') -> 'Iterator[str]':
    """Yield the names of every slot ``value`` has an assigned value for.

    Args:
        value: Object to inspect.

    Yields:
        Each slot name declared anywhere in ``type(value).__mro__``, base classes
        first and each name once, skipping ``__dict__``, ``__weakref__`` and
        any slot that is unset on ``value``.

    Note:
        ``__slots__`` on a class names only the slots *that* class adds, and
        reading it from an instance finds the nearest class that declares one,
        so a subclass declaring ``__slots__ = ()`` hides all of its bases'
        slots. :class:`ipaddress.IPv6Network` is such a class.

    """
    seen = set()  # type: set[str]
    for klass in reversed(type(value).__mro__):
        names = klass.__dict__.get('__slots__', ())
        if isinstance(names, str):
            names = (names,)
        for name in names:
            if name in seen or name in ('__dict__', '__weakref__'):
                continue
            seen.add(name)
            try:
                getattr(value, name)
            except AttributeError:
                continue
            yield name


def _object_name(value: 'Any') -> 'str':
    """Name a class, module or routine for dumping, in place of its attributes.

    Args:
        value: Object to name.

    Returns:
        The module-qualified name of ``value``, falling back to :func:`str`
        where it carries none.

    """
    qualname = getattr(value, '__qualname__', None) or getattr(value, '__name__', None)
    if not isinstance(qualname, str):
        return str(value)
    module = getattr(value, '__module__', None)
    if isinstance(module, str) and module != 'builtins' and not isinstance(value, types.ModuleType):
        return f'{module}.{qualname}'
    return qualname


def writer_kwargs(writer: 'Callable[..., Any]', kwargs: 'dict[str, Any]') -> 'dict[str, Any]':
    """Select the keywords a writer takes from the header fields for it.

    Args:
        writer: Writer class, or a factory making one.
        kwargs: Header fields, such as ``protocol`` and ``byteorder``.

    Returns:
        ``kwargs`` whole where ``writer`` takes ``**kwargs``, else only the
        keywords it declares, since a :mod:`dictdumper` writer refuses any
        other (:issue:`3699`).

    """
    params = inspect.signature(writer).parameters.values()
    if any(param.kind is param.VAR_KEYWORD for param in params):
        return kwargs
    names = {param.name for param in params if param.kind in (param.POSITIONAL_OR_KEYWORD, param.KEYWORD_ONLY)}
    return {key: val for key, val in kwargs.items() if key in names}


def make_dumper(output: 'Type[ABCDumper]') -> 'Type[ABCDumper]':
    """Create a customised :class:`~dictdumper.dumper.Dumper` class.

    Args:
        output: Output class to customise.

    Returns:
        Customised :class:`~dictdumper.dumper.Dumper` subclass of ``output``.

    .. versionchanged:: 1.5.0

       Several dumped shapes change. A nameless flag value renders its value
       as the name, ``Flags::0 [0]`` rather than ``Flags::None [0]``
       (:issue:`648`). An :class:`~pcapkit.corekit.multidict.OrderedMultiDict`
       dumps as a list of one-key mappings in wire order, not grouped by key
       (:issue:`1263`). An :class:`~ipaddress.IPv4Network` or
       :class:`~ipaddress.IPv6Network` dumps as its string, a timezone as its
       offset in seconds, and :data:`~pcapkit.corekit.sentinels.NULL` and
       :data:`~pcapkit.corekit.sentinels.NO_VALUE` as ``'<NULL>'`` and
       ``'<NO_VALUE>'`` (:issue:`1258`). In ``plist`` output, :data:`None` is
       kept (:issue:`1257`), and a string carrying a character XML forbids
       is written as ``<data>`` (:issue:`1262`).

    .. versionchanged:: 1.6.0

       A field an :class:`~pcapkit.corekit.infoclass.Info` renamed for
       clashing with a builtin name, such as a reassembled datagram's
       ``packet``, is written under its own name rather than left out, and
       reading it resolves a deferred ``packet`` as indexing does. A protocol
       object, such as that ``packet``, is written as its
       :attr:`~pcapkit.protocols.protocol.Protocol.info`, as a frame is,
       rather than by its attributes (:issue:`2733`).

    .. versionchanged:: 1.7.0

       The dumper has the :meth:`~DumperBase.open` and
       :meth:`~DumperBase.close` pair, which keeps a :mod:`dictdumper` writer's
       file open across blocks rather than reopening it per block
       (:issue:`2815`).

    .. versionchanged:: 1.13.0

       The writer it builds takes a block's ``name`` by keyword only and writes
       it with ``write_block``, as DictDumper 1.x does, where ``_append_value``
       wrote it (:issue:`3699`, :issue:`4472`).

    """
    def excluded(info: 'Info | MultiDict[Any, Any]') -> 'Collection[Any]':
        """Return the keys of ``info`` the writer leaves out.

        Args:
            info: An :class:`~pcapkit.corekit.infoclass.Info`, or a multi-mapping
                such as the export its :meth:`~pcapkit.corekit.infoclass.Info.to_dict`
                returns.

        Returns:
            The :attr:`~pcapkit.corekit.infoclass.Info.__excluded__` of a field
            model, or of the field model an export was made from -- metadata
            such as ``__next_type__``, which only a rebuild reads
            (:issue:`2003`) -- less the fields it renamed for clashing with a
            builtin name, which are written under their own names
            (:issue:`2733`). Empty for an option list, whose keys are its
            options.

        """
        if isinstance(info, Info):
            if isinstance(info, MultiDict):
                return ()
            return _dump_excluded(info)
        return getattr(info, '__excluded__', ())

    def fields(info: 'Info | MultiDict[Any, Any] | ProtocolBase') -> 'dict[Any, Any]':
        """Return the fields of ``info`` as the :class:`dict` the writer is handed.

        Args:
            info: The fields, as an :class:`~pcapkit.corekit.infoclass.Info` or
                as the :class:`~pcapkit.corekit.multidict.OrderedMultiDict` its
                :meth:`~pcapkit.corekit.infoclass.Info.to_dict` returns, or a
                protocol object, whose fields are those of its
                :attr:`~pcapkit.protocols.protocol.Protocol.info`.

        Returns:
            One entry per field, in order, with its key unchanged, since the
            writer escapes keys itself. A field held once maps to its value; a
            field held more than once, such as a repeated IPv6 extension
            header, maps to the :class:`list` of all its values, in order
            (:issue:`1484`). The values are left as they
            are, so each comes back through :meth:`DictDumper.object_hook` when
            written. The keys :func:`excluded` names are left out.

        """
        # NOTE: a protocol object, as a reassembled datagram's ``packet``, is
        # written as its info, as a frame is, never by its attributes (#2733).
        model = info.info if isinstance(info, ProtocolBase) else info  # type: Info | MultiDict[Any, Any]
        skip = excluded(model)
        pairs = [(key, val) for key, val in model.items(multi=True) if key not in skip]
        counts = collections.Counter(key for key, _ in pairs)
        result = {}  # type: dict[Any, Any]
        for key, val in pairs:
            if counts[key] > 1:
                result.setdefault(key, []).append(val)
            else:
                # NOTE: indexed, so the traceflow and reassembly models can
                # resolve a deferred ``packet`` there.
                result[key] = model[key]
        return result

    #: Whether the writer is handed the fields of an
    #: :class:`~pcapkit.corekit.infoclass.Info` rather than the object itself:
    #: every writer but the ones :mod:`pcapkit.dumpkit` defines for internal
    #: use, i.e. :class:`~pcapkit.dumpkit.pcap.PCAPIO` and
    #: :class:`~pcapkit.dumpkit.pcapng.PCAPNGIO`, which take the frame or block,
    #: and :class:`~pcapkit.dumpkit.null.NotImplementedIO`.
    takes_fields = not issubclass(output, DumperBase) or issubclass(output, Dumper)
    #: Whether the writer's ``__call__`` is :class:`dictdumper.dumper.Dumper`'s,
    #: which opens the file per block, so that :meth:`DictDumper.open` can keep it
    #: open instead (:issue:`2815`).
    holds_text = takes_fields and output.__call__ is dictdumper.dumper.Dumper.__call__

    #: Every value no other entry takes is written by ``_append_fallback``. Outside
    #: Tree, whose number writer takes a :class:`complex`, one is written as its
    #: string rather than as the record DictDumper gives it (:issue:`3699`).
    entries = {object: '_append_fallback'}  # type: dict[type, Any]
    if not issubclass(output, dictdumper.Tree):
        entries[complex] = str

    #: ``output`` as the base class, which a type checker cannot read from a variable.
    base = output  # type: Any

    class DictDumper(base):
        """Customised :class:`~dictdumper.dumper.Dumper` object."""

        if takes_fields:
            def __call__(self, value: 'Any', *, name: 'object' = None) -> 'Any':
                """Dump a new block.

                Args:
                    self: Dumper instance.
                    value: Content to be dumped.
                    name: Name of the block.

                Returns:
                    The dumper itself.

                Notes:
                    An :class:`~pcapkit.corekit.infoclass.Info`, or the
                    :class:`~pcapkit.corekit.multidict.MultiDict` its
                    :meth:`~pcapkit.corekit.infoclass.Info.to_dict` returns, is
                    written as the :class:`dict` :func:`fields` makes of it, so
                    that a repeated field keeps every value; a protocol object
                    is written as that of its info. The writer walks
                    the block it is handed without calling
                    :meth:`object_hook` on it, only on what it holds.

                    While :meth:`open` keeps the file open, the block is
                    written there, then flushed, so the file on disk holds
                    every block written, as when each call closed it. As
                    :meth:`dictdumper.dumper.Dumper.__call__` does, the block
                    is encoded in memory first, and a write or flush that
                    fails is cut back off the file, so a block that raises
                    leaves the file and the dumper as they were. If cutting it
                    back fails too, the exception says so in a note.

                """
                if isinstance(value, (Info, MultiDict, ProtocolBase)):
                    value = fields(value)
                file = self._handle if holds_text else None
                if file is None:
                    return super().__call__(value, name=name)
                # NOTE: :meth:`dictdumper.dumper.Dumper.__call__`'s body, on the file kept open.
                state = {key: copy.copy(val) if isinstance(val, (dict, list, set)) else val
                         for key, val in vars(self).items()}
                appending = False
                try:
                    record = Record(self._sptr)
                    self.write_block(value, cast('TextIO', record), name=name)
                    appending = True
                    self._append(record.getvalue(), file)
                    file.flush()
                except BaseException as exc:
                    self.__dict__.clear()
                    self.__dict__.update(state)
                    if appending:
                        # NOTE: :meth:`dictdumper.dumper.Dumper._restore`, on the file kept open.
                        try:
                            self._append('', file)
                            file.flush()
                        except OSError as err:
                            add_note(exc, f'{self._file} was not restored ({err})')
                    raise
                return self

        if holds_text:
            #: Output file :meth:`open` keeps open, or :data:`None` while each
            #: call opens it.
            _handle = None  # type: Optional[TextIO]

            def open(self) -> 'None':
                """Keep the output file open for the calls that follow, until :meth:`close`.

                Args:
                    self: Dumper instance.

                """
                if self._handle is None:
                    # NOTE: the mode, encoding and newlines :meth:`dictdumper.dumper.Dumper.__call__`
                    # opens with, so the octets written are the same.
                    self._handle = builtins.open(self._file, 'r+', encoding='utf-8', newline='')  # pylint: disable=consider-using-with

            def close(self) -> 'None':
                """Close the file :meth:`open` kept open; later calls open it themselves.

                Args:
                    self: Dumper instance.

                """
                file, self._handle = self._handle, None
                if file is not None:
                    file.close()
        elif not issubclass(output, DumperBase):
            # NOTE: a writer with a ``__call__`` of its own opens its file itself.
            open = DumperBase.open
            close = DumperBase.close

        __type__ = entries

        #: Objects :meth:`_append_fallback` is expanding, by :func:`id` -- the
        #: one being written and every one enclosing it.
        _fallback_path = None  # type: Optional[set[int]]
        #: Objects expanded so far for the current top-level fallback object.
        _fallback_count = 0

        def object_hook(self, o: 'Any') -> 'Any':
            """Convert content for function call.

            Args:
                self: Dumper instance.
                o: object to convert

            Returns:
                Converted object, unescaped; the writer escapes it.

            Notes:
                :meth:`~dictdumper.dumper.Dumper.encode` -- and so this
                method -- is called once per node the dumper writes, however
                deeply nested. A mapping *key* never reaches this method at
                all: :meth:`~dictdumper.formats.plist.PLIST._append_dict` and
                :meth:`~dictdumper.formats.json.JSON._append_object` write and
                escape a key straight from the mapping. An :class:`~pcapkit.corekit.multidict.OrderedMultiDict`
                becomes a :class:`list` of single-key :class:`dict` objects,
                each of which comes back through the :class:`dict` branch, and
                so does an :class:`~pcapkit.corekit.infoclass.OrderedMultiInfo`,
                the option lists an :class:`~pcapkit.corekit.infoclass.Info`
                holds. An :class:`~pcapkit.corekit.infoclass.Info` itself
                becomes the :class:`dict` of its fields that :func:`fields`
                returns, holding every value of a repeated field, and so does a
                protocol object, as its
                :attr:`~pcapkit.protocols.protocol.Protocol.info`, rather
                than by its attributes, which hold such per-process detail as
                the address of its file object (:issue:`2733`).

            """
            if isinstance(o, decimal.Decimal):
                result = str(o)  # type: Any
            elif isinstance(o, datetime.timedelta):
                result = o.total_seconds()
            elif isinstance(o, ProtocolBase) or (isinstance(o, Info) and not isinstance(o, MultiDict)):
                # NOTE: a MultiInfo or OrderedMultiInfo, though an Info, is
                # an option list, and is written by the branches below.
                result = fields(o)
            elif isinstance(o, Schema):
                result = o.to_dict()
            elif isinstance(o, (ipaddress.IPv4Address, ipaddress.IPv6Address,
                                ipaddress.IPv4Network, ipaddress.IPv6Network)):
                result = str(o)
            elif isinstance(o, datetime.timezone):
                result = o.utcoffset(None).total_seconds()
            elif o is NULL:
                result = '<NULL>'
            elif o is NO_VALUE:
                result = '<NO_VALUE>'
            elif isinstance(o, OrderedMultiDict):
                # NOTE: one single-key mapping per entry, in wire order, so repeats
                # stay apart (#1263); excluded keys are left out, as in ``fields`` (#2003).
                skip = excluded(o)
                result = [
                    {render_enum(key) if isinstance(key, (enum.Enum, aenum.Enum)) else key: val}
                    for key, val in o.items(multi=True) if key not in skip
                ]
            elif isinstance(o, MultiDict):
                # NOTE: a ``MultiDict`` keeps no order across keys, only among
                # the values of each, so grouping by key loses nothing.
                temp = collections.defaultdict(list)  # type: DefaultDict[str, list[Any]]
                for key, val in o.items(multi=True):
                    if isinstance(key, (enum.Enum, aenum.Enum)):
                        key = render_enum(key)
                    temp[key].append(val)
                result = temp
            elif isinstance(o, dict):
                # NOTE: never rebuilt; the writer escapes keys itself.
                result = o
            elif isinstance(o, (enum.Enum, aenum.Enum)):
                addon = {key: val for key, val in o.__dict__.items() if not key.startswith('_')}
                if addon:
                    result = {
                        'enum': render_enum(o),
                        **addon,
                    }
                else:
                    result = render_enum(o)
            else:
                result = super().object_hook(o)
            return result

        def _append_fallback(self, value: 'Any', file: 'TextIO') -> 'None':
            """Fallback function for dumping.

            Args:
                self: Dumper instance.
                value: Value to dump.
                file: File object to write.

            Notes:
                The writer :attr:`__type__` names for every value no other
                entry takes.

                A class, module or routine is written as its name rather than
                expanded, since its attributes reach the whole type graph
                (:issue:`1372`). Every other object is expanded in full
                each time it is met, except one that encloses itself: there
                it is written as a ``<circular reference: ...>`` marker, so a
                reference cycle terminates.

            Raises:
                UnsupportedCall: If a top-level fallback object expands into
                    more than :data:`~pcapkit.utilities.config.FALLBACK_LIMIT` objects.

            """
            if isinstance(value, (type, types.ModuleType)) or inspect.isroutine(value):
                self._append_fallback_value(_object_name(value), file)
                return

            path = self._fallback_path
            if path is None:
                # NOTE: the outermost fallback object owns the bookkeeping, so
                # each record dumped is tracked on its own.
                self._fallback_path, self._fallback_count = set(), 0
                try:
                    self._append_fallback(value, file)
                finally:
                    self._fallback_path, self._fallback_count = None, 0
                return

            # NOTE: an object on the path is alive, so its id is not reused.
            key = id(value)
            if key in path:
                marker = f'<circular reference: {_object_name(type(value))}>'
                self._append_fallback_value(marker, file)
                return
            self._fallback_count += 1
            limit = config.FALLBACK_LIMIT
            if limit != -1 and self._fallback_count > limit:
                raise UnsupportedCall(f'{type(self).__name__}: fallback object expands into more '
                                      f'than {limit} objects; stopped at '
                                      f'{_object_name(type(value))}')
            path.add(key)
            try:
                new_value = {name: getattr(value, name) for name in _iter_slots(value)}
                if hasattr(value, '__dict__'):
                    new_value.update(vars(value))
                if not new_value:
                    logger.warning('unsupported object type: %s', type(value))
                    new_value = str(value)  # type: ignore[assignment]
                self._append_fallback_value(new_value, file)
            finally:
                path.discard(key)

        def _append_fallback_value(self, value: 'Any', file: 'TextIO') -> 'None':
            """Write what :meth:`_append_fallback` made of an object.

            Args:
                self: Dumper instance.
                value: Value to dump in place of the object.
                file: File object to write.

            """
            # NOTE: through ``object_hook``, so the keys and strings built here are
            # converted as every other value is.
            self.write(value, file)

    return DictDumper
