# -*- coding: utf-8 -*-
"""Base Fields
=================

.. module:: pcapkit.corekit.fields.field

:mod:`pcapkit.corekit.fields.field` contains the base field classes.

.. versionremoved:: 1.3.0

   ``pcapkit.corekit.fields.field._Field``, renamed
   :class:`~pcapkit.corekit.fields.field.FieldBase` with no alias left behind.

.. versionremoved:: 1.5.0

   ``pcapkit.corekit.fields.field.NoValueType``, now
   :class:`pcapkit.corekit.sentinels.NoValueType` (:issue:`911`,
   :issue:`1744`), and ``pcapkit.corekit.fields.field.NoValue``, now
   :data:`pcapkit.corekit.sentinels.NO_VALUE` (:issue:`937`).

"""

import abc
import contextlib
import contextvars
import inspect
import io
import re
import struct
import threading
from typing import TYPE_CHECKING, Generic, TypeVar, cast

from pcapkit.corekit.io import _read_stream
from pcapkit.corekit.schema.short_read import cut_at
from pcapkit.corekit.schema.value_rules import MustBeZero
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.utilities import config
from pcapkit.utilities.compat import THREAD_INHERIT_CONTEXT, scoped_set
from pcapkit.utilities.exceptions import FieldValueError, NoDefaultValue, ProtocolError

__all__ = ['Field']

if TYPE_CHECKING:
    from typing import IO, Any, Callable, Iterator, Literal, Optional, Self

    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.schema import Schema

_T = TypeVar('_T')


#: threading.local: Whose ``__dict__`` is each thread's own, and so names a :class:`_Ledger`'s thread.
_thread_state = threading.local()


class _Ledger(list[int]):
    """A ``[octets supplied, octets synthesised]`` ledger, and the thread it belongs to.

    Made only by :func:`_new_ledger`, where
    :data:`~pcapkit.utilities.compat.THREAD_INHERIT_CONTEXT` is true; elsewhere a
    ledger is a plain :class:`list`, which indexes faster.

    The class defines no function, nor an annotation, which Python 3.14 compiles
    into one: a ledger stays in its context after the parse, and a function of the
    class would hold this module's globals, and with them every module a reimport
    of :mod:`pcapkit` leaves behind (:issue:`4477`).

    """

    # ``owner`` is the making thread's ``_thread_state.__dict__``, a ``dict[str, Any]``.
    # A thread ident is reused once its thread exits, but this object is not while
    # the ledger holds it, so no later thread can pass for the one that made it.
    __slots__ = ('owner',)


def _new_ledger() -> 'list[int]':
    """A ``[0, 0]`` ledger: a :class:`_Ledger` owned by this thread where threads inherit the context."""
    if not THREAD_INHERIT_CONTEXT:
        return [0, 0]
    ledger = _Ledger((0, 0))
    # pylint: disable-next=attribute-defined-outside-init
    ledger.owner = _thread_state.__dict__  # type: ignore[attr-defined]
    return ledger


#: ContextVar[list[int] | None]: Running ``[octets supplied, octets
#: synthesised]`` ledger for :meth:`FieldBase.unpack`, against which
#: :data:`~pcapkit.utilities.config.ZERO_PAD_BUDGET_RATIO` is enforced.
#:
#: A :class:`~contextvars.ContextVar` rather than a plain module global so that
#: a thread parsing one capture cannot spend the budget of a thread parsing
#: another. The default is :data:`None` rather than a list precisely because
#: ``ContextVar.get()`` hands back the *same* default object to every context, so
#: a mutable default would be the shared global this is meant to avoid. Where a
#: thread gets its ledger depends on
#: :data:`~pcapkit.utilities.compat.THREAD_INHERIT_CONTEXT` (:issue:`4402`):
#:
#: * **Off**, the default on a GIL build: a new thread starts in an empty
#:   :class:`~contextvars.Context`, reads the default and installs a ledger of its own.
#: * **On**, the default on a free-threaded build: a new thread starts in a copy of
#:   its starter's context, holding the starter's ledger, so each ledger is a
#:   :class:`_Ledger` holding its thread's ``_thread_state.__dict__``, which unlike a
#:   thread ident no later thread is given, and a thread reading one it did not make
#:   installs its own.
#: * **Off, in a context copied by hand**, as :func:`asyncio.to_thread` runs one, or
#:   ``Thread(context=...)`` or :meth:`Context.run <contextvars.Context.run>` given a
#:   copy: the thread shares that context's ledger, as a task does, since checking the
#:   owner would cost every read.
#:
#: An :mod:`asyncio` task shares its thread's ledger -- :func:`asyncio.create_task`
#: copies the current context, and a copied context carries the same list object to
#: the same thread, so a task started after a ledger exists shares and mutates it.
#: :func:`_zero_pad_budget` is how such a task, or a thread given a copied context,
#: gets a budget of its own.
#:
#: The ledger is cumulative and is not reset on its own. That is deliberate:
#: real parsing supplies real octets, so the allowance grows with the work
#: actually done and a long-lived process does not drift into refusing valid
#: captures.
#:
#: Be precise about what that means in practice, because nothing in this package
#: calls :func:`_zero_pad_budget` -- so the bound as shipped is over everything a
#: context has ever parsed, not over one :class:`~pcapkit.foundation.extraction.Extractor` run. It is still a bound,
#: and still proportionate: total padding past
#: :data:`~pcapkit.utilities.config.MAX_ZERO_PAD_SHORTFALL` stays within
#: ``MAX_ZERO_PAD_LENGTH + ZERO_PAD_BUDGET_RATIO`` times the octets that
#: context has genuinely been given, so a long-running service that has read a
#: great deal has earned proportionately more, rather than banking an unlimited
#: allowance. Scoping it per file would make the bound tighter and is a one-line
#: change at whichever layer owns a run; :func:`_zero_pad_budget` exists so that
#: layer has something to call.
#:
#: Cumulative state is what makes an answer depend on history, so note what is
#: *not* weighed against it: a shortfall within :data:`~pcapkit.utilities.config.MAX_ZERO_PAD_SHORTFALL`
#: neither consults this ledger nor is charged to it, which is what keeps every
#: legitimate short read answering the same however much preceded it. Only the
#: 32-bit band above reads and writes ``[1]``, and :func:`_zero_filled_items`, whose
#: fill of a list of schema items has no free band (:issue:`2686`).
_zero_pad_ledger = contextvars.ContextVar(
    'pcapkit.corekit.fields.field._zero_pad_ledger',
    default=cast('list[int] | None', None),
)  # type: contextvars.ContextVar[list[int] | None]


@contextlib.contextmanager
def _zero_pad_budget() -> 'Iterator[list[int]]':
    """Give the parse in this block a padding budget of its own.

    :data:`_zero_pad_ledger` is cumulative across a context, so by default the
    bound :meth:`FieldBase.unpack` enforces is over everything that context has
    parsed. Entering this scope starts a fresh ledger and restores the previous
    one afterwards, which is what makes the bound *per parse* -- per
    :class:`~pcapkit.foundation.extraction.Extractor` run, per file, per frame -- for a caller that wants it that
    way, and what makes it reproducible for a test.

    Note that nothing in this package calls it: the layer that knows where
    one parse ends is the layer that should, and that is not this one.

    Yields:
        The ledger installed for the block, as ``[octets supplied, octets
        synthesised]``. It is live: reading it inside the block reports what the
        parse has done so far.

    """
    ledger = _new_ledger()
    with scoped_set(_zero_pad_ledger, ledger):
        yield ledger


@contextlib.contextmanager
def _zero_filled_items(name: 'str', length: 'int', data: 'bytes',
                       present: 'int' = -1) -> 'Iterator[IO[bytes]]':
    """Zero-fill the octets of a list of schema items to its declared width.

    :meth:`FieldBase.unpack` reads a field the data ends inside as though its
    missing octets were zeros, and :meth:`ListField.unpack
    <pcapkit.corekit.fields.collections.ListField.unpack>` gives the schema
    item the data ends inside the same reading here (:issue:`2686`). The items
    are read inside the block, and none from the zeros past that item, which
    hold no octet of the data (:issue:`2756`).

    Args:
        name: Field name.
        length: Octets the field declares.
        data: Octets of the field's buffer, fewer than ``length``, or holding
            past ``present`` the zeros of an enclosing fill.
        present: Octets of ``data`` the data holds; negative for all of them.

    Yields:
        A stream of ``data``, zero-filled to ``length``. The zeros left unread
        past where the stream ends up are not counted as octets read, an
        enclosing fill's included (:issue:`2760`).

    Raises:
        FieldValueError: If ``length`` is past
            :data:`~pcapkit.utilities.config.MAX_ZERO_PAD_LENGTH`, or if the
            fill takes this parse's padding past
            :data:`~pcapkit.utilities.config.ZERO_PAD_BUDGET_RATIO` times the
            octets it has actually read.

    """
    if present < 0:
        present = len(data)
    ceiling = config.MAX_ZERO_PAD_LENGTH
    if ceiling != -1 and length > ceiling:
        raise FieldValueError(
            f'Field {name} declares a length of {length} octet(s), '
            f'but only {present} octet(s) are available.'
        )

    ledger = _zero_pad_ledger.get()
    if ledger is None or (THREAD_INHERIT_CONTEXT
                          and ledger.owner is not _thread_state.__dict__):  # type: ignore[attr-defined]
        ledger = _new_ledger()
        _zero_pad_ledger.set(ledger)

    # NOTE: The fill makes up the rest of the item the data ends inside, a schema object, not
    # zeros, so it gets no free band or one-off allowance (#2686); past that item it makes none.
    padding = length - len(data)
    shortfall, ratio = config.MAX_ZERO_PAD_SHORTFALL, config.ZERO_PAD_BUDGET_RATIO
    if shortfall != -1:
        if ceiling != -1 and ratio != -1:
            allowance = ratio * (ledger[0] + len(data))
            if ledger[1] + padding > allowance:
                raise FieldValueError(
                    f'Field {name} would zero-fill {padding} octet(s) of items, '
                    f'taking this parse to {ledger[1] + padding} octet(s) of padding '
                    f'against {ledger[0] + len(data)} octet(s) actually read, past the '
                    f'{allowance} octet(s) allowed.'
                )
        ledger[1] += padding

    # NOTE: Items credit the zeros they read as supplied octets, so the fill is debited up front and the
    # unread rest given back (#2756, #2760); a failed item restores the ledger as it was.
    read = ledger[0]
    ledger[0] -= padding
    filled = io.BytesIO(data + bytes(padding))
    try:
        yield filled
    except BaseException:
        ledger[0] = read
        raise
    ledger[0] += length - max(filled.tell(), present)


def _give_back_fill(count: 'int') -> 'None':
    """Give back the ``count`` zeros of a fill that a list of plain values left unread.

    Args:
        count: Zeros of an enclosing fill in the list's buffer that no item
            read; nothing is given back for none.

    :func:`_zero_filled_items` takes the zeros of its fill off the octets read
    in advance, as the items reading them credit them, and gives back those its
    stream is left short of. A list in the item the data ends inside reads none
    of its buffer past the data (:issue:`2760`), so the zeros it leaves there
    are given back here.

    """
    ledger = _zero_pad_ledger.get()
    if ledger is not None and count > 0 and (
            not THREAD_INHERIT_CONTEXT or ledger.owner is _thread_state.__dict__):  # type: ignore[attr-defined]
        ledger[0] += count


#: Pattern[str]: Matches a leading, optionally byte-order-prefixed negative
#: count in a :attr:`FieldBase.template`, e.g. the ``-1`` in ``'-1s'`` or in
#: ``'>-1s'``.
#:
#: Every template this package builds from a resolved field length is
#: ``f'{length}s'`` (see :mod:`pcapkit.corekit.fields.strings`,
#: :mod:`~pcapkit.corekit.fields.misc`, :mod:`~pcapkit.corekit.fields.collections`
#: and, before it gets byte-order-prefixed, :mod:`~pcapkit.corekit.fields.numbers`
#: --
#: :meth:`NumberField.build_template <pcapkit.corekit.fields.numbers.NumberField.build_template>`'s
#: ``else`` arm), so a negative resolved length
#: always leaves that literal ``-`` immediately before the digits. What
#: :class:`~pcapkit.corekit.fields.numbers.NumberField` adds is a byte-order
#: prefix -- one of ``'@=<>!'`` -- *in front of* that whole template
#: (``f'{endian}{struct_fmt}'``), which is what a plain ``^-\d+`` misses: the
#: prefix, not the minus sign, is what starts the string. The optional
#: character class here accounts for exactly that one prefix position, so a
#: negative count is recognised whether or not it was byte-order-prefixed, while
#: still refusing anything else -- a bare byte-order character with no minus
#: sign after it (``'>Xs'``), or any other malformed template -- which is what
#: makes checking for it a reliable way to tell those cases apart from each
#: other *before* :func:`struct.calcsize` is asked to size either one. See
#: :issue:`825`.
_RE_NEGATIVE_LENGTH_TEMPLATE = re.compile(r'^[@=<>!]?-\d+')

#: Bytes template ``Ns``, after at most a byte-order character, whose size is its
#: count ``N`` (:issue:`3955`).
_RE_BYTES_TEMPLATE = re.compile(r'[@=<>!]?([0-9]+)s')
#: Largest count :func:`struct.calcsize` sizes on a 64-bit build, past which it raises.
_MAX_BYTES_COUNT = 2 ** 63 - 1


class FieldMeta(abc.ABCMeta, Generic[_T]):
    """Meta class to add dynamic support to :class:`FieldBase`.

    A field class is built exactly as by :class:`abc.ABCMeta`. Its fields take
    the keywords of a cut policy, read here so that no field class repeats them:
    ``on_cut``, ``sized_by`` and ``refused``, kept as :attr:`FieldBase.on_cut`,
    :attr:`FieldBase.sized_by` and :attr:`FieldBase.refused` (:issue:`3890`). A
    class whose own ``__init__`` takes ``refused``, as
    :class:`~pcapkit.corekit.fields.misc.RefusableSchemaField`'s does, is given it.
    They take a value rule as ``rule``, kept as :attr:`FieldBase.rule`
    (:issue:`4323`).

    Raises:
        ValueError: If a field is given an ``on_cut`` other than ``'keep'`` or
            ``'refuse'``.
        TypeError: If a field is given a ``rule`` that is no
            :func:`~pcapkit.corekit.schema.value_rules.must_be_zero` rule.

    .. versionchanged:: 1.13.0

       Fields take the keywords of a cut policy, and a value rule.

    """

    def __init__(cls, *args: 'Any', **kwargs: 'Any') -> 'None':
        super().__init__(*args, **kwargs)
        #: bool: Whether the class's own ``__init__`` takes ``refused``.
        cls._takes_refused = 'refused' in inspect.signature(cls.__init__).parameters

    def __call__(cls, *args: 'Any', on_cut: 'Optional[Literal["keep", "refuse"]]' = None,
                 sized_by: 'Optional[str]' = None, rule: 'Optional[MustBeZero]' = None, **kwargs: 'Any') -> 'Any':
        if on_cut not in (None, 'keep', 'refuse'):
            raise ValueError(f'on_cut must be keep or refuse, not {on_cut!r}')
        if rule is not None and not isinstance(rule, MustBeZero):
            raise TypeError(f'rule must be a must_be_zero() rule, not {type(rule).__name__}')
        refused = None if cls._takes_refused else kwargs.pop('refused', None)
        field = super().__call__(*args, **kwargs)
        # NOTE: Only what was given is kept on the field, so a wrapper given none reports its field's.
        if on_cut is not None:
            field._on_cut = on_cut
        if sized_by is not None:
            field._sized_by = sized_by
        if refused is not None:
            field._refused = refused
        if rule is not None:
            rule.bind(field)
            field._rule = rule
        return field


class FieldBase(Generic[_T], metaclass=FieldMeta):
    """Internal base class for protocol fields.

    Important:
        A negative value of :attr:`~FieldBase.length` indicates that the field
        is variable-length (i.e., length unspecified) and thus
        :meth:`~FieldBase.pack` should be considerate of the template format
        and the actual value provided for packing.

    Args:
        *args: Arbitrary positional arguments.
        **kwargs: Arbitrary keyword arguments.

    """

    if TYPE_CHECKING:
        _name: 'str'
        _template: 'str'
        _callback: 'Callable[[Self, dict[str, Any]], None]'

    # NOTE: Declared on the class so :attr:`default` answers even for a field whose ``__init__`` does
    # not chain to this one, as ``ListField``'s does not (#422); so is the cut policy.
    _default: '_T | NoValueType' = NO_VALUE
    _on_cut: 'Literal["keep", "refuse"]' = 'keep'
    _sized_by: 'Optional[str]' = None
    _refused: 'Optional[Callable[[Any, dict[str, Any]], bool]]' = None
    _rule: 'Optional[MustBeZero]' = None
    #: What a value rule checks the value as, by
    #: :meth:`~pcapkit.corekit.schema.value_rules.MustBeZero.bind`: ``'wrap'`` by
    #: the field wrapped, ``'select'`` never; :data:`None` where it cannot.
    _checks_as: 'Optional[Literal["int", "bytes", "bits", "wrap", "select"]]' = None

    @property
    def on_cut(self) -> 'Literal["keep", "refuse"]':
        """What the field does with data ending inside it.

        ``'keep'`` reads it as the cut leaves it, the missing octets as zeros,
        and the short read records the cut; ``'refuse'`` refuses it, as a field
        the cut leaves nothing to decide by does. An
        :class:`~pcapkit.corekit.fields.collections.OptionField` applies it to
        an option the cut lands inside.

        .. versionadded:: 1.13.0

        """
        return self._on_cut

    @property
    def sized_by(self) -> 'Optional[str]':
        """The field whose value sizes this one, or :data:`None`.

        A check of that field is waived by a cut inside this one, as
        :func:`~pcapkit.corekit.schema.short_read.field_cut` tells.

        .. versionadded:: 1.13.0

        """
        return self._sized_by

    @property
    def refused(self) -> 'Optional[Callable[[Any, dict[str, Any]], bool]]':
        """Whether the layer refuses the value read, or :data:`None` for no check.

        Called with the value and the packet. A
        :class:`~pcapkit.corekit.fields.misc.RefusableSchemaField` drops the
        warnings of a read it is true of; the layer raises the refusal itself.

        .. versionadded:: 1.13.0

        """
        return self._refused

    @property
    def rule(self) -> 'Optional[MustBeZero]':
        """The value rule the field holds to, or :data:`None` for none.

        :func:`~pcapkit.corekit.schema.value_rules.check_rules` reports a value
        that breaks it.

        .. versionadded:: 1.13.0

        """
        return self._rule

    @property
    def name(self) -> 'str':
        """Field name."""
        return self._name

    @name.setter
    def name(self, value: 'str') -> 'None':
        """Set field name."""
        self._name = value

    @property
    def default(self) -> '_T | NoValueType':
        """Field default value."""
        return self._default

    @default.setter
    def default(self, value: '_T | NoValueType') -> 'None':
        """Set field default value."""
        self._default = value

    @default.deleter
    def default(self) -> 'None':
        """Delete field default value."""
        self._default = NO_VALUE

    @property
    def template(self) -> 'str':
        """Field template."""
        return self._template

    @property
    def length(self) -> 'int':
        """Field size.

        Raises:
            ProtocolError: If :attr:`template` resolves to a negative count
                (e.g. ``'-5s'``, from a ``length`` callback such as
                ``lambda pkt: pkt['__length__']`` resolving below zero once
                the buffer ran short of what the schema declared).
                :func:`struct.calcsize` cannot size such a template and raises
                a bare :exc:`struct.error`, uncatchable as a pcapkit-specific
                error; this re-raises it as the negative-length message below.
                See :issue:`805`.
            ProtocolError: If :attr:`template` is otherwise malformed --
                anything else :func:`struct.calcsize` cannot size, such as a
                typo'd format character -- rather than the negative-length
                message above, which would misreport the actual cause.
                :func:`struct.calcsize` raises the identical bare
                :exc:`struct.error` for both cases (measured:
                ``calcsize('-1s')`` and ``calcsize('Xs')`` both raise ``bad
                char in struct format``), so the two are told apart by
                :data:`_RE_NEGATIVE_LENGTH_TEMPLATE` against :attr:`template`
                itself -- which is known already, without needing anything
                :func:`struct.calcsize`'s own error says -- rather than by the
                error message. See :issue:`825`.

        .. versionchanged:: 1.5.0

           Raises :exc:`~pcapkit.utilities.exceptions.ProtocolError` where
           :func:`struct.calcsize` raised a bare :exc:`struct.error`
           (:issue:`805`, :issue:`825`).

        .. versionchanged:: 1.13.0

           Sizes a bytes template ``Ns`` as a 64-bit build does, on every interpreter,
           where :func:`struct.calcsize` refuses a large count on GraalPy and 32-bit
           CPython (:issue:`3955`). A count past that which is the field's own declared
           length is sized as declared, so the field refuses as a cut does (:issue:`4092`).

        """
        try:
            return struct.calcsize(self.template)
        except struct.error as error:
            # NOTE: struct.calcsize() refuses an ``Ns`` template a declared length can reach on GraalPy
            # and 32-bit CPython, so it is sized from its count, as a 64-bit build sizes it (#3955).
            match = _RE_BYTES_TEMPLATE.fullmatch(self.template)
            if match is not None and int(match[1]) <= _MAX_BYTES_COUNT:
                return int(match[1])
            # NOTE: A count past that is the field's own declared length, which no capture holds, so it
            # is sized as declared and refused as a cut is (#4092).
            if match is not None and int(match[1]) == getattr(self, '_length', None):
                return int(match[1])
            if _RE_NEGATIVE_LENGTH_TEMPLATE.match(self.template) is not None:
                raise ProtocolError(
                    f'Field {self.name} resolved to a negative length; '
                    f'template={self.template!r}'
                ) from error
            raise ProtocolError(
                f'Field {self.name} has a malformed template; '
                f'template={self.template!r}'
            ) from error

    @property
    def optional(self) -> 'bool':
        """Field is optional."""
        return False

    def __call__(self, packet: 'dict[str, Any]') -> 'Self':
        """Update field attributes.

        Arguments:
            packet: Packet data.

        Returns:
            Updated field instance.

        This method will return a new instance of :class:`FieldBase` instead of
        updating the current instance.

        """
        new_self = self.__copy__()
        new_self._callback(new_self, packet)
        return new_self

    # NOTE: This method is created as a placeholder for the necessary attributes.
    def __init__(self, *args: 'Any', **kwargs: 'Any') -> 'None':
        if not hasattr(self, '_name'):
            self._name = f'<{type(self).__name__[:-5].lower()}>'

        self._default = NO_VALUE
        self._template = '0s'
        self._callback = lambda *_: None

    def __copy__(self) -> 'Self':
        """Return a shallow copy of the field.

        Every field of every protocol is copied once per packet by
        :meth:`__call__`, which makes the generic :func:`copy.copy` path -- via
        :meth:`object.__reduce_ex__` and :func:`copy._reconstruct` -- one of the
        costlier things an extraction would do. This does what that path would
        do, and only that: a new instance of the same class, its
        :attr:`~object.__dict__` shallow-updated from this one.

        Note:
            Every ``__call__`` in :mod:`pcapkit.corekit.fields` copies through
            ``self.__copy__()`` -- directly, or by way of ``super().__call__`` --
            rather than :func:`copy.copy(self) <copy.copy>`.
            :func:`copy.copy` still has to *find* this method before it can call
            it -- ``getattr(cls, '__copy__', None)`` -- and that lookup alone
            was profiled at 55,846 calls (~1.7% of an
            :func:`~pcapkit.interface.core.extract` run) on
            ``examples/captures/http.pcap``, one per field
            per packet, all from this exact path. Calling ``__copy__``
            directly is exactly what :func:`copy.copy` would have done once it
            found it, so a field is copied at the same points and to the same
            contents either way -- only the redundant dispatch is skipped.
            See :issue:`730`.

        Returns:
            A new field instance sharing this one's attribute values.

        """
        new_self = self.__class__.__new__(self.__class__)
        new_self.__dict__.update(self.__dict__)
        return new_self

    def __repr__(self) -> 'str':
        if not self.name.isidentifier():
            return f'<{self.__class__.__name__}>'
        return f'<{self.__class__.__name__} {self.name}>'

    def __set_name__(self, owner: 'Schema', name: 'str') -> 'None':
        """Set field name and update field list (if applicable).

        This method is to be called by the metaclass during class creation.
        It is used to set the field name and update the field list, i.e.,
        :attr:`Schema.__fields__ <pcapkit.protocols.schema.Schema.__fields__>`
        mapping dictionary.

        """
        # Update field list (if applicable)
        if hasattr(owner, '__fields__'):
            owner.__fields__[name] = self

        # Set field name
        self.name = name

    def pre_process(self, value: '_T', packet: 'dict[str, Any]') -> 'Any':  # pylint: disable=unused-argument
        """Process field value before construction (packing).

        Arguments:
            value: Field value.
            packet: Packet data.

        Returns:
            Processed field value.

        """
        return cast('Any', value)

    def pack(self, value: 'Optional[_T]', packet: 'dict[str, Any]') -> 'bytes':
        """Pack field value into :obj:`bytes`.

        Args:
            value: Field value.
            packet: Packet data.

        Returns:
            Packed field value.

        """
        if value is None:
            if self._default is NO_VALUE:
                raise NoDefaultValue(f'Field {self.name} has no default value.')
            value = cast('_T', self._default)

        pre_processed = self.pre_process(value, packet)

        # NOTE: A bytearray goes over as bytes for ``s``/``p`` (PyPy refuses it, #2004) and ``c`` (CPython
        # refuses it, #2015), so every engine packs alike; a memoryview is left to the engine.
        if isinstance(pre_processed, bytearray) and self.template[-1:] in ('s', 'p', 'c'):
            pre_processed = bytes(pre_processed)
        return struct.pack(self.template, pre_processed)

    def post_process(self, value: 'Any', packet: 'dict[str, Any]') -> '_T':  # pylint: disable=unused-argument
        """Process field value after parsing (unpacking).

        Args:
            value: Field value.
            packet: Packet data.

        Returns:
            Processed field value.

        """
        return cast('_T', value)

    def unpack(self, buffer: 'bytes | IO[bytes]', packet: 'dict[str, Any]') -> '_T':
        """Unpack field value from :obj:`bytes`.

        Args:
            buffer: Field buffer.
            packet: Packet data.

        Returns:
            Unpacked field value.

        Raises:
            FieldValueError: If ``buffer`` holds fewer octets than :attr:`length`
                declares, and either ``length`` is past
                :data:`~pcapkit.utilities.config.MAX_ZERO_PAD_LENGTH`, or the shortfall is past
                :data:`~pcapkit.utilities.config.MAX_ZERO_PAD_SHORTFALL` and takes this parse's total of
                such shortfalls past what :data:`~pcapkit.utilities.config.ZERO_PAD_BUDGET_RATIO` allows
                for the octets it has actually been given. A shortfall within
                :data:`~pcapkit.utilities.config.MAX_ZERO_PAD_SHORTFALL` is always padded and never
                raises.

        .. versionchanged:: 1.5.0

           A short read is zero-filled on the tail, where its missing octets
           are, rather than on the head (:issue:`604`).

        .. versionchanged:: 1.13.0

           A stream given to a field sized past what one read can take is refused
           as its octets are, rather than raising :exc:`OverflowError` or
           :exc:`MemoryError` (:issue:`4092`).

           With ``-X thread_inherit_context`` on, the default on a free-threaded build,
           a new thread has a padding budget of its own rather than its starter's
           (:issue:`4402`).

        """
        # NOTE: ``length`` recomputes struct.calcsize() on every read, so it is
        # read once here.
        length = self.length

        if not isinstance(buffer, bytes):
            # NOTE: A file's or a pipe's read allocates what it asks for, so the stream is read in
            # steps; a length past its octets reads them, refused below as they are (#4092).
            buffer = _read_stream(buffer, length)

        # NOTE: ``length`` is often wire-derived, so past ``MAX_ZERO_PAD_LENGTH`` a length the buffer falls
        # short of is bogus, and honouring it would zero-fill on the packet's own say-so (#554).
        ceiling = config.MAX_ZERO_PAD_LENGTH
        if ceiling != -1 and length > ceiling and len(buffer) < length:
            raise FieldValueError(
                f'Field {self.name} declares a length of {length} octet(s), '
                f'but only {len(buffer)} octet(s) are available.'
            )

        # NOTE: The ceiling above bounds one field and this bounds their sum (#573); ``max(length, 0)``
        # is defensive, so a negative width can never grant padding allowance.
        width = max(length, 0)
        supplied = len(buffer) if len(buffer) < width else width
        padding = width - supplied

        # ``supplied`` is what earns allowance, so it is tallied on every read,
        # padded or not: a parse made of small, honest reads is exactly the parse
        # that should be able to afford the one large shortfall a capture
        # truncated at EOF ends on.
        #
        # It counts octets as each field saw them, which is not the same as
        # octets consumed from the file. A nested schema re-reads its enclosing
        # field's span, and :meth:`OptionField.unpack <pcapkit.corekit.fields.
        # collections.OptionField.unpack>` peeks an option's type field and then
        # rewinds and parses the same span again, so a span can be credited more
        # than once -- measured at 28 credited octets for a 24-octet IPv4 header
        # carrying four one-octet ``NOP`` options. The over-count is bounded by
        # nesting depth, so it makes the allowance somewhat more generous than the
        # ratio alone suggests; it cannot grow without limit, which is what would
        # actually matter.
        ledger = _zero_pad_ledger.get()
        if ledger is None or (THREAD_INHERIT_CONTEXT
                              and ledger.owner is not _thread_state.__dict__):  # type: ignore[attr-defined]
            ledger = _new_ledger()
            _zero_pad_ledger.set(ledger)
        ledger[0] += supplied

        # A shortfall no larger than :data:`~pcapkit.utilities.config.MAX_ZERO_PAD_SHORTFALL` is padded
        # without consulting the budget, and is not charged to it either. That is
        # load-bearing rather than a concession: it is
        # what keeps the answer a function of *this* read rather than of
        # everything read before it. No shortfall a 16-bit wire length can produce
        # -- which is every shortfall a snapshot-truncated capture, a truncated
        # option area or an over-long ``ihl`` can produce (#431, #554) -- is ever
        # refused, on the first frame or the ten-thousandth.
        #
        # Nor may those small shortfalls *spend* the budget, which is why they are
        # not tallied against it. A snapshot-truncated capture of offload-sized
        # frames pads some 935 octets for every octet it reads, all of it in this
        # band; charging that to the same ledger would exhaust it within a few
        # frames and refuse the next large shortfall -- making the answer depend on
        # history, which is exactly what the band exists to prevent.
        shortfall, ratio = config.MAX_ZERO_PAD_SHORTFALL, config.ZERO_PAD_BUDGET_RATIO
        if shortfall != -1 and padding > shortfall:
            # NOTE: ``-1`` for either term of the allowance lifts the budget.
            unbounded = ceiling == -1 or ratio == -1
            allowance = 0 if unbounded else ceiling + ratio * ledger[0]
            if not unbounded and ledger[1] + padding > allowance:
                raise FieldValueError(
                    f'Field {self.name} would zero-pad {padding} octet(s), '
                    f'taking this parse to {ledger[1] + padding} octet(s) of '
                    f'padding past {shortfall} octet(s) against '
                    f'{ledger[0]} octet(s) actually read, past the {allowance} '
                    f'octet(s) allowed.'
                )
            ledger[1] += padding

        # NOTE: ``ljust()``, not ``rjust()``: a short read lost the trailing octets, so zeros go at the end
        # for any byte order (#604); it changes what a cut field reports, not whether it parses (#431).
        value = struct.unpack(self.template, buffer[:length].ljust(length, b'\x00'))[0]
        return self.post_process(value, packet)


class Field(FieldBase[_T], Generic[_T]):
    """Base class for protocol fields.

    Args:
        length: Field size (in bytes); if a callable is given, it should return
            an integer value and accept the current packet as its only argument.
        default: Field default value, if any.
        callback: Callback function to be called upon
            :meth:`self.__call__ <pcapkit.corekit.fields.field.FieldBase.__call__>`.

    """

    if TYPE_CHECKING:
        _template: 'str'

    @property
    def template(self) -> 'str':
        """Field template."""
        return self._template

    def __init__(self, length: 'int | Callable[[dict[str, Any]], int]',
                 default: '_T | NoValueType' = NO_VALUE,
                 callback: 'Callable[[Self, dict[str, Any]], None]' = lambda *_: None) -> 'None':
        #self._name = '<unknown>'
        if not hasattr(self, '_name'):
            self._name = f'<{type(self).__name__[:-5].lower()}>'

        self._default = default
        self._callback = callback

        self._length_callback = None
        if not isinstance(length, int):
            self._length_callback, length = length, -1
        self._length = length

    def __call__(self, packet: 'dict[str, Any]') -> 'Self':
        """Update field attributes.

        Args:
            packet: Packet data.

        Returns:
            New instance of :class:`Field`.

        This method will return a new instance of :class:`Field` instead of
        updating the current instance.

        Past the cut of a schema whose length ends with the data, which the
        ``past`` of the :class:`~pcapkit.corekit.schema.short_read.Cut` in
        ``packet`` marks, a callable ``length`` resolving below zero from the
        zeros the cut left resolves to zero instead; see :meth:`Schema.unpack
        <pcapkit.protocols.schema.Schema.unpack>`.

        .. versionchanged:: 1.7.0

           Resolves a length below zero past such a cut to zero (:issue:`2880`).

        .. versionchanged:: 1.13.0

           Reads such a cut from the record's ``past``, in place of a packet
           key of its own (:issue:`3890`).

        """
        new_self = self.__copy__()
        new_self._callback(new_self, packet)
        if new_self._length_callback is not None:
            new_self._length = new_self._length_callback(packet)
            # NOTE: Nothing is left past the cut (#2880).
            if new_self._length < 0:
                record = cut_at(packet)
                if record is not None and record.past:
                    new_self._length = 0
        return new_self
