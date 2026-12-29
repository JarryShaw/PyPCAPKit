# -*- coding: utf-8 -*-
"""Format and Value Rules
============================

.. module:: pcapkit.utilities.conformance

:mod:`pcapkit.utilities.conformance` holds what a reader calls where a value it can
read past is wrong, as ruled on :issue:`3234`: :func:`nonconforming` where the
value breaks a format or value rule its specification sets -- a length cap, a
reserved or must-be-zero field, an out-of-range value, a forbidden combination --
and :func:`anomalous` where the specification is silent but the value is odd. A
construction is refused the first and a parse warns of it, while both only warn of
the second, unless the engine :mod:`pcapkit` is set to mimic accepts or refuses the
value. A failure that leaves nothing more to decode is neither, and its parse still
refuses. :func:`report` is the one path both take from a site's verdicts, the
specification's and, through :func:`engine_verdict`, the engine's (:issue:`3945`),
and it reports a value the specification allows, or a structural refusal, too
(:issue:`4198`). A site's verdicts are :class:`Rule` records of a :class:`RuleSet`
table (:issue:`4225`), each site a :class:`Site` its reader names through the table
(:issue:`4320`). :func:`check_length` takes that path for an option's Length,
by the :class:`Length` rules a protocol's ``const`` module holds as tuples of their
fields (:issue:`3945`).

.. versionadded:: 1.10.0

"""
import collections.abc
import dataclasses
from typing import TYPE_CHECKING, Literal, NamedTuple, Union

from pcapkit.utilities import config
from pcapkit.utilities.contextvars import constructing
from pcapkit.utilities.exceptions import ProtocolError, stacklevel
from pcapkit.utilities.warnings import ProtocolWarning, warn

if TYPE_CHECKING:
    from typing import Any, Callable, Collection, Container, Hashable, Iterable, Iterator, Optional

# NOTE: bound at runtime, as the documentation build imports them from other
# modules' guards, where a failed import strands the names after it (#4328).
#: What an engine does with a value at a site, as :func:`report` takes it.
Verdict = Literal['accept', 'flag', 'refuse']
#: A rule, as :class:`Length` or a tuple of its fields.
LengthRule = Union['Length', tuple]

__all__ = ['Rule', 'RuleSet', 'Site', 'nonconforming', 'anomalous', 'engine_verdict',
           'report', 'Length', 'check_length']

#: The engines :envvar:`PCAPKIT_MIMIC` names, as :data:`~pcapkit.utilities.config.MIMIC`
#: reads them.
_ENGINES = ('wireshark', 'dpkt', 'scapy')


@dataclasses.dataclass(frozen=True)
class Rule:
    """What some engines do with a value at a site, a record of a :class:`RuleSet` table.

    Raises:
        TypeError: Where ``engines`` is neither a :class:`str` nor a collection
            of them, as a mapping, whose keys it would give, or :class:`bytes`,
            whose octets it would give as :class:`int`.
        ValueError: Where ``engines`` names no engine.

    .. versionadded:: 1.13.0

    """

    #: The site, the key its table holds it by as a :class:`Site`.
    site: 'Hashable'
    #: The engines, each a :envvar:`PCAPKIT_MIMIC` value, given as one such value
    #: or a collection of them, and held as a tuple.
    engines: 'Union[str, Collection[str]]'
    #: The verdict, as :func:`report` takes it, or whatever else the site's reader
    #: takes, as a set of values. A callable is a decider, called with the octets the
    #: reader passes, whose answer is the verdict: :data:`None` included, it is
    #: final for the site and engine, as the first rule that holds decides.
    verdict: 'Any'
    #: Whether the rule holds, called with the octets the reader passes;
    #: :data:`None` where it always holds.
    when: 'Optional[Callable[..., bool]]' = None

    def __post_init__(self) -> 'None':
        engines = self.engines  # type: Any
        if isinstance(engines, str):
            engines = (engines,)
        elif engines is None or not hasattr(engines, '__iter__') \
                or isinstance(engines, (bytes, bytearray, collections.abc.Mapping)):
            raise TypeError(f'site {self.site!r}: engines must be a str or a collection of str, '
                            f'not {type(engines).__name__}')
        engines = tuple(engines)
        if not engines:
            raise ValueError(f'site {self.site!r}: no engine given')
        object.__setattr__(self, 'engines', engines)


class Site:
    """One site's :class:`Rule` records, in the order they are tried, as a :class:`RuleSet` holds them.

    The records are indexed by engine when the site is made, so a table is
    checked as its module is imported: an engine no :envvar:`PCAPKIT_MIMIC`
    value names, and a record an earlier unconditional one for the same engine
    would hide, are refused there.

    Args:
        key: The site.
        rules: Its records, each for ``key``.

    Raises:
        ValueError: On a record for another site, an unknown engine, or a
            record an earlier one hides.

    .. versionadded:: 1.13.0

    """

    __slots__ = ('key', '_rules', '_index')

    #: The site, a :class:`str` or a key its reader reads off the wire, as an
    #: enumeration member or a tuple of them.
    key: 'Hashable'

    def __init__(self, key: 'Hashable', rules: 'Iterable[Rule]' = ()) -> 'None':
        rules = tuple(rules)
        index = {}  # type: dict[str, list[Rule]]
        for rule in rules:
            if rule.site != key:
                raise ValueError(f'site {key!r}: holds a rule for site {rule.site!r}')
            for engine in rule.engines:
                if engine not in _ENGINES:
                    raise ValueError(f'site {key!r}: unknown engine {engine!r}, not one of '
                                     f'{", ".join(map(repr, _ENGINES))}')
                held = index.setdefault(engine, [])
                if any(earlier.when is None for earlier in held):
                    raise ValueError(f'site {key!r}: a rule for {engine!r} is hidden by an '
                                     'earlier one that always holds')
                held.append(rule)
        self.key = key
        self._rules = rules
        self._index = {engine: tuple(held) for engine, held in index.items()}

    def __iter__(self) -> 'Iterator[Rule]':
        """The records, in order."""
        return iter(self._rules)

    def __repr__(self) -> 'str':
        return f'{type(self).__name__}({", ".join(map(repr, (self.key, *self._rules)))})'

    def verdict(self, engine: 'str', *args: 'Any') -> 'Any':
        """What ``engine`` does at the site, by the first record whose :attr:`~Rule.when` holds.

        Args:
            engine: The engine, a :envvar:`PCAPKIT_MIMIC` value.
            *args: What :attr:`~Rule.when` and a decider are called with.

        Returns:
            The record's verdict, or what its decider returns, :data:`None`
            included, with no later record tried; :data:`None` where no record
            holds.

        """
        for rule in self._index.get(engine, ()):
            if rule.when is None or rule.when(*args):
                return rule.verdict(*args) if callable(rule.verdict) else rule.verdict
        return None


class RuleSet:
    """Each site's :class:`Rule` records, as a :class:`Site` that :func:`engine_verdict` reads.

    A site named by an identifier is an attribute, as ``table.tlv_type``, and
    any site an item, as ``table['4rd_pmtu']``; both raise where the table holds
    no such site, so a misspelt site fails rather than reads as no verdict
    (:issue:`4320`). :meth:`get` is the lenient form, for a key read off the
    wire. Iterating a table gives its records, so one table can extend another.

    Args:
        *rules: The records, in the order they are tried: the first one for a
            site and engine whose :attr:`~Rule.when` holds gives the verdict,
            or its decider's answer, :data:`None` included.
        empty: The sites a reader reads on purpose with no record, as its
            specification has them, each a :class:`Site` with no record.

    Raises:
        TypeError: On an argument that is not a :class:`Rule`.
        ValueError: As :class:`Site` raises; on an ``empty`` site a record
            names; and on a :class:`str` site naming an attribute of the
            table, as ``'get'``.

    .. versionadded:: 1.13.0

    """

    __slots__ = ('_rules', '_empty', '_sites')

    def __init__(self, *rules: 'Rule', empty: 'Iterable[Hashable]' = ()) -> 'None':
        grouped = {}  # type: dict[Hashable, list[Rule]]
        for rule in rules:
            if not isinstance(rule, Rule):
                raise TypeError(f'{type(self).__name__} takes Rule records, not {type(rule).__name__}')
            grouped.setdefault(rule.site, []).append(rule)
        empty = tuple(dict.fromkeys(empty))
        for key in empty:
            if key in grouped:
                raise ValueError(f'site {key!r}: declared empty but a rule names it')
            grouped[key] = []
        for key in grouped:
            if isinstance(key, str) and hasattr(RuleSet, key):
                raise ValueError(f'site {key!r}: names an attribute of {RuleSet.__name__}')
        self._rules = rules
        self._empty = empty
        self._sites = {key: Site(key, held) for key, held in grouped.items()}

    def __getattr__(self, name: 'str') -> 'Site':
        if not name.startswith('_'):
            try:
                return self._sites[name]
            except KeyError:
                pass
        raise AttributeError(f'{type(self).__name__} has no site {name!r}', name=name, obj=self)

    def __dir__(self) -> 'list[str]':
        return [*super().__dir__(), *(key for key in self._sites if isinstance(key, str)
                                      and key.isidentifier() and not key.startswith('_'))]

    def __getitem__(self, key: 'Hashable') -> 'Site':
        try:
            return self._sites[key]
        except KeyError:
            raise KeyError(key) from None

    def __contains__(self, key: 'object') -> 'bool':
        return key in self._sites

    def __iter__(self) -> 'Iterator[Rule]':
        """The records, in order, so one table can extend another."""
        return iter(self._rules)

    def __repr__(self) -> 'str':
        items = [*map(repr, self._rules), *([f'empty={self._empty!r}'] if self._empty else [])]
        return f'{type(self).__name__}({", ".join(items)})'

    def get(self, key: 'Hashable') -> 'Site | None':
        """The site ``key``, as read off the wire.

        Args:
            key: The site.

        Returns:
            The site; :data:`None` where the table holds none, as for a code no
            engine departs at.

        """
        return self._sites.get(key)


def nonconforming(message: 'str', *, mimic: 'Optional[Literal["accept", "refuse"]]' = None) -> 'None':
    """Refuse or report a value that breaks a format or value rule, as the layer was built.

    A reader calls it once per offending field. How the layer being read was
    built, as :data:`~pcapkit.utilities.contextvars.constructing` tells, and
    ``mimic`` decide what it does:

    .. list-table::
       :header-rows: 1

       * - ``mimic``
         - Parse
         - Rebuild (``from_data``)
         - Construction (``from_fields``)
       * - :data:`None`
         - warns
         - warns
         - raises
       * - ``'accept'``
         - nothing
         - nothing
         - nothing
       * - ``'refuse'``
         - raises
         - warns
         - raises

    So a header made from its fields holds to the rule unless the engine
    mimicked accepts the value, and one parsed and then rebuilt from its data
    round-trips byte-exactly, reporting what its parse reported: a rebuild is
    never refused (:issue:`3234`).

    Args:
        message: What is wrong, led by the protocol's alias.
        mimic: What the engine :mod:`pcapkit` is set to mimic does with the
            value at this site, given by the caller where that setting covers
            it: ``'accept'`` reads and builds it silently, and ``'refuse'``
            refuses it. :data:`None` where no mimic setting covers the site.

    Raises:
        ProtocolError: As the table says. It is quiet under a next-layer
            fallback, as any refusal is (:issue:`2588`).

    Warns:
        ProtocolWarning: As the table says, through
            :func:`~pcapkit.utilities.warnings.warn`.

    """
    _report(message, mimic, refused=True)


def anomalous(message: 'str', *, mimic: 'Optional[Literal["accept", "refuse"]]' = None) -> 'None':
    """Report an odd value its specification is silent on, which the reader reads on past.

    A reader calls it once per offending field. It follows
    :func:`nonconforming`, but for a construction with no ``mimic`` given,
    which it warns of rather than refuses, since no rule refuses the value:

    .. list-table::
       :header-rows: 1

       * - ``mimic``
         - Parse
         - Rebuild (``from_data``)
         - Construction (``from_fields``)
       * - :data:`None`
         - warns
         - warns
         - warns
       * - ``'accept'``
         - nothing
         - nothing
         - nothing
       * - ``'refuse'``
         - raises
         - warns
         - raises

    Args:
        message: What is odd, led by the protocol's alias.
        mimic: As for :func:`nonconforming`.

    Raises:
        ProtocolError: As the table says, quiet under a next-layer fallback.

    Warns:
        ProtocolWarning: As the table says, through
            :func:`~pcapkit.utilities.warnings.warn`.

    """
    _report(message, mimic, refused=False)


def engine_verdict(site: 'Site | None', *args: 'Any') -> 'Any':
    """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does at a site.

    Args:
        site: The site, as its :class:`RuleSet` table names it (:issue:`4320`):
            ``table.tlv_type``, or ``table.get(key)`` for a key read off the
            wire; :data:`None` for none. A verdict worked out from the octets is
            a :attr:`Rule.when` predicate, or a decider, called only for the
            engine set (:issue:`4198`).
        *args: What a predicate or a decider at ``site`` is called with, as the
            octets it decides on.

    Returns:
        The engine's verdict at ``site``, as :func:`report` takes it, or
        whatever else the site holds, as a set of values; for a decider, what
        it returns. :data:`None` with no engine or no site, or where no record
        holds, where the site follows its specification, as if unset.

    Raises:
        TypeError: Where ``site`` is neither a :class:`Site` nor :data:`None`,
            with an engine set or not, so a site given as a :class:`str` fails
            rather than reads as no verdict.

    .. versionadded:: 1.13.0

    """
    if site is not None and not isinstance(site, Site):
        raise TypeError(f'engine_verdict takes a Site, as table.name or table.get(key), '
                        f'not {type(site).__name__}')
    if config.MIMIC is None or site is None:
        return None
    return site.verdict(config.MIMIC, *args)


def report(message: 'str', *, refused: 'Optional[bool]' = True, verdict: 'Optional[Verdict]' = None,
           structural: 'bool' = False) -> 'None':
    """Report a value at a site, as its specification and the engine mimicked judge it.

    ``refused`` is the specification's judgement and ``verdict`` the engine's, as
    :func:`engine_verdict` gives it, so a site whose engine flags a value reports
    it through the same path as a site with no engine set (:issue:`3945`):

    .. list-table::
       :header-rows: 1

       * - ``verdict``
         - ``refused``
         - Reports as
       * - :data:`None`
         - :data:`True`
         - :func:`nonconforming`
       * - :data:`None`
         - :data:`False`
         - :func:`anomalous`
       * - :data:`None`
         - :data:`None`
         - nothing, as the value is allowed
       * - ``'accept'``
         - any
         - nothing
       * - ``'flag'``
         - :data:`True`
         - :func:`nonconforming`, as unset (:issue:`3316`)
       * - ``'flag'``
         - :data:`False` or :data:`None`
         - :func:`anomalous`, so the value is built (:issue:`3354`)
       * - ``'refuse'``
         - any
         - refuses it, as ``mimic='refuse'`` does

    Where ``structural``, a value refused with no ``verdict``, or by ``'refuse'``,
    is refused on a parse and a rebuild too (:issue:`4198`).

    Args:
        message: What is wrong, led by the protocol's alias.
        refused: Whether the value's specification refuses it (:data:`True`),
            only finds it odd (:data:`False`), or allows it (:data:`None`), where
            only the engine's ``'flag'`` or ``'refuse'`` reports it.
        verdict: What the engine mimicked does with the value: reads and builds
            it silently (``'accept'``), reads it on but flags it (``'flag'``), or
            refuses it (``'refuse'``); :data:`None` where no engine covers the site.
        structural: Whether the refusal leaves nothing more to decode, a
            structural failure (:ref:`rfc-conformance`), for the caller to keep
            the layer or option raw.

    Raises:
        ProtocolError: As :func:`nonconforming` and :func:`anomalous` raise,
            and on every path for a ``structural`` refusal.

    Warns:
        ProtocolWarning: As :func:`nonconforming` and :func:`anomalous` warn.

    .. versionadded:: 1.13.0

    """
    if verdict == 'accept' or (verdict is None and refused is None):
        return
    if structural and (verdict == 'refuse' or (verdict is None and refused)):
        raise ProtocolError(message)
    _report(message, 'refuse' if verdict == 'refuse' else None, refused=bool(refused))


class Length(NamedTuple):
    """The Lengths an option takes, as its specification or an engine checks them.

    .. versionadded:: 1.13.0

    """

    #: The Length, as a minimum unless :attr:`exact`; a :class:`range` of the
    #: Lengths; or each of the Lengths.
    value: 'int | range | tuple[int, ...]'
    #: Whether an :class:`int` :attr:`value` is the one Length, rather than the least.
    exact: 'bool' = True
    #: Of the Lengths an engine's rule flags, those the option's specification
    #: gives, which are built and warned of (:issue:`3354`); :data:`None` for
    #: every one, where the specification constrains none.
    allowed: 'Optional[Container[int]]' = ()
    #: The Lengths an engine refuses rather than flags, where its reading runs
    #: past the octets it has (:issue:`3296`); flagged where :attr:`value` holds
    #: them, as an engine's own check passes them (:issue:`3966`).
    refused: 'Container[int]' = ()

    def wants(self, length: 'int') -> 'Optional[str]':
        """What the rule wants of ``length``, where ``length`` breaks it.

        Args:
            length: The Length read.

        Returns:
            ``'not 6'``, ``'below 6'``, ``'not 2 plus a multiple of 17'``,
            ``'not 3 to 8'`` or ``'not 6, 8 or 10'``, as :attr:`value` gives;
            ``'too short to read'`` where :attr:`value` holds a Length of
            :attr:`refused`; :data:`None` where ``length`` meets the rule.

        """
        value = self.value
        if isinstance(value, int):
            met = length == value or (not self.exact and length > value)
        else:
            met = length in value
        if met:
            return 'too short to read' if length in self.refused else None
        if isinstance(value, int):
            return f'{"not" if self.exact else "below"} {value}'
        if isinstance(value, range):
            if value.step == 1:
                return f'not {value.start} to {value.stop - 1}'
            return f'not {value.start} plus a multiple of {value.step}'
        *head, last = value
        if len(head) > 1 and last - head[0] == len(head):
            return f'not {head[0]} to {last}'
        return f'not {", ".join(map(str, head))} or {last}' if head else f'not {last}'


def check_length(length: 'int', rule: 'Optional[LengthRule]', site: 'Site | None', *,
                 name: 'str', refused: 'bool' = True, structural: 'bool' = False,
                 message: 'Union[str, Callable[..., str]]' = '{name} length {length} is {wants}') -> 'None':
    """Report an option Length its specification or the engine mimicked does not allow.

    Where ``site`` gives the engine :data:`~pcapkit.utilities.config.MIMIC` names
    an entry, as :func:`engine_verdict` reads it, the entry decides:
    ``'accept'`` reads every Length silently, and a rule flags a Length it breaks,
    which is refused where the rule's :attr:`~Length.refused` holds it, warned of
    and built where its :attr:`~Length.allowed` does, and otherwise as unset
    (:issue:`3316`). Elsewhere ``rule``, the specification's, decides: a Length it
    breaks is refused as :func:`nonconforming` does, on every path where it is
    ``structural``, and warned of and built, as :func:`anomalous` does, where not
    ``refused``.

    Args:
        length: The Length read.
        rule: The specification's rule for the option, a :class:`Length` or a
            tuple of its fields; :data:`None` for none.
        site: The option's site in the engines' rules, a :class:`RuleSet` table
            whose verdict at a site is a rule, a :class:`Length` or a tuple of
            its fields, or ``'accept'``; :data:`None` for none.
        name: What the report calls the option, led by the protocol's alias, as
            ``'PPP: <CCPOption.Deflate: 26> option'``.
        refused: Whether the specification refuses a Length it does not allow;
            :data:`False` where it reads the option on, as a PPP Configure-Reject
            echoes the options it rejects (:rfc:`1661#section-5.4`).
        structural: Whether a Length the specification refuses leaves nothing
            more to decode, a structural failure (:ref:`rfc-conformance`), so it
            is refused on a parse and a rebuild too, for the caller to keep the
            option raw.
        message: The report, a template of ``name``, ``length`` and ``wants``,
            what :meth:`Length.wants` words, or a callable taking them as
            keywords, so a protocol keeps its own wording.

    Raises:
        ProtocolError: Where a ``structural`` Length breaks ``rule``, and as
            :func:`report` raises.

    Warns:
        ProtocolWarning: ``message``, as :func:`report` warns.

    .. versionadded:: 1.13.0

    """
    entry = engine_verdict(site)
    if entry == 'accept':
        return
    verdict = None  # type: Optional[Verdict]
    if entry is None:
        wants = None if rule is None else Length(*rule).wants(length)
    else:
        entry = Length(*entry)
        wants = entry.wants(length)
        verdict = 'refuse' if length in entry.refused else 'flag'
        refused = refused and entry.allowed is not None and length not in entry.allowed
    if wants is None:
        return
    fields = {'name': name, 'length': length, 'wants': wants}
    text = message(**fields) if callable(message) else message.format(**fields)
    if structural and refused and verdict is None:
        raise ProtocolError(text)
    report(text, refused=refused, verdict=verdict)


def _report(message: 'str', mimic: 'Optional[Literal["accept", "refuse"]]', *, refused: 'bool') -> 'None':
    """Raise, warn or do nothing, for :func:`nonconforming` and :func:`anomalous`.

    Args:
        message: What is wrong.
        mimic: What the engine mimicked does with the value.
        refused: Whether a rule refuses the value, so that a construction
            is refused it with no ``mimic`` given.

    """
    if mimic == 'accept':
        return
    built = constructing.get()
    if built != 'data' and (mimic == 'refuse' or (refused and built == 'fields')):
        raise ProtocolError(message)
    warn(message, ProtocolWarning, stacklevel=stacklevel())
