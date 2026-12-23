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
(:issue:`4198`). A site's verdicts are :class:`Rule` records of a :class:`Rules`
table (:issue:`4225`).

.. versionadded:: 1.10.0

"""
import dataclasses
from typing import TYPE_CHECKING

from pcapkit.utilities import config
from pcapkit.utilities.contextvars import constructing
from pcapkit.utilities.exceptions import ProtocolError, stacklevel
from pcapkit.utilities.warnings import ProtocolWarning, warn

if TYPE_CHECKING:
    from typing import (Any, Callable, Collection, Hashable, Iterator, Mapping, Optional, TypeVar,
                        Union)

    from typing_extensions import Literal

    #: What an engine does with a value at a site, as :func:`report` takes it.
    Verdict = Literal['accept', 'flag', 'refuse']

    _V = TypeVar('_V')

__all__ = ['Rule', 'Rules', 'nonconforming', 'anomalous', 'engine_verdict', 'report']

#: The engines :envvar:`PCAPKIT_MIMIC` names, as :data:`~pcapkit.utilities.config.MIMIC`
#: reads them.
_ENGINES = ('wireshark', 'dpkt', 'scapy')


@dataclasses.dataclass(frozen=True)
class Rule:
    """What some engines do with a value at a site, a record of a :class:`Rules` table.

    Raises:
        TypeError: Where ``engines`` is neither a :class:`str` nor a collection
            of them.
        ValueError: Where ``engines`` names no engine.

    .. versionadded:: 1.13.0

    """

    #: The site, a key its readers pass to :func:`engine_verdict`.
    site: 'Hashable'
    #: The engines, each a :envvar:`PCAPKIT_MIMIC` value, given as one such value
    #: or a collection of them, and held as a tuple.
    engines: 'Union[str, Collection[str]]'
    #: The verdict, as :func:`report` takes it, or whatever else the site's reader
    #: takes, as a Length rule. A callable is a decider, called with the octets the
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
        elif engines is None or not hasattr(engines, '__iter__'):
            raise TypeError(f'site {self.site!r}: engines must be a str or a collection of str, '
                            f'not {type(engines).__name__}')
        engines = tuple(engines)
        if not engines:
            raise ValueError(f'site {self.site!r}: no engine given')
        object.__setattr__(self, 'engines', engines)


class Rules:
    """A site's verdicts by engine, as :class:`Rule` records that :func:`engine_verdict` reads.

    The records are indexed by site and engine when the table is made, so a
    table is checked as its module is imported: an engine no
    :envvar:`PCAPKIT_MIMIC` value names, and a record an earlier unconditional
    one for the same site and engine would hide, are refused there.

    Args:
        *rules: The records, in the order they are tried: the first one for a
            site and engine whose :attr:`~Rule.when` holds gives the verdict,
            or its decider's answer, :data:`None` included.

    Raises:
        ValueError: On an unknown engine, or on a record an earlier one hides.

    .. versionadded:: 1.13.0

    """

    __slots__ = ('_rules', '_index')

    def __init__(self, *rules: 'Rule') -> 'None':
        index = {}  # type: dict[Hashable, dict[str, list[Rule]]]
        for rule in rules:
            for engine in rule.engines:
                if engine not in _ENGINES:
                    raise ValueError(f'site {rule.site!r}: unknown engine {engine!r}, not one of '
                                     f'{", ".join(map(repr, _ENGINES))}')
                held = index.setdefault(rule.site, {}).setdefault(engine, [])
                if any(earlier.when is None for earlier in held):
                    raise ValueError(f'site {rule.site!r}: a rule for {engine!r} is hidden by an '
                                     'earlier one that always holds')
                held.append(rule)
        self._rules = rules
        self._index = {site: {engine: tuple(held) for engine, held in engines.items()}
                       for site, engines in index.items()}

    def __iter__(self) -> 'Iterator[Rule]':
        """The records, in order, so one table can extend another."""
        return iter(self._rules)

    def __repr__(self) -> 'str':
        return f'{type(self).__name__}({", ".join(map(repr, self._rules))})'

    def verdict(self, site: 'Hashable', engine: 'str', *args: 'Any') -> 'Any':
        """What ``engine`` does at ``site``, by the first record whose :attr:`~Rule.when` holds.

        Args:
            site: The site.
            engine: The engine, a :envvar:`PCAPKIT_MIMIC` value.
            *args: What :attr:`~Rule.when` and a decider are called with.

        Returns:
            The record's verdict, or what its decider returns, :data:`None`
            included, with no later record tried; :data:`None` where no record
            holds.

        """
        for rule in self._index.get(site, {}).get(engine, ()):
            if rule.when is None or rule.when(*args):
                return rule.verdict(*args) if callable(rule.verdict) else rule.verdict
        return None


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


def engine_verdict(table: 'Union[Rules, Mapping[Any, Mapping[str, Union[_V, Callable[..., Optional[_V]]]]]]',
                   site: 'Hashable', *args: 'Any') -> 'Optional[_V]':
    """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does at a site.

    Args:
        table: Each site's verdicts, a :class:`Rules` table (:issue:`4225`), or
            a mapping ``{site: {engine: verdict}}``, an engine keyed by its
            :envvar:`PCAPKIT_MIMIC` value. A verdict worked out from the octets
            is a :attr:`Rule.when` predicate, or a callable, called only for the
            engine set (:issue:`4198`).
        site: The site.
        *args: What a predicate or a callable verdict at ``site`` is called
            with, as the octets it decides on.

    Returns:
        The engine's verdict at ``site``, as :func:`report` takes it, or
        whatever else ``table`` holds, as a Length rule; for a callable, what
        it returns. :data:`None` with no engine set, or none the table gives a
        verdict there, where the site follows its specification, as if unset.

    .. versionadded:: 1.13.0

    """
    if config.MIMIC is None:
        return None
    if isinstance(table, Rules):
        return table.verdict(site, config.MIMIC, *args)
    verdict = table.get(site, {}).get(config.MIMIC)
    return verdict(*args) if callable(verdict) else verdict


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
