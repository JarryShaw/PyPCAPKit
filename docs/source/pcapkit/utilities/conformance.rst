Format and Value Rules
======================

.. module:: pcapkit.utilities.conformance

:mod:`pcapkit.utilities.conformance` holds what a reader calls where a value it can
read past is wrong, as ruled on :issue:`3234`: :func:`nonconforming` where the value
breaks a format or value rule its specification sets -- a length cap, a reserved or
must-be-zero field, an out-of-range value, a forbidden combination -- and
:func:`anomalous` where the specification is silent but the value is odd. A
construction is refused the first and a parse warns of it, while both only warn of the
second, unless the engine :mod:`pcapkit` is set to mimic accepts or refuses the value.
A failure that leaves nothing more to decode is neither, and its parse still refuses.
:func:`report` is the one path both take from a site's verdicts, the specification's
and, through :func:`engine_verdict`, the engine's (:issue:`3945`), which a site's
:class:`Rule` records of a :class:`RuleSet` table give (:issue:`4225`), each site a
:class:`Site` its reader names through the table (:issue:`4320`).
:func:`check_length` takes that path for an option's Length, by the :class:`Length`
rules a protocol's ``const`` module holds as tuples of their fields. What an engine does
at a site is a :class:`Verdict` member, which :func:`report` reads as a
:class:`ReportVerdict` and :func:`nonconforming` and :func:`anomalous` as a
:class:`MimicVerdict` (:issue:`4368`). The protocols
share these, and they import :mod:`pcapkit` only from :mod:`pcapkit.utilities`, so
they live there (:ref:`utilities-or-corekit`).

.. versionadded:: 1.10.0

.. autoclass:: pcapkit.utilities.conformance.Verdict
   :members: ACCEPT, FLAG, REFUSE

.. autoclass:: pcapkit.utilities.conformance.ReportVerdict
   :members: ACCEPT, FLAG, REFUSE

.. autoclass:: pcapkit.utilities.conformance.MimicVerdict
   :members: ACCEPT, REFUSE

.. autoclass:: pcapkit.utilities.conformance.Rule
   :members:

.. autoclass:: pcapkit.utilities.conformance.RuleSet
   :members: get

.. autoclass:: pcapkit.utilities.conformance.Site
   :members: key, verdict

.. autofunction:: pcapkit.utilities.conformance.nonconforming
.. autofunction:: pcapkit.utilities.conformance.anomalous
.. autofunction:: pcapkit.utilities.conformance.engine_verdict
.. autofunction:: pcapkit.utilities.conformance.report

.. autoclass:: pcapkit.utilities.conformance.Length
   :members: value, exact, allowed, refused, wants

.. autofunction:: pcapkit.utilities.conformance.check_length
