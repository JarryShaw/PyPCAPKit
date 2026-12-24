Option Length Rules
===================

.. module:: pcapkit.corekit.schema.option_length

:mod:`pcapkit.corekit.schema.option_length` checks an option's Length against the
rule its specification gives and the one the engine :envvar:`PCAPKIT_MIMIC` names
checks it by, and reports a Length either breaks through
:func:`~pcapkit.utilities.conformance.report` (:issue:`3945`). A protocol keeps the
rules in tables of its ``const`` module, the engines' as
:class:`~pcapkit.utilities.conformance.Rule` records of a
:class:`~pcapkit.utilities.conformance.Rules` table (:issue:`4229`), each rule a
tuple of the fields of a :class:`Length`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.corekit.schema.option_length.Length
   :members: value, exact, allowed, refused, wants

.. autofunction:: pcapkit.corekit.schema.option_length.check_length
