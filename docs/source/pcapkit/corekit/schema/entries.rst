Whole List Entries
==================

.. module:: pcapkit.corekit.schema.entries

:mod:`pcapkit.corekit.schema.entries` refuses a list length that leaves part of a
fixed-width entry, for the lists of SCTP's parameters, causes and chunks and of
HIP's parameters alike, and sizes a list of fixed-width items from a ``length``
field, for the Mobility Header's options and sub-options and the CGA Multi-Prefix
extension.

.. versionadded:: 1.10.0

.. autofunction:: pcapkit.corekit.schema.entries.whole_entries
.. autofunction:: pcapkit.corekit.schema.entries.item_list_length
