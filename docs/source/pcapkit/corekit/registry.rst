Registry Helpers
================

.. module:: pcapkit.corekit.registry

:mod:`pcapkit.corekit.registry` holds the helpers the registrars use to
compare registry entries and to put back the entry a registry shipped with, so
that an override of a built-in can be undone (:issue:`1363`, :issue:`1364`).
They back the registrars of :class:`~pcapkit.foundation.extraction.Extractor` --
:meth:`~pcapkit.foundation.extraction.Extractor.register_engine`,
:meth:`~pcapkit.foundation.extraction.Extractor.register_reassembly`,
:meth:`~pcapkit.foundation.extraction.Extractor.register_traceflow` and
:meth:`~pcapkit.foundation.extraction.Extractor.register_dumper` -- and
:meth:`TraceFlow.register_dumper <pcapkit.foundation.traceflow.traceflow.TraceFlow.register_dumper>`,
which the functions in :mod:`pcapkit.foundation.registry` call in turn. It also
holds :class:`~pcapkit.corekit.registry.RegistryName`, the base of the
enumerations naming the keys of an open registry (:issue:`4456`).

.. versionadded:: 1.7.0

   Moved here from ``pcapkit.interface.registry``, with no re-export
   (:issue:`2838`).

A registry entry is a class or a
:class:`~pcapkit.corekit.module.ModuleDescriptor` naming one; an
``__output__`` entry is a ``(dumper, ext)`` pair whose ``dumper``
is such an entry.

What a registrar does with the entry it is handed:

.. mermaid::

   flowchart TD
       accTitle: Registering an Entry
       accDescr {
           Flowchart: a registrar handed an entry asks same_entry whether it is the
           entry the key shipped with. If it is, restore_shipped, or
           restore_shipped_dumper, is silent where the shipped class is registered under
           the key, for a dumper storing a new ext, and otherwise stores the shipped
           entry, after a RegistryWarning where another class holds the key. If not, an
           entry that is not a class subclassing the public base raises RegistryError,
           and a class is stored, after a RegistryWarning where another class holds the
           key.
       }

       CALL["a registrar is<br/>handed an entry"] --> SHIPPED{"same_entry: the entry<br/>the key shipped with?"}
       SHIPPED -->|yes| RESTORE["restore_shipped, or<br/>restore_shipped_dumper"]
       RESTORE --> HELD{"what is registered<br/>under the key?"}
       HELD -->|"the shipped class"| SILENT["silent; for a dumper,<br/>a new ext is stored"]
       HELD -->|"another class"| WARN1["RegistryWarning"]
       HELD -->|nothing| STORE1["store the shipped entry"]
       WARN1 --> STORE1
       SHIPPED -->|no| CHECK{"a class, and a subclass<br/>of the public base?"}
       CHECK -->|no| ERROR["RegistryError"]
       CHECK -->|yes| OTHER{"another class<br/>under the key?"}
       OTHER -->|yes| WARN2["RegistryWarning"]
       OTHER -->|no| STORE2["store the class"]
       WARN2 --> STORE2

       click SHIPPED "registry.html#pcapkit.corekit.registry.same_entry"
       click RESTORE "registry.html#pcapkit.corekit.registry.restore_shipped"

.. autofunction:: pcapkit.corekit.registry.same_entry

.. autofunction:: pcapkit.corekit.registry.restore_shipped

.. autofunction:: pcapkit.corekit.registry.restore_shipped_dumper

.. autoclass:: pcapkit.corekit.registry.RegistryName
   :members: lookup, extend
