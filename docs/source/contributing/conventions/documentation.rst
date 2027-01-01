.. _documentation:

Writing the Documentation
-------------------------

Rules for the documentation itself: the reStructuredText under :file:`docs/source/`
and the :mod:`pcapkit` docstrings the API reference renders from. Most were settled on
:issue:`719`, the prose sweep. As on :ref:`process`, every ruling is **paraphrased
rather than quoted**; the issue named beside a rule holds the original wording.

Concision
~~~~~~~~~

**Every page, docstring and comment is as short as it can be while staying
accurate.** Cut restatement, hedging, narration, and any sentence that would survive
deletion unnoticed; keep the specific fact, name and reference. Where the content is
structure or a run of parallel items, a diagram (`Diagrams`_) or a table says it in
less. This reaches the Markdown documents and every code comment too. Ruled on
:issue:`719` and reaffirmed by the owner in session, recorded on :issue:`2787`.

**Cut timed context** -- when a thing changed and what it used to do -- everywhere but
version-bounded prose: changelog entries, breaking-change and deprecation notes, and the
version directives. **Keep a design decision**: where a reader would otherwise undo a
deliberate choice, its reason is tightened rather than removed. Ruled on :issue:`719`.

Heading Case and Shape
~~~~~~~~~~~~~~~~~~~~~~

**Title Case, and short.** Sentence case is only for a heading that genuinely is a
sentence, such as a how-to question, and that was ruled rare: a sentence should
generally not be a title at all. Settled on :issue:`719`.

Title Case is the conventional kind, not every-word capitalisation: ``a``, ``an``,
``the``, ``and``, ``or``, ``of``, ``in``, ``for`` and ``to`` stay lowercase unless they
lead. That reading was put to the owner on :issue:`719` and left standing; *The*
``all`` *Extra* and *Issue and Pull Request Labels* on :ref:`process` follow it.

**Casing is the easy half.** A correctly cased heading still breaks the rule if it is a
clause: *What a Failed Lookup Raises* became *Failed-Lookup Exceptions*. A **finite
verb** makes a heading a sentence and earns a rewrite; a gerund or infinitive phrase is
a noun phrase and needs only re-casing, so *Running the tests* becomes *Running the
Tests*.

.. note::

   A heading must also describe its section; check that on any rewrite. *One Approval,
   Whole Release* became *The Release Pipeline* because the section opens on a Mermaid
   flowchart, and the approval prose it was named for sat well below it.

**A module docstring's** ``=`` **title underline runs six past the title.** The title
is measured as written, inline markup included, as the crawler templates under
:mod:`pcapkit.vendor` compute it. Ruled on
:issue:`2718`; :file:`tests/project/test_docs_module_title_underline_2718_unit.py`
fails on an underline of any other length.

.. code-block:: python

   """Some Module
   =================

   """

Renaming a Heading
~~~~~~~~~~~~~~~~~~

Each of these traps has been hit.

**Re-measure the underline against the new text.** A case flip usually keeps the
length; a rewrite rarely does, and docutils only warns on a short underline, which the
build does not fail on.

**A heading is a link target, so a rename is a repository-wide sweep**, not a
:file:`docs/source/` one: ``.rst`` prose, ``:ref:`` and ``:doc:`` link text, toctree
entries, implicit ``` `Text`_ ``` references, :mod:`pcapkit` docstrings and
:file:`tests/`. One rename left stale references in
:file:`pcapkit/corekit/sentinels.py` (a shipped docstring the API reference renders),
:file:`tests/corekit/test_sentinel_exports_unit.py` and
:file:`tests/project/test_conventions_doc_claims.py`.

.. warning::

   **Derive the old headings from the pre-change file, not from the diff**, which drops
   any heading whose underline is outside the hunk. Search every tracked file,
   whitespace-flattened, for each pre-change heading string.

Nothing in CI catches a reference a rename left behind: :file:`docs/source/conf.py`
sets no ``nitpicky`` and :file:`docs/Makefile` leaves ``SPHINXOPTS`` empty, so the
build runs without ``-n`` or ``-W`` and a dead reference renders as plain text.
:issue:`934` found a batch that way.

No tool checks the prose around a renamed heading either: making one plural left a
following *"it"* on :ref:`registry-protocol` without its antecedent.

Diagrams
~~~~~~~~

**Draw the structure, and keep the prose beside it short.** A pipeline, a hierarchy, a
dispatch chain, a lifecycle or a decision procedure gets a diagram rather than ASCII
art, even where its paragraph reads well, since a graph reads faster. :issue:`719`
asked for graphs where necessary and helpful; the owner widened that in session,
recorded on :issue:`2787`, keeping :issue:`719`'s bounds and adding the last of these:

*  **A short sequence does not earn a graph.** Two steps read well as a sentence.
*  **A rationale stays prose.** A diagram carries structure and sequence, not *why* a
   choice was made, which :issue:`719` protects rather than compresses.
*  **Do not redraw a graph another page already has.** Approving the navigation work
   on :issue:`719`, the owner required that nothing duplicate information already
   shown.
*  **Every node and edge traces to the code or to the page**, so `Accuracy`_ applies
   to each.

**Neither Mermaid nor draw.io is the default**: draw each diagram in whichever lays
its shape out better, judged on the render, as the owner ruled in session. What each
does well:

*  **Mermaid** sits inline in the source, diffs as text, and renders in GitHub issue
   and pull request prose too. Its nodes can link to pages, which an SVG embedded as an
   image cannot, so **a diagram whose nodes link to pages stays Mermaid**; the owner
   ruled so on :issue:`3721`.
*  **draw.io** lays a diagram out precisely and carries many components, dense
   cross-links and architecture views. It takes the styling of Mermaid's default
   theme, so the two kinds look alike, as the owner ruled on :issue:`3721`, and ships
   a light and a dark export, in Mermaid's default and dark palettes, so it matches in
   either of furo's modes, as ruled in review of :pr:`3730` (:issue:`3721`). Commit the
   source as :file:`docs/source/_static/diagrams/<name>.drawio` beside its SVG export
   :file:`<name>.svg`, and its dark twin, the same file recoloured, as
   :file:`<name>-dark.drawio` beside :file:`<name>-dark.svg`. Re-export both after
   every edit to the source. Every link fixes both its ends to connection points on its
   shapes, with ``exitX`` and ``exitY`` and with ``entryX`` and ``entryY``, so that a
   re-layout cannot reroute it (JarryShaw/DictDumper@de82cf5, :issue:`3898`);
   :file:`tests/project/test_docs_diagram_link_ends_3898_unit.py` fails on a link that
   leaves either end auto-routed. A page shows the pair as two ``.. image::`` directives
   with the same ``:alt:`` saying what it shows, ``:class: only-light`` and then
   ``:class: only-dark``; a ``.. figure::`` pair takes ``:figclass:`` instead, so one
   caption shows. :file:`tests/project/test_docs_diagram_sources_unit.py` fails on a
   file without its pair or its twin, an export not carrying an uncompressed copy of
   its current source, a cell off its palette, a twin that changes more than colours,
   an embed missing its ``:alt:``, its export or its pair, and an export nothing
   embeds.

The diagrams in the tree follow the same rule.

**Every diagram is vertical**, of either kind, because a horizontal one renders too
small to read. Ruled by the owner in session and recorded on :issue:`2787`. Vertical
means the flow runs top to bottom, as the owner ruled on :issue:`3721`. Where a
vertical layout runs wide or piles up its labels, regroup it, break its long labels or
split it -- never turn it on its side.

**In Mermaid**, that means:

*  A flowchart is ``flowchart TD`` or ``flowchart TB``, and so is every subgraph in
   one. A subgraph with no edge to a node outside it takes the other direction unless
   it sets its own, so it sets ``direction TB``.
*  A state diagram is ``stateDiagram-v2`` with ``direction TB``.
*  A sequence diagram is allowed only while its participants are few, since they lay
   out side by side; ``wrap: true``, ``width`` and ``actorMargin`` in its front matter
   wrap its messages between narrow participants.
*  A layout that runs wide stacks siblings with an invisible link (``A ~~~ B``),
   groups nodes in subgraphs, breaks a long label with ``<br/>`` or lowers
   ``nodeSpacing`` in the front matter. The ``dagre`` layout ranks a node from the
   nodes below it, so a short chain of invisible links sinks to the bottom: every
   chain in a grid ends on its bottom row. A base with many subclasses points one edge
   at a subgraph holding them, as ``NumberField --> numbers`` does in
   :file:`docs/source/pcapkit/corekit/fields/index.rst`.
*  A subgraph title wraps at 200 pixels and clips past its first line. A longer one
   sets ``themeCSS: ".cluster-label div { max-width: none !important; }"`` in the
   front matter, as :file:`docs/source/pcapkit/foundation/extraction.rst` does.

For the rest of the mechanics, follow the Mermaid diagrams in the tree: each builds and
is a bare ``.. mermaid::`` with no directive options. This page names the directive in
its prose, so the listing excludes it:

.. code-block:: shell

   grep -rn 'mermaid::' docs/source --include='*.rst' \
        --exclude='documentation.rst' | wc -l   # directives
   grep -rl 'mermaid::' docs/source --include='*.rst' \
        --exclude='documentation.rst' | wc -l   # pages carrying one

*  **Quote a node label whose text Mermaid would otherwise parse**, and leave a bare
   identifier bare. A graph whose labels are prose quotes all of them. A type hierarchy
   keeps the bare ``A{{Meta}}``, ``B(Base)``, ``D([user customisation ...])`` and
   ``subgraph name [Title]`` forms, and quotes only where the text forces it and on
   ``click`` targets.
*  **A** ``click`` **is a link**, ``click <node> "<page>.html#<anchor>"``, its target
   relative to its page -- ``protocol.html#...``, ``../../ext.html#...``. The site is
   served under ``/PyPCAPKit/``, so a target starting with ``/`` resolves outside it and
   404s. A callback needs ``securityLevel: 'loose'``; :file:`docs/source/conf.py` keeps
   Mermaid's default, ``'strict'``, under which a link still renders. Sphinx never reads
   a target, so :file:`tests/project/test_docs_mermaid_links_4013_unit.py` checks that
   each names, on the linked page, the ``id`` of a section title or a ``.. _label:``
   target, as docutils' ``make_id`` derives it, or of an indexed ``auto…`` directive's
   entry, a name taking the module a ``module``, ``currentmodule`` or ``automodule``
   directive above it names, or the ``id`` of the class or exception directive it is
   nested in. So a click to a member needs that member's own directive, and one only
   ``:members:`` writes fails, as does one to a directive whose ``id`` the test does not
   derive, such as one nested two classes deep. JarryShaw/DictDumper@7a3ec3d's check
   takes autodoc entries only. A link into the DictDumper build
   :file:`tests/project/test_docs_dictdumper_inventory_unit.py` pins is left to that
   test (JarryShaw/DictDumper#319, :issue:`4013`).
*  **Edge labels follow no rule.** The exemplars quote some and leave others bare, such
   as ``|workflow_run: completed|`` and ``|metaclass|``, which Mermaid accepts; match the
   graph being edited.
*  **Inside a quoted label**, ``<br/>`` breaks the line and a literal ``<`` or ``>`` is
   ``&lt;`` or ``&gt;``. A flowchart label is plain text, so an underscore is written as
   it is -- ``_missing_``, ``pcapkit.__version__``. Only a state diagram's label is
   Markdown, and there an underscore that opens or closes a name is ``\_``, or the name
   renders as emphasis. :file:`tests/project/test_docs_mermaid_version_2950_unit.py`
   fails on a ``\_`` in a flowchart.
*  **Where a steep edge runs under a neighbouring edge label**, ``curve: monotoneX`` in
   the front matter keeps it clear, as the mint criterion's decision graph does.
*  **Leave the sizing and layout to** :file:`docs/source/conf.py`. Its
   ``mermaid_init_config`` sets the dagre layout and the classic look for every
   diagram. Each diagram type reads its own copy of the rest: ``useMaxWidth`` is off for
   flowchart, state and sequence diagrams, so a diagram renders at its own size, and
   flowchart and state labels wrap at 200 pixels. A new diagram type needs its own
   entry there.
*  **A diagram's text alternative is its** ``accTitle`` **and** ``accDescr``, after the
   diagram type, on every page. The pinned ``sphinxcontrib-mermaid`` takes an ``:alt:``
   but drops it from its ``raw`` HTML, the output :file:`docs/source/conf.py` keeps by
   setting no ``mermaid_output_format``, while Mermaid writes the two into the SVG as its
   title and description (JarryShaw/DictDumper#276, :issue:`3892`, :issue:`3899`). The
   description names the diagram's kind and walks its nodes and edges, and a long one is
   an ``accDescr { ... }`` block wrapped as the page is.
   :file:`tests/project/test_docs_diagram_text_3892_unit.py` fails on a diagram under
   :file:`docs/source/` without both.

:doc:`The release pipeline </contributing/releasing>` is the example of a vertical
pipeline, :doc:`the engine hierarchy </pcapkit/foundation/engines/index>` of a vertical
type hierarchy, and :doc:`/contributing/maintenance` of the state and sequence diagrams.

Toctree Captions
~~~~~~~~~~~~~~~~

**A caption renders wherever its own toctree renders**, and that differs by toctree.
Measured on a built tree:

*  A toctree in the **root** document renders into the global sidebar, so its caption
   is visible from every page in the build.
*  A **nested** toctree renders only in its own page's body, so its caption is visible
   on that page alone.
*  ``:hidden:`` suppresses the body rendering. On a root toctree the sidebar copy
   survives and the caption is still everywhere; on a nested one nothing is left, and
   the caption renders nowhere.

So the per-package toctrees are deliberately bare: a caption on a package index would
show on that page alone. The root ones in :file:`docs/source/index.rst` carry captions,
and ``Subpackages`` in :file:`docs/source/pcapkit/index.rst` is the only nested one. A
built tree confirms it (this page names the captions, so it is excluded):

.. code-block:: shell

   grep -rl 'API Reference' --include='*.html' --exclude='documentation.html' \
        docs/build/html | wc -l   # every other page
   grep -rl 'Subpackages'   --include='*.html' --exclude='documentation.html' \
        docs/build/html | wc -l   # the pcapkit index page alone

The root toctrees are ``:hidden:`` because otherwise each caption renders twice on the
root page, in the body and in the sidebar: the duplication the owner ruled out on
:issue:`719`.

.. note::

   For the same reason, add no inline ``.. contents::``: ``furo`` already renders a
   sticky page-local table of contents on every page. The one in
   :file:`docs/source/index.rst` is commented out and stays so.

   ``toc_object_entries`` in :file:`docs/source/conf.py` was set by measurement, and
   the comment beside it records the figures so nobody reopens it blind. That is worth
   copying for the next measured setting; it is a precedent, not a ruling.

Paraphrasing a Ruling
~~~~~~~~~~~~~~~~~~~~~

Write a ruling in your own words. **Do not quote the owner verbatim** -- a standing
instruction on :issue:`719`, which every page here follows (:issue:`949` converted the
earlier ones).

The cost is not style. A quotation is pinned to the moment it was said, so it cannot
be corrected when its subject moves, and a test asserting on it fails when the wording
is tidied rather than when the claim stops being true; such tests derive the claim from
the tree instead. :ref:`process` and :ref:`mint-criterion` show the form: say what was
ruled and where, and leave the wording there.

**Name the issue, not the pull request.** A pull request describes the day it merged,
and a later change can make the citation wrong without touching it. The issue, where
the ruling was asked for and given, outlives the work. So cite the issue a rule was
settled on, and describe a change by what it did rather than by its number. Ruled on
:issue:`719`.

**Cite a ruling given in a pull request's review by the issue that pull request
closes**, as ``ruled in review of <PR> (:issue:`N`)``. Where it closes several, cite
the one the ruling concerns. Where it closes none, cite the pull request with ``:pr:``
and say that no issue holds the ruling. Ruled in review of :pr:`2599` (:issue:`2557`).

**The changelog and** :file:`tests/` **are exempt.** A changelog entry exists so a
reader can find the change, and the pull-request number *is* that pointer --
:file:`docs/source/changelog/1.5.0.rst` cites pull requests by design. Many pull
requests cited under :file:`tests/` close no issue, and where one exists it often lacks
the cited fact, which lives in the pull request's body or review. Ruled on
:issue:`719`.

Nothing else is exempt: a sibling page here that cites a pull request is unconverted,
not a third exemption.

Accuracy
~~~~~~~~

**Verify a claim against the code it describes, never against another document.** Where
prose and code disagree the code wins and the prose is fixed -- :issue:`719`'s own
charter. Docstrings have outlived what they described here before.

**State no count.** A count of things in the codebase or the documentation drifts as
soon as what it counts changes, so living prose words the claim without one -- *every
registered option*, *the remaining entries* -- and drops a count that was the only
content. Protocol and specification quantities, code constants, versions and issue
numbers are not counts, and a measurement that justifies a design choice stays, stated
as a measurement. Ruled on :issue:`1103`; the released changelogs are a frozen record
and keep theirs.

A keyword search is not a sweep. Take every cited repository path in each form it is
written in -- slash path, dotted module, bare filename, elided spellings -- intersect
them with the diff since the merge base, and re-measure the intersection. A
tense-keyword grep misses a claim phrased as a fraction of a total.

**Treat** ``every``, ``all``, ``each`` **and** ``none`` **as a claim about members, and
check the members one at a time.** Several of :issue:`719`'s findings had that shape:

*  A sweep asserted every ``.. module::`` target resolved. The RARP page declared
   ``pcapkit.protocols.data.link.rarp``, which never existed, since RARP and DRARP reuse
   ARP's data class. Fixed in ``68fbccd90``.
*  :issue:`911`'s ruling -- export the sentinel objects, not their types -- was read as
   describing every module then holding a sentinel. :mod:`pcapkit.corekit.fields.field`
   exported neither, so applying it there meant *adding* a name.

**Know which claims are pinned.** :file:`tests/project/test_conventions_doc_claims.py`
checks several pages against the tree by name rather than by figure -- the
extension-header table against the classes it classifies, :ref:`process`'s changelog
grouping against the entries, :ref:`registry-protocol`'s helpers against the code -- so
a stale claim there goes red. A page's entry in that module's ``ANCHORS`` fixes only
its existence, anchor and toctree position; the rest is pinned only where a test reads
it. The same module checks what neither a reader nor Sphinx would notice: in a
``` `#NNN <.../NNN>`__ ``` link the displayed number must match its URL's, since a
review round once corrupted a run of well-formed ones.

Resolvable Targets
~~~~~~~~~~~~~~~~~~

**A** ``.. module::`` **target must name a file on disk.** A dangling one is worse than
none: it adds a module-index entry for a module that does not exist and a
cross-reference target that resolves to nothing. Settled on :issue:`719`; the check:

.. code-block:: shell

   grep -rhE '^\.\. +(py:)?(module|currentmodule):: ' docs/source --include='*.rst' \
        --exclude='documentation.rst' |
       awk '{print $NF}' | sort -u | tr '.' '/' |
       while read -r path; do
           [ -f "$path.py" ] || [ -f "$path/__init__.py" ] || echo "dangling: $path"
       done

**Under a** ``.. module::``, **a hand-written** ``.. data::`` **or** ``.. function::``
**takes the bare name.** The module directive supplies the prefix, so
``.. data:: pcapkit.x._T`` under ``.. module:: pcapkit.x`` registers
``pcapkit.x.pcapkit.x._T``, which no reference resolves to exactly. An object in
another module takes a ``:module:`` option, as the ``LINKTYPE`` entry on
:doc:`/pcapkit/protocols/link/index` does. :issue:`1775` found long-form directives
that left TypeVar references ambiguous;
:file:`tests/project/test_docs_ambiguous_xrefs_1775_unit.py` fails on the next one.

**Every importable shipped module is documented, with one deliberate exception**: the
modules under :file:`pcapkit/protocols/*/NotImplemented/`, placeholders for unwritten
dissectors with no class a reader could use. Packaging does not force this -- measured
on ``1.5.0b8``, each is in the source distribution *and* the wheel and imports as a
namespace-package submodule. None of those directories has an :file:`__init__.py`, so
``find_packages`` omits them. :file:`tests/project/test_docs_module_pages_2559_unit.py`
fails on a module with no ``module``, ``currentmodule`` or ``automodule`` directive,
and on a placeholder that gains one.

When something is removed, its documentation entry goes too: with a deprecation note
where a user could have depended on it, deleted outright where it never shipped, as the
``rarp`` entry was. Ruled on :issue:`719`.

.. _documentation-member-lists:

Class Member Lists
~~~~~~~~~~~~~~~~~~

**An** ``autoclass`` **lists its members in source order.** Where the ``automethod``,
``autoattribute`` and ``autoproperty`` directives nested under it name members of one
class body, they follow the order that body defines them, as :issue:`2772` ruled;
:file:`tests/project/test_docs_protocol_member_order_2780_unit.py` fails on a list out
of that order (:issue:`2780`).

**Each section comment titles its members with a** ``.. rubric::``, the comment in
Title Case without its period, so ``# Data models.`` gives *Data Models*. The sections
run in the order the class's own comments give them. Ruled on :issue:`2907`:

*  Members above a body's first section comment, and names no body binds, lead the
   list untitled. A list that falls in one section takes no rubric.
*  An inherited member joins its section after the class's own members, the bases
   taken in method resolution order, and a section only a base has follows the
   class's own. A member of a body with no section comments takes the section its
   nearest base files it under.
*  A class whose body has section comments takes an explicit list rather than
   ``:members:``, which cannot carry the rubrics.
*  A block with other content among its members, or with an order of its own, is a
   ``HAND`` entry of :file:`util/member_sections.py`, with its reason, and is left as
   written: the ``Protocol`` block on :doc:`/pcapkit/protocols/protocol` keeps its
   order (:issue:`2772`).

``python util/member_sections.py --write`` writes the lists and rubrics, and ``--check``
prints what it would change. :file:`tests/project/test_docs_member_sections_2907_unit.py`
fails on a page out of step, naming that command, and on a class body that repeats a
section, which no page could show as one.

Version Directives
~~~~~~~~~~~~~~~~~~

**One** ``versionadded`` **per version in a docstring or prose block**; same-version
directives merge. **A body that only names the thing added and cites its issue or pull
request is dropped**, leaving the bare tag, since the summary already names it. A body
with content of its own stays, such as a move (*Moved here from* ...), a rename or a
takeover. Ruled on :issue:`2530`.

**A name shipped with a leading underscore counts as new in the release that publishes
it without one**, since the underscore kept it out of the public contract even where a
release documented it. So it takes no ``versionchanged`` for that release or an earlier
one and no earlier ``versionadded``, and where it moved as well, its move note says it
is public, in place of a ``versionadded`` of its own (JarryShaw/DictDumper@71134bd,
:issue:`3920`).

**A change to a documented object's output or behaviour gives it a** ``versionchanged``
**for its release**, a changelog *Fixed* entry as much as a *Changed* one, so the
release that brought a regression and the one that fixed it get one each: the owner's
ruling on JarryShaw/DictDumper#377, ported on :issue:`3892`.
A change to which exception a call raises, where both releases refuse the call, gives
the object a ``versionchanged`` and the release's changelog a clause, breaking or not
(:ref:`process`): the owner's ruling on JarryShaw/DictDumper#533, ported on
:issue:`4159`.

**A directive names a release**: a changelog page's, a post-release its *Also released*
paragraph dates, the release ``__version__`` leads up to or the patch, minor or major
one after it, or one from before the changelog that the test lists; never a pre-release,
a development release or a version that never shipped (JarryShaw/DictDumper#227,
:issue:`3892`, :issue:`3914`).
:file:`tests/project/test_docs_version_directives_3892_unit.py` fails on any other in a
:mod:`pcapkit` module or on a page under :file:`docs/source/`.

Format and Mechanics
~~~~~~~~~~~~~~~~~~~~

*  **reStructuredText under** :file:`docs/source/`, **Markdown outside it**, the READMEs
   included. Ruled by the owner on :issue:`719`, correcting a blanket *always* ``.rst``;
   ``CONTRIBUTING.md``'s *Documentation* section records the same split. The
   ``global-include`` in :file:`MANIFEST.in` does not reach Markdown, so the READMEs
   under :file:`examples/` ship through ``recursive-include examples *.md``, and any
   other Markdown file ships only if setuptools or an ``include`` line adds it.
*  **README.md's links and images are absolute URLs**, since PyPI renders it as the
   project description and resolves no relative path, and one to a file of this
   repository names it on ``main``, the released line, as a ``blob/main`` page or a
   ``raw.githubusercontent.com`` file. A diagram there is a draw.io export, since PyPI
   shows a Mermaid block as code, in a ``<picture>`` whose
   ``(prefers-color-scheme: dark)`` ``<source>`` is its dark twin: GitHub follows it,
   and PyPI drops it for the ``<img>`` (JarryShaw/DictDumper#272,
   JarryShaw/DictDumper#291, :issue:`3892`).
   :file:`tests/project/test_docs_diagram_text_3892_unit.py` fails on a relative link or
   image, and on one into this repository off ``main`` or naming no file in the tree.
*  **Cite an issue or a pull request by role wherever Sphinx renders the text.** In an
   ``.rst`` page, a docstring or a ``#:`` doc-comment an issue is ``:issue:`NNN``` and
   a pull request ``:pr:`NNN```, by what the number is rather than what a URL says: a
   bare ``#NNN`` renders as plain text there, and a hand-written tracker link hides
   which of the two it names. A plain ``#`` comment, a workflow's YAML comment,
   :file:`tests/` and any other unrendered file keep ``#NNN``, which GitHub links. A
   link into another repository or to a Discussion keeps its URL, and ``GH-NNN`` is a
   deliberate issue form. Ruled on :issue:`1103`. A link to an issue or a pull request
   with a fragment, a further path or a suffix, such as a comment, a pull request's
   files or its ``.diff``, keeps its URL too, since no role can express it.
   :file:`tests/project/test_docs_issue_pr_roles_1103_unit.py` fails on a bare number,
   the URL of an issue or a pull request, in a link of any form or on its own, or a
   role of the wrong kind in rendered text, and
   :file:`tests/project/test_issue_refs_in_comments.py` on a role in a plain comment.
   Each number's kind comes from
   :file:`tests/project/issue_pr_roles_fixtures/kinds.json`, which
   ``python util/issue_pr_kinds.py`` regenerates from the tracker and the scheduled
   Issue and PR Kinds workflow proposes refreshing (:doc:`/contributing/workflows`).
   The test skips a number above the file's highest until a refresh. Below that, it
   fails an ``:issue:`` or ``:pr:`` role on a number the file lacks, such as a
   Discussion's, and a ``:discussion:`` role on one it records, since it records no
   Discussion (:issue:`4003`). Its ``ALLOWED`` set exempts the hand-written links and
   the bare ``#1962`` on :doc:`/contributing/workflows`, which other tests pin in that
   form, so converting one changes its pin in the same commit.
*  **Cite an IEEE standard by role, by the edition the text relies on**, wherever
   Sphinx renders the text, as ``:rfc:`` cites an RFC: ``:ieee:`802.1Q-2022```
   renders as :ieee:`802.1Q-2022`, linked to that edition's IEEE SA page. A clause
   follows the role as text, ``:ieee:`802.1Q-2022` clause 14.4``, since the page
   holds no anchor for it. The designation is a key of ``IEEE_STANDARDS`` in
   :file:`docs/source/conf.py`, and one the table lacks stops the docs build: a new
   edition goes in with its page's URL, opened and checked, since the site serves
   any product id it is given. A citation naming no edition stays text, as does a
   standard's name used for its technology, *an IEEE 802.11 frame*, and the files
   that keep ``#NNN`` keep plain citations too. The crawlers render a dated IEEE
   reference as the role
   (:meth:`~pcapkit.vendor.default.Vendor.split_references`), so a designation the
   upstream data cites, as IANA could cite ``IEEE Std 1588-2008``, must be in the
   table too, or the docs build fails until it is added. Ruled on :issue:`3168`;
   :file:`tests/project/test_docs_ieee_role_3168_unit.py` fails on a role the table
   lacks and on a dated citation left as text.
*  **A** ``list-table`` **that leaves a body row's leading cells empty, to continue
   the cells above, takes** ``:merge-leading:``, a flag :file:`docs/source/conf.py`
   adds: each such cell, up to the row's first with content, joins the cell above it,
   which then spans the rows. The rows keep the ``list-table`` syntax, as in
   :ref:`TCP's Mimic Mode table <mimic-mode-tcp>` and the :ref:`engine-gaps`
   table (:issue:`3321`).
   :file:`tests/project/test_docs_merged_cells_3321_unit.py` fails on such a table
   without the flag, on a group left unmerged, and on a table without the flag that
   changes.
*  **A table that says whether something is supported marks it ✅ or ❌**, so it
   reads at a glance. A condition follows the mark in its cell, as ``✅ 3.13 or
   older``, and becomes a numbered footnote under the table only when several
   cells share it or it runs past a line. A simple or grid table measures each
   mark as two columns wide, so its cells align as displayed, not by character.
   A cell holding a value rather than support, such as an ``is_aead`` of ``no``,
   keeps its text. Ruled on :issue:`3337`.
*  **Prose names the real defining module, not a re-export**, a strand of the
   consistency sweep on :doc:`the roadmap </contributing/pep>`. Every sentinel is
   defined in :mod:`pcapkit.corekit.sentinels`, and :ref:`sentinel-convention`'s table
   names it rather than the modules that use them, which do not re-export them
   (:issue:`1744`).
*  **A verbatim upstream port is exempt from these conventions.**
   :ref:`sentinel-convention` gives the reason: a vendored copy's value is that it can
   still be diffed against upstream, which a house-style rewrite destroys.
