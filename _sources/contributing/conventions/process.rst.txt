.. _process:

Running the Repository
----------------------

The rulings on running the repository -- what an install carries, what a
changelog entry is, and what the issue and pull request labels mean. None is
derivable from a module or fits a code-convention page, so the owner ruled on
:issue:`918` that they get a page of their own. Each is **paraphrased rather than
quoted**, on the owner's standing instruction there; the issue named beside it, or the
pull request whose review gave it, holds the original wording.

The ``all`` Extra
~~~~~~~~~~~~~~~~~

``all`` means **core addons only** -- the things that let the library itself run at
full functionality -- rather than everything a user might conceivably want. The owner
settled that on :issue:`910` and named
the ones that qualify: the CLI addon, the crypto addon, and ``pycrate``.

On the tree, in :file:`pyproject.toml`:

.. code-block:: toml

   cli    = [ "emoji" ]
   crypto = [
       "cryptography>=3.4; platform_python_implementation != 'PyPy' or python_version >= '3.11'",
       "cryptography>=3.4,<46; platform_python_implementation == 'PyPy' and python_version < '3.11'",
       "gostcrypto==1.2.5",
   ]
   asn1   = [ "pycrate" ]

   all    = [ "emoji", "cryptography>=3.4; platform_python_implementation != 'PyPy' or python_version >= '3.11'", "cryptography>=3.4,<46; platform_python_implementation == 'PyPy' and python_version < '3.11'", "gostcrypto==1.2.5", "pycrate" ]

So ``all`` is exactly the union of those extras, written out as literals rather
than referenced.

Two groups stay out, for **different** reasons; keeping them apart stops the list
drifting:

*  **The third-party capture engines are excluded by kind.** ``DPKT``, ``Scapy``,
   ``PyShark``, ``PyPCAPFile``, ``PyPCAP`` and ``PCAP_CT`` are not core addons, so
   they are on demand -- one extra at a time, ``pip install pypcapkit[Scapy]`` and so
   on. This holds however easy they are to install.
*  ``PyPCAP`` **and** ``PCAP_CT`` **are also excluded for installability**, a reason the
   ruling leaves untouched. ``pypcap`` is an sdist-only C extension needing a
   compiler and the libpcap development files; ``pcap-ct`` and ``libpcap`` are
   published only as pre-releases, and ``all`` should not be how somebody acquires a
   beta they did not ask for.

``vendor`` is the crawler dependency set and is not for end users, so it is out on the
same audience grounds. Narrowing ``all`` costs a user nothing at run time:
:class:`~pcapkit.foundation.extraction.Extractor` warns and falls back to the default
engine rather than raising when a requested engine is absent. A feature whose
optional extra is missing warns once per process through
:func:`pcapkit.utilities.warnings.warn_missing_extra`, naming
``pip install pypcapkit[<extra>]``. The warning is a :exc:`RuntimeWarning`, so
Python's default filters show it, once per extra (:issue:`3659`).

.. note::

   The ``dev`` extra exists **because** of this narrowing, and is not a second
   catch-all. pylint, mypy and autodoc all resolve imports against what is installed,
   mypy for every package without a stub under :file:`typings/` (below), so the
   engines leaving ``all`` would have made them newly unresolvable to the
   toolchain. ``dev`` is defined by what the toolchain must be able to *see*, and the
   workflows that need full resolution install ``.[all,dev]``. Do not add
   ``pypcap``/``pcap-ct`` to it to silence a lint finding; :file:`.github/workflows/lint.yml`
   expects pylint's ``import-error`` for them, deliberately rather than by accident.

.. note::

   mypy types the engine packages that ship no types -- |dpkt|_, |pyshark|_,
   |pcap|_ and |pcapfile|_ -- from local stubs under :file:`typings/`, which
   :file:`mypy.ini` registers through ``mypy_path`` and which ship in neither the
   wheel nor the sdist (:issue:`1878`). ``scapy`` ships its own. A stub declares only
   what :mod:`pcapkit` uses and cites the version it was written against, so a name
   :mod:`pcapkit` starts to use goes into the stub first. Each engine's ``_expkg`` is
   a :class:`~typing.Protocol` of what the engine reads through it, defined in its
   module's ``if TYPE_CHECKING:`` block; :file:`tests/project/test_engine_stubs_1878_unit.py`
   checks both against the code.

Changelog Entry Granularity
~~~~~~~~~~~~~~~~~~~~~~~~~~~

An entry is **not one line per commit**. Group the changes by topic, and give concise
detail of what actually changed in that version bump. Ruled on
:issue:`918`.

Two things get confused here:

*  **A pull request's commits.** The shared changelog for the 1.5.0 cycle was a
   long-lived pull request of its own, carrying roughly one commit per code pull
   request, and merged unsquashed so that what is and is not accounted for stays
   readable in its log. That is a property of *the pull request*, and it is not what
   the ruling is about.
*  **A changelog file's entries.** :file:`docs/source/changelog/1.5.0.rst` groups its
   entries under a section per top-level module, with ``Added``, ``Changed`` and
   ``Fixed`` nested inside each, and a single entry routinely cites several changes at
   once -- the completed Mobility Header registry is one bullet, not two. That is a
   property of *the file*, and it is the axis the ruling governs.

Both are measurable:

.. code-block:: shell

   # entries in the file, and the module sections they group under
   grep -cE '^\* ' docs/source/changelog/1.5.0.rst
   grep -B1 -E '^-{3,}$' docs/source/changelog/1.5.0.rst | grep -vE '^-{3,}$|^--$'

   # commits on the shared changelog pull request -- a different number, about a
   # different thing
   gh pr list -R JarryShaw/PyPCAPKit --state all \
       --search 'shared 1.5.0 changelog in:title' \
       --json commits -q '.[].commits|length'

**Every final release has a page of its own**, :file:`docs/source/changelog/X.Y.Z.rst`.
A pre- or post-release gets none: its changes fold into the page of the final release
that follows it, as 1.5.0's pre-releases and ``1.6.1.post1``'s refresh do. The owner
kept that rule on :issue:`2805`.

**How a page groups its entries depends on its size**, ruled on :issue:`2805`:

*  **Many entries** -- more than about 15, or spanning three or more top-level
   modules -- take the scheme settled on :issue:`918`: **a section per top-level
   module, with** ``Added``/``Changed``/``Fixed`` **nested inside each** -- module
   granularity, not per-file and not per-subpackage -- and no inline kind label, as
   in 1.5.0::

      $ grep -cE '^\* \*\*(Added|Changed|Fixed)\*\*' docs/source/changelog/1.5.0.rst
      0

*  **Few entries**, as in a patch release or a small minor, take flat bullets led by
   their kind -- ``* **Added** --``, ``* **Changed** --``, ``* **Fixed** --`` -- as
   1.6.1 and 1.6.2 do.

Under the module scheme each section names a module except *Project infrastructure*,
which is for what belongs to none. A module section's title is a ``:mod:`` reference,
``:mod:`pcapkit.const```, so it links to the module's page (:issue:`3094`). The map is one-to-one with the package list below --
every package, :mod:`pcapkit.interface` included, has a section of its own:

.. code-block:: shell

   ls -d pcapkit/*/ | sed 's|pcapkit/||;s|/||'   # const corekit dumpkit foundation
                                                 # interface protocols toolkit
                                                 # utilities vendor

.. note::

   One case the module scheme does not settle by itself: an entry whose change spans
   modules -- the reassembly and extraction ones touch :mod:`pcapkit.foundation` and
   :mod:`pcapkit.protocols` together. Ruled on :issue:`952`: file it under the
   module the change is *about*, name the others in the entry's own text, and do
   **not** duplicate the entry into each section. A reader scanning one module's
   section wants that module's changes; the same prose appearing twice reads as two
   separate changes. Raised originally on :issue:`918`.

Issue and Pull Request Labels
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The owner asked on :issue:`918` for
this to be written down alongside ``breaking``, since ``breaking``'s meaning only
makes sense against the scheme it sits in.

**Almost every label is applied by hand, by the owner** -- so a label is generally a
statement someone made rather than a value derived from the change. That matters most
for the ``review:`` family below: such a label is not evidence of the state it names,
it is a record that the owner asserted it.

Some paths are automated, and a label they set has had no human judgement behind
it:

*  **dependabot** puts ``dependencies``, ``python`` and ``github_actions`` on its own
   pull requests, and only those: :file:`.github/dependabot.yml` configures the
   ``pip`` and ``github-actions`` ecosystems and no ``labels:`` key, so each bump
   takes dependabot's defaults -- ``dependencies`` always, with ``python`` on a
   ``pip`` bump and ``github_actions`` on a workflow bump. PyUp opens no pull
   requests here: :file:`.pyup.yml` sets ``update: False``.
*  **The issue templates** apply an issue-kind label from their front matter, before
   anyone reads the issue -- :file:`.github/ISSUE_TEMPLATE/bug_report.md` carries
   ``labels: bug`` and :file:`.github/ISSUE_TEMPLATE/feature_request.md` carries
   ``labels: enhancement``. So ``bug`` and ``enhancement`` on a template-opened issue
   are defaults rather than assessments.

Nothing else automates a label. :file:`.github/release.yml` only *reads* existing
labels to bucket release notes, and the ``PCAPKIT_CONDA_LABEL`` in the release
workflows is a conda channel label, unrelated to these.

The ones that carry meaning here fall into the groups below, which stack rather than
compete: a pull request normally carries one from the first group and as many of the
rest as apply. **These groups are not the whole label set** -- the repository also
has GitHub's own defaults, of which ``wontfix``, ``invalid``, ``help wanted`` and
``duplicate`` are all in live use and ``good first issue`` is archived. GitHub cannot
archive a label, so an archived one keeps its name and description and is recoloured
grey (``cccccc``); it is kept rather than deleted so the name stays reserved.
GitHub documents those, and they are counted rather than listed here::

   gh label list -R JarryShaw/PyPCAPKit --limit 100 --json name -q '.[].name' | wc -l

One of those defaults carries a local ruling worth knowing: an issue closed as
unnecessary takes ``invalid`` (or the nearest applicable) rather than ``bug``, since
the issue was not a defect. :issue:`275` is where it was applied --
``bug`` removed and ``invalid`` added in the same second -- and :issue:`707` is the worked
example, closed as invalid because it was filed against ``main`` rather than against the
pull request's diff.

**Type -- what kind of change it is.** Each corresponds to the subject prefix of the
commit, so the label and the message agree by construction, Dependabot's pull
requests aside:

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Label
     - Applies to
   * - ``feat``
     - a new capability
   * - ``fix``
     - a defect repaired
   * - ``refactor``
     - restructuring for its own sake -- neither a fix nor a new capability
   * - ``perf``
     - a performance improvement
   * - ``docs``
     - documentation only
   * - ``test``
     - tests added or corrected
   * - ``ci``
     - CI or workflow configuration
   * - ``chore``
     - packaging, tooling and repository hygiene, with no library behaviour change
   * - ``release``
     - version bumps and distribution rollups

.. note::

   ``const`` is not a type: no commit subject takes a ``const:`` prefix. It marks
   regenerated IANA or vendor constant tables, members keeping their numeric values,
   and like ``breaking`` below it is **additive**, going on alongside the type label
   rather than instead of it.

.. note::

   ``build`` has no row, since a packaging change of our own is ``chore``
   (:issue:`3050`). Dependabot's subjects read ``build(deps):`` or ``chore(deps):``,
   as :file:`.github/dependabot.yml` sets no ``commit-message``. It labels its pull
   requests ``dependencies`` and their ecosystem's label but no type (*Scope*,
   below), so the generated release notes file them under *Dependencies*
   (:file:`.github/release.yml`).

**Issue kind**, for issues rather than pull requests: ``design`` marks a pattern being
decided rather than a defect or a request, alongside ``bug``, ``enhancement`` and
``question``.

**State -- what is happening to it now.** An open issue is meant to carry one of
these, so that its status is readable without opening it:

*  ``pending`` -- accepted and unstarted: nobody is on it and nothing blocks it.
   The default for a freshly filed issue, and what ``wip`` reverts to if the work
   is abandoned without the issue being closed.
*  ``wip`` -- in flight: a covering pull request is open, or an agent is on it.
*  ``blocked`` -- waiting on one of these, which the last comment states as a
   *checkable* condition rather than a remembered one, a command someone else can run
   and get an answer from:

   *  **a release**: ``gh release view vX.Y.Z`` succeeds;
   *  **another issue or pull request landing**: the issue closed as completed, or the
      pull request merged;
   *  **a third-party condition**, such as an upstream ``pycrate`` or CPython release,
      or a dependency's wheels appearing.

*  ``needs: decision`` -- waiting on the owner, and on nothing else.

They are **mutually exclusive**, so moving between them is a swap rather than an
addition: dispatching work on a ``pending`` issue removes that label as it adds
``wip``. ``pending`` exists because the alternative was an unlabelled issue, and
nothing then distinguished *accepted but untouched* from *nobody has looked at the
labels* -- the two want different responses, and the second is a gap to close rather
than a state to leave alone.

Things the board shows rather than the rule: ``wip`` and ``needs: decision``
legitimately **co-occur**, when the bulk of an issue is being worked and one
sub-question is held for the owner -- :issue:`918` itself was labelled that way. And
an open issue with no state label at all is a gap rather than a category, which is
worth checking for rather than assuming away:

.. code-block:: shell

   gh issue list -R JarryShaw/PyPCAPKit --state open --limit 100 \
       --json number,labels -q '.[]|"#\(.number) \(.labels|map(.name)|join(","))"'

**Review -- the cross-review verdict on the current patch.** Separate from CI, which
has a status of its own. ``review: pending`` means no verdict **and nobody producing
one** -- never reviewed, its review lost, or the patch changed since the last verdict;
``review: running`` means a cross-review is in flight against this head, so a verdict
is coming; ``review: good-to-go`` and ``review: needs-changes`` are the verdicts.
**A verdict is keyed on the pull request's patch**, as ``git patch-id --stable``
identifies it: a push that leaves the id unchanged, such as a rebase, keeps the
verdict, and one that changes it resets the label, since a verdict that outlives the
patch it was given on is worse than none (:issue:`3860`, from JarryShaw/DictDumper#358).
The reset is to ``review: running`` where a review of the new patch is in flight, as a
fix round's delta review is from its first sha until it ends, and otherwise to
``review: pending`` until a re-review is dispatched. ``review: running`` **is keyed on
the head**: a push while it runs returns the label to ``review: pending`` whatever the
patch, and the next review is dispatched on the new head, since a ``running`` label
pointing at a review of a commit that is no longer the head is worse than none too. A
review lost without a verdict, or stopped past its budget, also returns the label to
``review: pending``. During a fix round the label is the verdict that started it, not
``running``, even once its delta review has ended, and the squash folds the commits
under review, with any the round added after that review began, into the new head, so
``running`` then covers that head while that review is in flight. A delta verdict that
lands before the squash is held for its push, which takes it where
``git patch-id --stable`` matches the reviewed commits. Where it does not, or the delta
review ended without one, the push takes ``review: pending``. A delta verdict that
lands after the push takes the label by the same test, as does a first cross-review's,
begun on a sha the pushed head may have moved past: where the pushed patch does not
match the reviewed commits, the label goes to ``review: pending``, so the next review
is dispatched on the head (:issue:`3919`, from JarryShaw/DictDumper@2e0f834).

``review: running`` exists because the alternative was reading ``review: pending`` two
ways. A sweep that treats pending as "needs a reviewer dispatched" will dispatch one on
top of a review already in progress, and the second verdict then arrives against a head
the first was never given. Separating the two makes *which pull requests still need a
reviewer* answerable from the board rather than from memory of what was dispatched.

**Scope.** ``dependencies``, ``python`` and ``github_actions`` are dependabot's on
its own pull requests, per above. ``github_actions`` scopes a change to the
workflows, and on any other pull request it is **hand-applied like the rest**.

The ``breaking`` Label
~~~~~~~~~~~~~~~~~~~~~~

``breaking`` is **additive** -- it goes on alongside the type label, never instead of
it. Its own description in the label set says so, and defines it as breaking
public-facing behaviour or API.

So the question it answers is not "how big is this change" but **"can a caller
observe the difference without changing their code"**. On the tree, the changes
carrying it are that kind:

*  an exception type a caller catches --
   :issue:`805` raising
   :exc:`~pcapkit.utilities.exceptions.ProtocolError` where a bare
   :exc:`struct.error` used to escape, and
   :issue:`759` raising one where a
   single-bit lookup used to return a member;
*  a public attribute's meaning --
   :issue:`618` swapping :attr:`Frame.len <pcapkit.protocols.misc.pcap.frame.data.Frame.len>`
   and :attr:`Frame.cap_len <pcapkit.protocols.misc.pcap.frame.data.Frame.cap_len>`
   between the PCAP and PCAP-NG readers;
*  a signature or a name a caller writes --
   :issue:`806` retyping
   :attr:`AppType.proto <pcapkit.const.reg.apptype.apptype.AppType.proto>` and giving
   ``register_apptype`` varargs, :issue:`778` enforcing ``@final`` at runtime;
*  a path a caller or a script depends on -- the change that named the examples
   directories apart.

**Refusing input that contradicts itself is not breaking**, though a caller sees the
raise, since such input can only build octets that disagree with themselves or with what
the caller gave: a LOCATOR_SET whose Length is short of its locators (:issue:`3634`), or
an HTTP/2 ``frame`` holding both ``sid_dep`` and ``stream_dependency`` (:issue:`3636`).
Raising on valid input, or retyping a raise, is breaking (:issue:`759`, :issue:`805`).
Ruled in review of :pr:`3645` (:issue:`3644`).

**Changing which of two refusals a call meets first is not breaking**, though a caller
sees another raise, since the call fails before the change and after it: a
:func:`~pcapkit.foundation.registry.protocols.protocol.register_protocol_code` call
passing a protocol one destination refuses and another destination with no registry.
Ruled in review of :pr:`3823` (:issue:`3816`).

**Refusing a registration key no frame can carry is not breaking either**: one outside
the field it is read from, or one equal to no :class:`int` in it, such as ``'2'`` or
``2.5``. Refusing one a frame does carry is breaking, even where another path refuses
it already: bound for a registry no enum names, ``code=`` registers a :class:`bool`,
an :class:`int` enum member, or a number equal to an :class:`int` in the field, such
as ``2.0`` (:issue:`3789`). Ruled in review of :pr:`3785` (:issue:`3777`).

.. warning::

   **A pull request's prose and its label can disagree, and the label is not
   automatically right.** Both directions have happened here. The :issue:`759` and
   :issue:`805` changes carry the label while their changelog bullets never said so, which
   a review round on the shared changelog caught and corrected. The
   :issue:`844` change carries it too,
   and its own pull request argues at length that the change is *not* breaking -- a
   review round checked that argument and found it right on the facts, so there the
   label is the half that overstates. So when the two conflict, settle it on what a
   caller can observe, and fix whichever of the two is wrong rather than letting the
   pair stand.

.. note::

   **The label is not applied uniformly across the repository's history, and a census
   that assumes it is will be wrong.** It is dense on pull requests from the
   examples-directory change above onward and effectively absent below it: the only
   earlier carriers are a few pre-``0.15`` pull requests, clustered at the very start
   of the numbering, with nothing labelled at all between them and that change. Some
   of those are distribution rollups, each also carrying ``release``; the others
   are early ``refactor``/``feat`` work from before the project stabilised. On
   issues it is sparser still, appearing only from :issue:`719` up. So ``breaking``'s
   absence on an old pull request is weak evidence at best. The current figures, rather
   than these:

   .. code-block:: shell

      gh pr list -R JarryShaw/PyPCAPKit --state all --label breaking --limit 200 \
          --json number -q '[.[].number]|sort|@json'
      gh issue list -R JarryShaw/PyPCAPKit --state all --label breaking --limit 100 \
          --json number -q '[.[].number]|sort|@json'

Branches
~~~~~~~~

``main`` is the released line and the default branch, and ``develop`` carries the next
minor or major release (:issue:`2805`, :issue:`2942`). **A fix to released behaviour,
and the docs, workflows, tooling and tests** ``main`` **needs to keep CI and the release
running, target** ``main``, by pull request or
:ref:`direct push <maintenance-direct-changes>`, as ruled on :issue:`3841`.
**Everything else targets** ``develop``, which merges into ``main`` only at a minor or
major release. Dependabot's version updates target ``develop`` too.
:ref:`release-lines` has how the two branches merge.

Milestones and the Project Board
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

**Milestones are release lines**, titled by minor version (``PyPCAPKit v1.4``,
``PyPCAPKit v1.5``). A milestone collects the work of its line, its ``X.Y.0`` and the
patch releases after it, and **closes once that** ``X.Y.0`` **is published**
(:issue:`3580`), with ``due_on`` set to its tag's date, as the owner ruled for 1.7 and
every line after (:issue:`2942`). **While a patch release of the released line is
planned, a pull request into** ``main`` **and the issues it closes take that line's
milestone**, the one ``main``'s ``__version__`` names, open or closed, so a patch fix is
not counted against the next minor: ruled in review of :pr:`3637` (:issue:`3634`). An
issue stays there only while such a pull request closes it, so one closed unmerged
hands its issues back to the lowest open milestone. **While none is planned, they take
the milestone every other item takes**, since their work ships in the next minor
through the sync into ``develop`` (:issue:`4265`). ``PATCH_PLANNED`` in
:file:`util/milestone.py` records which: a one-line commit turns it on as the patch's
scope issue is filed, and :ref:`the release steps <release-lines>` turn it off once
that patch is published, unless another is planned. A minor or major release's merge
into ``main``, from a copy of ``develop``, carries the next line's work, so the rule
leaves it out. Work closed without shipping -- an unmerged
pull request, an issue closed as not planned -- takes no milestone.
:file:`.github/workflows/milestone.yml` gives an item the open milestone as it opens,
and settles it as the item closes (:doc:`../workflows`). A manual run is a dry run,
reporting what a backfill would change, unless its ``dry_run`` input is unticked. A
backfill takes the items without a milestone above the bound ``backfill_bound`` draws
at the previous release, and none where no release precedes; a pull request into
``main`` among them brings the issues it closes while a patch is planned. A milestone
already set by hand to another release is kept, except, while a patch is planned, on a
pull request into ``main`` and the issues it closes. **Every other item's milestone
follows the release, not** ``__version__``:
once a line's milestone closes, the version still names the line's last release, so
the closed milestone gives way to the lowest open one above it. The owner ruled that on
:issue:`2548` over bumping ``__version__`` to a development release after each tag,
which would block the scheduled releases until the suffix came off by hand. The closed
milestones were backfilled from merge and close dates against the release tags, so an
item that landed just before a tag may sit one line early.

**The project board records state that the labels drop.** The state labels above are
stripped when an item closes, so they say only what is live. The `PyPCAPKit project
<https://github.com/users/JarryShaw/projects/2>`__ keeps a *Status* per item --
*Pending*, *WIP*, *Blocked*, *Needs decision*, *In review*, *Done* -- that outlives the
close. **The labels stay authoritative**: where Status and a label disagree, the label
wins and Status is corrected.

Status is derived from an item's labels, its state and the pull requests linked to it,
first match winning:

======================  ======================================================================
Status                  When
======================  ======================================================================
*Done*                  the item is closed or merged
*Needs decision*        it carries ``needs: decision``
*Blocked*               it carries ``blocked``
*In review*             it is an open pull request, or an issue linked to one ready for review
*WIP*                   it carries ``wip``
*Pending*               anything else open
======================  ======================================================================

The board's built-in workflows do the transitions GitHub can see on its own --
*Auto-add to project* for this repository, *Item closed* and *Pull request merged*
both setting *Done*, and *Auto-add sub-issues*. **Item added to project stays off**:
it stamps a default Status on every new item, overwriting the label-derived one.
*Pull request linked to issue*, and syncing Status with the issue status below, stay
off too: each would write a Status that ignores the labels. The built-in workflows can
only be configured in the web interface.

The remaining transitions follow a label change, which no built-in workflow observes,
so :file:`.github/workflows/project-status.yml` applies them: on every label change,
open, reopen and close of an issue or pull request, on a draft pull request being
marked ready for review (``ready_for_review``), and on an issue's milestone being set
or removed or its status changing (``status_changed``), it re-reads the item and sets
Status by the table above, adding the item to the board first if it is missing. A pull
request's run does the same for each issue it closes. The mapping is ``status_for`` in
:file:`util/project_status.py`, and a test holds it to the table. A **nightly run is
the backstop** for missed events, reconciling every
open item and everything closed in the last seven days. The workflow writes with the
``PROJECT_TOKEN`` repository secret, a classic token with ``project`` and ``repo``
scopes, because ``GITHUB_TOKEN`` cannot write a user-owned project; **without the
secret every run skips with a notice** rather than failing, and Status falls back to
being set by hand.

.. _process-issue-status:

**Each open issue's own status is derived the same way** (:issue:`3558`). GitHub gives
an issue a status apart from the board's -- *Backlog*, *Todo*, *In progress*, *In
review*, *Done*, *Not planned*, *Duplicate* -- and moves it on a linked pull request,
an assignment or a close, never on a label or a milestone. So the same runs set it,
first match winning:

==============  ================================================================
Issue status    When
==============  ================================================================
*In review*     a linked pull request is open and not a draft
*In progress*   it carries ``wip``, or a linked pull request is an open draft
*Todo*          it carries ``pending``, or its milestone has started
*Backlog*       anything else open
==============  ================================================================

The link rows are GitHub's own, so its writes and the workflow's agree. A started
line's blocked issues read *Todo* too, while the board still shows them *Blocked*.
**A closed issue's status is never written**, since ``setIssueStatus`` closes or
reopens an issue to match the status it is given; for the same reason a pull request
merged into the default branch, which closes its issues, leaves their status alone.
The mapping is ``issue_status_for``, and a test holds it to this table.

**A milestone has started** when it is open and every milestone below it, open or
closed, has its ``vX.Y.0`` tag; a pre-release tag does not count. So the lowest open
line has started, and the next one starts when that line's ``X.Y.0`` is tagged
(:ref:`release-lines`). Each run derives it from the milestones and tags rather than
storing it. A tag fires no ``issues`` event, so a published release dispatches a
reconcile, which moves the line it starts at once, and the nightly run is the backstop
(:issue:`3580`).

**Milestone and Project Status depend on a repository Actions policy**, the one
allowing ``pull_request_target`` for board and milestone sync (:issue:`3409`). GitHub
blocks that event in a public repository unless a policy allows it, and without this
one their ``pull_request_target`` runs end ``startup_failure`` with no jobs. The
policy is scoped by workflow path to :file:`.github/workflows/project-status.yml` and
:file:`.github/workflows/milestone.yml`, and its rule allows ``issues``,
``pull_request_target``, ``schedule`` and ``workflow_dispatch``. That rule is an
allowlist: a trigger added to either file is blocked until the policy lists it too,
and widening the scope to every workflow would block ``push`` and ``pull_request``.
So a published release reaches Project Status as a ``workflow_dispatch`` from
:file:`.github/workflows/project-status-on-release.yml`, outside the policy's scope,
rather than as a ``release`` trigger it would block (:issue:`3580`, :doc:`../workflows`).
``gh api repos/JarryShaw/PyPCAPKit/actions/policies`` lists the policy.

The board has these views: *All items*; *Board*, the open items in one column per
Status; *Needs decision* and *Blocked*, each the open items in that state; *Open
pull requests*; *History*, everything *Done*; and a *Release X.Y* board for each
milestone, grouped by Status, filtered on it and showing the earlier release views'
fields. Sorting and grouping are set in the web interface. Through the GraphQL API,
``createProjectV2View`` creates a view, and ``updateProjectV2View`` sets its name,
layout, filter and columns.

.. _process-release-scope:

**A new line is set up in full as it opens**, on the owner's ask on :issue:`2805`:

#. **the milestone** ``PyPCAPKit vX.Y``, described *Changes for the vX.Y.0 release.*,
   with the line's issues and open pull requests attached;
#. **its** *Release X.Y* **view**;
#. **its scope issue**, ``release: X.Y.0 scope``, in the milestone and labelled
   ``release``.

:ref:`release-lines` has the steps that follow.

**The scope issue is the line's plan**, ruled on :issue:`2805`, which is 1.7.0's
own. Every other issue in the milestone is one of its sub-issues, or a sub-issue of
one, and its body lists the items, what moved out, and the closing steps with the
status of each. An issue has one parent, so an issue that moves milestone is
re-parented under its new line's scope issue as it moves.

**The scope issue closes when its** ``X.Y.0`` **is released or ready to release**, at
the owner's ask: once its items and closing steps are done, short of the publishing
run itself. Its milestone closes once that release is published (:issue:`3580`).

**A protocol, header or extension is in scope however deprecated or superseded**,
ruled on :issue:`2805`. Only work with no specification to implement it from is left
behind, its issue closed as ``wontfix`` with the reason.

Link neither the board nor a milestone from docstrings, code comments or Markdown
files. Both are tracking metadata that changes as work moves, and a link to them goes
stale the way a line number does; the changelog's ``:issue:`` and ``:pr:`` roles are
the durable trail.
The repository wiki is disabled -- contributor documentation lives on these pages.

CI Timing Review
~~~~~~~~~~~~~~~~

CI time is reviewed on a schedule rather than when it starts to hurt, at the owner's
request on :issue:`1538`, because the suite's run time grows faster than its test count:
measured there, the tests grew by about a third while test time grew by about 90%.
:file:`.github/workflows/ci-timing.yml` reports every Monday; what it measures and the
thresholds are on :doc:`../workflows`.

*  **The owner reads the Monday summary.** Warnings are annotations on it. A run fails,
   which is what sends the email, on a HARD threshold or when it could not read the API
   or crashed; its annotation says which.
*  **A HARD failure gets an issue** labelled ``ci``, with the run's
   ``ci-timing-report-<attempt>`` artifact attached and the summary's slowest-module table pasted in. The cap
   thresholds are set to fire with about two weeks to spare.
*  **Re-baseline after a shape change.** When a merged ``ci`` pull request changes a
   job's shape or selection -- a leg added, split or moved -- dispatch the workflow, so
   the next week compares like with like.
*  **Monthly, refresh the measured figures** quoted in :file:`unit-tests.yml`'s
   comments that the report shows to be stale -- the ordering cells' timings and
   their step cap's rationale.

The PEP Discussion, Kept Current
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

:file:`docs/source/contributing/pep.rst` is the source of truth for the roadmap: what
is done and what remains. Ruled in review of :pr:`2483` (:issue:`2449`):
upon each release (:ref:`release-lines`), amend that page inline, and post the update
to, or edit it in, the roadmap's own GitHub Discussion,
`PyPCAPKit Enhancement Proposals <https://github.com/JarryShaw/PyPCAPKit/discussions/106>`__.
The page stays authoritative; the Discussion is kept in step with it, not the other
way round, so a contributor who only reads the Discussion is not working from a stale
picture.
