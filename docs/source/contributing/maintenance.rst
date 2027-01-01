.. _maintenance-workflow:

Maintenance Workflow
====================

.. important::

   Between releases a **coordinator** session maintains the repository: it watches
   the board on a schedule, dispatches agents to do the work, verifies what they
   return, and, but for a worker's own branch and pull request, alone writes to
   GitHub. This page is that loop, as a brief another agent can take over and a
   record of what the owner has established. The labels are on :ref:`process`, CI on
   :doc:`workflows` and the release on :doc:`releasing`.

Actors and Roles
----------------

.. mermaid::

   ---
   config:
     flowchart:
       curve: monotoneX
       nodeSpacing: 10
       wrappingWidth: 150
   ---
   flowchart TD
       accTitle: Maintenance Actors
       accDescr {
           Flowchart: the owner comments and merges on GitHub, which the coordinator
           reads on every channel, every tick. The coordinator briefs a worker, on up to
           three issues in one worktree, which pushes its branch and opens its pull
           request on GitHub, and returns a report, or a direct change's local commits.
           The coordinator gives a read-only reviewer on another model the head sha and
           the claims to test, and gets back a verdict. It makes the direct pushes and
           posts the comments and labels on GitHub, and checkpoints to a private notes
           store. GitHub Actions answers GitHub's push and pull request events with
           check runs and reports.
       }

       OWNER["Owner<br/>rules and merges"]
       GH["GitHub<br/>issues, pull requests, labels"]
       COORD["Coordinator<br/>main thread"]
       WORKER["Worker<br/>up to three issues, one worktree"]
       REVIEW["Reviewer<br/>another model, read-only"]
       CI["GitHub Actions"]
       NOTES["Private notes store"]

       OWNER -->|"comments, merges"| GH
       GH -->|"every channel,<br/>every tick"| COORD
       COORD -->|"brief"| WORKER
       WORKER -->|"branch push,<br/>pull request"| GH
       WORKER -->|"report, or a<br/>direct change's<br/>local commits"| COORD
       COORD -->|"head sha,<br/>claims to test"| REVIEW
       REVIEW -->|"verdict"| COORD
       COORD -->|"direct pushes,<br/>comments, labels"| GH
       GH -->|"push and pull<br/>request events"| CI
       CI -->|"check runs,<br/>reports"| GH
       COORD -->|"checkpoint"| NOTES
       CI ~~~ COORD
       REVIEW ~~~ WORKER
       WORKER ~~~ NOTES

.. list-table::
   :header-rows: 1
   :widths: 14 46 40

   * - Actor
     - Responsible for
     - Never
   * - Owner
     - Rulings and merges, given in GitHub comments on the issue or pull request.
       Merges, tags and releases are the owner's alone.
     - Asked to decide in the session: a question goes on the item it concerns.
   * - Coordinator
     - The session's main thread. Runs the loops below, dispatches, verifies every
       agent claim before acting on it, and **alone** sets labels, posts comments and
       pushes straight to ``main`` or ``develop``.
     - Does the hands-on work itself -- edits, test runs and investigations go to
       agents -- or merges, tags or releases. The exception is a nit in a pull request
       body or commit message, which it fixes itself (:issue:`3876`).
   * - Worker
     - One issue, or a same-lane pair (`The Pull Request Lifecycle`_), in its own
       isolated worktree, ending in one squashed commit pushed to its own branch, its
       pull request opened, and a report; a direct change stops at its local commits.
     - Pushes anywhere but its own branch, labels, requests reviewers, posts beyond
       its pull request, writes to the notes store, edits the changelog outside the
       release's central changelog pull request, a single-change patch release's own
       pull request or :ref:`a direct change <maintenance-direct-changes>` fixing a
       nit in an existing entry, or spawns agents of its own.
   * - Reviewer
     - A cross-review of one head on a model other than the author's, read-only,
       inside a time budget, returning a verdict.
     - Edits, commits or posts.
   * - CI
     - The workflows on :doc:`workflows`, read at job level.
     - Settles readiness by itself: green is necessary, not sufficient.

**The coordinator writes to GitHub as a GitHub App**, *PyPCAPKit Agent*, installed on
this repository alone and a bypass actor on the ``main`` and ``develop`` rulesets
(:issue:`4311`). Its comments, labels, issues and pull requests, its cancels and
re-runs of Actions runs, and its pushes, to ``main``, ``develop``, a pull request's
branch or ``sync/main``, go out as ``pypcapkit-agent[bot]``, so a reader tells its
posts from the owner's by their author. Every commit the coordinator or an agent writes
names the App as author and committer; only the owner's merge of a pull request carries
his name, as he ruled on :issue:`4311`. The coordinator acts with an installation token
minted on its host from the App's private key, which never leaves the host
(`Token Helper`_). Its posts from before the App are under the owner's login, so every
brief says that on an older thread the author does not tell the two apart, and that the
coordinator sets the labels by hand, so no agent reads them as automation. The
coordinator knows its own posts by their ids, which the post gate records
(`Helper Scripts`_).

The Recurring Loops
-------------------

Each loop is a scheduled prompt that only points at a policy file, so the file is what
gets edited. The scheduler silently expires a recurring job after seven days, leaving
the owner's answers unread, so the sweep checks every loop is scheduled and
re-creates a missing one from its file.

.. list-table::
   :header-rows: 1
   :widths: 14 9 33 20 24

   * - Loop
     - Cadence
     - Reads
     - Gated by
     - Writes
   * - Decision watch
     - 3 min
     - comments past the watermarks; the newest comment by a person or the
       coordinator on every open ``needs: decision`` item and pull request; inline
       review comments and review bodies
     - the post gate
     - reconciliation comments, state-label swaps, dispatches
   * - Board sweep
     - 13 min
     - the same channels, then every open and closed item's labels, heads,
       mergeability, file lists and check runs; ``main``'s CI and ``develop``'s Unit
       Tests; the CI reports; the Actions queue; host load
     - the post gate, the queue thresholds, the host guard
     - pushes, labels, verdicts, rebase notes, dispatches, cancelled runs, pruned
       worktrees
   * - Notes checkpoint
     - 17 min
     - what changed since the last checkpoint
     - nothing new, nothing written
     - one append to a private notes store
   * - Following DictDumper
     - 3 h
     - DictDumper's new commits, from a read-only mirror
     - the queue thresholds; nothing new, nothing filed
     - issues batched by lane, and a ``needs: decision`` one per conflict

.. mermaid::

   ---
   config:
     sequence:
       wrap: true
       width: 110
       actorMargin: 15
   ---
   sequenceDiagram
       accTitle: The Recurring Loops
       accDescr {
           Sequence diagram: the scheduler ticks four loops at once. The decision watch,
           every 3 minutes, reads past the watermark and every open decision item, gets
           back rulings, questions or nothing, makes a gated reconciliation and label
           swap, and dispatches what a ruling unblocks. The board sweep, every 13
           minutes, enumerates the items, check runs and queue depth, while a worker
           pushes its branch and opens its pull request under the queue threshold and
           the agents return reports and verdicts. The coordinator labels, posts the
           verdicts and pushes the direct changes, and dispatches a worker per idle
           issue and a reviewer per unreviewed head. The notes checkpoint, every 17
           minutes, appends what changed to the notes store, or writes nothing.
           Following DictDumper, every 3 hours, reads DictDumper's new commits from a
           read-only mirror and classifies them, then files issues batched by lane, and
           a needs: decision one per conflict.
       }

       participant S as Scheduler
       participant C as Coordinator
       participant G as GitHub
       participant A as Agents
       participant N as Notes store
       par Decision watch, every 3 min
           S->>C: tick
           C->>G: read past the watermark, and every open decision item
           G-->>C: rulings, questions, or nothing
           C->>G: gated reconciliation and label swap
           C->>A: dispatch what a ruling unblocks
       and Board sweep, every 13 min
           S->>C: tick
           C->>G: enumerate items, check runs, queue depth
           A->>G: a worker pushes its branch and opens its pull request under the queue threshold
           A-->>C: reports and verdicts
           C->>G: label, post verdicts, push direct changes
           C->>A: a worker per idle issue, a reviewer per unreviewed head
       and Notes checkpoint, every 17 min
           S->>C: tick
           C->>N: append what changed, or write nothing
       and Following DictDumper, every 3 h
           S->>C: tick
           C->>C: read DictDumper's new commits from a read-only mirror, and classify them
           C->>G: file issues batched by lane, and a needs: decision one per conflict
       end

**Every tick runs its reads before it reports.** A report of *nothing changed* is
honest only once that tick's enumeration has returned, since a tick answered from
memory can hide merges and conflicts. A tick never says it *will* dispatch: it
dispatches, or says it did not.

Decision Watch
~~~~~~~~~~~~~~

#. **Read past the watermark**, which is a comment id rather than a timestamp, since
   comment timestamps can go non-monotonic across a daylight-saving change and a
   time cutoff then hides new comments. Inline review comments and reviews keep a
   watermark each, since their ids are numbered apart from issue comments'. A watermark
   only ever advances to the highest id a *read* returned, never to the id of a post
   just made, since a ruling can land between the read and the post.
#. **Read every open** ``needs: decision`` **item and every open pull request by
   number**, taking its newest comment by a person or the coordinator, whatever the
   watermark says. A repo-wide newest-first read is buried by the coordinator's own
   bursts of posts, and this read catches a ruling the watermark misses.
#. **Read the other channels.** Inline review comments and review bodies have their
   own endpoints, and a comment in an unsubmitted review is visible only through
   GraphQL. Read each inline comment's body, not its count, including on a pull
   request merged since the last tick. A comment from GitHub's Copilot bot, or the
   owner asking it for something, is a channel event too.
#. **On a ruling or a new question**, run `The Decision Loop`_. If nothing arrived,
   change nothing and say which items are still waiting.

Board Sweep
~~~~~~~~~~~

#. **Read every channel first**, as the decision watch does.
#. **Enumerate, never remember.** List the open issues and pull requests every tick,
   with ``state`` and ``mergedAt`` -- the mergeability fields never say *merged* -- even
   while one pull request is absorbing the attention, since a remembered list can
   report merged pull requests as open.
#. **Labels.** Every open issue carries one state label (:ref:`process`); an issue
   with none is a gap to close. Re-check each ``blocked`` issue's condition, and on the
   tick it clears swap the label and dispatch. Strip state and ``review:`` labels from
   closed items, issues and pull requests both, by name -- a bare label ``DELETE``
   removes every label -- reading them back from the item rather than from the search
   index, which lags. Beyond the one a worker sets on opening its pull request,
   milestones are left to their automation.
#. **Prune spent worktrees and branches** (`Worktree Cleanup`_,
   `Remote Branch Cleanup`_).
#. **Lead the report with what is ready to merge**: ``review: good-to-go`` at the
   current head, every required check run completed, none failed. Experimental legs
   count against neither condition; a :ref:`KTLO <ktlo-tier>` leg is left out of the
   tally, but its failing test ids are diffed against the base branch's, because the
   leg can read green while its tests fail. Re-read the checks once they complete: a
   verdict given while CI ran says nothing about how it ended.
#. **Dispatch to fill every gap**: a reviewer for each pull request at
   ``review: pending`` on its head, or at ``review: running`` for a review lost
   without a verdict or stopped past its budget, which first returns the label to
   ``review: pending`` (:ref:`process`); a worker for each ``pending`` issue or
   same-lane pair, and for each ``blocked`` follow-up whose parent pull request is at
   ``review: good-to-go``, stacked on that parent's head (:issue:`3876`), with the
   label moved in the same pass; and a fix worker for each ``review: good-to-go`` pull
   request whose required check went red. Holds: `Throttles and Guards`_.
#. **Run every failed check down to its root cause**, from the job's log and its
   failing step, never reporting a bare red mark. A timeout kill and a lost runner
   both read *the operation was canceled*; compare the job's duration against its cap
   across several runs before deciding which. A run cancelled as superseded
   (`The Post-Merge Routine and the Main-CI Watch`_) needs no fix.
#. **Watch** ``main`` (`The Post-Merge Routine and the Main-CI Watch`_), and
   ``develop``'s Unit Tests push runs too.
#. **Keep the loops scheduled**, re-creating any that expired.
#. **Rebase every conflicting pull request unasked**, and post a rebase note: old and
   new heads, whether the patch id is unchanged, the CI tally on the old head, and the
   verdict -- which stands when the patch is unchanged and, when it is not, is reset
   to ``review: pending`` until a re-review is dispatched on the new head. A rebase
   pushed while a review runs returns ``review: running`` to ``review: pending``
   whatever the patch, with the next review dispatched on the new head
   (:ref:`process`). A stacked child moves with
   ``git rebase --onto <new-parent> <old-parent-sha>``, checked with
   ``git patch-id --stable`` and ``git range-diff``. ``UNKNOWN`` mergeability is not
   an answer; query again until it settles.
#. **Keep the changelog central**: a pull request whose file list touches the
   changelog gets a strip commit, and the text moves to the central changelog pull
   request, or, for a nit in an existing entry, to
   :ref:`a direct change <maintenance-direct-changes>`. A single-change patch
   release's own pull request keeps its entry (:ref:`release-lines`).
#. **Read the CI reports** (:ref:`CI Reports`): each warning or failure there is a
   possible defect, root-caused and filed like a red check.
#. **File each new issue as a sub-issue of its line's** ``release: X.Y.0 scope``
   **issue** (:ref:`the scope rule <process-release-scope>`):
   ``gh issue create --parent <scope>``, or
   ``gh api repos/JarryShaw/PyPCAPKit/issues/<scope>/sub_issues -F sub_issue_id=<id>``
   with the issue's REST ``id``, not its number, adding ``-F replace_parent=true``
   when it moves milestone.

Notes Checkpoint
~~~~~~~~~~~~~~~~

The coordinator is the store's only writer. A checkpoint records what is expensive to
rediscover -- pull requests with their head shas, rulings paraphrased, every refuted
claim including the coordinator's own, and the open threads with what each live agent
is doing -- not a transcript, in at most one append per tick. A failed append goes to a
local backlog and bumps a failure streak; after ten failures in a row the coordinator
opens a continuation note and repoints the loop at it. A write that errors may still
have committed, so the note is searched for the heading just written before any
retry.

Following DictDumper
~~~~~~~~~~~~~~~~~~~~

The owner asked, in session, that DictDumper's maintenance updates be ported here
periodically, recorded on :issue:`3860`. DictDumper's contributing pages derive from
these and refine them under rulings of its own, so porting the refinements back keeps
the two repositories' rules from drifting apart. Each cycle reads DictDumper's new
commits from a read-only mirror and classifies each item, by the area it touches here,
as one of:

*  ``REFINED`` -- a rule both repositories hold, which DictDumper has refined;
*  ``NEW`` -- a rule only DictDumper holds, which applies here too;
*  ``CONFLICTS`` -- one that contradicts a ruling these pages record.

A ``REFINED`` or ``NEW`` item that is
:ref:`a direct change <maintenance-direct-changes>` goes straight to its branch, and any
other is ported through issues batched by lane (`The Pull Request Lifecycle`_). A
``CONFLICTS`` item goes to the owner as an issue of its own labelled ``needs: decision``
(`The Decision Loop`_). An item that applies only to DictDumper, or ports a change made
here, is left alone. DictDumper's own issues and pull requests are cited as
``JarryShaw/DictDumper#NNN``, in plain text, since a bare ``#NNN`` and the ``:issue:``
and ``:pr:`` roles name this repository's.

DictDumper's process docs (:file:`CONTRIBUTING.md` and the contributing pages) and its
workflow, CI and release changes are classified and ported as they appear, without
waiting behind an open cycle. The workflow changes cover :file:`.github/`, the
:file:`util/` scripts its workflows run, the :file:`Makefile` and tool config. An item
held behind a change here is ported once that change lands.

Label State Machines
--------------------

The meanings, and the one legal pair of state labels, are on :ref:`process`; these
are the loops' moves.

.. mermaid::

   stateDiagram-v2
       accTitle: Issue State Labels
       accDescr {
           State diagram: an issue is filed pending when nothing blocks it, or blocked
           when it is filed behind other work. A dispatched worker moves pending to wip,
           a deferral behind a checkable condition moves it to blocked, and a question
           posted for the owner moves it to needs: decision. The ruling moves needs:
           decision to wip with the work dispatched, to pending when accepted and
           unstarted, or to blocked when deferred. A cleared condition, or a parent gone
           good to go, moves blocked to wip with a worker dispatched, and a cleared
           condition with nobody dispatched moves it to pending. Abandoned work returns
           wip to pending, and the issue closes from wip once its covering pull request
           merges.
       }

       direction TB
       state "pending" as P
       state "wip" as W
       state "blocked" as B
       state "needs: decision" as D
       [*] --> P : filed, nothing<br/>blocks it
       [*] --> B : filed behind<br/>other work
       P --> W : worker<br/>dispatched
       W --> P : work<br/>abandoned,<br/>issue open
       P --> B : deferred<br/>behind a<br/>checkable<br/>condition
       B --> W : condition<br/>cleared or<br/>parent good<br/>to go, worker<br/>dispatched
       B --> P : condition<br/>cleared,<br/>nobody<br/>dispatched
       P --> D : question<br/>posted for<br/>the owner
       D --> W : ruled, work<br/>dispatched
       D --> P : ruled,<br/>accepted,<br/>unstarted
       D --> B : ruled,<br/>deferred
       W --> [*] : covering pull request<br/>merged, issue closed

A merged pull request closes only the issue its own ``Closes`` keyword names, one
keyword per issue, so every ``wip`` issue is checked against its pull request's state
and closed by hand where the keyword did not. **A merge into** ``develop`` **closes
nothing**, since GitHub acts on the keyword only on the default branch: the coordinator
closes each target by hand as completed, with a comment naming the merge commit and the
release it ships in (:issue:`3062`). GitHub also ignores the keyword on a pull request
into ``develop`` and creates no link, so the coordinator links each target when the pull
request opens, through the GraphQL ``addCloseIssueReferences`` mutation, which is what
the sidebar's Development section does (:issue:`3062`). It links them before setting the
pull request's ``review:`` label, so that label's Project Status run already sees the
link. **An issue's own status is never set by hand** (:ref:`the issue status
<process-issue-status>`): where it drifts, the coordinator dispatches Project Status
rather than correcting it.

``review: good-to-go`` goes on when the verdict lands, or for a held delta verdict
when its push does, where the pushed patch matches the commits it reviewed; the CI gate
belongs to reporting the pull request as ready.

.. mermaid::

   stateDiagram-v2
       accTitle: Pull Request Review Labels
       accDescr {
           State diagram: a pull request opens at review: running with its review
           dispatched, or at review: pending without one, which moves to running once a
           reviewer is dispatched on its head. GOOD TO GO moves running to review:
           good-to-go and NEEDS CHANGES to review: needs-changes, and a head that moves
           mid-review, a verdict on a stack the pushed patch does not match, or a
           review lost without a verdict or stopped past its budget, returns running
           to pending. A fix round pushed and verified, its delta review
           still running, moves needs-changes, or good-to-go for a red job, to running.
           One whose delta verdict was held for it on its patch moves needs-changes to
           good-to-go on GOOD TO GO, and a red job's good-to-go to needs-changes on
           NEEDS CHANGES. One whose delta review ended with no verdict held on its patch
           moves needs-changes, or a red job's good-to-go, to pending. Any other new
           head that changes the patch returns good-to-go to pending. The owner merges
           from good-to-go.
       }

       direction TB
       state "review: pending" as RP
       state "review: running" as RR
       state "review: good-to-go" as RG
       state "review: needs-changes" as RN
       [*] --> RR : opened<br/>with its<br/>review<br/>dispatched
       [*] --> RP : opened<br/>without<br/>one
       RP --> RR : reviewer<br/>dispatched<br/>on this<br/>head
       RR --> RG : GOOD<br/>TO GO
       RR --> RN : NEEDS<br/>CHANGES
       RR --> RP : head<br/>moved<br/>mid-review
       RR --> RP : verdict on<br/>a stack the<br/>pushed patch<br/>does not<br/>match
       RR --> RP : review lost<br/>without a<br/>verdict, or<br/>stopped past<br/>its budget
       RN --> RR : fix round<br/>pushed and<br/>verified, its<br/>delta review<br/>still running
       RN --> RG : fix round<br/>pushed and<br/>verified, its<br/>delta GOOD<br/>TO GO held<br/>on its patch
       RN --> RP : fix round<br/>pushed and<br/>verified, its<br/>delta review<br/>ended, no<br/>verdict held<br/>on its patch
       RG --> RR : red job's<br/>fix round<br/>pushed and<br/>verified, its<br/>delta review<br/>still running
       RG --> RN : red job's<br/>fix round<br/>pushed and<br/>verified, its<br/>delta NEEDS<br/>CHANGES held<br/>on its patch
       RG --> RP : red job's<br/>fix round<br/>pushed and<br/>verified, its<br/>delta review<br/>ended, no<br/>verdict held<br/>on its patch
       RG --> RP : any other<br/>new head,<br/>patch<br/>changed
       RG --> [*] : owner<br/>merges

The Pull Request Lifecycle
--------------------------

.. image:: /_static/diagrams/maintenance-issue-to-review.svg
   :alt: Flowchart from an issue labelled pending through a dispatched worker's commits,
      the docs-only and Actions-queue checks and the pushed pull request, to the
      coordinator's verification, which sends the work back, pushes it straight to its branch
      or labels the pull request, whose cross-review began on the first sha
   :class: only-light

.. image:: /_static/diagrams/maintenance-issue-to-review-dark.svg
   :alt: Flowchart from an issue labelled pending through a dispatched worker's commits,
      the docs-only and Actions-queue checks and the pushed pull request, to the
      coordinator's verification, which sends the work back, pushes it straight to its branch
      or labels the pull request, whose cross-review began on the first sha
   :class: only-dark

From the cross-review to the merge:

.. image:: /_static/diagrams/maintenance-review-to-merge.svg
   :alt: Flowchart from the cross-review's verdict: needs changes on the pushed patch sends
      the pull request back to its original worker for another round, whose delta verdict
      landing before the push is held for it. The push takes a held verdict matching its
      patch, or review: running while the delta review runs, or review: pending. Good to go
      on the pushed patch waits for the required checks before the owner merges and the
      post-merge routine runs. Either verdict landing on a pushed head, on a stack the
      pushed patch does not match, or a review lost without a verdict returns it to
      review: pending
   :class: only-light

.. image:: /_static/diagrams/maintenance-review-to-merge-dark.svg
   :alt: Flowchart from the cross-review's verdict: needs changes on the pushed patch sends
      the pull request back to its original worker for another round, whose delta verdict
      landing before the push is held for it. The push takes a held verdict matching its
      patch, or review: running while the delta review runs, or review: pending. Good to go
      on the pushed patch waits for the required checks before the owner merges and the
      post-merge routine runs. Either verdict landing on a pushed head, on a stack the
      pushed patch does not match, or a review lost without a verdict returns it to
      review: pending
   :class: only-dark

The steps that the graphs compress:

*  **Verifying a worker** means reading its diff with three dots against the merge
   base, re-running its tests from inside its tree, and watching the new tests fail
   with the fix taken out of :file:`pcapkit/`, or catch a named mutation where the
   behaviour already holds, as :ref:`test-coverage` asks. The coordinator commits from
   a tree of its own, never inside a live agent's worktree.
*  **The pull request** follows :file:`.github/PULL_REQUEST_TEMPLATE.md`, ticking only
   what holds. The changelog box holds when the pull request describes its
   user-visible change and keeps :file:`docs/source/changelog/` and
   :file:`CHANGELOG.md` out of its diff, as ``CONTRIBUTING.md``'s *Changelog Entries*
   asks. Where nothing is user-visible, or the pull request carries the entry itself,
   as the central changelog pull request does (:ref:`release-lines`), the box is left
   unticked and marked N/A with the reason. The coordinator gives every pull request
   its type label once it opens, except Dependabot's (:ref:`process`). Comments of 8
   lines or fewer and bodies of 15 or fewer are recommendations, not hard limits.
*  **At push time the coordinator checks the work against its base branch's head
   with** ``git merge-tree`` and rebases it only on a conflict, so a worker never
   restacks mid-round (:issue:`3876`). A push to an existing branch uses
   ``--force-with-lease=<branch>:<last-pushed-sha>``.
*  **The verdict** is posted as its own one-line comment -- the verdict, the head sha
   it covers, the one thing most worth knowing -- with the review's detail as an
   appendix. A verdict superseded by a new patch is said to be, so a stale one never
   reads as current. A reviewer's correction of an earlier number is itself a claim,
   re-derived before it is relayed.
*  **The verdict and its label go up** once the review is in and every Project tests
   cell, Lint and deploy-pages are green, never held for a slow non-blocking leg, but
   a fix round's delta verdict that lands before the round's squashed push is held for
   that push. The label is the verdict only where the pushed patch's
   ``git patch-id --stable`` matches the commits it reviewed, and ``review: pending``
   otherwise, so the sweep dispatches a review on the head. Once the slow leg finishes
   its failing test ids are re-read, since an experimental or KTLO leg ends green
   whatever its tests did. A merge wave supersedes every GraalPy run on the base
   branch, so a pull request's GraalPy leg may be the only full run there is.
*  **A fix round's squashed push**, once verified, takes the delta verdict held for it
   where its ``git patch-id --stable`` matches the commits that verdict reviewed, and
   is otherwise labelled ``review: running`` while the delta review begun on the round's
   first sha is still in flight, or ``review: pending`` once it has ended, so the sweep
   dispatches a review on the pushed head (:ref:`process`). A delta verdict that lands
   after the push takes the label by the same test, as does a first cross-review's,
   begun on a sha the pushed head may have moved past; where the patch does not match,
   the label goes to ``review: pending``.
*  **A review lost without a verdict**, or stopped past its budget, returns the label
   to ``review: pending``, so the sweep dispatches another (:ref:`process`). During a
   fix round the label stays the round's verdict, so a lost delta review leaves it
   there until the squashed push, which takes ``review: pending``.
*  **A green, conflict-free pull request can still break its base branch**: after a
   merge wave, merge it into the current head of its base (usually ``develop``) in a
   scratch tree and run the affected tests before calling it ready.
*  **A cross-review's follow-up on an unmerged pull request is folded into it** by its
   original worker, which still holds the context, and is filed as an issue of its
   own, linked to the pull request. A separate pull request is for a follow-up on one
   already merged, or a concern genuinely apart from it (:issue:`3491`).
*  **A nit is fixed where it is found** (:ref:`what counts as one <sweep-rounds>`),
   in the same round, rather than filed, since a fix now saves a round trip. The fix
   is delegated -- to the original worker while it holds the context, or to a fresh
   agent -- never made by the coordinator itself, whose context is kept for
   coordinating, except for one in a pull request body or commit message
   (`Actors and Roles`_, :issue:`3876`). A nit that cannot be fixed on the spot is
   filed together with the other nits of its area, in one issue, never one issue
   each.
*  **Two or three queued issues of one lane may be paired in one pull request** --
   issues editing the same files, which would otherwise be serialised -- in one
   squashed commit whose subject ends ``(#A, #B)``. A pull request is capped at three
   issues and about 1,500 hand-written changed lines, so its cross-review fits the
   review budget; a crawled :mod:`pcapkit.const` module does not count, since it is
   reviewed by regenerating it (:issue:`3780`). A part, one pull request of an issue
   split across several, aims at about 800 such lines (:issue:`3876`). A pair of
   different types takes the larger change's type, and the central changelog files
   each issue under its own section. A whole lane is not one pull request, since a fix
   round on any item would re-run CI for all of them (:issue:`3491`).
*  **A bot-opened pull request is checked against its source.** For an Issue and PR
   Kinds refresh, every number it adds has its kind confirmed on GitHub. A Python
   Versions proposal's new line enters ``supported``, so its legs block and are read
   green before merge.
*  **Dependabot's paired docs bumps get one review.** Where a root ``pip`` pull request
   bumps both :file:`docs/requirements.txt` and the :file:`pyproject.toml` ``docs``
   extra, and a ``/docs`` one bumps only the requirements file, which fails
   :file:`tests/project/test_docs_typehints_pin_1856_unit.py` on its own, the root one
   is reviewed. The ``/docs`` one is labelled ``duplicate`` and its CI cancelled, and
   Dependabot closes it once the root one merges, as with :pr:`2931` and :pr:`2932`.

The Decision Loop
-----------------

**The loop never blocks on the owner.** A question is posted on the issue or pull
request it concerns -- never asked in the session -- and the work that does not depend
on it carries on.

.. mermaid::

   ---
   config:
     sequence:
       wrap: true
       width: 110
       actorMargin: 15
   ---
   sequenceDiagram
       accTitle: The Decision Loop
       accDescr {
           Sequence diagram: the coordinator posts on the issue or pull request what
           needs deciding, one line per option, and a recommendation with its reason,
           and labels it needs: decision, while the work that does not wait on the
           answer carries on. The owner rules there, often in one line. Every decision
           watch tick reads past the watermark and the item's last human comment, until
           a human comment newer than the coordinator's last reply comes back. The
           coordinator then re-reads the channels and aborts on anything new,
           paraphrases the ruling and reconciles it against the current state, swaps the
           label for pending, wip or blocked, and dispatches the work to the agents.
       }

       participant C as Coordinator
       participant G as Issue or pull request
       participant O as Owner
       participant A as Agents
       C->>G: what needs deciding, one line per option, a recommendation and its reason
       C->>G: label needs: decision
       Note over C,A: work that does not wait on the answer carries on
       O->>G: ruling, often one line
       loop every decision watch tick
           C->>G: read past the watermark, and this item's last human comment
       end
       G-->>C: a human comment newer than the coordinator's last reply
       C->>G: re-read the channels and abort on anything new
       C->>G: paraphrase the ruling and reconcile it against the current state
       C->>G: swap the label for pending, wip or blocked
       C->>A: dispatch the work

*  **The question stands alone**: what needs deciding, the options, and the
   recommendation, on the same item that carries the label; a question posted on a
   pull request while its issue holds the label can leave the owner asking what is
   wanted.
*  **A one-line ruling is not tentative.** It is unambiguous only when one proposal is
   in play, though; with two, name both, recommend one and ask which.
*  **Re-read the channels in the same call as any post**, and abort the post on
   anything new. The gap between reading and posting is where the coordinator can
   post over the owner's fresh comment, so the post gate closes it in code rather
   than by care.
*  **Record a ruling paraphrased, never quoted** -- the rule on
   :ref:`documentation` -- and reconcile it on the item: what it answers, what it
   leaves open, what it changes. A partial answer gets the open part restated with
   its options.
*  **A ruling given in the session is recorded in the same turn**: in the loop's policy
   file, in the notes, in the standing rules when it is one, and on the item it
   concerns, with the work dispatched. Acknowledging it in chat does none of these. A
   ruling that settles a convention is written onto its conventions page in the same
   change that implements it.

The Post-Merge Routine and the Main-CI Watch
--------------------------------------------

After every merge the sweep runs, in order:

#. **Labels**: strip the merged pull request's labels and settle its issues' -- close
   any its keyword did not, unblock any whose condition was this merge.
#. **Superseded runs on** ``main`` **and** ``develop`` (:issue:`3062`): cancel the
   queued and running push runs of Unit Tests, Python Compatibility, CodeQL and
   Experimental Tests on every sha of either branch older than its head. A head that
   changes code makes every older sha's results moot; under a docs-only head, the
   newest code-changing commit keeps its runs, which test the code the head carries.
   The head is read afresh from the API inside the cancelling script, since a stale
   local ``origin/main`` or ``origin/develop`` would cancel the real head's runs.
   **This step never cancels**: Create Release, Project Status, Project Status on
   Release, Milestone, CI Reports, Coverage Comment, Sync Develop, any scheduled run,
   and the head's own runs. One dispatch of Project Status repairs what a cancelled
   run of it left unsynced, reconciling every open item and the recently closed ones,
   though a cancelled run on a pull request stays on its head as a failed Sync Status
   check.
#. **The latest-tier sweeps, locally**: the project modules that only CI's
   ``latest`` leg runs (Test Tiers on :doc:`workflows`) are run on a scratch tree of
   the new head of the branch the merge landed on (usually ``develop``), because a
   merge wave supersedes that branch's runs before they finish.
#. **Rebases**: a pull request the merge made conflicting is rebased and noted, as in
   the sweep. One that is only behind is left alone: the ``main`` and ``develop``
   rulesets both require branches to be up to date, so every push to either branch
   puts the open pull requests that target it behind, and the owner merges through
   the bypass. Sync Develop merges ``main`` into ``develop`` and pushes the merge
   itself, opening a pull request only when that merge conflicts (:issue:`3102`). That
   pull request is neither rebased nor updated: its head, ``sync/main``, is a mirror of
   ``main``. Its conflict is resolved by a merge pushed to ``sync/main``, which
   survives until ``main`` moves, and the owner merges it with a merge commit, never a
   squash, which would leave ``main`` out of ``develop``'s history and every later
   sync conflicting (:pr:`3075`, :issue:`3390`, :issue:`3470`, :doc:`workflows`).
#. **The changelog fold**: the merged pull request's entry, or each issue's for a
   pair, is written into the release's central changelog pull request
   (:ref:`release-lines`).
#. **Worktrees and branch**: the merged pull request's worktrees become prunable, and
   its branch is deleted (`Remote Branch Cleanup`_).

On a pull request no run is cancelled: a cancelled run leaves a red mark on its
commit that reads as a failure, which is why the owner ruled out cancelling
superseded runs on :issue:`2243`. A ``duplicate`` Dependabot pull request and a
``review: needs-changes`` verdict are the exceptions -- every run on the one, and every
run of the sha the other was given on, is cancelled except the board-sync ones, Project
Status and Milestone, since the pull request is going to be closed or the sha replaced.
A sha pushed after the verdict keeps its runs, since they test the fix round
(:issue:`3860`). A ``NEEDS CHANGES`` on a stack the pushed patch does not match goes
to ``review: pending`` and cancels nothing, since the cancel follows the label
(:issue:`3919`). Experimental Tests lets a newer commit supersede its run,
which it skips or stops rather than cancels (:doc:`workflows`).

.. mermaid::

   flowchart TD
       accTitle: The Main-CI Watch
       accDescr {
           Flowchart: each sweep and each merge reads main's push runs per job. Where no
           check run on main ended other than in success, or only cancelled runs of
           superseded commits did, there is nothing to do. Otherwise the failure is
           root-caused that tick, the fix is verified by the failing module passing
           locally, and it is pushed straight to main, with no queue threshold.
       }

       S["Each sweep and each merge:<br/>main's push runs, read per job"] --> F{"A check run on main<br/>ended other than success?"}
       F -->|no| OK["Nothing to do"]
       F -->|yes| X{"Only cancelled runs<br/>of superseded commits?"}
       X -->|yes| OK
       X -->|no| RC["Root-cause it this tick"]
       RC --> T["Fix verified: the failing module passes locally"]
       T --> FIX["Pushed straight to main,<br/>with no queue threshold"]

**Read** ``main`` **at job level**, and ``develop``'s Unit Tests push runs too. A run
stays queued while one job waits, even with a job already failed. A non-blocking leg's
red check is a defect as well: such a leg may only warn and end green, so a step that
can lose its runner is contained -- capped, bounded, timed out -- rather than excused.

**The scheduled workflows run on** ``main`` **alone, with no** ``develop`` **leg**, as
ruled on :issue:`3062`: they catch upstream drift, which both branches share, and
``develop``'s own push and pull-request CI covers its changes.

.. _maintenance-direct-changes:

**What may go straight to** ``main`` **or** ``develop`` (:issue:`3776`). A change that
only touches docs -- pages, docstrings and comments wherever they live, under
:file:`pcapkit/`, in a workflow under :file:`.github/` and in a packaging or
configuration file such as :file:`pyproject.toml` or the :file:`Makefile` as anywhere
else, conventions and process pages included -- or only tests, or only :file:`util/`,
or any mix of the three, needs no issue and no pull request, unless it needs the
owner's review, as a rule the owner has not ruled on does. A change counts as comments
alone where only comment lines change and the file parses the same, with a workflow's
``run:`` script compared without its comment lines. It is pushed straight to the
branch it targets (:ref:`process`): ``main`` for a fix to released behaviour or what
``main`` needs to keep CI and the release running, and ``develop`` for anything else. A
direct change touches the changelog only to fix a nit in an existing entry -- the
entry's wording, or a claim it gets wrong -- with ``python util/changelog_md.py``
regenerating :file:`CHANGELOG.md` from the newest entry (:issue:`4188`). A pull
request is for a change to code or behaviour under :file:`pcapkit/`, in a workflow
under :file:`.github/` or in a packaging or configuration file, and for any other
change to the changelog, such as an entry added or moved between kinds or sections
(:ref:`release-lines`). A fix for a red ``main`` goes direct, whatever it touches,
freeze or not. Every other direct push to ``main`` waits
out the release freeze below, which does not hold for ``develop``. Every direct push, to
either branch, first checks that no open pull request edits the same hunk.
It lands as one commit per logical change, never a stack of worker or fix commits, its
squashed tree checked against the verified tree. All of ``tests/project/`` runs first,
not only the docs tests, with the docs build where Sphinx renders the change, and
``actionlint``, as Lint runs it, where it touches a workflow, since a comment in a
``run:`` script can hold a shellcheck directive: no push runs Lint, so a finding there
would turn the next pull request's ``Lint`` red. Lint lints nothing under :file:`util/`,
so before the push a script there is checked by ``tests/project/`` alone. For a direct
change that adds a test, the fail-without-fix proof, or the named mutation
(:ref:`test-coverage`), goes in its worker's report, since no pull request carries it.

**The release freeze.** The push that moves ``__version__`` follows the release's docs
sweep (:ref:`release-lines`). Once it lands, nothing else does until Create Release's
``github`` job is waiting on approval (:doc:`releasing`), and that commit's own Unit
Tests run is never cancelled. A push mid-chain makes
``vendor-update`` skip, since its verdict no longer covers the checkout, and the
release silently never starts. A release ships the commit its run was created for, so
whatever merges between the version push and that run ships in it. A bump that leaves
``main`` red stops its own chain, since Vendor Update runs only after a green Unit Tests
run: its fix goes direct, and the freeze restarts from that push. A squash merge whose
body was cleared can be amended only before the chain reaches Vendor Update: after the
tag, an amend orphans the tag.

Throttles and Guards
--------------------

.. list-table::
   :header-rows: 1
   :widths: 22 30 48
   :merge-leading:

   * - Guard
     - Threshold
     - Applies to
   * - Actions queue
     - queued runs < 20
     - opening a new pull request; finishing the open ones comes first
   * -
     - queued runs < 40
     - a push to an existing pull request -- a fix round, a rebase, a changelog fold --
       and filing issues, in batches of about ten, since each issue starts board and
       milestone runs
   * -
     - none
     - a fix for a red ``main``
   * - Host load
     - OK, TIGHT or CRITICAL, from load against cores, free memory and disk
     - TIGHT staggers or shrinks a dispatch wave; CRITICAL holds it
   * - Worker box
     - 45 to 60 min (:issue:`3876`)
     - a new pull request or part
   * -
     - 30 min
     - a fix round
   * - Review budget
     - about 35 min (:issue:`3780`)
     - a reviewer: at the budget it is asked for its verdict at once, and an unfinished
       check comes back ``UNVERIFIED``
   * -
     - 15 min
     - a delta review, of a fix round's changes alone
   * - File size
     - ``RLIMIT_FSIZE`` of about 2 GiB, soft only (hard limit unlimited)
     - every local test run -- some project modules raise the limit themselves, which
       a hard cap breaks. CI has its own (File Size Caps on :doc:`workflows`)
   * - Probe memory
     - ``RLIMIT_AS`` of 6 GiB
     - an ad hoc probe script, whose every loop over layers or payloads is bounded
   * - Test scope
     - one module per process
     - every local run, never the whole suite (:ref:`test-coverage`)
   * - Processes
     - a known pid only
     - never kill by pattern

**A held push or dispatch is commented on the item it concerns**, and retried first on
the next tick rather than dropped.

Worktree Cleanup
~~~~~~~~~~~~~~~~

Worktrees accumulate fast, and a wrong prune destroys work silently, so the prune is
conservative:

*  **Scope**: only the directory agent worktrees live in -- never the scratch trees
   elsewhere, which hold reviewers' baselines and the coordinator's landing trees.
*  **Keep** a locked tree; a live agent's; one touched in the last 3 hours; one on an
   open pull request's branch, so its agent can be resumed for the next round; one
   with uncommitted tracked edits not already on the branch the merges land on; one
   with commits no merged pull request carries.
*  **Remove** a clean tree whose head is, or is an earlier round of, a merged pull
   request's head, and a tree whose every commit is upstream. Save its diff first, and
   never force past a lock: the lock is the signal.
*  **Never commit inside a live agent's worktree**; copy its diff out to a tree of your
   own. A state change the agent did not make looks to it like a fault.

Remote Branch Cleanup
~~~~~~~~~~~~~~~~~~~~~

As ruled on :issue:`3693`:

*  **A pull request's branch is deleted when it merges**: the repository deletes head
   branches automatically, ``develop`` included. So ``develop`` is never a pull
   request's head: a minor release merges a copy of it into ``main``
   (:ref:`release-lines`, :issue:`3737`).
*  **The sweep deletes the branch of a pull request closed unmerged**, one branch per
   call, through the REST API:
   ``gh api -X DELETE repos/JarryShaw/PyPCAPKit/git/refs/heads/<branch>``. A
   ``git push --delete`` naming more than five refs is refused: a repository rule
   caps a push at five branch or tag updates (``GH013``).
*  **A branch an open pull request heads is never deleted**, since deleting it closes
   that pull request: ``sync/main`` (:pr:`3075`), and ``bot/issue-pr-kinds``,
   ``bot/python-versions`` or ``bot/engine-benchmark`` once its workflow has opened a
   pull request from the branch of one closed unmerged (:doc:`workflows`).
   ``sync/main``'s deletion on merge is
   harmless: Sync Develop's ``mirror()`` in :file:`util/sync_develop.py` re-creates it
   at the next conflict.
*  **Kept**:

   *  ``stable``, which Stable Branch owns and Read the Docs builds ``stable`` from
      (:issue:`3077`), and which is never a pull request head;
   *  ``release``, a 2019 distribution branch whose own commits are on no tag or
      other branch;
   *  every ``rtd/*`` branch: Read the Docs builds each hosted version from its
      branch (:issue:`3077`), and one whose version never built stays so the build
      can be retried (:issue:`3144`);
   *  the legacy experiments ``test/rc/*``, ``test/mp/*`` and ``test/ce/*`` -- not a
      ``test/NNNN-*`` pull request branch, which is deleted like any other.

Briefs
------

**A worker brief carries**:

*  the conventions pages to read first, to follow over its own inference and to cite
   by name, with unsettled questions brought back as options and a recommendation;
*  an explicit base sha to branch from and stay on for the whole round -- never
   ``origin/develop`` or ``origin/main`` by name, which sibling worktrees move -- and a
   sample regeneration in the fresh tree;
*  the issue, read in full and read-only;
*  the test recipe, which covers only what the round touches and leaves the rest to CI
   (:issue:`3876`): the touched modules and the modules that read the touched paths,
   one per process, run from inside the worktree with ``pcapkit.__file__`` asserted to
   resolve there -- an editable install of the shared checkout otherwise wins -- under
   the soft file-size cap, plus a scratch revert of :file:`pcapkit/` proving each new
   test fails, or a named mutation it catches where the behaviour already holds;
*  the rules: one squashed commit pushed to its own branch, its conventional subject
   ending ``(#N)``, or ``(#A, #B)`` for a pair; the worker adds its commits on top, and
   whoever pushes squashes them into the one just before the push, the coordinator in a
   tree of its own where it pushes held work (:issue:`3876`); the Actions queue under
   the new-pull-request threshold before the push, or a stop reported as *held*; then
   the push and a pull request from :file:`.github/PULL_REQUEST_TEMPLATE.md` by
   ``gh pr create --body-file``, with the milestone set and a ``Closes #N`` per issue,
   each with its own keyword -- or, for a direct change, the local commits alone; a fix
   round's commits go on top of the pushed commit, so a delta review reads them alone,
   and are squashed into it just before the ``--force-with-lease`` push under the
   fix-round threshold; no other push or post, no label, reviewer request or notes store
   edit, and no changelog edit outside the release's central changelog pull request, a
   single-change patch release's own pull request or a direct change fixing a nit in an
   existing entry; no sub-agents; no kill by pattern; labels are set by hand, and the
   coordinator posts as ``pypcapkit-agent[bot]``, its posts from before the App under
   the owner's login;
*  the parallel streams and the files each owns, which are off limits;
*  the prose budget -- the documentation rules apply to code comments too;
*  what to report: each commit's sha as soon as it exists, so the cross-review starts
   on it while the worker finishes verifying; then, once the work is checked against
   the reviewer's checklist, which the brief carries, what changed and why, the tests
   that fail on the base or catch a named mutation, anything of doubtful scope, and
   every ``UNVERIFIED`` item (:issue:`3876`).

**A reviewer brief carries**: the head sha and the tree to read, read-only; a model
other than the author's -- a worker run without a model override inherits the
coordinator's, so its reviewer names another; the load-bearing claims, ranked, with an
instruction to falsify rather than bless; the pull request's own diff as the thing
under review, not its base branch; the time budget; and a report that opens and closes
with ``GOOD TO GO`` or ``NEEDS CHANGES`` at the sha, with each claim marked confirmed,
refuted or ``UNVERIFIED``. A delta review goes to the previous round's reviewer,
resumed with its context (:issue:`3876`).

**Everything the automation writes is as short as it can be while staying accurate**
-- docs, docstrings, comments, pull request and issue bodies, verdicts and Discussion
posts alike, under the rules on :ref:`documentation`. A flow in the docs is drawn as a
vertical diagram in preference to prose, as that page's *Diagrams* section sets out,
and :doc:`pep` lists the work that remains without grouping it into waves.

**Treat an agent's report of an action as a finding.** Workers have posted, filed
issues and spawned agents despite their briefs; what such a worker did is verified and
owned by the coordinator, and the next brief repeats the rule.

Helper Scripts
--------------

These live on the coordinator's host, outside the repository. Each is small enough to
rebuild from its description.

Decision Watch Reader
~~~~~~~~~~~~~~~~~~~~~

*  **Input**: the watermark, an issue comment's id. It keeps the inline and review
   watermarks itself.
*  Reads the repository's issue comments newest-first, a page of a hundred, and keeps
   those past the watermark. Each is tagged ``MINE`` if its id is in the own-post
   file or the App wrote it, ``BOT`` if another login ending ``[bot]`` wrote it, and
   ``NEW`` otherwise, ``Copilot``'s included, since `Decision Watch`_ reads it as a
   channel event.
*  Lists the open pull requests, reads every inline comment and review on each, and
   keeps those past their kind's watermark, tagged the same way and marked ``INLINE``
   or ``REVIEW``. A kind's watermark advances to the highest id of that kind it read,
   on a run with no ``NEW`` of that kind or one the coordinator marks as having read
   them. It prints these and the issue comments it kept in id order, each with its
   tag, item and author.
*  **Independently of the watermark**, prints ``NEW DECISION-OPEN`` for every decision
   item whose newest comment, ``BOT`` ones aside, is ``NEW``, so a reply as the App
   closes it.
*  **Output** ends with the inline and review watermarks, then the highest
   issue-comment id it read.

Post Gate
~~~~~~~~~

*  **Input**: the item number, a body file, and optionally the ids of comments already
   read and handled.
*  Runs the reader against the stored watermark in the same invocation, and **aborts
   with a non-zero exit** on any ``NEW`` line not acknowledged -- which includes
   ``NEW DECISION-OPEN``.
*  Otherwise posts the body from the file, appends the new comment's id to the
   own-post file, and moves the watermark to the highest id the *pre-post* read saw,
   never to its own post.
*  Every comment goes through it; nothing posts around it.

Token Helper
~~~~~~~~~~~~

*  **Input**: a command and its arguments.
*  Mints an installation token for the App, from a JWT signed with its private key,
   and caches it, minting a fresh one near expiry. It never prints the token.
*  **Output**: the command's own, run with the token in its environment and as git's
   credential, and the App as git's author and committer, so its ``gh`` calls, pushes
   and commits act as the App.

Sweep Enumerator
~~~~~~~~~~~~~~~~

One GraphQL query over the open pull requests -- number, head, mergeability, labels,
files, and the head's check runs -- and per pull request it prints:

*  ``fail``, the check runs that failed, timed out, were cancelled or failed at startup,
   and ``inc``, the ones not completed, both excluding experimental and KTLO-suffixed
   names; plus the ``Required checks passed`` conclusion;
*  any changelog path in its files, outside the central changelog pull request.

It counts only ``CheckRun`` contexts, since a status context can sit pending forever,
and keys ``inc`` on the status, since a running check reports an empty conclusion
rather than a null one. It goes on to list the inline comments, flag every open issue
whose state labels are not a single one or the legal pair, print the last comment of
every ``blocked``, ``needs: decision`` and ``pending`` issue, list closed items still
carrying state or ``review:`` labels, and print the queued and in-progress run counts.

Post-Merge Sweep Runner
~~~~~~~~~~~~~~~~~~~~~~~

*  **Input**: a scratch tree of the new head of the branch the merge landed on (usually
   ``develop``).
*  Regenerates the sample captures if the tree lacks them, then runs a fixed list of
   latest-tier modules -- the RFC-constants, protocol-package, public-API, dead-helper,
   member-order, doc-claims, const-export and shared-context-variable guards, the
   schema and short-read round trips, and the dispatch registry and reachability
   checks -- each in its own process with a time limit and the file-size cap.
*  Asserts in each process that :mod:`pcapkit` imports from the scratch tree, and
   prints each module's summary line with its exit code. A red one is fixed on that
   branch. On ``main`` it is pushed straight to it. On ``develop`` it is pushed straight
   to it when it touches only docs, tests or :file:`util/`, and goes through a pull
   request into ``develop`` otherwise.

Worktree Pruner
~~~~~~~~~~~~~~~

*  Applies `Worktree Cleanup`_. Its inputs are the ids of live agents, the open pull
   requests' branches, and a map from every sha a merged pull request ever had -- its
   heads, its commits, both sides of each force-push -- to that pull request, since
   squash merges and amended heads leave an agent's own shas off ``main`` and
   ``develop``.
*  A tree's commits count as landed when ``git cherry`` shows them upstream, or when
   every one maps to a merged pull request; its uncommitted edits count as landed when
   their diff reverse-applies to ``main``'s or ``develop``'s index.
*  Has a dry run that only classifies. A real run saves each tree's diff before the
   removal, never forces past a lock, runs ``git worktree prune``, and prints what it
   removed and what it kept, with the reason for each.

Bootstrapping a New Coordinator
-------------------------------

#. **Read** :doc:`conventions/index` and its pages, then :ref:`process`,
   :ref:`documentation`, :ref:`test-coverage`, :doc:`workflows`, :doc:`releasing`
   and this page.
#. **Tooling**: an authenticated ``gh`` with write access; the repository's virtual
   environment for tests, never installed into while agents use it; a separate one
   built from :file:`docs/requirements.txt` for any docs build; a scratch directory
   outside the repository; the App installed on the repository and its private key on
   the host, so the coordinator posts and pushes as the App (`Token Helper`_).
#. **State**: initialise the watermark to the newest issue-comment id, the inline and
   review watermarks to the newest id of each kind, and an empty own-post file.
#. **Helpers**: write the scripts above, and dry-run the pruner.
#. **Policy files**: one per loop, plus the worker and reviewer brief templates, with
   the list of parallel streams in the worker's.
#. **Notes**: find the thread's note in the private store before opening a new one.
#. **Schedule** the loops at their cadences, note when each was created, and renew
   them before the seven days run out.
#. **Run the first sweep by hand**: enumerate, close the label gaps, give every open
   pull request a ``review:`` state, then dispatch in waves the queue and the host can
   take.
#. **From then on**, every in-session ruling is recorded in the same turn, and the goal
   of every tick is an empty issue board with every open pull request at
   ``review: good-to-go``.

Failure Modes and Their Guards
------------------------------

.. list-table::
   :header-rows: 1
   :widths: 55 45

   * - Failure
     - Guard
   * - Ticks answered from memory hid merges
     - reads first (`The Recurring Loops`_)
   * - A ruling sat under the coordinator's own posts
     - per-item read (`Decision Watch`_)
   * - A timestamp cutoff dropped comments
     - id watermark (`Decision Watch`_)
   * - A post landed over the owner's fresh comment
     - `Post Gate`_
   * - A remembered list kept merged pull requests open
     - enumeration (`Board Sweep`_)
   * - The loops expired silently
     - schedule check (`Board Sweep`_)
   * - A mid-CI verdict hid a red required leg
     - re-read completed checks (`Board Sweep`_)
   * - A KTLO leg read green over new failures
     - failing-id diff (`Board Sweep`_)
   * - A slow GraalPy leg hid a ``main`` defect
     - failing ids re-read once it finishes (`The Pull Request Lifecycle`_)
   * - A bare label ``DELETE`` removed every label
     - removal by name (`Board Sweep`_)
   * - ``Closes #a, #b`` closed one issue
     - one keyword per issue (`Label State Machines`_)
   * - A green pull request failed against the current ``main``
     - scratch merge (`The Pull Request Lifecycle`_)
   * - Cancelled board-sync runs left the board stale
     - never-cancelled list (`The Post-Merge Routine and the Main-CI Watch`_)
   * - A push during the release chain stops the release
     - release freeze (`The Post-Merge Routine and the Main-CI Watch`_)
   * - A scheduled ``pr`` job fails at "Mint the release App's token" with *The
       permissions requested are not granted to this installation*
     - the owner grants the App Contents and Pull requests write and accepts them on
       the installation (:doc:`releasing`)
   * - A squash merge landed with its body cleared
     - amended before Vendor Update, never after the tag (`The Post-Merge Routine and
       the Main-CI Watch`_)
   * - A test filled the disk
     - file-size cap (`Throttles and Guards`_)
   * - Bulk issue filing flooded the Actions queue
     - queue thresholds (`Throttles and Guards`_)
   * - A held dispatch was dropped
     - commented holds (`Throttles and Guards`_)
   * - A prune selected live agents' trees
     - keep rules (`Worktree Cleanup`_)
   * - A multi-ref ``git push --delete`` was refused
     - one REST delete per branch (`Remote Branch Cleanup`_)
   * - A measurement read the shared checkout
     - ``pcapkit.__file__`` assert (`Briefs`_)
   * - A cross-review likely ran on the author's model
     - another model (`Briefs`_)
   * - A worker posted and spawned on its own
     - the worker rules (`Briefs`_)
   * - Anaconda's storage quota refused most of a release's conda uploads
     - one noarch package per release; old files deleted by the owner alone
       (:doc:`releasing`)
