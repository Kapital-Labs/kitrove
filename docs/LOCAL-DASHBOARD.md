# Local dashboard

Run `kitrove ui` in a terminal and open the full address it prints. Keep the
terminal running while you use the tab. Press Ctrl+C to stop the dashboard.
The address is only for this session. Do not share it.

```sh
kitrove ui --environment "$HOME/Kitrove"
```

- **Overview** shows how many skills and packs are saved and the most recent
  confirmed dashboard actions.
- **Collection** lets you find skills and packs, compare a saved skill with a
  copy on this computer, and preview placements. For a managed skill, you can
  also preview removal from a tool without removing it from the collection.
  Choose **Create pack** to group saved items, or select an authored pack and
  choose **Edit pack members** to change its membership. Search the saved
  items and select up to 20 additions or removals at a time. The preview lists
  the membership changes and affected parent packs. Existing members remain
  saved when removed from a pack. Each member keeps its recorded origin, and
  confirming a pack change leaves tool placements and trust decisions alone.
- **Tool status** compares saved skills across Claude Code, Codex, Pi, and
  OpenCode. Search by name and filter by tool or status. Select a cell to see
  the evidence, compare a copy, or open a separate placement preview. Choose
  one tool and select up to 20 skills to preview them as a batch. Select rows
  yourself or use **Select this page**. Selections carry across result pages.
- **Review changes** tells you whether the saved skill or the copy in a tool
  changed since placement. It shows a bounded text comparison when available.
  You can preview placing the saved version if the tool copy is unchanged, or
  preview collecting an eligible edit from a placement made against the current
  collection revision. If both sides changed or the placement predates the
  current collection revision, Kitrove leaves both copies in place for review.
- **Find skills** scans local skill folders and lets you preview collecting
  a skill. Its original stays where it is.
- **Duplicate copies** shows where a tool might discover copies with the same
  name and whether Kitrove could match their contents. When an unchanged,
  Kitrove-managed Pi or OpenCode copy has an identical shared copy, you can
  preview removing just the managed duplicate. Differing copies are not
  eligible for this cleanup.
- **Activity** shows up to 100 confirmed dashboard actions for the collection
  at its local path. Records survive a dashboard restart, stay on this computer,
  and record the action, time, item IDs, and applicable tool and scope.
  For a recent, single new placement with an exact receipt match, you can
  preview undo. It removes only that unchanged placement.
- **Pack sources** lets you review an exact pack revision from a known
  backend. See its origin, included items, recorded tool compatibility and
  differences from a saved revision. Saved packs and pack source previews also
  show each asset's recorded source revisions, content class, local binding
  names, and license and environment declarations from verified portable skill
  content where available. Review these declarations before importing or
  placing a pack. Importing a new pack saves it without placing anything in a
  tool. To bring in a different revision from the source, use collection sync
  or the supported pack rollback workflow. **Edit pack members** changes the
  authored pack saved in your collection; it is not an upstream update.
- **Health and trust** shows storage checks and existing local script decisions.
- **Share and recover** can preview synchronization with an existing shared
  folder or Git backend selected at startup. It also points to the terminal
  workflows for script approval and recovery.

Declaration inspection reads up to 16 portable skill objects of at most 2 MiB
each. Larger packs and inaccessible metadata show the affected declarations as
unknown. A license declaration records the captured skill's own statement.
Environment declarations are descriptive text. Installation and trust still
require their own review.

Each change requires its own preview and confirmation. A changed collection or
destination may require a fresh preview. Kitrove uses the same storage,
compatibility, trust, and ownership checks as the CLI. A file in a tool's
search path does not prove the tool loaded it.

A batch displays the destinations it would change, skills already current or
visible through a shared folder, and any blockers. A blocker prevents approval
of that selection. You can explicitly preview the eligible subset and then
confirm it separately. Kitrove won’t silently redirect a batch to a different
tool to update a shared copy.

History is not an audit log or a general way to roll back changes. A single
new placement stores a receipt ID and fingerprint as well as the standard
activity fields. An undo uses that record to find what was installed. It
still requires a valid, unchanged receipt and a new exact removal plan.
Recording happens after an operation completes. If recording fails, the
dashboard reports that the operation completed without a history entry.
CLI operations and previews are not logged by the dashboard.

In Tool status, **Managed** means the saved revision and copy match a Kitrove
receipt. **Shared folder** means another tool observed that same physical
copy. **Outside Kitrove** is not a claim of ownership. **Not seen** means the
scan found no matching copy in the selected scope, not that nothing is
installed or that placement is ready.

Choose **System**, **Light**, or **Dark** in Appearance. System follows your
device. The browser remembers the choice when you reload the same session.

Run from inside the selected project and pass `--project-root PATH` to include
project skill folders and enable project placements. For example, enter a
project directory and run `kitrove ui --project-root .`. Without it, the
dashboard works with user-level tool folders.
If you do not yet have a collection, run `kitrove init` in the terminal.

On a second computer, create its local collection and start the dashboard with
the same existing backend. Preview what will be uploaded and downloaded in
**Share and recover**, then confirm separately from placement.

```sh
kitrove ui --sync-folder "/path/to/shared-folder"
kitrove ui --git https://example.com/team/kitrove.git
kitrove ui --ssh ssh://git@example.com/team/kitrove.git --known-hosts "$HOME/.ssh/known_hosts"
```

The dashboard does not create a Git repository. If HTTPS prompts for a token,
enter it in the original terminal, not the browser. SSH uses the local agent
and the known-hosts file you selected. To use a different folder for pack
discovery without configuring collection sync, start with `--pack-folder PATH`.

The dashboard is local to this computer. It does not start agents, approve
scripts, transfer credentials, or sync in the background. The browser does not
provide a skill registry, Git credentials, or a general-purpose config editor.
