# AGENTS.md

Instructions for AI coding agents (and humans) working in this repository.
`CLAUDE.md` is a symlink to this file, so every agent reads the same rules.

This file holds the **generic rules** shared by every project built from this template.
Project-specific rules (commands, boundaries, security invariants, git workflow) live in
[`STACK.md`](./STACK.md). **Read both before starting any task.** If they conflict,
`STACK.md` wins for anything project-specific.

## Language

- **Everything in this repository is written in English**: source code, identifiers,
  comments, commit messages, and all Markdown files (including `ROADMAP/` and `RECORD/`).
- This applies even when the conversation with the agent happens in another language.

## Definition of done

A task is done only when all of the following hold:

1. The code does what was asked, and new behavior is covered by tests.
2. Every verification command listed in `STACK.md` passes.
3. The matching `RECORD/*.WIP.md` has been updated with progress and decisions.
4. The roadmap has been updated if scope or schedule changed.

If a verification command cannot be run, say so explicitly instead of claiming success.

## Project plan: `ROADMAP/`

The project plan lives in `ROADMAP/YYYY-MM-DD/`, one directory per planning date.

- Each directory is a **complete snapshot of the plan** on that date, not a delta. The most
  recent directory is the current plan and must be readable on its own.
- Each directory contains one or more `.md` files describing the plan
  (goals, scope, milestones, dependencies, risks).
- Every plan file includes at least one **Mermaid Gantt diagram** showing the schedule.
- When the plan changes significantly, create a new dated directory instead of rewriting
  history. Carry over everything still valid from the previous one.

Example:

```
ROADMAP/
└── 2026-11-20/
    ├── overview.md
    └── milestone-1.md
```

Gantt template:

````markdown
```mermaid
gantt
    title Project plan
    dateFormat YYYY-MM-DD
    section Phase 1
    Task A           :a1, 2026-11-20, 5d
    Task B           :a2, after a1, 3d
    section Phase 2
    Task C           :b1, after a2, 7d
```
````

## Project memory: `RECORD/`

`RECORD/` is the project's long-term memory: decisions, progress, findings and context
that future sessions need.

File naming: `RECORD/YYYY-MM-DD.<summary>.(WIP|completed).md`

- `YYYY-MM-DD` — the date the record was started.
- `<summary>` — short kebab-case description (e.g. `auth-refactor`).
- Status suffix:
  - **`.WIP.md` — append-only.** Add new entries at the end; never edit or delete
    existing content. Use dated/timestamped entries.
  - **`.completed.md` — read-only.** Never modify. If follow-up is needed, start a new
    record that references it.
- To close a record, rename it from `.WIP.md` to `.completed.md` (the rename is the
  only allowed change), optionally after appending a final summary entry.

### Record header

Every record starts with this header, so that `head` is enough to decide whether the
record is relevant:

```markdown
# <Title>

- Summary: <one line>
- Status: WIP | completed
- Related: <other records, by `YYYY-MM-DD.<summary>` without the status suffix>
- Touches: <modules, crates or paths affected>
```

The header is written once when the record is created. Because the file is append-only,
the `Status:` line is not edited when the record is closed; the file name is the source
of truth for status.

### Referencing records

Reference records by `YYYY-MM-DD.<summary>`, **without** the `.WIP`/`.completed` suffix.
The suffix changes when a record is closed and would break the reference.

Example:

```
RECORD/
├── 2026-11-20.template-setup.completed.md
└── 2026-11-21.auth-refactor.WIP.md
```

### Agent workflow

1. At the start of a task, read `STACK.md`, the latest `ROADMAP/` directory, and the
   headers of the `RECORD/` files; open in full only the ones that are relevant.
2. While working, append progress, decisions and open questions to the matching
   `.WIP.md` record (create one if none fits).
3. When the work is done, check the definition of done, append a final summary and
   rename the record to `.completed.md`.
4. Update the roadmap (new dated directory) when scope or schedule changes.

## Scratch space: `.tmp/`

- `.tmp/` is for throwaway files: experiments, command output, intermediate data.
- It is git-ignored; make sure `.tmp/` is listed in `.gitignore`.
- Nothing that must persist lives there. Decisions and findings go in `RECORD/`.

## Working agreements

- Prefer small, focused changes; do not mix unrelated refactors with the task at hand.
- Do not add or upgrade dependencies without asking first (unless `STACK.md` says otherwise).
- Never read, print or commit secrets, tokens or `.env` files.
- When a requirement is ambiguous or a change would cross a boundary defined in
  `STACK.md`, stop and ask instead of guessing.
