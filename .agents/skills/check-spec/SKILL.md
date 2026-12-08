---
name: check-spec
description: >-
  Check the changes since a fixed point (commit, branch, tag, or merge-base)
  along two axes, Standards and Spec, in parallel sub-agents. Use to verify that
  code follows the repo's coding standards and accomplishes its issue or spec.
---

# Check spec

Two-axis check of the changes since a fixed point:

- **Standards**: does the code conform to this repo's documented coding standards?
- **Spec**: does the code faithfully implement the originating issue or spec?

Both axes run as **parallel sub-agents** with fresh context windows so they do not pollute each other, then this skill aggregates their findings.

## Process

### 1. Pin the fixed point

Take the fixed point from the user or the calling skill (a commit SHA, branch, tag, `main`, `HEAD~5`). With none given, ask.

The diff is `git diff --merge-base <fixed-point>` plus untracked files (`git ls-files --others --exclude-standard`). List the commits with `git log <fixed-point>..HEAD --oneline`.

Done when `git rev-parse <fixed-point>` resolves and the diff is non-empty; a bad ref or empty diff fails here, before any sub-agent starts.

### 2. Identify the spec source

Look in this order:

1. Issue references in the commit messages (`#123`, `Closes #45`), fetched with the tracker named in `AGENTS.md`.
2. A path the user passed.
3. A spec file under `docs/`, `specs/` or `.scratch/` matching the branch name or feature.
4. Otherwise ask where the spec is. If there is none, skip the Spec sub-agent and report "no spec available".

### 3. Identify the standards sources

Search the repo for every file that documents how code should be written. `CODING_STANDARDS.md`, `CONTRIBUTING.md` and `AGENTS.md` belong on the list when they exist.

On top of the documented standards, the Standards axis always carries the **smell baseline** below, a fixed set of Fowler code smells (_Refactoring_, ch.3) that applies even when a repo documents nothing. Two rules bind it:

- **The repo overrides.** A documented repo standard wins; where it endorses something the baseline would flag, suppress the smell.
- **Always a judgement call.** Label each smell as a heuristic ("possible Feature Envy"). Leave out anything tooling already enforces.

Each smell reads _what it is_ → _how to fix_:

- **Mysterious Name**: a function, variable or type whose name does not reveal what it does or holds. → rename it; if no honest name comes, the design is murky.
- **Duplicated Code**: the same logic shape appears in more than one hunk or file. → extract the shared shape, call it from both.
- **Feature Envy**: a method that reaches into another object's data more than its own. → move the method onto the data it envies.
- **Data Clumps**: the same few fields or params keep travelling together. → bundle them into one type.
- **Primitive Obsession**: a primitive or string standing in for a domain concept. → give the concept its own small type.
- **Repeated Switches**: the same `match` / `if` cascade on the same type recurs. → replace with polymorphism, or one shared map.
- **Shotgun Surgery**: one logical change forces scattered edits across many files. → gather what changes together into one module.
- **Divergent Change**: one file or module is edited for several unrelated reasons. → split so each module changes for one reason.
- **Speculative Generality**: abstraction, parameters or hooks added for needs the spec does not have. → delete it.
- **Message Chains**: long `a.b().c().d()` navigation the caller should not depend on. → hide the walk behind one method.
- **Middle Man**: a type or function that mostly delegates onward. → call the real target directly.
- **Refused Bequest**: an implementer that ignores or overrides most of what it inherits. → use composition.

### 4. Spawn both sub-agents in parallel

Issue both calls together, in the foreground, and aggregate the reports they return. Done when both reports (or one report plus "no spec available") are in.

**Standards sub-agent prompt** includes:

- Both diff commands and the commit list.
- The standards-source files from step 3, plus the smell baseline pasted in full (the sub-agent has no other access to it).
- The brief: "Report, per file/hunk where relevant, (a) every place the diff violates a documented standard: cite the file and the rule; and (b) any baseline smell: name it and quote the hunk. Mark documented-standard breaches as hard violations and baseline smells as judgement calls. Leave out anything tooling enforces. Under 400 words."

**Spec sub-agent prompt** includes:

- Both diff commands and the commit list.
- The path or fetched contents of the spec.
- The brief: "Report: (a) requirements the spec asked for that are missing or partial; (b) behaviour in the diff that was not asked for (scope creep); (c) requirements that look implemented but where the implementation looks wrong. Quote the spec line for each finding. Under 400 words."

### 5. Aggregate

Present the two reports under `## Standards` and `## Spec`, verbatim or lightly cleaned, without merging or reranking findings: the axes are deliberately separate, so one cannot mask the other.

End with a one-line summary: findings per axis and the worst issue within each axis.

## Why two axes

- Code that follows every standard but implements the wrong thing: **Standards pass, Spec fail.**
- Code that does exactly what the issue asked but breaks the project's conventions: **Spec pass, Standards fail.**
