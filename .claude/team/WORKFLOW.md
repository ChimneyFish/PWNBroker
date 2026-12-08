# PWNBroker Team: Workflow

**Lead:** the main Claude session. It manages the agents, writes the specs, owns git, and reports to the user.
**Product owner:** the user. Approves features and decides on releases.

| Agent | File | Role |
|---|---|---|
| **Bart** (`bart`) | `.claude/agents/bart.md` | Feature scout: researches and proposes features (read-only) |
| **Baloo** (`baloo`) | `.claude/agents/baloo.md` | Backend dev: routes, models, migrations, jobs, backend tests |
| **Frank** (`frank`) | `.claude/agents/frank.md` | Frontend dev: Jinja templates, main.js, Tailwind source, page tests |
| **Linda** (`linda`) | `.claude/agents/linda.md` | QA: full regression and acceptance testing; reports bugs, never fixes app code |

## Pipeline

```
  Bart ──proposals──▶ lead + user ──approve──▶ BACKLOG.md (Approved)
                                                   │
                         lead writes spec + API/template contract
                                                   │
                         ┌─────────────────────────┴───────────────┐
                   Baloo (backend)                           Frank (frontend)    (parallel, same contract)
                         └─────────────────────────┬───────────────┘
                              lead integrates and reviews the diff
                                                   │
                                               Linda (QA) ── FAIL ──▶ bugs back to the devs ──▶ Linda re-verifies
                                                   │
                                                 PASS
                                                   │
                           lead reports to the user, who decides whether to commit
```

## Rules
1. **Nothing gets built without user approval.** Proposals sit in `BACKLOG.md` under *Proposed* until the user says go.
2. Every approved feature gets a spec with **acceptance criteria** and a **contract**: the routes, form fields and template context variables. Both devs build against that contract.
3. Devs and QA never commit or push, and never touch the live service, `.env`, license keys or the real DBs. The lead commits only when the user asks.
4. QA always runs the **full** suite, not only the new tests, and verifies every acceptance criterion.
5. A feature is **Done** only after a QA PASS, or a PASS WITH ISSUES that the user accepted.
6. Tests run from the scratch venv `/tmp/claude-1000/pwnb-venv`. The repo `venv/` is broken.
7. Each feature is built in its own git worktree under `/home/jackmehoff/PWNBroker-worktrees/<nn-name>`, on branch `feat/<nn-name>` cut from main. The lead merges it into main after QA passes and the user approves. The gitignored `scripts/build/tailwindcss` binary must be symlinked into a worktree for CSS rebuilds.
