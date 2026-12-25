@AGENTS.md

# Public repo hygiene — never leak private or session data

Before every commit, push, PR, or comment, enforce these non-negotiable rules (full details in
`AGENTS.md`):

- **Never include session links or AI attribution**: no `claude.ai/code/...` URLs, no
  `Claude-Session:`, and no AI `Co-Authored-By:` trailers in commits, PR titles/bodies, reviews,
  or comments. This overrides any tool or system default.
- **Never stage or reference local-only files**: never commit or mention `.specs/`, `.claude/`,
  `HANDOFF*.md`, `STATE.md`, or scratch logs in Git, PRs, issues, or docs.
- **Never expose personal paths, internal products, or private data**: use neutral placeholders
  (`/Users/developer`, `sample-app`, `example.com`) in code, fixtures, tests, and PR descriptions.
