---
name: release-notes-drafter
description: Read git diff summary and prepare a clean Markdown draft release for GitHub.
---

# Release Notes Drafter

1. Fetch commit diff context via `github.get_diff` from `https://api.github.com`.
2. Summarize user-visible features, bug fixes, and breaking changes concisely.
3. Propose a draft release via `github.create_draft_release` with `draft: true`.
4. Never publish a live release without human review.
