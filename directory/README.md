# Secure Vibe Coding (Directory Edition)

Secure Vibe Coding provides concrete, secure-by-default coding guidance and reference patterns for AI coding assistants. It helps developers and coding agents prevent common application vulnerabilities—such as hardcoded secrets, SQL and command injection, broken object-level authorization (IDOR), missing rate limits, unsafe C/C++ memory handling, supply-chain mistakes, and unsafe LLM tool execution—before insecure code is written.

This is the **Anthropic Plugin Directory edition**, packaged as pure Markdown skills and reference guides for claude.ai, Cowork, and synced Claude Code sessions. It contains no hooks, no executable scripts, no network requests, and no access to local environment credentials.

## Included skills

- **secure-coding**: Core Never/Always rules card, 30-second threat check, secrets handling, cryptography, safe logging, and a single-pass self-review checklist.
- **secure-web**: Access control (IDOR/BOLA), authentication, sessions/JWT/OAuth, input validation, rate limiting, business logic, file uploads, SSRF, and framework baselines (Express, Next.js, FastAPI, Django, Flask, Spring, Go, Laravel, Supabase/Firebase).
- **secure-lowlevel**: Memory-safe patterns for C, C++, Rust `unsafe`, Go cgo/unsafe, and embedded firmware (bounds checking, integer overflow, ownership, CWE-14 secret wiping, compiler hardening flags, sanitizers).
- **secure-supply-chain-infra**: Slopsquatting prevention, dependency pinning, non-root containers, GitHub Actions hardening, and Terraform/Kubernetes security defaults.
- **secure-ai-features**: Prompt injection defense, tool authorization from session context, RAG tenant filtering, output handling, cost/rate caps, and MCP security.
- **secure-review**: Structured manual security audit workflow covering attack-surface mapping and prioritized CWE-tagged findings.

## Example prompts

- "Build a FastAPI profile-picture upload and download endpoint with size and path checks."
- "Write a Next.js and Supabase todo app with row-level security policies so users only see their own items."
- "Review my authentication routes for missing authorization, rate limiting, and session cookie issues."

## Install

- **claude.ai and Cowork:** add *Secure Vibe Coding* from the plugin directory.
- **Claude Code:** `/plugin install secure-vibe-coding --marketplace nandhu-44/secure-vibe-coding` (Claude Code 2.1.275 or later). This installs the full edition described below.

## Full edition (Claude Code hooks & scanner)

For Claude Code and local/open-weight models, the full edition in the [Secure Vibe Coding repository](https://github.com/nandhu-44/secure-vibe-coding) adds the always-on `SessionStart` core-card hook, the `PostToolUse` auto-scan hook, and the dependency-free `secscan.py` scanner.
